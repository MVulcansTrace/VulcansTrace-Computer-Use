/*
 * vtcu-userns-map - birth one cell owner's user namespace (D1, namespace-owner separation).
 *
 *     vtcu-userns-map -- /absolute/program [args...]
 *
 * Installed root-owned 0755 carrying ONLY the file capabilities `cap_setuid,cap_setgid=ep`
 * (never setuid root).  The process that execs it must do so from
 * the initial user namespace: a file capability is not honoured once a process has entered a
 * child user namespace.  The caller has already armed and proved its creator binding and
 * re-executes this helper IN PLACE (same pid), so everything up to execve is still the
 * caller's own process.
 *
 * Why a namespace-owner account
 *
 * Every cell user namespace used to be created by uid 1000, so any uid-1000 host process was
 * the *owner* of it from the parent namespace and held every capability inside: it could
 * setns() into an envelope, read /proc/<pid>/mem and setgid() to a slot's content group.  A
 * top-level cell namespace is therefore created here with euid `vtcu-nsown` - an account no
 * process ever runs as - so no same-uid host process is its owner, while the caller inside is
 * still the identity uid 1000.  Nested sandbox/bwrap namespaces are created by the owner's
 * descendants and stay owned by uid 1000: they are nested under a vtcu-nsown-owned namespace,
 * in which uid 1000 holds no capability, so the hostile host process has none over them
 * either.  The file capabilities are used for exactly two things and never grant uid 0:
 * `cap_setuid` to take euid `vtcu-nsown` (and back), and `cap_setgid` to write the delegated
 * gid map.  The helper itself never runs as root and never executes anything but the
 * continuation the caller named.
 *
 * The two processes
 *
 * The birth needs two identities at once, so the caller's image forks:
 *
 *   W (writer): stays in the initial user namespace and keeps the file capabilities.  After
 *     the creator unshares it takes euid `vtcu-nsown` (so it is the target namespace's owner
 *     and may open /proc/<target>/{setgroups,uid_map,gid_map}), verifies through
 *     NS_GET_OWNER_UID that the namespace is really owned by that account, writes setgroups
 *     "deny" and the caller's identity uid map, and OPENS gid_map for writing while the map
 *     files are still owned by `vtcu-nsown`.  It keeps that descriptor.
 *
 *   U (creator, the caller's pid): takes euid `vtcu-nsown`, unshares the user, PID and mount
 *     namespaces, makes itself dumpable so W can open its map files, and waits for the uid
 *     map.  It then takes uid 1000 back (the identity map inside), raises its in-namespace
 *     capabilities into the inheritable and ambient sets (so they survive execve of a
 *     non-privileged program) and execves the continuation.
 *
 * `map_write` judges the CAP_SYS_ADMIN-over-the-target requirement with the credentials that
 * OPENED the map file and the CAP_SET[UG]ID-over-the-parent requirement with the writer's
 * current credentials.  So W opens gid_map early - while it is the namespace owner - and U
 * writes it later through that descriptor, after it has become uid 1000 and non-dumpable.
 * The continuation releases that gate only after it holds its slot control flocks, so the
 * broker can attest them; the writer asks the storage broker which slots' control flock the
 * target (the caller) or one of its descendants holds, and maps the caller's own gid plus
 * exactly those slots' provisioned content gids, each still required to lie in a range
 * /etc/subgid delegates to the caller.  No attested slot -> no gid map at all (fail closed).
 * A transient `slot_transition_pending` or `slot_quarantined` reply is retried on the same
 * connection for up to 25 s; every other reply is final.
 *
 * The target is never named by the caller: it is the process that created W (getppid()).  A
 * hostile same-uid process holds no foreign control flock and is no ancestor of a foreign
 * owner, so the broker attests it no foreign slot; it cannot map a foreign group into its own
 * namespace.  An owner's death releases its flocks and reparents its children to init, so a
 * later mapping is attested nothing: revocation after owner death, slot replacement and
 * broker restart is preserved.
 *
 * F-AUTH-2 token mode: when VTCU_CRED_TOKEN names a credential token, the writer attests that
 * single-use token (ATTEST_CREDENTIAL_TOKEN) instead of ancestry, and maps exactly the one
 * incarnation gid it returns (plus the caller's identity gid).  This maps a minter-forked
 * slot-credential init - a top-level namespace that is NOT an ancestor of the control-flock
 * holder, so ancestry cannot authorize it.  The token is bound to the live kernel-attested
 * holder; a dead/foreign/consumed token attests nothing (fail closed).  The same /etc/subgid
 * delegation and custody gates apply.
 *
 * W never executes anything, never writes anywhere but /proc/<target>/{setgroups,uid_map,
 * gid_map}, and grants no gid the broker did not attest AND /etc/subgid did not delegate.
 * Refusals write one line to stderr, write no further map, and exit 1.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NSOWN_ACCOUNT "vtcu-nsown"
#define SUBGID_FILE "/etc/subgid"
#define BROKER_SOCKET "/run/vtcu/store.sock"
#define MAP_LIMIT 65536
#define MAX_SLOTS 64

/*: How long a transient broker reply is retried before the attestation is given up. */
#define ATTEST_DEADLINE_S 25.0
#define ATTEST_RETRY_NS (100L * 1000L * 1000L)

#ifndef NS_GET_OWNER_UID
#define NS_GET_OWNER_UID _IO(0xB7, 4)
#endif

static int refuse(const char *reason)
{
    fprintf(stderr, "vtcu-userns-map: refusing: %s\n", reason);
    return 1;
}

/* One delegated [start, start+count) range for the caller's name. */
struct range {
    unsigned long start;
    unsigned long count;
};

static int read_subgid(const char *user, struct range **out_ranges, size_t *out_count,
                       const char **why)
{
    FILE *handle = fopen(SUBGID_FILE, "re");
    if (handle == NULL) {
        *why = "the subordinate-gid delegation file /etc/subgid cannot be read";
        return -1;
    }
    struct range *ranges = NULL;
    size_t count = 0, capacity = 0;
    char *line = NULL;
    size_t length = 0;
    while (getline(&line, &length, handle) != -1) {
        char *text = line;
        while (*text == ' ' || *text == '\t')
            text++;
        if (*text == '#' || *text == '\n' || *text == '\0')
            continue;
        char *first = strchr(text, ':');
        if (first == NULL)
            continue;
        char *second = strchr(first + 1, ':');
        if (second == NULL)
            continue;
        *first = '\0';
        *second = '\0';
        if (strcmp(text, user) != 0)
            continue;
        errno = 0;
        unsigned long start = strtoul(first + 1, NULL, 10);
        unsigned long span = strtoul(second + 1, NULL, 10);
        if (errno != 0 || span == 0 || start + span < start || start + span > 0xFFFFFFFFUL)
            continue;
        if (count == capacity) {
            capacity = capacity ? capacity * 2 : 4;
            struct range *grown = realloc(ranges, capacity * sizeof(*grown));
            if (grown == NULL) {
                free(ranges);
                free(line);
                fclose(handle);
                *why = "the delegations cannot be held in memory";
                return -1;
            }
            ranges = grown;
        }
        ranges[count].start = start;
        ranges[count].count = span;
        count++;
    }
    free(line);
    fclose(handle);
    if (count == 0) {
        free(ranges);
        *why = "no subordinate gid range is delegated to the caller in /etc/subgid";
        return -1;
    }
    *out_ranges = ranges;
    *out_count = count;
    return 0;
}

static int delegated(const struct range *ranges, size_t count, unsigned long gid)
{
    for (size_t index = 0; index < count; index++) {
        if (gid >= ranges[index].start && gid < ranges[index].start + ranges[index].count)
            return 1;
    }
    return 0;
}

static int write_all(int fd, const char *text, const char *label)
{
    const size_t length = strlen(text);
    size_t written = 0;
    while (written < length) {
        ssize_t step = write(fd, text + written, length - written);
        if (step < 0) {
            if (errno == EINTR)
                continue;
            char reason[256];
            snprintf(reason, sizeof(reason), "%s cannot be written (%s)", label, strerror(errno));
            return refuse(reason);
        }
        written += (size_t)step;
    }
    return 0;
}

static int write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        char reason[256];
        snprintf(reason, sizeof(reason), "%s cannot be opened (%s)", path, strerror(errno));
        return refuse(reason);
    }
    int failed = write_all(fd, text, path);
    if (close(fd) != 0 && failed == 0) {
        char reason[256];
        snprintf(reason, sizeof(reason), "%s cannot be closed cleanly (%s)", path, strerror(errno));
        return refuse(reason);
    }
    return failed;
}

static int read_text(const char *path, char *out, size_t capacity, const char **why)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        *why = "the user namespace maps cannot be read";
        return -1;
    }
    size_t used = 0;
    for (;;) {
        if (used + 1 >= capacity) {
            close(fd);
            *why = "the user namespace maps are larger than this helper will hold";
            return -1;
        }
        ssize_t step = read(fd, out + used, capacity - 1 - used);
        if (step < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            *why = "the user namespace maps cannot be read";
            return -1;
        }
        if (step == 0)
            break;
        used += (size_t)step;
    }
    close(fd);
    out[used] = '\0';
    return 0;
}

static int write_byte(int fd, char value)
{
    ssize_t step;
    do {
        step = write(fd, &value, 1);
    } while (step < 0 && errno == EINTR);
    return step == 1 ? 0 : -1;
}

static int read_byte(int fd, char *value)
{
    ssize_t step;
    do {
        step = read(fd, value, 1);
    } while (step < 0 && errno == EINTR);
    return step == 1 ? 0 : -1;
}

static int pidfd_open_pid(pid_t pid)
{
#ifdef SYS_pidfd_open
    return (int)syscall(SYS_pidfd_open, pid, 0);
#else
    (void)pid;
    errno = ENOSYS;
    return -1;
#endif
}

/* Whether the process a pidfd pins has not exited: readable means it has. */
static int process_alive(int pidfd)
{
    struct pollfd entry;
    entry.fd = pidfd;
    entry.events = POLLIN;
    entry.revents = 0;
    int ready;
    do {
        ready = poll(&entry, 1, 0);
    } while (ready < 0 && errno == EINTR);
    return ready == 0;
}

/* ── minimal read-only broker client (SEQPACKET JSON) ───────────────────────── */

static int broker_connect(void)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, BROKER_SOCKET, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int broker_round(int fd, const char *request, char *response, size_t capacity)
{
    if (send(fd, request, strlen(request), 0) < 0)
        return -1;
    ssize_t got = recv(fd, response, capacity - 1, 0);
    if (got <= 0)
        return -1;
    response[got] = '\0';
    return 0;
}

/* Extract a "key": "value" string (the broker emits sorted-key JSON, no escapes
 * in the enrollment token, slot names or error codes). */
static int json_string(const char *json, const char *key, char *out, size_t capacity)
{
    char pattern[96];
    snprintf(pattern, sizeof(pattern), "\"%s\": \"", key);
    const char *start = strstr(json, pattern);
    if (start == NULL)
        return -1;
    start += strlen(pattern);
    const char *end = strchr(start, '"');
    if (end == NULL)
        return -1;
    size_t length = (size_t)(end - start);
    if (length >= capacity)
        return -1;
    memcpy(out, start, length);
    out[length] = '\0';
    return 0;
}

/* Parse "credential_gids": [100000, ...] — the active per-incarnation content gids
 * the broker attests for the slots this namespace's owner holds. */
static int json_gids(const char *json, unsigned long *gids, int max)
{
    const char *cursor = strstr(json, "\"credential_gids\": [");
    if (cursor == NULL)
        return -1;
    cursor += strlen("\"credential_gids\": [");
    int count = 0;
    while (*cursor != '\0' && *cursor != ']' && count < max) {
        while (*cursor == ' ' || *cursor == ',')
            cursor++;
        if (*cursor < '0' || *cursor > '9')
            break;
        char *end = NULL;
        unsigned long value = strtoul(cursor, &end, 10);
        if (end == cursor)
            break;
        gids[count++] = value;
        cursor = end;
    }
    return count;
}

/* Parse "gid": 100000 — the single incarnation gid a credential token attests. */
static int json_gid(const char *json, unsigned long *gid)
{
    const char *cursor = strstr(json, "\"gid\": ");
    if (cursor == NULL)
        return -1;
    cursor += strlen("\"gid\": ");
    if (*cursor < '0' || *cursor > '9')
        return -1;
    char *end = NULL;
    unsigned long value = strtoul(cursor, &end, 10);
    if (end == cursor)
        return -1;
    *gid = value;
    return 0;
}

/* A broker reply whose error code is a transient slot transition: resend, do not fail. */
static int transient_reply(const char *response)
{
    char code[64];
    if (json_string(response, "code", code, sizeof(code)) != 0)
        return 0;
    return strcmp(code, "slot_transition_pending") == 0 || strcmp(code, "slot_quarantined") == 0;
}

static double monotonic_seconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0.0;
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

/* Send one attestation and accept only a final answer: a transient slot transition is
 * retried on the same connection for up to 25 s, then refused. */
static int attest(int broker, const char *request, char *response, size_t capacity)
{
    const double deadline = monotonic_seconds() + ATTEST_DEADLINE_S;
    struct timespec pause;
    pause.tv_sec = 0;
    pause.tv_nsec = ATTEST_RETRY_NS;
    for (;;) {
        if (broker_round(broker, request, response, capacity) != 0)
            return refuse("the storage broker did not answer the credential attestation");
        if (!transient_reply(response))
            return 0;
        if (monotonic_seconds() >= deadline)
            return refuse("the storage broker kept reporting a slot transition; the credential is not attested");
        nanosleep(&pause, NULL);
    }
}

/* Raise every capability this namespace grants into the inheritable set, then into the
 * ambient set, so the non-root in-namespace uid keeps them across execve. */
static int keep_capabilities_across_exec(void)
{
    struct __user_cap_header_struct header;
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
    memset(&header, 0, sizeof(header));
    memset(data, 0, sizeof(data));
    header.version = _LINUX_CAPABILITY_VERSION_3;
    header.pid = 0;
    if (syscall(SYS_capget, &header, data) != 0)
        return refuse("this process's capability sets cannot be read");
    for (int index = 0; index < _LINUX_CAPABILITY_U32S_3; index++)
        data[index].inheritable = data[index].permitted;
    if (syscall(SYS_capset, &header, data) != 0)
        return refuse("this process's inheritable capability set cannot be raised");
    for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0) != 0) {
            if (errno == EINVAL)
                break;
            return refuse("this process's ambient capability set cannot be raised");
        }
    }
    return 0;
}

/* The continuation's view of the maps the writer wrote: the caller's identity uid map and
 * setgroups denied.  The gid map is written later, gated on the owner's control flocks. */
static int verify_creator_maps(unsigned long uid)
{
    char text[512];
    const char *why = "the user namespace maps cannot be read";
    if (read_text("/proc/self/uid_map", text, sizeof(text), &why) != 0)
        return refuse(why);
    /* The kernel pads each field; compare the parsed single extent, never the spelling. */
    unsigned long inside = 0, outside = 0, count = 0;
    int consumed = 0;
    if (sscanf(text, " %lu %lu %lu %n", &inside, &outside, &count, &consumed) != 3
            || text[consumed] != '\0' || inside != uid || outside != uid || count != 1)
        return refuse("the writer did not write the caller's identity uid map (exactly one identity extent)");
    if (read_text("/proc/self/setgroups", text, sizeof(text), &why) != 0)
        return refuse(why);
    if (strncmp(text, "deny", 4) != 0)
        return refuse("the writer did not deny setgroups in the owner namespace");
    return 0;
}

/* W: the init-namespace writer.  Opens the maps while it owns the namespace, writes the uid
 * map, keeps the gid_map descriptor and writes it after the continuation releases the gate. */
static int writer_main(pid_t target, int go_r, int ack_w, int gate_r,
                       uid_t ruid, uid_t nsown, const char *account)
{
    int target_pidfd = pidfd_open_pid(target);
    if (target_pidfd < 0)
        return refuse("the calling process cannot be watched while its namespace is mapped");

    char signal = 0;
    if (read_byte(go_r, &signal) != 0 || signal != 'u')
        return refuse("the caller did not release the namespace birth (it wrote no release byte)");
    close(go_r);

    if (seteuid(nsown) != 0)
        return refuse("the writer cannot take the namespace-owner identity");
    if (!process_alive(target_pidfd))
        return refuse("the calling process died before its namespace could be mapped");

    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/ns/user", (long)target);
    int ns_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (ns_fd < 0)
        return refuse("the caller's user namespace cannot be opened");
    unsigned int owner = 0;
    if (ioctl(ns_fd, NS_GET_OWNER_UID, &owner) != 0) {
        close(ns_fd);
        return refuse("the caller's user namespace has no readable owner");
    }
    close(ns_fd);
    if (owner != (unsigned int)nsown)
        return refuse("the caller's user namespace is not owned by the namespace-owner account");

    snprintf(path, sizeof(path), "/proc/%ld/setgroups", (long)target);
    if (write_file(path, "deny") != 0)
        return 1;
    char uid_map[64];
    snprintf(uid_map, sizeof(uid_map), "%lu %lu 1\n", (unsigned long)ruid, (unsigned long)ruid);
    snprintf(path, sizeof(path), "/proc/%ld/uid_map", (long)target);
    if (write_file(path, uid_map) != 0)
        return 1;

    snprintf(path, sizeof(path), "/proc/%ld/gid_map", (long)target);
    int gid_fd = open(path, O_WRONLY | O_CLOEXEC);
    if (gid_fd < 0) {
        char reason[256];
        snprintf(reason, sizeof(reason), "%s cannot be opened (%s)", path, strerror(errno));
        return refuse(reason);
    }
    if (write_byte(ack_w, 'm') != 0) {
        close(gid_fd);
        return refuse("the caller's namespace mapper cannot be acknowledged");
    }
    close(ack_w);

    if (read_byte(gate_r, &signal) != 0) {
        close(gid_fd);
        close(gate_r);
        return refuse("the caller did not release the gid-map gate (it wrote no release byte)");
    }
    close(gate_r);

    if (seteuid(ruid) != 0) {
        close(gid_fd);
        return refuse("the writer cannot return to the caller's identity");
    }
    int broker = broker_connect();
    if (broker < 0) {
        close(gid_fd);
        return refuse("the storage broker cannot be reached for credential attestation");
    }
    char response[8192];
    if (broker_round(broker, "{\"op\": \"ENROLL\"}", response, sizeof(response)) != 0) {
        close(broker);
        close(gid_fd);
        return refuse("the storage broker did not accept the attestation enrollment");
    }
    char enrollment[128];
    if (json_string(response, "enrollment", enrollment, sizeof(enrollment)) != 0) {
        close(broker);
        close(gid_fd);
        return refuse("the storage broker returned no enrollment token");
    }
    const char *cred_token = getenv("VTCU_CRED_TOKEN");
    const int token_mode = (cred_token != NULL && cred_token[0] != '\0');
    char request[512];
    if (token_mode)
        snprintf(request, sizeof(request),
                 "{\"op\": \"ATTEST_CREDENTIAL_TOKEN\", \"enrollment\": \"%s\", \"token\": \"%s\"}",
                 enrollment, cred_token);
    else
        snprintf(request, sizeof(request),
                 "{\"op\": \"ATTEST_CREDENTIAL\", \"enrollment\": \"%s\", \"pid\": %ld}",
                 enrollment, (long)target);
    if (attest(broker, request, response, sizeof(response)) != 0) {
        close(broker);
        close(gid_fd);
        return 1;
    }
    close(broker);

    unsigned long gids[MAX_SLOTS];
    int gid_count;
    if (token_mode) {
        unsigned long gid = 0;
        if (json_gid(response, &gid) != 0) {
            close(gid_fd);
            return refuse("the credential token attests no usable incarnation gid; no credential is mapped");
        }
        gids[0] = gid;
        gid_count = 1;
    } else {
        gid_count = json_gids(response, gids, MAX_SLOTS);
        if (gid_count <= 0) {
            close(gid_fd);
            return refuse("no slot control flock is attested for this namespace's owner; no credential is mapped");
        }
    }

    struct range *ranges = NULL;
    size_t range_count = 0;
    const char *why = "the delegations cannot be judged";
    if (read_subgid(account, &ranges, &range_count, &why) != 0) {
        close(gid_fd);
        return refuse(why);
    }

    char gid_map[MAP_LIMIT];
    int used = snprintf(gid_map, sizeof(gid_map), "%lu %lu 1\n",
                        (unsigned long)getgid(), (unsigned long)getgid());
    if (used < 0 || (size_t)used >= sizeof(gid_map)) {
        free(ranges);
        close(gid_fd);
        return refuse("the gid map is larger than this helper will write");
    }
    for (int index = 0; index < gid_count; index++) {
        unsigned long gid = gids[index];
        if (!delegated(ranges, range_count, gid)) {
            free(ranges);
            close(gid_fd);
            return refuse("an attested incarnation credential gid is not delegated to the caller");
        }
        if (gid == (unsigned long)getgid())
            continue;
        int step = snprintf(gid_map + used, sizeof(gid_map) - (size_t)used, "%lu %lu 1\n", gid, gid);
        if (step < 0 || (size_t)step >= sizeof(gid_map) - (size_t)used) {
            free(ranges);
            close(gid_fd);
            return refuse("the gid map is larger than this helper will write");
        }
        used += step;
    }
    free(ranges);
    if (write_all(gid_fd, gid_map, "the owner namespace's gid map") != 0) {
        close(gid_fd);
        return 1;
    }
    if (close(gid_fd) != 0)
        return refuse("the owner namespace's gid map cannot be closed cleanly");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3 || strcmp(argv[1], "--") != 0)
        return refuse("usage: vtcu-userns-map -- /absolute/program [args...]");
    if (argv[2][0] != '/')
        return refuse("the continuation the caller named is not an absolute path");

    /* A setuid installation is not this helper's shape: it must be a file capability. */
    const uid_t ruid = getuid();
    if (ruid != geteuid())
        return refuse("the helper's real and effective uids differ (a setuid installation is not accepted)");
    if (ruid == 0)
        return refuse("the helper is never run as root");
    if (getegid() == 0)
        return refuse("the helper's effective gid is root");

    struct passwd *entry = getpwuid(ruid);
    if (entry == NULL || entry->pw_name == NULL)
        return refuse("the calling uid has no passwd entry, so its delegation cannot be judged");
    struct passwd *namespace_owner = getpwnam(NSOWN_ACCOUNT);
    if (namespace_owner == NULL)
        return refuse("the namespace-owner account " NSOWN_ACCOUNT " does not exist");
    if (namespace_owner->pw_uid == 0)
        return refuse("the namespace-owner account is root");
    if (namespace_owner->pw_uid == ruid)
        return refuse("the namespace-owner account is the caller's own uid, so it separates nothing");
    const uid_t nsown = namespace_owner->pw_uid;

    int go[2], ack[2], gate[2];
    if (pipe2(go, O_CLOEXEC) != 0 || pipe2(ack, O_CLOEXEC) != 0 || pipe2(gate, O_CLOEXEC) != 0)
        return refuse("the helper's control pipes cannot be created");

    const pid_t target = getpid();
    const pid_t writer = fork();
    if (writer < 0)
        return refuse("the init-namespace map writer cannot be forked");
    if (writer == 0) {
        close(go[1]);
        close(ack[0]);
        close(gate[1]);
        _exit(writer_main(target, go[0], ack[1], gate[0], ruid, nsown, entry->pw_name));
    }
    close(go[0]);
    close(ack[1]);
    close(gate[0]);

    /* U: birth the top-level namespace as the namespace-owner account.  A file capability is
     * only honoured before the unshare, so the euid (and W's capability set) is taken first. */
    if (seteuid(nsown) != 0)
        return refuse("this process cannot take the namespace-owner identity");
    if (unshare(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS) != 0)
        return refuse("this host cannot give the owner its own user, PID and mount namespaces");
    if (prctl(PR_SET_DUMPABLE, 1) != 0)
        return refuse("the owner namespace cannot be made readable to its map writer");
    if (write_byte(go[1], 'u') != 0)
        return refuse("the namespace writer cannot be released");
    close(go[1]);

    char signal = 0;
    if (read_byte(ack[0], &signal) != 0 || signal != 'm') {
        close(ack[0]);
        return 1; /* W refused; its reason is already on stderr */
    }
    close(ack[0]);
    if (verify_creator_maps((unsigned long)ruid) != 0)
        return 1;

    /* Inside the identity map the caller is again uid 1000; the gid map is written later
     * through the descriptor W opened while it owned this namespace. */
    if (setresuid(ruid, ruid, ruid) != 0)
        return refuse("this process cannot return to the caller's identity inside its namespace");
    if (keep_capabilities_across_exec() != 0)
        return 1;

    char number[32];
    snprintf(number, sizeof(number), "%d", gate[1]);
    if (setenv("VTCU_CRED_MAP_FD", number, 1) != 0)
        return refuse("the gid-map gate cannot be named for the continuation");
    snprintf(number, sizeof(number), "%ld", (long)writer);
    if (setenv("VTCU_CRED_MAP_PID", number, 1) != 0)
        return refuse("the namespace writer cannot be named for the continuation");
    if (fcntl(gate[1], F_SETFD, 0) != 0)
        return refuse("the gid-map gate cannot be inherited by the continuation");

    execve(argv[2], argv + 2, environ);
    return refuse("the continuation the caller named cannot be executed");
}
