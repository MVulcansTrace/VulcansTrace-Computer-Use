/* Local Linux evidence directories: remember moves and constrain the name
 * mutations a bounded-log route performs at the VFS permission check. Plain C
 * ABI (no interpreter-specific wheel). Each operation owns its watch cell and
 * synchronously borrows its dirfds.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Return errno, not a thread-local errno for the Python caller to recover. */
int vtcu_watch_open(int *cell)
{
    if (*cell != -1)
        return EALREADY;
    int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (fd == -1)
        return errno;
    *cell = fd;  /* owned even if Python is interrupted on return */
    return 0;
}

static int add_self_watch(int watch, int directory)
{
    char procfd[sizeof("/proc/self/fd/") + 3 * sizeof(int)];
    int n = snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", directory);
    if (n < 0 || (size_t)n >= sizeof(procfd))
        return EINVAL;
    /* Follow the kernel fd link, never the caller's spelling. No interest in
     * ordinary entry churn: concurrent publications are legitimate. */
    if (inotify_add_watch(watch, procfd, IN_ONLYDIR | IN_MOVE_SELF | IN_DELETE_SELF) < 0)
        return errno;
    return 0;
}

int vtcu_watch_directory(int watch, int directory, int *failure)
{
    if (*failure)
        return *failure;
    int rc = add_self_watch(watch, directory);
    return rc ? (*failure = rc) : 0;
}

/* Above-root ancestors are held search-only (O_PATH). The kernel may refuse an
 * inotify read watch there with EACCES; that is a skipped observation, not a
 * custody failure and never an authorization, so it neither latches nor
 * raises. ``*watched`` is 0 for that skip and 1 when the watch was added. Every
 * other failure is latched like vtcu_watch_directory. */
int vtcu_watch_directory_optional(int watch, int directory, int *failure, int *watched)
{
    *watched = 0;
    if (*failure)
        return *failure;
    int rc = add_self_watch(watch, directory);
    if (rc == EACCES)
        return 0;
    if (rc)
        return *failure = rc;
    *watched = 1;
    return 0;
}

int vtcu_watch_status(int watch, int *failure)
{
    if (*failure)
        return *failure;
    /* Only self events were requested, so even an overflow or a lost watch
     * has no name field. Never consume an event and subsequently read clean. */
    struct inotify_event event;
    ssize_t n;
    do {
        n = read(watch, &event, sizeof(event));
    } while (n == -1 && errno == EINTR);
    if (n == -1 && errno == EAGAIN)
        return 0;
    if (n == sizeof(event) && (event.mask & (IN_MOVE_SELF | IN_DELETE_SELF)))
        *failure = ESTALE;
    else if (n == sizeof(event) && (event.mask & IN_Q_OVERFLOW))
        *failure = EOVERFLOW;
    else
        *failure = n == -1 ? errno : EIO;
    return *failure;
}

int vtcu_watch_close(int *cell)
{
    int fd = *cell;
    *cell = -1;  /* never retry an ambiguous close by number */
    return fd != -1 && close(fd) == -1 ? errno : 0;
}

/* Both the handled right and the grant: an operation is confined to the single
 * filesystem right it uses, allowed only beneath the held evidence root. A
 * parent descriptor outside that hierarchy is denied by the rule itself.
 * Landlock is irreversible; callers restrict only their own joined thread, so
 * neither the supervisor nor a subsequently launched payload inherits it. */
static int confine_to_root(uint64_t right, int root)
{
    const struct landlock_ruleset_attr rules = {.handled_access_fs = right};
    const struct landlock_path_beneath_attr path = {.allowed_access = right, .parent_fd = root};
    int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules.handled_access_fs), 0);
    if (fd < 0)
        return errno;
    int failure = 0;
    if (syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &path, 0) < 0)
        failure = errno;
    else if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) < 0)
        failure = errno;
    else if (syscall(SYS_landlock_restrict_self, fd, 0) < 0)
        failure = errno;
    if (close(fd) < 0 && !failure)
        failure = errno;
    return failure;
}

struct mkdir_request {
    int root, parent, watch, *watch_failure;
    const char *name;
    int setup_error, mkdir_error, *made;
};

static void *make_directory(void *opaque)
{
    struct mkdir_request *r = opaque;
    r->setup_error = confine_to_root(LANDLOCK_ACCESS_FS_MAKE_DIR, r->root);
    if (!r->setup_error)
        r->setup_error = vtcu_watch_status(r->watch, r->watch_failure);
    if (!r->setup_error) {
        if (mkdirat(r->parent, r->name, 0700) < 0)
            r->mkdir_error = errno;
        else
            *r->made = 1;
    }
    return NULL;
}

/* Positive: custody could not be established. Negative: actual mkdirat errno.
 * A joinable thread, never detached or canceled. POSIX pthread_join does not
 * return EINTR; Python cannot return, close/reuse a borrowed fd, or dispatch
 * another operation while this call is still using the request. */
int vtcu_mkdir_beneath(int root, int parent, int watch, int *watch_failure, const char *name, int *made)
{
    struct mkdir_request r = {root, parent, watch, watch_failure, name, 0, 0, made};
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, make_directory, &r);
    if (rc != 0)
        return rc;
    pthread_join(thread, NULL);  /* sole joiner, valid joinable thread, not self */
    return r.setup_error ? r.setup_error : -r.mkdir_error;
}

enum publication { PUBLISH_LINK, PUBLISH_REPLACE, PUBLISH_UNLINK };

struct publication_request {
    enum publication kind;
    int root, parent, watch, *watch_failure, reader;
    const char *staging, *final;
    /* REPLACE only: -1 when the final name was initially absent (atomic
     * no-replace), otherwise a held, non-writing descriptor of the initial
     * object. Holding it keeps that inode allocated, so a numeric st_dev/
     * st_ino comparison cannot match a reused number. Ordinary VFS still
     * offers no atomic inode-CAS on an existing target. */
    int initial;
    int setup_error, operation_error, *done;
};

static int one_component(const char *name)
{
    return name != NULL && name[0] != '\0' && strcmp(name, ".") != 0 &&
           strcmp(name, "..") != 0 && strchr(name, '/') == NULL;
}

/* A fresh read-only description of exactly the inode ``descriptor`` names.
 * Called after this thread's Landlock restriction, so its open-time
 * credentials are current_cred(): AT_EMPTY_PATH links it without
 * CAP_DAC_READ_SEARCH (a descriptor opened before the restriction would make
 * the kernel refuse with ENOENT, since a domain change installs new creds). */
static int open_read_alias(int descriptor)
{
    char procfd[sizeof("/proc/self/fd/") + 3 * sizeof(int)];
    int n = snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", descriptor);
    if (n < 0 || (size_t)n >= sizeof(procfd)) {
        errno = EINVAL;
        return -1;
    }
    return open(procfd, O_RDONLY | O_CLOEXEC);
}

/* One joined thread performs the whole mutation so the identity comparison and
 * the syscall share a thread and the held parent, never a pathname. Ordinary
 * VFS has no link/rename/unlink-if-inode primitive: the comparison below is
 * immediately before the call, not atomic with it, so a same-user actor can
 * still replace the name in that interval. A name already observed not to be
 * this exact reader's inode is never renamed or removed. */
static void *publish_name(void *opaque)
{
    struct publication_request *r = opaque;
    uint64_t right;
    struct stat source, held;
    switch (r->kind) {
    case PUBLISH_LINK:
        right = LANDLOCK_ACCESS_FS_MAKE_REG;
        break;
    case PUBLISH_REPLACE:
        right = LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_REMOVE_FILE;
        break;
    case PUBLISH_UNLINK:
        right = LANDLOCK_ACCESS_FS_REMOVE_FILE;
        break;
    default:
        r->setup_error = EINVAL;
        return NULL;
    }
    r->setup_error = confine_to_root(right, r->root);
    /* A latched route is never mutated, even when the held directory's inode
     * is still within the rule: the event is checked before any syscall. */
    if (!r->setup_error)
        r->setup_error = vtcu_watch_status(r->watch, r->watch_failure);
    if (r->setup_error)
        return NULL;
    if (fstat(r->reader, &source) < 0) {
        r->operation_error = errno;
        return NULL;
    }
    if (!S_ISREG(source.st_mode)) {
        r->operation_error = EINVAL;
        return NULL;
    }
    if (r->kind == PUBLISH_LINK) {
        /* AT_EMPTY_PATH links an exact description, not a spelling; the
         * O_TMPFILE exception lets an unprivileged process publish a link
         * count of zero. Only an unnamed regular inode may become a name. */
        if (source.st_nlink != 0) {
            r->operation_error = EINVAL;
            return NULL;
        }
        int alias = open_read_alias(r->reader);
        if (alias < 0) {
            r->operation_error = errno;
            return NULL;
        }
        struct stat alias_stat;
        if (fstat(alias, &alias_stat) < 0) {
            r->operation_error = errno;
        } else if (!S_ISREG(alias_stat.st_mode) || alias_stat.st_nlink != 0 ||
                   alias_stat.st_dev != source.st_dev || alias_stat.st_ino != source.st_ino) {
            r->operation_error = ESTALE;
        } else if (linkat(alias, "", r->parent, r->staging, AT_EMPTY_PATH) < 0) {
            r->operation_error = errno;
        } else {
            *r->done = 1;  /* the name exists before the interpreter can be interrupted */
        }
        if (close(alias) < 0 && !r->operation_error)
            r->operation_error = errno;
        return NULL;
    }
    if (fstatat(r->parent, r->staging, &held, AT_SYMLINK_NOFOLLOW) < 0) {
        r->operation_error = errno;
        return NULL;
    }
    if (!S_ISREG(held.st_mode) || held.st_dev != source.st_dev || held.st_ino != source.st_ino) {
        r->operation_error = ESTALE;
        return NULL;
    }
    if (r->kind == PUBLISH_REPLACE) {
        struct stat target, prior;
        /* Same held directory on both sides: no cross-directory rename exists
         * in this contract. */
        if (r->initial == -1) {
            /* Atomic no-replace: a name that appeared after the initial
             * observation makes this fail EEXIST and is never touched. */
            if (renameat2(r->parent, r->staging, r->parent, r->final, RENAME_NOREPLACE) < 0)
                r->operation_error = errno;
            else
                *r->done = 1;
            return NULL;
        }
        if (r->initial < -1) {
            r->operation_error = EINVAL;
            return NULL;
        }
        if (fstat(r->initial, &prior) < 0) {
            r->operation_error = errno;
            return NULL;
        }
        if (!S_ISREG(prior.st_mode)) {
            r->operation_error = EINVAL;
            return NULL;
        }
        /* Not an atomic inode-CAS: this comparison is immediately before the
         * rename. The held descriptor keeps the initial inode allocated, so
         * its st_dev/st_ino cannot be reused while it is held; a name already
         * observed to be another object is refused. The final name may still
         * be swapped after this point; that residual belongs to the ordinary
         * replacement arm below. */
        unsigned int flags = 0;
        if (fstatat(r->parent, r->final, &target, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(target.st_mode) || target.st_dev != prior.st_dev ||
                target.st_ino != prior.st_ino) {
                r->operation_error = ESTALE;
                return NULL;
            }
        } else if (errno == ENOENT) {
            /* The initial name vanished: never plain-create after observing a
             * vacant final name. No-replace keeps a late occupant untouched
             * (EEXIST) and still creates the name atomically when vacant. */
            flags = RENAME_NOREPLACE;
        } else {
            r->operation_error = errno;
            return NULL;
        }
        /* The same named object is still present (ordinary replacement), or
         * the name was vacant (atomic no-replace). */
        if (renameat2(r->parent, r->staging, r->parent, r->final, flags) < 0)
            r->operation_error = errno;
        else
            *r->done = 1;  /* the final name exists before the interpreter can be interrupted */
    } else if (unlinkat(r->parent, r->staging, 0) < 0) {
        r->operation_error = errno;
    } else {
        *r->done = 1;  /* the name is gone before the interpreter can be interrupted */
    }
    return NULL;
}

/* Positive: custody could not be established, nothing was attempted. Negative:
 * the operation's errno (including ESTALE when a name is not the reader's
 * inode). A joinable thread, never detached or canceled; Python cannot return,
 * close/reuse a borrowed fd, or dispatch another operation before the join. */
static int submit_publication(struct publication_request *r)
{
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, publish_name, r);
    if (rc != 0)
        return rc;
    pthread_join(thread, NULL);  /* sole joiner, valid joinable thread, not self */
    return r->setup_error ? r->setup_error : -r->operation_error;
}

/* Publish the exact unnamed inode behind ``reader`` as ``name`` beneath the held parent.
 * ``*linked`` is set by the native thread as soon as the name exists, so a
 * caller interrupted on return can still record what was made. */
int vtcu_link_beneath(
    int root, int parent, int watch, int *watch_failure, int reader, const char *name, int *linked)
{
    *linked = 0;
    if (!one_component(name))
        return -EINVAL;
    struct publication_request r = {
        PUBLISH_LINK, root, parent, watch, watch_failure, reader, name, NULL,
        -1, 0, 0, linked,
    };
    return submit_publication(&r);
}

/* Rename the staging name to the final name in the same held directory, only
 * while the staging name still names the exact inode behind ``reader``.
 * ``initial`` is -1 when the final name was initially absent (atomic
 * no-replace), otherwise a held, non-writing descriptor of the initial object
 * whose identity is compared just before a plain replacement. An unobserved
 * initial name is refused rather than replaced blindly. ``*replaced`` is set
 * by the native thread as soon as the final name exists. */
int vtcu_replace_beneath(
    int root, int parent, int watch, int *watch_failure, int reader,
    const char *staging, const char *final, int initial, int *replaced)
{
    *replaced = 0;
    if (!one_component(staging) || !one_component(final))
        return -EINVAL;
    if (initial < -1)
        return -EINVAL;
    struct publication_request r = {
        PUBLISH_REPLACE, root, parent, watch, watch_failure, reader, staging, final,
        initial, 0, 0, replaced,
    };
    return submit_publication(&r);
}

/* Remove ``name`` only while it still names the exact inode behind ``reader``.
 * ``*removed`` is set by the native thread as soon as the name is gone. */
int vtcu_unlink_beneath(
    int root, int parent, int watch, int *watch_failure, int reader, const char *name, int *removed)
{
    *removed = 0;
    if (!one_component(name))
        return -EINVAL;
    struct publication_request r = {
        PUBLISH_UNLINK, root, parent, watch, watch_failure, reader, name, NULL,
        -1, 0, 0, removed,
    };
    return submit_publication(&r);
}

struct unnamed_request {
    int root, parent, watch, *watch_failure;
    int setup_error, open_error, fd;
};

/* O_TMPFILE has no directory entry, but the kernel checks
 * LANDLOCK_ACCESS_FS_WRITE_FILE on the parent directory. Restricting that
 * right beneath the held root makes an out-of-root parent fail with EACCES:
 * no usable writable descriptor is returned to the caller and no published
 * entry exists. (This does not claim what the filesystem does internally when
 * refusing the operation.) */
static void *open_unnamed(void *opaque)
{
    struct unnamed_request *r = opaque;
    r->setup_error = confine_to_root(LANDLOCK_ACCESS_FS_WRITE_FILE, r->root);
    if (!r->setup_error)
        r->setup_error = vtcu_watch_status(r->watch, r->watch_failure);
    if (r->setup_error)
        return NULL;
    int fd = openat(r->parent, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
        r->open_error = errno;
    else
        r->fd = fd;
    return NULL;
}

/* Positive: custody could not be established; no usable writer is returned.
 * Negative: the unnamed open's errno. On success ``*fd_out`` is the writer;
 * the joined thread leaves it usable to the process, and no directory entry
 * exists. */
int vtcu_open_unnamed_beneath(int root, int parent, int watch, int *watch_failure, int *fd_out)
{
    struct unnamed_request r = {root, parent, watch, watch_failure, 0, 0, -1};
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, open_unnamed, &r);
    if (rc != 0)
        return rc;
    pthread_join(thread, NULL);  /* sole joiner, valid joinable thread, not self */
    if (r.setup_error)
        return r.setup_error;
    if (r.open_error)
        return -r.open_error;
    *fd_out = r.fd;
    return 0;
}

/* Reset may descend into ordinary subdirectories, never into an overmount,
 * including a bind mount of the same filesystem. This check belongs in the
 * lookup that supplies the directory descriptor, not in a st_dev comparison. */
int vtcu_open_reset_directory(int parent, const char *name)
{
    const struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
        .resolve = RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS,
    };
    if (!one_component(name))
        return -EINVAL;
    int fd = syscall(SYS_openat2, parent, name, &how, sizeof(how));
    return fd < 0 ? -errno : fd;
}

/* The stale-stage walker acquires into descriptor custody before any Python
 * code runs, so validate those already-held mounts without opening more fds. */
int vtcu_require_same_mount(int parent, int child)
{
    struct statx a, b;
    if (statx(parent, "", AT_EMPTY_PATH, STATX_MNT_ID, &a) < 0 ||
        statx(child, "", AT_EMPTY_PATH, STATX_MNT_ID, &b) < 0)
        return errno;
    if (!(a.stx_mask & b.stx_mask & STATX_MNT_ID))
        return EOPNOTSUPP;
    return a.stx_mnt_id == b.stx_mnt_id ? 0 : EXDEV;
}

struct reset_removal {
    int root, parent, directory;
    unsigned long long dev, ino;
    const char *name;
    int error;
};

static void *remove_reset_entry(void *opaque)
{
    struct reset_removal *r = opaque;
    struct stat st;
    r->error = confine_to_root(
        r->directory ? LANDLOCK_ACCESS_FS_REMOVE_DIR : LANDLOCK_ACCESS_FS_REMOVE_FILE, r->root);
    if (r->error)
        return NULL;
    if (fstatat(r->parent, r->name, &st, AT_SYMLINK_NOFOLLOW) < 0)
        r->error = errno;
    else if ((unsigned long long)st.st_dev != r->dev || (unsigned long long)st.st_ino != r->ino)
        r->error = ESTALE;
    else if (unlinkat(r->parent, r->name, r->directory ? AT_REMOVEDIR : 0) < 0)
        r->error = errno;
    return NULL;
}

/* The VFS checks REMOVE under this *one* declared root at unlinkat. The
 * name comparison rejects an already-visible change; it is not an inode CAS. */
int vtcu_remove_reset_entry(int root, int parent, const char *name, int directory,
                            unsigned long long dev, unsigned long long ino)
{
    if (!one_component(name))
        return EINVAL;
    struct reset_removal r = {root, parent, directory, dev, ino, name, 0};
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, remove_reset_entry, &r);
    if (rc)
        return rc;
    pthread_join(thread, NULL);
    return r.error;
}
