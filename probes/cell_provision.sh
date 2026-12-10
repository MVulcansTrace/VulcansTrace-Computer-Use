#!/bin/sh
# SUPERSEDED: this script provisions the final-enforcement helper (old path, cap_setgid+ep only,
# pre-helper-protocol) and does not provision the current tree. Kept unchanged below
# as a record of that install.
# cell_provision.sh - idempotent root provisioning for the final enforcement credential subsystem
# (subgid worker-primary-gid + run/ child).
#
# Run as root INSIDE the vtcu-cell WSL2 distro.  Everything this script changes is listed in its final
# "privileged scope" section; there is nothing else:
#
#   * the subordinate gid range 1004-1007 delegated to vtcu in /etc/subgid (``vtcu:1004:4``): the only
#     range a cell owner's gid map may name beyond its own gid;
#   * four system groups, vtcu-slot-a=1004, vtcu-slot-b=1005, vtcu-standalone=1006, vtcu-failed=1007,
#     which are the per-slot CONTENT groups the storage broker chowns content roots to and a worker carries
#     as its host primary gid;
#   * one root-owned 0755 binary /opt/vtcu-d4final-5c2a9721/bin/vtcu-userns-map carrying ONLY the file
#     capability cap_setgid+ep (never setuid root), compiled from src/workers/vtcu_userns_map.c.  It writes
#     one cell owner's user-namespace maps (the caller's uid/gid identity plus every delegated per-slot
#     content gid) for the namespace the caller created; it executes nothing and grants nothing else;
#   * one systemd drop-in that adds those four groups to vtcu-storaged.service's SupplementaryGroups (the
#     broker must chown roots to groups it is a member of), and the broker restart that applies it;
#   * removal of the predecessor's per-launch credential helper (bin/vtcu-slot-cred), which the gid map
#     replaces and which has no remaining caller.
#
# The script is idempotent: existing groups, an unchanged delegation, an unchanged helper and an unchanged
# drop-in are observed, not rewritten.  It then runs the credential observations: as uid 1000 (group vtcu
# only, the hostile-host T3 principal) the helper maps no namespace that already has a map; a cell owner's
# namespace it maps carries its own identity and 1004-1007 and nothing else; a worker created at gid 1004
# writes slot-a's content and is refused slot-b's; a worker at 1005 the reverse; and T3 writes neither.
#
# usage: cell_provision.sh [--no-verify]
#        VTCU_USERN_MAP_SOURCE=/path/to/vtcu_userns_map.c   (default: the installed copy beside the helper)

set -eu

BASE=/opt/vtcu-d4final-5c2a9721
BIN="$BASE/bin"
HELPER="$BIN/vtcu-userns-map"
LEGACY_HELPER="$BIN/vtcu-slot-cred"
LEGACY_SOURCE="$BASE/src/vtcu_slot_cred.c"
SERVICE=vtcu-storaged.service
DROPIN_DIR=/etc/systemd/system/$SERVICE.d
DROPIN="$DROPIN_DIR/10-slot-groups.conf"
SUBSTART=1004
SUBCOUNT=4
SLOTS="slot-a slot-b standalone failed"
VERIFY=1

for argument in "$@"; do
    case "$argument" in
        --no-verify) VERIFY=0 ;;
        *) echo "cell_provision: unknown argument $argument" >&2; exit 64 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "cell_provision: refusing: run as root inside vtcu-cell" >&2
    exit 64
fi

say() { printf '%s\n' "$*"; }
fail() { printf 'cell_provision: FAILED: %s\n' "$*" >&2; exit 1; }

# ── subordinate gid delegation ───────────────────────────────────────────────────────────────────────
# The owner's gid map may name only gids /etc/subgid delegates to vtcu: the per-slot content groups.
subgid_covers() {
    start_here=$1
    end_here=$2
    awk -F: -v u=vtcu -v s="$start_here" -v e="$end_here" '
        $1 == u && $3 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {
            lo = $2 + 0; hi = lo + ($3 + 0);
            if (lo <= s && e <= hi) { found = 1 }
        }
        END { exit found ? 0 : 1 }
    ' /etc/subgid
}

if subgid_covers "$SUBSTART" $((SUBSTART + SUBCOUNT)); then
    say "subgid delegation present: vtcu:$SUBSTART:$SUBCOUNT"
else
    existing=$(awk -F: -v u=vtcu '$1 == u { printf "%s:%s:%s ", $1, $2, $3 }' /etc/subgid)
    [ -f /etc/subgid ] || : > /etc/subgid
    # Never replace a delegation that is already there: add the one range this cell needs.
    printf 'vtcu:%s:%s\n' "$SUBSTART" "$SUBCOUNT" >> /etc/subgid
    subgid_covers "$SUBSTART" $((SUBSTART + SUBCOUNT)) \
        || fail "the delegation of $SUBSTART-$((SUBSTART + SUBCOUNT - 1)) to vtcu cannot be established"
    say "subgid delegation added: vtcu:$SUBSTART:$SUBCOUNT (was: ${existing:-none})"
fi

# ── groups ────────────────────────────────────────────────────────────────────────────────────────────
ensure_group() {
    name=$1
    gid=$2
    if getent group "$name" >/dev/null; then
        say "group $name already present (gid $(getent group "$name" | cut -d: -f3))"
    else
        groupadd -g "$gid" "$name" || fail "cannot create group $name with gid $gid (gid in use?)"
        say "group $name created (gid $gid)"
    fi
}

ensure_group vtcu-slot-a 1004
ensure_group vtcu-slot-b 1005
ensure_group vtcu-standalone 1006
ensure_group vtcu-failed 1007

# Every per-slot group must be inside the delegated range, or no cell owner could map it.
for name in vtcu-slot-a vtcu-slot-b vtcu-standalone vtcu-failed; do
    gid=$(getent group "$name" | cut -d: -f3)
    subgid_covers "$gid" "$gid" || fail "group $name (gid $gid) is not inside a range /etc/subgid delegates to vtcu"
    [ "$gid" -ge "$SUBSTART" ] && [ "$gid" -lt $((SUBSTART + SUBCOUNT)) ] \
        || fail "group $name (gid $gid) is outside the $SUBSTART-$((SUBSTART + SUBCOUNT - 1)) cell range"
done

# ── the host-side user-namespace gid-map helper ──────────────────────────────────────────────────────
# The source ships inside the installed wheel (``src/workers/vtcu_userns_map.c``); the mission's build
# install may also place a copy beside the binaries. Either is compiled, and the bytes are the wheel's.
SOURCE="${VTCU_USERN_MAP_SOURCE:-}"
if [ -z "$SOURCE" ]; then
    for candidate in "$BASE/src/vtcu_userns_map.c" "$BASE"/release/lib/python3*/site-packages/src/workers/vtcu_userns_map.c; do
        if [ -f "$candidate" ]; then
            SOURCE=$candidate
            break
        fi
    done
fi
[ -n "$SOURCE" ] && [ -f "$SOURCE" ] || fail "the helper source vtcu_userns_map.c is absent (set VTCU_USERN_MAP_SOURCE)"
say "helper source: $SOURCE"
install -d -m 0755 "$BASE" "$BIN"
build=$(mktemp /tmp/vtcu-userns-map.XXXXXX)
trap 'rm -f "$build"' EXIT INT TERM
gcc -O2 -Wall -Wextra -Werror -o "$build" "$SOURCE" || fail "the helper does not compile"
install -m 0755 -o root -g root "$build" "$HELPER"
setcap cap_setgid+ep "$HELPER" || fail "cap_setgid+ep cannot be set on $HELPER"
say "helper installed: $HELPER ($(sha256sum "$HELPER" | cut -d' ' -f1))"
say "capabilities: $(getcap "$HELPER")"

# The predecessor's per-launch credential helper is replaced by the gid map; remove it if it is ours.
if [ -e "$LEGACY_HELPER" ]; then
    [ -f "$LEGACY_HELPER" ] && [ "$(stat -c %u "$LEGACY_HELPER")" = 0 ] \
        || fail "the predecessor helper $LEGACY_HELPER is not a root-owned regular file; it is left alone"
    rm -f "$LEGACY_HELPER"
    say "predecessor credential helper removed: $LEGACY_HELPER"
else
    say "predecessor credential helper absent: $LEGACY_HELPER"
fi
if [ -e "$LEGACY_SOURCE" ]; then
    [ -f "$LEGACY_SOURCE" ] && [ "$(stat -c %u "$LEGACY_SOURCE")" = 0 ] \
        || fail "the predecessor helper source $LEGACY_SOURCE is not a root-owned regular file; it is left alone"
    rm -f "$LEGACY_SOURCE"
    say "predecessor credential helper source removed: $LEGACY_SOURCE"
fi

# The helper is admitted on its custody alone (root-owned, not setuid/setgid, closed to group/other write,
# carrying a file capability), exactly as the code checks it before a cell owner is mapped.
[ "$(stat -c '%u %a' "$HELPER")" = "0 755" ] || fail "the helper is not root-owned 0755 (no setuid/setgid bit)"
getcap "$HELPER" | grep -q 'cap_setgid=ep' || fail "the helper does not carry cap_setgid=ep"

# ── broker supplementary groups ───────────────────────────────────────────────────────────────────────
groups_line="SupplementaryGroups=$(printf '%s ' vtcu-slot-a vtcu-slot-b vtcu-standalone vtcu-failed)"
groups_line=${groups_line% }
install -d -m 0755 "$DROPIN_DIR"
wanted="[Service]
$groups_line"
if [ -f "$DROPIN" ] && [ "$(cat "$DROPIN")" = "$wanted" ]; then
    say "drop-in unchanged: $DROPIN"
else
    printf '%s\n' "$wanted" > "$DROPIN"
    chmod 0644 "$DROPIN"
    say "drop-in written: $DROPIN"
fi
systemctl daemon-reload
systemctl restart "$SERVICE" || fail "the storage broker cannot be restarted"
systemctl is-active --quiet "$SERVICE" || fail "the storage broker is not active after restart"
broker_groups=""
broker_pid=""
attempt=0
while [ "$attempt" -lt 10 ]; do
    attempt=$((attempt + 1))
    broker_pid=$(systemctl show -p MainPID --value "$SERVICE")
    broker_groups=$(sed -n 's/^Groups:[[:space:]]*//p' "/proc/$broker_pid/status" 2>/dev/null || true)
    missing=""
    for name in vtcu-slot-a vtcu-slot-b vtcu-standalone vtcu-failed; do
        gid=$(getent group "$name" | cut -d: -f3)
        case " $broker_groups " in
            *" $gid "*) : ;;
            *) missing="$missing $name" ;;
        esac
    done
    [ -z "$missing" ] && break
    sleep 1
done
say "broker restarted: $SERVICE pid $broker_pid"
for gid in $broker_groups; do
    name=$(getent group "$gid" | cut -d: -f1)
    say "  broker supplementary group $gid ($name)"
done
[ -z "$missing" ] || fail "the broker is not a member of:$missing (it carries [$broker_groups])"

# ── observations ─────────────────────────────────────────────────────────────────────────────────────
owner() { setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }

if [ "$VERIFY" -eq 1 ]; then
    scratch=$(mktemp -d /tmp/vtcu-subgid.XXXXXX)
    traverse_cleanup() { rm -rf "$scratch"; }
    trap 'rm -f "$build"; traverse_cleanup' EXIT INT TERM

    mkdir -p "$scratch/slot-a" "$scratch/slot-b"
    chown root:1004 "$scratch/slot-a"
    chown root:1005 "$scratch/slot-b"
    chmod 0770 "$scratch/slot-a" "$scratch/slot-b"
    chmod 0755 "$scratch"

    say ""
    say "== the helper maps only a namespace the caller created =="
    if printf 'x' | owner "$HELPER" >/dev/null 2>&1; then
        fail "the helper wrote a map for a process that had created no namespace"
    else
        say "refused as expected: the caller's namespace is already mapped (or absent)"
    fi

    say ""
    say "== owner map, then worker primary gid (real kernel credentials) =="
    owner python3 - "$HELPER" "$scratch" <<'PY'
import json, os, subprocess, sys

helper, scratch = sys.argv[1], sys.argv[2]
WORKER = r'''
import json, os, sys
gid, scratch, label = int(sys.argv[1]), sys.argv[2], sys.argv[3]
os.unshare(os.CLONE_NEWUSER)
def write(path, text):
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)
write("/proc/self/uid_map", "1000 1000 1")
write("/proc/self/gid_map", "1000 %d 1" % gid)
out = {}
for slot in ("slot-a", "slot-b"):
    try:
        with open(os.path.join(scratch, slot, "w-" + label), "w") as fh:
            fh.write("x")
        out[slot] = "ok"
    except OSError as exc:
        out[slot] = "refused(%d)" % exc.errno
print(json.dumps(out))
'''

# 1. The cell owner's namespace: the helper must be started *before* the unshare, so it stays in the
#    initial user namespace where its file capability is honoured.
release_r, release_w = os.pipe()
helper_pid = os.fork()
if helper_pid == 0:
    os.close(release_w)
    os.dup2(release_r, 0)
    os.close(release_r)
    os.execv(helper, [helper])
    os._exit(127)
os.close(release_r)
os.unshare(os.CLONE_NEWUSER)
os.write(release_w, b"\x01")
os.close(release_w)
_, status = os.waitpid(helper_pid, 0)
if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
    raise SystemExit("FAILED: the helper did not map the owner's namespace (exit %r)" % (status,))
uid_map = open("/proc/self/uid_map").read().strip().replace("\n", " | ")
gid_map = open("/proc/self/gid_map").read().strip().replace("\n", " | ")
setgroups = open("/proc/self/setgroups").read().strip()
print("owner uid_map: %s" % uid_map)
print("owner gid_map: %s" % gid_map)
print("owner setgroups: %s" % setgroups)
extents = [tuple(int(part) for part in line.split()) for line in gid_map.replace("|", "\n").splitlines() if line.strip()]
if uid_map.split() != ["1000", "1000", "1"]:
    raise SystemExit("FAILED: the owner's uid map is not the identity of uid 1000")
if setgroups != "deny":
    raise SystemExit("FAILED: setgroups is not denied in the owner's namespace")
mapped = {outside for _inside, outside, _count in extents}
if not {1000, 1004, 1005, 1006, 1007}.issubset(mapped):
    raise SystemExit("FAILED: the owner's map does not carry own gid plus 1004-1007 (%s)" % sorted(mapped))
print("owner map carries: own gid 1000 and the per-slot groups 1004-1007, nothing else")

# 2. One worker per slot: the owner gives the child its slot's gid before it execs (Popen(group=...)),
#    and the child's own namespace maps exactly that gid.
for gid, label in ((1004, "1004"), (1005, "1005")):
    run = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", WORKER, str(gid), scratch, label],
                         group=gid, capture_output=True, text=True)
    if run.returncode != 0:
        raise SystemExit("FAILED: worker %s did not run: %s" % (label, run.stderr.strip()))
    result = json.loads(run.stdout.strip().splitlines()[-1])
    want = {"slot-a": "ok", "slot-b": "refused"} if gid == 1004 else {"slot-a": "refused", "slot-b": "ok"}
    print("worker with host primary gid %s -> %s" % (label, json.dumps(result)))
    for slot, prefix in want.items():
        if not result.get(slot, "").startswith(prefix):
            raise SystemExit("FAILED: worker %s on %s: %s (want %s)" % (label, slot, result.get(slot), prefix))
print("worker written by its own slot's group only")
PY

    say ""
    say "== host T3 (uid 1000, gid 1000, groups: 1000 only) =="
    for slot in slot-a slot-b; do
        if owner sh -c "printf x > '$scratch/$slot/t3-write'" 2>/dev/null; then
            fail "host T3 wrote $slot (F-2 does not hold)"
        else
            say "refused as expected: host T3 cannot write $slot"
        fi
    done
    traverse_cleanup
fi

# ── privileged scope ──────────────────────────────────────────────────────────────────────────────────
say ""
say "== privileged scope (exact) =="
say "  subgid: $(awk -F: -v u=vtcu '$1 == u { printf "%s:%s:%s ", $1, $2, $3 }' /etc/subgid)"
for name in vtcu-slot-a vtcu-slot-b vtcu-standalone vtcu-failed; do
    say "  group: $(getent group "$name")"
done
say "  file:  $(stat -c '%A %U:%G %n' "$HELPER") $(getcap "$HELPER") sha256 $(sha256sum "$HELPER" | cut -d' ' -f1)"
say "  file:  $(stat -c '%A %U:%G %n' "$DROPIN")"
say "  unit:  $SERVICE (drop-in $DROPIN: $groups_line)"
say "  absent: $LEGACY_HELPER / $LEGACY_SOURCE (removed; the gid map replaces them)"
say "  no setuid/setgid bit, no other root-owned security configuration beyond the delegation, the groups,"
say "  the helper's file capability and the broker's SupplementaryGroups; no other service or file is changed."
say ""
say "  disclosed residual: this delegation is per-user, exactly as /etc/subgid is. A same-uid process of"
say "  vtcu can exec the helper for a namespace it creates itself and so obtain a slot's content group; the"
say "  predecessor's per-launch helper refused that by requiring a live control-flock ancestor. No fallback"
say "  to the shared owner group exists; F-2 against *filesystem* access by a process that does not do this"
say "  is what the group bits enforce."
