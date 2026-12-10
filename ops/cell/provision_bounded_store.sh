#!/bin/bash
# provision_bounded_store.sh - move the protected store onto a kernel-bounded filesystem.
#
# Run as root INSIDE the vtcu-cell WSL2 distro, with vtcu-storaged stopped and no slot held.
# The store must be an XFS
# filesystem of its own, mounted only at /var/lib/vtcu with user and group quotas enforced, so
# that nothing a former holder keeps (descriptor, writable mapping, hard link) can grow the cell
# filesystem or a slot's quarantine past a kernel limit. Everything this script changes:
#
#   * one sparse image file IMAGE (root:root 0600, fixed SIZE) formatted XFS (reflink off,
#     512-byte inodes, at most 10 % inode space), loop-mounted at /var/lib/vtcu with
#     nodev,nosuid,usrquota,grpquota by the oneshot unit vtcu-store-mount.service (a .mount unit
#     is not used: the cell runs no udev, so systemd unmounts a unit-file loop mount at once
#     because its loop device unit never becomes active);
#   * the existing store directory, RENAMED (never copied, never deleted) to LEGACY on the cell
#     root filesystem, with a census of it before and after;
#   * one system group vtcu-q-<slot> per slot in SLOTS (no member, nobody's primary group,
#     outside every /etc/subgid range): the slot's quarantine group;
#   * kernel quota limits: user OWNER at OWNER_BYTES/OWNER_INODES, each quarantine group its own;
#   * a fresh store skeleton on the new filesystem (the modes the broker verifies) whose
#     .broker/incarnations.json continues the legacy incarnation counter and quarantine gid,
#     so no generation gid is ever reused;
#   * one drop-in vtcu-storaged.service.d/40-bounded-store.conf: the mount unit as a hard
#     requirement, the quarantine groups as supplementary groups, CAP_FOWNER beside the existing
#     CAP_CHOWN, and the root-side capacity gate (ExecStartPre=+ ... --verify-capacity).
#
# Every phase is idempotent: a run that stopped half-way is completed by running it again with
# the same LEGACY (what is done is verified, not redone). The release pointer
# (20-successor-release.conf) is not this script's: install the release that carries the
# bounded-store broker first and pass its python as RELEASE_PYTHON.
#
# usage: RELEASE_PYTHON=... provision_bounded_store.sh            (provision or complete)
#        RELEASE_PYTHON=... provision_bounded_store.sh --verify   (run the root capacity gate)
set -euo pipefail

IMAGE=${IMAGE:-/var/lib/vtcu-store.xfs}
SIZE=${SIZE:-5G}
STORE=/var/lib/vtcu
LEGACY=${LEGACY:?set LEGACY to where the existing store is (or was) renamed}
SLOTS=${SLOTS:-"slot-a:768m:150000 slot-b:768m:150000 standalone:128m:25000 failed:128m:25000"}
OWNER=${OWNER:-vtcu}
OWNER_BYTES=${OWNER_BYTES:-512m}
OWNER_INODES=${OWNER_INODES:-100000}
MIN_FREE_BYTES=${MIN_FREE_BYTES:-268435456}
RELEASE_PYTHON=${RELEASE_PYTHON:?set RELEASE_PYTHON to the installed release python}
SERVICE=vtcu-storaged.service
MOUNT_UNIT=/etc/systemd/system/vtcu-store-mount.service
DROPIN=/etc/systemd/system/$SERVICE.d/40-bounded-store.conf
MOUNT_OPTIONS=loop,nodev,nosuid,usrquota,grpquota

say() { printf '[provision %s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
die() { say "REFUSED: $*"; exit 64; }
gate() {
    "$RELEASE_PYTHON" -I -B -m src.workers.storage_broker --verify-capacity --store "$STORE" \
        --min-free-bytes "$MIN_FREE_BYTES"
}
census() { find "$1" -xdev -printf '%i %n %U:%G %m %s %y %P\n' 2>/dev/null | sort | sha256sum | cut -d' ' -f1; }
is_bounded() { mountpoint -q "$STORE" && [ "$(stat -f -c %T "$STORE")" = xfs ]; }

if [ "$(id -u)" -ne 0 ]; then die "run as root inside vtcu-cell"; fi
[ -x "$RELEASE_PYTHON" ] || die "RELEASE_PYTHON $RELEASE_PYTHON is not executable"
if [ "${1:-}" = "--verify" ]; then gate; exit $?; fi

# ── 1. nothing serves and nothing holds the store ──
command -v mkfs.xfs >/dev/null && command -v xfs_quota >/dev/null || die "xfsprogs is not installed"
systemctl is-active --quiet "$SERVICE" && die "$SERVICE is running: stop it first"
holders=$(for p in /proc/[0-9]*; do ls -l "$p/fd" 2>/dev/null | grep -qE " ($STORE|$LEGACY)(/|\$)" && echo "${p#/proc/}"; done || true)
[ -z "$holders" ] || die "processes hold descriptors into the store: $holders"
if ! is_bounded && [ -d "$STORE/.broker" ]; then
    python3 - "$STORE/.broker/incarnations.json" <<'PY' || die "a slot is held or transitioning"
import json, sys
state = json.load(open(sys.argv[1]))
print("slots:", {slot: rec.get("state") for slot, rec in state["slots"].items()})
sys.exit(1 if any(rec.get("state") != "free" or rec.get("holder_pid") is not None
                  or rec.get("gen_complete") != rec.get("gid") for rec in state["slots"].values()) else 0)
PY
fi

# ── 2. the quarantine groups ──
for spec in $SLOTS; do
    group=vtcu-q-${spec%%:*}
    if ! getent group "$group" >/dev/null; then
        groupadd --system "$group"
        say "group created: $group ($(getent group "$group" | cut -d: -f3))"
    fi
    gid=$(getent group "$group" | cut -d: -f3)
    [ -z "$(getent group "$group" | cut -d: -f4)" ] || die "$group has members"
    if awk -F: -v g="$gid" '$4 == g {found=1} END {exit !found}' /etc/passwd; then die "$group is an account's primary group"; fi
    if awk -F: -v g="$gid" 'NF == 3 && g >= $2 && g < $2 + $3 {found=1} END {exit !found}' /etc/subgid; then
        die "$group ($gid) lies in a delegated subordinate gid range"
    fi
done

# ── 3. the image ──
if [ ! -e "$IMAGE" ]; then
    truncate -s "$SIZE" "$IMAGE"
    chmod 0600 "$IMAGE"
    mkfs.xfs -q -m reflink=0 -i size=512,maxpct=10 -L vtcu-store "$IMAGE"
    say "image formatted: $IMAGE ($SIZE, sparse)"
fi
[ "$(stat -c '%u %a' "$IMAGE")" = "0 600" ] || die "$IMAGE is not root:root 0600"
xfs_db -r -c 'label' "$IMAGE" 2>/dev/null | grep -q 'label = "vtcu-store"' || die "$IMAGE is not the vtcu-store XFS image"

# ── 4. the legacy store, renamed aside on its own filesystem ──
if ! is_bounded && [ -d "$STORE/.broker" ]; then
    [ -e "$LEGACY" ] && die "$LEGACY exists already"
    say "legacy census before rename: $(census "$STORE") ($(du -sb "$STORE" | cut -f1) bytes)"
    mv -T "$STORE" "$LEGACY"
    say "legacy store renamed to $LEGACY (same filesystem, same inodes): census $(census "$LEGACY")"
fi
[ -d "$LEGACY/.broker" ] || die "no legacy store at $LEGACY to continue from"
[ "$(stat -c %d "$LEGACY")" = "$(stat -c %d "$(dirname "$STORE")")" ] || die "the legacy store is not on the cell root filesystem"
[ -d "$STORE" ] || mkdir -m 0755 "$STORE"

# ── 5. the mount ──
cat > "$MOUNT_UNIT.new" <<EOF
[Unit]
Description=VT-CU protected store: mount the bounded XFS filesystem (R3 residual 2)
DefaultDependencies=no
After=local-fs-pre.target
Before=local-fs.target $SERVICE
ConditionPathExists=$IMAGE

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'mountpoint -q $STORE || exec /usr/bin/mount -o $MOUNT_OPTIONS $IMAGE $STORE'
ExecStop=/usr/bin/umount $STORE

[Install]
WantedBy=local-fs.target
EOF
mv -f "$MOUNT_UNIT.new" "$MOUNT_UNIT"
systemctl daemon-reload
systemctl enable vtcu-store-mount.service
systemctl start vtcu-store-mount.service
is_bounded || die "the bounded store is not mounted at $STORE"
chown root:root "$STORE"
chmod 0755 "$STORE"

# ── 6. kernel limits ──
xfs_quota -x -c "limit -u bhard=$OWNER_BYTES ihard=$OWNER_INODES $OWNER" "$STORE"
groups_line=""
for spec in $SLOTS; do
    IFS=: read -r slot bytes inodes <<<"$spec"
    xfs_quota -x -c "limit -g bhard=$bytes ihard=$inodes vtcu-q-$slot" "$STORE"
    groups_line="$groups_line vtcu-q-$slot"
done

# ── 7. the store skeleton the broker verifies, continuing the incarnation counter ──
install -d -o vtcu-store -g vtcu -m 0751 "$STORE/pool"
install -d -o vtcu-store -g vtcu -m 0750 "$STORE/pool/.vtcu-slot-identity" "$STORE/evidence"
install -d -o vtcu-store -g vtcu-store -m 0700 "$STORE/.broker"
python3 - "$LEGACY/.broker/incarnations.json" "$STORE/.broker/incarnations.json" "$LEGACY" <<'PY'
import json, os, sys
legacy = json.load(open(sys.argv[1]))
if os.path.exists(sys.argv[2]):
    current = json.load(open(sys.argv[2]))
    if int(current["counter"]) < int(legacy["counter"]):
        sys.exit(f"the store's incarnation counter {current['counter']} is behind the legacy {legacy['counter']}")
    print("incarnation counter already continued:", current["counter"])
    sys.exit(0)
state = {"counter": int(legacy["counter"]), "quarantine_gid": legacy.get("quarantine_gid"), "slots": {},
         "continued_from": {"store": sys.argv[3], "counter": int(legacy["counter"])}}
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, json.dumps(state, sort_keys=True).encode())
os.fsync(fd)
os.close(fd)
print("incarnation counter continued at", state["counter"])
PY
chown vtcu-store:vtcu "$STORE/.broker/incarnations.json"

# ── 8. the broker's unit: the mount, the quarantine groups, CAP_FOWNER, the root capacity gate ──
mkdir -p "$(dirname "$DROPIN")"
cat > "$DROPIN.new" <<EOF
[Unit]
Requires=vtcu-store-mount.service
After=vtcu-store-mount.service

[Service]
SupplementaryGroups=$groups_line
CapabilityBoundingSet=CAP_FOWNER
AmbientCapabilities=CAP_FOWNER
ExecStartPre=+$RELEASE_PYTHON -I -B -m src.workers.storage_broker --verify-capacity --store $STORE --min-free-bytes $MIN_FREE_BYTES
EOF
mv -f "$DROPIN.new" "$DROPIN"
systemctl daemon-reload
say "drop-in written: $DROPIN"

# ── 9. the root capacity gate ──
gate
say "provisioned: image $IMAGE, legacy $LEGACY, groups$groups_line; start $SERVICE to serve"
