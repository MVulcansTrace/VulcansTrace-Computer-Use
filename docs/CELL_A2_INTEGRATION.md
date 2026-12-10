# Secure cell (WSL2 `vtcu-cell`)

This mode is experimental: the tool runs without it on an ordinary host, and the cell is switched on only where it is provisioned.

## When the tool acts as a cell

The profile is a deployment fact, not a client option: no flag or environment variable selects it. On Linux, `cell_required()` in `src/cell_a2.py` decides by `lstat("/etc/vtcu")`:

- the path is absent: not a cell; the ordinary CLI runs;
- the path cannot be judged for any other reason (`OSError`): still a cell — a partially installed or unreadable profile never downgrades to non-cell;
- the path is present: a cell; every supported launch goes through the owner-bound launch below.

On a non-Linux platform `cell_required()` is false.

## What the cell is for

The cell contains a hostile driven application and any other process running in the cell's accounts:

- the desktop principal (`vtcu-desk`) cannot reach the tool's state, the store, or the owner account's files; the tool's configuration, the systemd units and the display credential are held in root custody and audited;
- a hostile process running as the owner account cannot mutate any protected storage name (every mutation needs write permission on a parent directory only the storage broker has) and cannot take over a slot another authority holds;
- the subject application is started as `vtcu-desk` under the desktop unit's confinement (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `NoNewPrivileges=yes`, `ProtectProc=invisible`, the interop mounts `/mnt/wslg`, `/mnt/wsl`, `/run/WSL` inaccessible), and the unit that starts it refuses anything short of that.

What the cell does not address:

- the Windows administrator of the WSL2 host stands outside every account boundary; the masks above bind inside the distribution only;
- the owner-bound launch creates user, PID and mount namespaces only — it does not confine the network of an owner process;
- it protects supported VT-CU launches; it is not an access-control mechanism against code running inside the owner process itself.

## Accounts

| Principal | Role |
|---|---|
| `root` | provisions the cell, owns its configuration, runs the audit and the storage services |
| `vtcu-desk` | the desktop population: runs Xvfb, the accessibility bus and the subject under `vtcu-desktop.service` |
| `vtcu` | the tool's owner account; the only account the broker enrolls; allowed at the accessibility bus beside `vtcu-desk` by `/etc/vtcu/a11y-bus.conf` |
| `vtcu-store` | the storage principal; runs the broker; sole writer of protected store names; no login |
| `vtcu-nsown` | owns the owner's top-level user namespace; no process ever runs as it |

Groups: `vtcu-x11` names the accounts that may read the display credential (`vtcu-desk` and `vtcu`); `vtcu-<slot>` is each slot's content group, carried as a worker's host primary gid and drawn from the subordinate range `/etc/subgid` delegates to `vtcu` (`vtcu:100000:65536`); `vtcu-q-<slot>` is each slot's quarantine group, held by no account.

## One operation, end to end

```mermaid
flowchart TB
    subgraph cell["WSL2 distribution vtcu-cell"]
        ROOT["root: custody, audit, broker service"]
        DESK["vtcu-desk: Xvfb :99, a11y bus, subject"]
        STORE["vtcu-store: storage broker"]
        NSOWN["vtcu-nsown: namespace owner, no process"]
        subgraph launch["owner-bound launch, one operation"]
            U["U: launcher, armed to the creating thread"] --> I["I: PID 1 of the user/PID/mount namespace"]
            I --> W["W: python -m src session ..."]
            W --> AW["AT-SPI workers: src.platform.a11y_worker"]
        end
    end
    NSOWN -.owns the namespace of.-> I
    AW -->|AT-SPI| BUS["a11y bus /var/lib/vtcu-share/a11y-bus.sock"]
    DESK --- BUS
    W -->|SOCK_SEQPACKET /run/vtcu/store.sock| STORE
    ROOT --- STORE
```

A session starts like this (`src.cli.main` routes every invocation through `src.cell_entry.main`, as does `ops/cell_a2_session.py`):

1. `cell_entry` parses the command with the product parser. Commands that reach no display, bus or worker (parser help, `--dry-run`, frame-file validation, listings) run as the caller. Commands that do reach them continue below; `compositor-capture`, `compositor-session`, `nested-wayland-cell` and `windows-companion` refuse outright.
2. Before anything is launched, the invocation is pinned: `session`, `mcp` and `daemon` require an explicit private `--output`, and the selector store goes to `<output>/selectors` unless named or disabled; `doctor --self-test` requires a private `--output` for its report. Each state directory is created `0700`, must be the caller's own, writable by nobody else, with every ancestor owned by the caller or root and closed to group and others (or sticky, for `/tmp`). `XAUTHORITY` is pinned to the cell credential unless the caller named one, and the credential is judged (see below).
3. `src.cell_a2.run_owned` performs the host-side custody refusals — still before any user mapping, where host root is still root: the profile and its a11y-bus policy in root custody, an unprivileged non-setid effective uid equal to the real one, `SCHED_OTHER` at non-negative nice, a sole main thread, and a creator binding to the parent main task (pid, thread id, start time, child relation).
4. The process execs the namespace-birth helper `vtcu-userns-map` (source `src/workers/vtcu_userns_map.c`) in place, from the initial user namespace where its file capability `cap_setuid,cap_setgid=ep` is honoured. The helper forks a writer that stays behind, takes euid `vtcu-nsown`, and the caller unshares user, PID and mount namespaces, so the namespace is owned by `vtcu-nsown` and no `vtcu`-uid host process holds capabilities inside it. The writer verifies the ownership with `NS_GET_OWNER_UID`, writes `setgroups deny` and the caller's identity uid map, and holds the `gid_map` descriptor open.
5. The helper execs `python -I -B -m src.workers._owner_resume` in the same pid. The continuation goes non-dumpable, drops its capabilities, re-proves the creator binding and the namespace facts, and enters `src.cell_a2.run_admitted`.
6. `run_admitted` drops `RLIMIT_NICE` and `RLIMIT_RTPRIO` to 0 and sets umask `0o007`, then forks the namespace init `I`: it arms `PR_SET_PDEATHSIG` to its launcher, proves the launcher alive via pidfd, and mounts its own `/proc`. For `session`/`mcp`/`daemon`, `I` then forks the real command; for a driver (`src.workers.cell_l6`), `I` is itself the Python that runs it. Nothing existed before this point.
7. The session spawns its AT-SPI workers (`src.platform.a11y_worker`) as descendants of `I` — the platform worker with the session, an event worker at attach. The spawn refuses anywhere but in the owner process, before a pipe or a child exists. Because the uid map is the identity map, a worker keeps its host uid and D-Bus `EXTERNAL` authentication to the accessibility bus succeeds.
8. The helper writes the owner's `gid_map` only once the continuation releases it, after the owner holds its slot control flocks: the writer asks the broker which slots the caller or a descendant attests, and maps the caller's own gid plus exactly those slots' provisioned content groups, each required to lie in the delegated subordinate range. No attested slot means no map at all.

Inside the owner namespace the ordinary worker machinery is unchanged: each worker envelope gets a private Xvfb, a private D-Bus session, private XDG roots and a bubblewrap sandbox whose PID-namespace init is pinned by pidfd and held behind a birth gate until the owner releases it; killing the pinned init ends the whole sandbox through kernel PID-namespace teardown (`src/workers/sandbox_birth.py`).

### Display and accessibility bus

The desktop session script `ops/cell/vtcu-desktop-session.sh`, installed root-owned as `/usr/local/bin/vtcu-desktop-session.sh` and run by `vtcu-desktop.service` at every start, creates a fresh X cookie for display `:99`, written to `/var/lib/vtcu-share/Xauthority` as `vtcu-desk:vtcu-x11 0640` (never world-readable, passed to `xauth` on stdin), starts `Xvfb`, and refuses to start unless the file holds exactly one cookie in that shape, the server admits it, and the server refuses a client with no credential. It then starts the accessibility bus from `/etc/vtcu/a11y-bus.conf` at `unix:path=/var/lib/vtcu-share/a11y-bus.sock` (socket `0666`; the policy's `<allow user>` rules decide which accounts may connect) and the AT-SPI registry on it. `/var/lib/vtcu-share` is `root:vtcu-desk 0775`.

The owner passes the desktop environment to a session: `DISPLAY=:99`, `XAUTHORITY=/var/lib/vtcu-share/Xauthority`, `AT_SPI_BUS` and `DBUS_SESSION_BUS_ADDRESS` pointing at the a11y bus. It reaches the cookie through the `vtcu-x11` supplementary group, which the identity uid map leaves unmapped but the kernel still honours.

### Death signalling

- The launcher `U` dies when its creating thread dies; `I` dies when `U` dies; the kernel then kills every member of `I`'s PID namespace, stopped and unarmed descendants included. Ending an operation needs no process of it to run again.
- A planned exit of the owner reaches `cell_a2.begin_cell_exit()` at the start of interpreter finalization: it sends `kill(-1, SIGKILL)` to the private namespace, then gives up the scheduling precedence the owner was launched with (`RLIMIT_NICE` is 0, so precedence cannot be taken back). A fatal signal needs no handler: the kernel zaps PID 1's namespace.
- `I` reports to `U` the signal it actually received, and `U` mirrors that signal rather than an ambiguous `128+N` exit code.

## Protected storage

The store is `/var/lib/vtcu`, a dedicated XFS filesystem: a sparse image `/var/lib/vtcu-store.xfs` (5 GiB by default) loop-mounted only there with `nodev,nosuid,usrquota,grpquota` by the oneshot unit `vtcu-store-mount.service`. The broker refuses any other store geometry.

| Path | Mode | Role |
|---|---|---|
| `/var/lib/vtcu/pool` | `0751 vtcu-store:vtcu` | worker slots; searchable, not listable |
| `/var/lib/vtcu/pool/.vtcu-slot-identity` | `0750 vtcu-store:vtcu` | identity records and control locks |
| `/var/lib/vtcu/evidence` | `0750 vtcu-store:vtcu` | published evidence |
| `/var/lib/vtcu/.broker` | `0700 vtcu-store` | journal, staging, generations, quarantine |
| `/run/vtcu/store.sock` | `0660 vtcu-store:vtcu` | broker socket |

The broker (`python -m src.workers.storage_broker` under `vtcu-storaged.service`) is the sole writer of every protected name: each parent directory is owned by `vtcu-store` or root with no write right for any other principal, so no other actor can `rename`, `link`, `unlink`, `mkdir`, `symlink` or use `O_TMPFILE` there, and the broker's verify-then-mutate is atomic relative to everyone else. Every operation is serialized by the single-threaded loop and journalled (intent before the first name exists, outcome after the last).

Enrollment and slot authority:

- a peer speaks `SOCK_SEQPACKET` JSON at `/run/vtcu/store.sock`; `SO_PEERCRED` must name `vtcu`, and the peer is bound by `SO_PEERPIDFD` — the enrollment dies with the peer process, the connection or a broker restart, and authority is always re-proven, never adopted;
- slot operations require the kernel-attested holder of the slot's control flock: `/proc/locks` must name the peer's pid as the exclusive holder of the control inode, and registration receives the locked descriptor over `SCM_RIGHTS` and re-locks it; the broker closes it again and never retains a slot lock.

What a client can do: establish a slot (`ENSURE_CONTROL`, `ESTABLISH_SLOT`), publish a slot from an owner-private sealed memfd (the broker verifies the seals, copies into its own `O_TMPFILE` in the route directory, links it, and renames with `RENAME_NOREPLACE` or an identity-conditional replace), write records, reap its staging, register a bounded-log route and publish through it, wipe a slot's roots at reset, request its slot's descriptors (`GRANT_SLOT_FD`), and query `STATUS`. Name mutations of bounded-log routes and resets run through `src/workers/evidence_guard.py` (compiled from `_evidence_guard.c`): a per-directory inotify watch, `openat2` descent with `RESOLVE_NO_XDEV|NO_SYMLINKS|BENEATH` plus dev/ino identity checks, and a per-operation Landlock confinement to the one filesystem right, allowed only beneath the held root.

What a client cannot do: create or mutate a protected name directly — in a cell `SlotOwnership` opens protected objects read-only and creates nothing, and there is no direct-write fallback (`storage_broker_unavailable` when the broker is absent); reach another slot's content — each slot's roots are owned by that slot's group, and the owner account holds none of them (it works on its slots through broker-granted descriptors, verified against the broker's attested `(dev, ino)` identity); connect as any account but `vtcu`.

Generations, quarantine, quota and reaping:

- a slot is revoked at once on release, holder death, control-flock loss, a broker restart over a vanished holder, or reassignment: it gets a fresh, never-mapped incarnation gid from the delegated subordinate range, and the structural directories are re-gowned immediately;
- the former content is then renamed — never copied, opened or chowned file by file — into `.broker/quarantine/<slot>-g<gid>-<token>/content/`; `user.*` attributes on structural directories move to `STRUCTURAL_XATTRS.json`, origins are recorded in `ORIGINS.jsonl`, the tree is sealed `0700` and owned by the broker and the slot's quarantine group `vtcu-q-<slot>`, and `MANIFEST.json` (`vtcu.quarantine/1`) records it as untrusted. Until the generation completes, attestation refuses `slot_transition_pending`; over budget or under the free-space reserve it refuses `slot_quarantined`. A failed transition admits nobody, and the next start resumes into the same quarantine directory;
- capacity is the kernel's: XFS user and group quotas. The owner's user quota bounds everything it still owns; each quarantine group has a hard limit, so bytes written through a descriptor, mapping or hard link a former holder kept are charged to that group and refused at the limit (`EDQUOT`, `SIGBUS` for a mapping). The broker deletes nothing to make room;
- staging is reaped by `REAP_STAGES`; recovery after a lost broker removes identity-matched staging of interrupted publications, leaves an interrupted slot's staging to its live owner, reaps orphan empty staging, and records what it did. A crash between link and rename is a truthful uncertainty on the receipt, never a silent retry;
- `Supervisor.release(lease)` ends a lease, never the slot's authority. `Supervisor.shutdown()` closes each slot's ownership, asking the broker to revoke while the control flock is still held; `DEREGISTER_SLOT` answers `revoked: true` only once the fresh-gid record is durable and every structural directory is re-gowned, and `release_status()` reports `never_held`, `held`, `released` or `release_incomplete` per slot.

## Refusals the cell adds

| Where | Refusal | Exit |
|---|---|---|
| `src.cell_entry` | `session`/`mcp`/`daemon`/`doctor --self-test` without an explicit private `--output`; a state directory owned by another account or writable by group/others (or an ancestor that is); the cell-only commands; `session`/`mcp --federate-windows` | 64 |
| `src.cell_entry` | an X11 credential an account the a11y bus does not admit can read, or anyone but its owner can write, or whose directory others can create entries in | 64 |
| `src.cell_entry` | running the product command outside the owner-bound launch (`owner_refusal()` in `src/cell_a2.py` names the required owner) | 64 |
| `src.cell_a2.run_owned` | `the owner-bound A2 launch exists only in the secure cell; no /etc/vtcu profile is present`; `secure-cell profile is not in root custody: <path>`; `a cell operation requires an unprivileged non-setid owner`; `unsupported cell owner scheduling policy`; `a secure-cell entry must start on its sole main thread`; `the designated creator main task is not available`; `the cell owner cannot be mapped: <detail>` (helper custody, or no provisioned `vtcu-<slot>` group) | 125 |
| `src.workers._sandbox_launcher` | a forged or vanished creator binding; `the cell's namespace-birth helper <path> cannot be executed (<errno>)`; an unexecutable continuation | 125 / 126 |
| `src.workers.cell_l6` | a driver path that is not absolute; a driver that is not a regular file, carries setuid/setgid, is writable by group/others, or (in a cell) is not root-owned with a root-owned, group-and-other-closed route; nested driver selection | 64 |
| `src.platform.a11y_client` | starting the AT-SPI worker outside the owner-bound launch, before any pipe or child exists and before the worker generation advances | `WorkerError` |
| `src.workers.storage_broker` | `peer_uid_refused` (peer is not `vtcu`), `enrollment_stale`, `slot_identity_conflict`, `identity_conflict`, `identity_mismatch`, `store_geometry_refused`, `name_refused`, `io_error`, `slot_transition_pending`, `slot_quarantined` | typed, via `StoreClientError` |
| `src.workers.store_client` | `storage_broker_unavailable` (no connection), `broker_lost`, `broker_timeout`, `protocol_error` — never a silent retry | typed |
| `ops/cell_custody.py` | `audit` exits 1 while a configuration entry or the credential is not in custody; `correct` changes only entries another account owns, and `/` or `/etc` only with `--authorized` | 1 |
| `ops/cell_subject_unit.py` | the subject already running, the app directory invalid, the desktop unit inactive, root-owned, or missing any required confinement, or custody findings open: nothing starts | 2 |
| `ops/cell_subject_unit.py` | a started subject that falls short of the desktop confinement (uid, `NoNewPrivs`, seccomp, network namespace, masked mounts) is stopped; no title window in time | 1 |

`ops/cell_a2_session.py` documents the same 64 for its pinning and credential refusals as the installed entry.

## Provisioning and running

In use order, inside the `vtcu-cell` distribution:

1. Build and install a release: `probes/build_install.sh` (root) builds the wheel twice from staged inputs and requires byte-identical wheels, installs it into a release venv, and points `vtcu-storaged.service` at it; set `SOURCE_DATE_EPOCH` first.
2. `probes/cell_provision.sh` does **not** provision the current tree: its own header marks it superseded (it provisions an older helper layout). It is kept as a record; do not use it for the current tree.
3. Move the store onto the bounded filesystem (once; idempotent): `RELEASE_PYTHON=<release python> LEGACY=<dir> ops/cell/provision_bounded_store.sh` as root, with `vtcu-storaged.service` stopped and no slot held. It creates the XFS image and mount unit, renames the legacy store aside, creates the `vtcu-q-<slot>` quarantine groups, sets the kernel quota limits, writes the store skeleton (continuing the incarnation counter), and adds the broker drop-in `40-bounded-store.conf` (mount requirement, quarantine groups, `CAP_CHOWN`+`CAP_FOWNER`, the root capacity gate). `--verify` runs the capacity gate alone.
4. Audit custody: `python3 ops/cell_custody.py audit` (exit 0 clean, 1 open). `correct` hands non-root-owned entries to root; `/` and `/etc` require `--authorized /` and `--authorized /etc`.
5. The desktop session script `ops/cell/vtcu-desktop-session.sh` is installed root-owned at `/usr/local/bin/vtcu-desktop-session.sh`; `vtcu-desktop.service` runs it at every start (fresh cookie each time).
6. Start the subject: `python3 ops/cell_subject_unit.py start --app-dir <staged outputs>` (also `status`, `stop`).
7. Run the tool: `python3 ops/cell_a2_session.py --output /home/vtcu/a2-state --verbosity compact`, or the installed `vtcu session --output /home/vtcu/a2-state`, with the desktop environment from the section above.
8. Probes: `probes/l6_broker.py` runs the real runtime, supervisor, sandboxes and displays on this host (through `src.workers.cell_l6` where a cell requires the owner-bound launch); `probes/subgid_owner_probe.py` exercises the per-slot group mapping inside the trusted owner; `probes/d6/ir_env_analyze.v2.py` analyzes a recorded cell's exec environments against an allowed-universe contract.

## Limits

- The display credential is one shared bearer secret for the two accounts the bus policy allows. Whoever can read it reaches the display; either member of `vtcu-x11` can pass it on. The audit judges the present state: restricting a file revokes nothing the server already accepts, so the correction for any exposure is a desktop restart (a new server and a new cookie).
- The session script's `umask 000` leaves its diagnostics files (`a11y-address`, `a11y-err`, `xvfb-displayfd`) in the share readable by group and others.
- A process started without its account's supplementary groups cannot read the cookie and gets no display; its AT-SPI path is unaffected.
- The owner-bound launch creates user, PID and mount namespaces only: an owner process can create network sockets freely, and the interop and WSLg sockets are not masked on its side. The subject's unit, not the owner's launch, carries the network and interop confinement.
- A worker can `chmod` its own slot's content opaque and thereby obstruct the reset of its own slot (reported as wipe errors); it cannot touch protected names or another slot's content.
- A window capture route is refused with `native_window_capture_unavailable` when the binding is accessibility-only: no capture route binds pixels to such a binding.
- The Windows account that administers the WSL2 host stands outside every boundary above: it controls the distribution and all accounts in it.
