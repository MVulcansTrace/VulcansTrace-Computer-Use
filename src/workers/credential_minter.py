"""Late multi-slot acquisition: bounded credential minting + remote runtime.

A slot acquired *after* the owner's write-once ``gid_map`` is completed cannot run
workers in the owner's namespace (the late incarnation gid cannot be added to a
written map). The correction
runs such a slot's workers in a per-slot **top-level**
credential namespace authorized by a single-use broker credential token bound to the
live kernel-attested control-flock holder.

Three roles live here:

* :class:`Minter` — an unprivileged (uid 1000, **no capability**) init-namespace
  process the A2 handoff forks *before* unshare, as a sibling of the owner. It listens
  on a private kernel socketpair to the owner (no filesystem pathname, so no symlink
  race; same-uid host T3 is excluded by the token binding, not by a socket mode). On
  ``MINT`` it forks a slot-credential init through the SAME qualified
  :func:`src.cell_a2.run_owned` handoff with ``VTCU_CRED_TOKEN`` set, so the init is an
  admitted PID-1 of a fresh top-level user namespace the helper maps in token mode.
  The minter only forks; the existing helper does the privileged map. It reaps its
  children and exits when the owner's channel ends.

* the **slot-credential init** (S) entry — runs a real :class:`WorkerRuntime` for its
  slot *locally*: it is an admitted owner whose namespace maps exactly its slot's
  incarnation gid, so the whole qualified birth/gate/observation chain runs unchanged
  (workers are S's descendants). S adopts the descriptors the main owner lent
  (:class:`DelegatedSlotOwnership`, sharing their flocks) and never re-flocks or
  re-registers. S is bound to OWNER death by an owner-key pipe: EOF (the main owner
  died or released the slot) ends S, and the kernel zaps its PID namespace — the
  qualified A2 owner-death mechanism. The owner-key read end arrives with S's ``HELLO``
  over the slot channel (``SCM_RIGHTS``), never through the minter's or a fork's
  environment, and only after S is non-dumpable: a dumpable process's pipe end is
  re-openable by any same-uid host process through ``/proc/<pid>/fd``.

* :class:`RemoteWorkerRuntime` — the owner-side proxy the Supervisor installs for a
  late slot. It mints S, lends the grant, and relays ``start/run/stop/revoke`` and the
  liveness/confinement views, returning S's stamped v3 receipts unchanged. First-birth
  slots keep the existing owner-map path. A mint/relay failure refuses fail-closed;
  removing this path restores the predecessor late-slot refusal.

Privileged footprint is unchanged: the broker keeps only ``CAP_CHOWN``
(re-gown), the helper only ``cap_setuid,cap_setgid=ep``; the minter has no capability and
no new group/subgid/setuid/root program is added.
"""

from __future__ import annotations

import array
import base64
import json
import os
import secrets
import signal
import socket
import struct
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ._sandbox_launcher import _PR_SET_DUMPABLE, _prctl, _task_alive

__all__ = [
    "MINTER_FD_ENV", "SLOT_INIT_ENV", "SLOT_CHANNEL_ENV",
    "SLOT_GRANT_FDS_ENV", "spawn_minter", "RemoteWorkerRuntime", "late_slot_credential",
]

#: The inherited descriptor naming the owner's end of the owner↔minter socketpair.
MINTER_FD_ENV = "VTCU_MINTER_FD"
#: Marks a slot-credential init so its own handoff does not fork a nested minter.
SLOT_INIT_ENV = "VTCU_SLOT_INIT"
#: S's inherited descriptors: the owner↔S channel and the grant fds (the owner-key read
#: end arrives with HELLO, not in the environment).
SLOT_CHANNEL_ENV = "VTCU_SLOT_CHANNEL"
SLOT_GRANT_FDS_ENV = "VTCU_SLOT_GRANT_FDS"

_MAX_MESSAGE = 1 << 20
_CMSG_SPACE = socket.CMSG_SPACE(4 * 64)


# ── SEQPACKET JSON + descriptor plumbing ──────────────────────────────────────


def _send(sock: socket.socket, message: Dict[str, Any], fds: Sequence[int] = ()) -> None:
    payload = json.dumps(message, sort_keys=True).encode("utf-8")
    if fds:
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))]
        sock.sendmsg([payload], ancillary)
    else:
        sock.sendall(payload)


def _recv(sock: socket.socket, timeout: Optional[float] = None) -> Tuple[Optional[Dict[str, Any]], List[int]]:
    """One message + its descriptors; ``(None, [])`` on end-of-file."""
    if timeout is not None:
        sock.settimeout(timeout)
    try:
        data, ancdata, flags, _ = sock.recvmsg(_MAX_MESSAGE, _CMSG_SPACE)
    except socket.timeout:
        raise
    fds: List[int] = []
    for level, ctype, cdata in ancdata:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            count = len(cdata) // 4
            fds.extend(struct.unpack(f"{count}i", cdata[: count * 4]))
    if not data or flags & getattr(socket, "MSG_CTRUNC", 0):
        for fd in fds:
            os.close(fd)
        return None, []
    return json.loads(data.decode("utf-8")), fds


def _close_fds(fds: Sequence[int]) -> None:
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


# ── the minter (init namespace, uid 1000, no capability) ──────────────────────


def spawn_minter() -> Optional[int]:
    """Fork the init-namespace minter; return the owner's channel end, or ``None``.

    Called by the A2 handoff before unshare, so the minter stays in the initial user
    namespace (where it can fork a slot-credential init whose helper is honoured). The
    owner keeps the returned descriptor; the minter serves ``MINT`` requests on it.
    """
    try:
        owner_end, minter_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    except OSError:
        return None
    try:
        pid = os.fork()
    except OSError:
        owner_end.close()
        minter_end.close()
        return None
    if pid == 0:
        # The minter child: stay in the init namespace, serve the owner, reap children.
        try:
            _prctl(_PR_SET_DUMPABLE, 0)  # it will hold slot grant descriptors, never a ptrace target
            owner_end.close()
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            minter = Minter(minter_end)
            minter.serve()
        except BaseException:
            pass
        finally:
            os._exit(0)
    minter_end.close()
    fd = owner_end.fileno()
    owner_end.detach()  # keep the descriptor open for the owner; release the socket object
    return fd


class Minter:
    """The unprivileged credential-namespace minter. It only forks; the helper maps."""

    def __init__(self, channel: socket.socket) -> None:
        self._channel = channel
        self._children: List[int] = []

    def serve(self) -> None:
        while True:
            self._reap()
            try:
                request, fds = _recv(self._channel)
            except OSError:
                break
            if request is None:
                break  # the owner's channel ended (owner death or shutdown)
            try:
                if request.get("op") == "MINT":
                    self._mint(request, fds)
                else:
                    _send(self._channel, {"ok": False, "error": "unknown minter operation"})
                    _close_fds(fds)
            except BaseException as exc:
                _close_fds(fds)
                try:
                    _send(self._channel, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})
                except OSError:
                    pass

    def _reap(self) -> None:
        while True:
            try:
                pid, _status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            except OSError:
                break
            if pid == 0:
                break
            if pid in self._children:
                self._children.remove(pid)

    def _mint(self, request: Dict[str, Any], fds: List[int]) -> None:
        slot_id = request.get("slot_id")
        token = request.get("token")
        grant_names = request.get("grant_names")
        if not isinstance(slot_id, str) or not isinstance(token, str) or not isinstance(grant_names, list):
            _close_fds(fds)
            _send(self._channel, {"ok": False, "error": "MINT names no slot, token or grant"})
            return
        # fds = the grant fds in grant_names order; the owner-key read end stays with the
        # owner and is handed to S with HELLO, after S is non-dumpable.
        if len(fds) != len(grant_names):
            _close_fds(fds)
            _send(self._channel, {"ok": False, "error": "MINT grant descriptor count mismatch"})
            return
        grant_fds = fds
        try:
            owner_chan, s_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        except OSError as exc:
            _close_fds(fds)
            _send(self._channel, {"ok": False, "error": f"the minter cannot open a slot channel ({exc})"})
            return
        try:
            pid = os.fork()
        except OSError as exc:
            owner_chan.close()
            s_chan.close()
            _close_fds(fds)
            _send(self._channel, {"ok": False, "error": f"the minter cannot fork ({exc})"})
            return
        if pid == 0:
            # The slot-credential init handoff: token mode, inherited channel and grant fds.
            try:
                owner_chan.close()
                self._channel.close()
                os.environ["VTCU_CRED_TOKEN"] = token
                os.environ[SLOT_INIT_ENV] = "1"
                for fd in (s_chan.fileno(), *grant_fds):
                    os.set_inheritable(fd, True)
                os.environ[SLOT_CHANNEL_ENV] = str(s_chan.fileno())
                os.environ[SLOT_GRANT_FDS_ENV] = ",".join(str(fd) for fd in grant_fds)
                from .. import cell_a2
                from ._owner_resume import KIND_SLOT_INIT
                status = cell_a2.run_owned(KIND_SLOT_INIT, [], namespace_init=True)
                os._exit(status if isinstance(status, int) else 0)
            except BaseException:
                os._exit(125)
        # The minter parent: hand the owner its channel end; keep nothing of the slot.
        s_chan.close()
        _close_fds(grant_fds)
        self._children.append(pid)
        try:
            s_pidfd = os.pidfd_open(pid)
        except OSError:
            s_pidfd = -1
        try:
            reply_fds = [owner_chan.fileno()] + ([s_pidfd] if s_pidfd >= 0 else [])
            _send(self._channel, {"ok": True, "s_pid": pid, "slot_id": slot_id}, reply_fds)
        finally:
            owner_chan.close()
            if s_pidfd >= 0:
                os.close(s_pidfd)


# ── the slot-credential init (S): an admitted PID-1 running a real runtime ─────


def _slot_init_entry(argv: List[str]) -> int:
    """S's admitted continuation: map the token credential, adopt the grant, serve."""
    from ._sandbox_launcher import complete_owner_credential_map
    from .descriptor_custody import CustodyRoot
    from .slot_identity import DelegatedSlotOwnership, freeze_declaration
    from .runtime import WorkerRuntime
    from .contracts import WorkerSpec

    detail = complete_owner_credential_map()
    if detail:
        sys.stderr.write(f"vtcu-slot-init: the token credential map is unusable: {detail}\n")
        return 125
    channel_fd = int(os.environ[SLOT_CHANNEL_ENV])
    grant_fds = [int(part) for part in os.environ[SLOT_GRANT_FDS_ENV].split(",") if part]
    channel = socket.socket(fileno=channel_fd)
    channel.settimeout(None)

    runtime: Optional[WorkerRuntime] = None
    ownership = None
    try:
        # THE OWNER'S KEY arrives here, with HELLO, and only here: S is non-dumpable by now
        # (the continuation set it, and the helper's euid change made it non-dumpable before
        # that), so no same-uid host process can re-open the pipe end through /proc/<pid>/fd.
        hello, hello_fds = _recv(channel)
        if hello is None:
            sys.stderr.write("vtcu-slot-init: the owner closed the slot channel before HELLO\n")
            return 125
        if hello.get("op") != "HELLO" or len(hello_fds) != 1:
            _close_fds(hello_fds)
            sys.stderr.write("vtcu-slot-init: no HELLO with one owner-key descriptor on the slot channel\n")
            return 125
        owner_key_fd = hello_fds[0]

        # Owner-death bond: EOF on the owner-key (the main owner died or released) ends S;
        # S is PID 1 of its namespace, so the kernel zaps every worker with it.
        def _watch_owner_key() -> None:
            try:
                while True:
                    chunk = os.read(owner_key_fd, 1)
                    if not chunk:
                        break
            except OSError:
                pass
            os._exit(0)

        threading.Thread(target=_watch_owner_key, daemon=True).start()

        spec = WorkerSpec.from_dict(hello["spec"])
        siblings = [WorkerSpec.from_dict(item) for item in hello.get("siblings", [])]
        grant_names = hello["grant_names"]
        if len(grant_names) != len(grant_fds):
            sys.stderr.write("vtcu-slot-init: grant descriptor count mismatch\n")
            return 125
        fds_by_name = dict(zip(grant_names, grant_fds))
        declaration = freeze_declaration(spec, pool=spec_pool(hello))
        custody = CustodyRoot(f"delegated slot authority {spec.slot_id}")
        ownership = DelegatedSlotOwnership.adopt(
            declaration, custody=custody, fds=fds_by_name,
            identities=hello["identities"], record_name=hello["record_name"],
            holder=f"slot-credential init {spec.slot_id}",
        )
        runtime = WorkerRuntime(spec, pool=declaration.pool_root, siblings=siblings,
                                bus_owner="supervisor", ownership=ownership)
        _serve(channel, runtime, ownership)
        return 0
    except BaseException as exc:
        sys.stderr.write(f"vtcu-slot-init: refused: {type(exc).__name__}: {exc}\n")
        return 125
    finally:
        if runtime is not None:
            try:
                runtime.stop()
            except BaseException:
                pass
        if ownership is not None:
            try:
                ownership.close()
            except BaseException:
                pass
        try:
            channel.close()
        except OSError:
            pass


def spec_pool(hello: Dict[str, Any]) -> str:
    return hello["pool_root"]


def _serve(channel: socket.socket, runtime: Any, ownership: Any) -> None:
    """Relay the runtime protocol; receipts cross as stamped v3 wire dicts."""
    from .runtime import ConfinementRefused, EnvelopeNotLive
    while True:
        try:
            request, fds = _recv(channel)
        except OSError:
            break
        _close_fds(fds)
        if request is None:
            break
        op = request.get("op")
        try:
            if op == "START":
                receipt = runtime.start(readiness_timeout=request.get("readiness_timeout", 10.0))
                _send(channel, {"ok": True, "receipt": receipt.to_dict()})
            elif op == "RUN":
                result = runtime.run(request["argv"], timeout=request["timeout"],
                                     extra_env=request.get("extra_env"))
                stdout = result.stdout
                stderr = result.stderr
                if isinstance(stdout, bytes):
                    stdout = stdout.decode("utf-8", "replace")
                if isinstance(stderr, bytes):
                    stderr = stderr.decode("utf-8", "replace")
                _send(channel, {"ok": True, "completed": {
                    "args": list(result.args), "returncode": result.returncode,
                    "stdout": stdout or "", "stderr": stderr or "",
                }})
            elif op == "STOP":
                receipt = runtime.stop(kill_timeout=request.get("kill_timeout", 5.0))
                _send(channel, {"ok": True, "receipt": receipt.to_dict()})
            elif op == "REVOKE":
                receipt = runtime.revoke(timeout=request.get("timeout", 5.0))
                _send(channel, {"ok": True, "receipt": receipt.to_dict()})
            elif op == "LIVENESS":
                _send(channel, {"ok": True, "refusal": runtime.liveness_refusal()})
            elif op == "CONFINEMENT":
                _send(channel, {"ok": True, "refusal": runtime.confinement_refusal()})
            elif op == "CREDPROBE":
                _send(channel, {"ok": True, "credprobe": _cred_probe(ownership, request)})
            elif op == "PING":
                _send(channel, {"ok": True})
            else:
                _send(channel, {"ok": False, "error": f"unknown slot operation {op!r}"})
        except ConfinementRefused as exc:
            _send(channel, {"ok": False, "exception": "ConfinementRefused", "detail": str(exc)})
        except EnvelopeNotLive as exc:
            _send(channel, {"ok": False, "exception": "EnvelopeNotLive", "detail": str(exc)})
        except BaseException as exc:
            _send(channel, {"ok": False, "exception": type(exc).__name__, "detail": str(exc)})


def _slot_credential_gid(maps: Dict[str, str]) -> Optional[int]:
    """The slot incarnation gid S's own gid map shows: an identity extent that is not its gid."""
    found = None
    for line in maps.get("gid_map", "").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == parts[1] and int(parts[1]) != os.getgid():
            found = int(parts[1])
    return found


def _cred_probe(ownership: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    """S's credential self-test: its namespace maps, and a real child at the slot gid
    writing its own slot (via the granted descriptor, no pathname walk) while a foreign
    slot's content and gid remain unreachable. Proves the credential predicates
    with a live process carrying the late slot's incarnation credential.

    The own-slot write is a probe-named 0660 file that is unlinked again in the same child:
    a fixed name would leave a group-readable marker in slot content (M1), and the foreign
    read targets the same unique name so it cannot find a leftover from another probe."""
    import subprocess as _sp
    maps: Dict[str, str] = {}
    for name in ("uid_map", "gid_map", "setgroups"):
        try:
            maps[name] = open(f"/proc/self/{name}").read().strip()
        except OSError as exc:
            maps[name] = f"<errno {exc.errno}>"
    slot_gid = _slot_credential_gid(maps)
    home_fd = ownership.held_dir_fd("home_dir")
    foreign_home = request.get("foreign_home", "")
    foreign_gid = request.get("foreign_gid", 0)
    probe_name = f".vtcu-credprobe-{secrets.token_hex(8)}"
    code = (
        "import os, sys, json\n"
        "home_fd=int(sys.argv[1]); foreign=sys.argv[2]; fgid=int(sys.argv[3]); name=sys.argv[4]\n"
        "res={}\n"
        "try:\n"
        "    fd=os.open(name, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o660, dir_fd=home_fd)\n"
        "    try:\n"
        "        os.write(fd, b'late-slot-work'); mode=os.fstat(fd).st_mode & 0o777\n"
        "    finally:\n"
        "        os.close(fd)\n"
        "    os.unlink(name, dir_fd=home_fd)\n"
        "    res['own_slot_write']='ok' if mode == 0o660 else 'mode %o' % mode\n"
        "except OSError as e:\n"
        "    res['own_slot_write']=f'errno {e.errno}'\n"
        "try:\n"
        "    fd=os.open(os.path.join(foreign, name), os.O_RDONLY); os.close(fd); res['foreign_read']='LANDED'\n"
        "except OSError as e:\n"
        "    res['foreign_read']=f'errno {e.errno}'\n"
        "try:\n"
        "    os.setgid(fgid); res['foreign_setgid']='LANDED'\n"
        "except OSError as e:\n"
        "    res['foreign_setgid']=f'errno {e.errno}'\n"
        "print(json.dumps(res))\n"
    )
    child = _sp.run([sys.executable, "-I", "-S", "-B", "-c", code,
                     str(home_fd), foreign_home, str(foreign_gid), probe_name],
                    group=slot_gid, pass_fds=(home_fd,), capture_output=True, text=True, timeout=20)
    try:
        effects = json.loads(child.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        effects = {"error": child.stderr.strip()[:200]}
    return {"s_pid": os.getpid(), "s_gid": os.getgid(), "slot_gid": slot_gid,
            "userns": os.stat("/proc/self/ns/user").st_ino,
            "maps": maps, "child_returncode": child.returncode, "effects": effects}

# ── the owner-side proxy ──────────────────────────────────────────────────────


def late_slot_credential(slot_id: str) -> bool:
    """Whether ``slot_id`` is a late slot: the owner's write-once credential map is
    already complete without this slot's incarnation gid (allocated yet or not), so
    its workers need a remote credential namespace. A first-birth slot whose gid the
    owner maps keeps the existing owner-map path."""
    from ..cell_a2 import cell_required
    if not cell_required():
        return False
    from .sandbox_birth import _slot_incarnation_gid
    from ._sandbox_launcher import gid_mapped_here, owner_maps_detail
    gid = _slot_incarnation_gid(slot_id)
    if gid is not None and gid_mapped_here(gid):
        return False
    return owner_maps_detail() == ""


class RemoteWorkerRuntime:
    """The Supervisor's runtime for a late slot: a real WorkerRuntime running in S.

    Relays the runtime protocol over the minted channel and returns S's stamped v3
    receipts unchanged. The main owner keeps the control flock and registration; S
    runs the workers under a delegated authority and the token credential. A mint or
    relay failure refuses fail-closed (no foreign authority transfers).
    """

    def __init__(self, spec: Any, *, pool: Any, siblings: Sequence[Any]) -> None:
        self._spec = spec
        self._pool = pool
        self._siblings = list(siblings)
        self._ownership: Optional[Any] = None
        self._channel: Optional[socket.socket] = None
        self._owner_key_write: Optional[int] = None
        self._owner_key_read: Optional[int] = None
        self._s_pid: Optional[int] = None
        self._s_pidfd: Optional[int] = None
        self._started = False
        self._stopped = False
        self._lost: Optional[str] = None
        self._grant: Dict[str, Any] = {}
        self._grant_names: List[str] = []

    # ── the Supervisor-bound interface ──────────────────────────────

    def bind_ownership(self, ownership: Any) -> None:
        self._ownership = ownership

    @property
    def custody(self) -> Any:
        return getattr(self._ownership, "custody", None)

    def domain(self) -> Any:
        return None  # the Supervisor judges layout itself for a non-WorkerRuntime

    def start(self, *, readiness_timeout: float = 10.0) -> Any:
        from .runtime import EnvelopeReceipt
        self._mint()
        assert self._channel is not None
        assert self._owner_key_read is not None
        try:
            # HELLO carries the owner-key read end: S must not receive it through the
            # minter or a fork environment, and only once S is non-dumpable.
            _send(self._channel, {
                "op": "HELLO", "spec": self._spec.to_dict(),
                "siblings": [item.to_dict() for item in self._siblings],
                "pool_root": str(self._pool), "grant_names": self._grant_names,
                "identities": self._grant["identities"], "record_name": self._grant["record_name"],
            }, [self._owner_key_read])
        finally:
            self._close_owner_key_read()
        answer = self._round({"op": "START", "readiness_timeout": readiness_timeout})
        receipt = EnvelopeReceipt.from_dict(answer["receipt"])
        self._started = True
        return receipt

    def run(self, argv: Sequence[str], *, timeout: float, extra_env: Optional[Dict[str, str]] = None
            ) -> subprocess.CompletedProcess:
        from .runtime import EnvelopeNotLive
        try:
            answer = self._round({"op": "RUN", "argv": list(argv), "timeout": timeout, "extra_env": extra_env})
        except _RelayLost as exc:
            raise EnvelopeNotLive(f"envelope is not live; payload refused ({exc})") from exc
        completed = answer["completed"]
        return subprocess.CompletedProcess(
            completed["args"], completed["returncode"], completed["stdout"], completed["stderr"],
        )

    def stop(self, *, kill_timeout: float = 5.0) -> Any:
        from .runtime import ReapReceipt
        if self._channel is None:
            return ReapReceipt(display=str(getattr(self._spec, "display", "")),
                               errors=["the slot-credential init was never minted"])
        try:
            answer = self._round({"op": "STOP", "kill_timeout": kill_timeout})
            receipt = ReapReceipt.from_dict(answer["receipt"])
        except _RelayLost as exc:
            receipt = ReapReceipt(display=str(getattr(self._spec, "display", "")),
                                  errors=[f"the slot-credential init relay was lost during stop: {exc}"])
        self._stopped = True
        self._teardown_channel()
        return receipt

    def revoke(self, *, timeout: float = 5.0) -> Any:
        from .runtime import ReapReceipt
        if self._channel is None:
            return ReapReceipt(display=str(getattr(self._spec, "display", "")),
                               errors=["the slot-credential init was never minted"])
        try:
            answer = self._round({"op": "REVOKE", "timeout": timeout})
            receipt = ReapReceipt.from_dict(answer["receipt"])
        except _RelayLost as exc:
            receipt = ReapReceipt(display=str(getattr(self._spec, "display", "")),
                                  errors=[f"the slot-credential init relay was lost during revoke: {exc}"])
        self._stopped = True
        self._teardown_channel()
        return receipt

    def liveness_refusal(self) -> Optional[str]:
        if self._lost is not None:
            return self._lost
        if self._channel is None:
            return "the slot-credential init is not minted" if not self._started else None
        if self._stopped:
            return "the slot-credential init was stopped"
        if not self._alive():
            self._lost = "the slot-credential init ended"
            return self._lost
        try:
            answer = self._round({"op": "LIVENESS"}, timeout=10.0)
            return answer.get("refusal")
        except _RelayLost as exc:
            self._lost = str(exc)
            return self._lost

    def confinement_refusal(self) -> Optional[str]:
        if self._channel is None:
            return None
        try:
            answer = self._round({"op": "CONFINEMENT"}, timeout=30.0)
            return answer.get("refusal")
        except _RelayLost as exc:
            self._lost = str(exc)
            return None

    # ── minting + relay internals ───────────────────────────────────

    def _mint(self) -> None:
        from .runtime import ConfinementRefused
        if self._channel is not None:
            return
        if self._ownership is None:
            raise ConfinementRefused("the late slot has no bound authority to lend its grant")
        token = getattr(self._ownership, "_credential_token", None)
        if not token:
            raise ConfinementRefused(
                f"slot {self._spec.slot_id} has no credential token; a late slot cannot be minted")
        minter_fd_text = os.environ.get(MINTER_FD_ENV)
        if minter_fd_text is None:
            raise ConfinementRefused("the cell owner has no credential minter; a late slot cannot be minted")
        grant = self._ownership.export_grant()
        self._grant = grant
        self._grant_names = list(grant["fds"].keys())
        # The owner-key: only this owner holds the write end; S reads EOF on owner death
        # or on release (the proxy closes it), ending S and zapping its workers.  The read
        # end stays here and travels with HELLO, so no minter or fork environment names it.
        key_r, key_w = os.pipe2(os.O_CLOEXEC)
        self._owner_key_write = key_w
        self._owner_key_read = key_r
        grant_fds = [grant["fds"][name] for name in self._grant_names]
        try:
            minter = socket.socket(fileno=int(minter_fd_text))
        except OSError as exc:
            self._close_owner_key_read()
            raise ConfinementRefused(f"the credential minter channel is unusable ({exc})") from exc
        try:
            _send(minter, {"op": "MINT", "slot_id": self._spec.slot_id, "token": token,
                           "grant_names": self._grant_names}, grant_fds)
            answer, fds = _recv(minter, timeout=60.0)
        except OSError as exc:
            self._close_owner_key_read()
            raise ConfinementRefused(f"the credential minter did not answer ({exc})") from exc
        finally:
            minter.detach()  # the env-named descriptor stays open for further mints
        if answer is None or not answer.get("ok"):
            _close_fds(fds)
            self._close_owner_key_read()
            detail = (answer or {}).get("error", "the minter closed without a reply")
            raise ConfinementRefused(f"the credential minter refused slot {self._spec.slot_id}: {detail}")
        if not fds:
            self._close_owner_key_read()
            raise ConfinementRefused("the credential minter returned no slot channel")
        self._channel = socket.socket(fileno=fds[0])
        self._s_pidfd = fds[1] if len(fds) > 1 else None
        self._s_pid = answer.get("s_pid")

    def _round(self, message: Dict[str, Any], timeout: float = 120.0) -> Dict[str, Any]:
        from .runtime import ConfinementRefused, EnvelopeNotLive
        if self._channel is None:
            raise _RelayLost("the slot-credential init channel is not open")
        try:
            _send(self._channel, message)
            answer, fds = _recv(self._channel, timeout=timeout)
        except (OSError, socket.timeout) as exc:
            self._lost = f"the slot-credential init relay failed ({exc})"
            raise _RelayLost(self._lost) from exc
        _close_fds(fds)
        if answer is None:
            self._lost = "the slot-credential init closed its channel"
            raise _RelayLost(self._lost)
        if not answer.get("ok"):
            kind = answer.get("exception")
            detail = answer.get("detail", "the slot-credential init refused")
            if kind == "ConfinementRefused":
                raise ConfinementRefused(detail)
            if kind == "EnvelopeNotLive":
                raise EnvelopeNotLive(detail)
            raise _RelayLost(f"{kind}: {detail}")
        return answer

    def _alive(self) -> bool:
        # S is the minter's child, never this process's: ``waitid`` raises ECHILD for a
        # non-child and would report a live init as ended (M2).  A pidfd is not parent-bound,
        # so readable means exited - exactly ``_sandbox_launcher._task_alive``.
        return self._s_pidfd is not None and _task_alive(self._s_pidfd)

    def _close_owner_key_read(self) -> None:
        if self._owner_key_read is not None:
            try:
                os.close(self._owner_key_read)
            except OSError:
                pass
            self._owner_key_read = None

    def _teardown_channel(self) -> None:
        self._close_owner_key_read()  # S never received it: no reader can outlive the release
        if self._owner_key_write is not None:
            try:
                os.close(self._owner_key_write)  # EOF ends S; the kernel zaps its workers
            except OSError:
                pass
            self._owner_key_write = None
        if self._channel is not None:
            try:
                self._channel.close()
            except OSError:
                pass
            self._channel = None
        if self._s_pidfd is not None:
            try:
                os.close(self._s_pidfd)
            except OSError:
                pass
            self._s_pidfd = None


class _RelayLost(RuntimeError):
    """The slot-credential init relay failed; the runtime is no longer reachable."""
