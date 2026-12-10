"""Opt-in local stdio proof. Normal sessions never construct this class."""

from __future__ import annotations

import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
from typing import Any

from .session import DesktopSession
from .x11_passive_context import COMMANDS, PassiveContext


class PassiveProofSession(DesktopSession):
    """One ordinary DesktopSession, restricted in place once tracking starts."""

    def __init__(self, *args: Any, private_peer: tuple[int, int, int, int], **kwargs: Any) -> None:
        if (not isinstance(private_peer, tuple) or len(private_peer) != 4
                or any(type(field) is not int or field < 0 for field in private_peer)
                or private_peer[0] == 0 or private_peer[3] == 0):
            raise ValueError("passive proof requires the verified private Xvfb peer")
        super().__init__(*args, **kwargs)
        self._x11_proof_server_peer = private_peer
        self._x11_passive_proof = PassiveContext(self)

    @property
    def advertised_commands(self) -> tuple[str, ...]:
        ordinary = ("hello", "close") if self._x11_passive_proof.locked else super().advertised_commands
        return (*ordinary, *COMMANDS)

    def _process_owned(self, request: dict[str, Any]) -> dict[str, Any]:
        proof = self._x11_passive_proof
        # Hold the same lock for routing and execution: even a normally
        # permitted hello must not observe an undecided replacement.
        with proof._lock:
            if proof.handles(request.get("command")):
                return proof.process(request)
            return super()._process_owned(request)

    def close(self) -> None:
        try:
            super().close()
        finally:
            self._x11_passive_proof.close()


def private_xvfb_peer() -> tuple[int, int, int, int]:
    """Refuse the host desktop before creating any platform services.

    Only the controlled cell is in scope: a direct Unix peer running the
    system Xvfb with the same private cookie, TCP disabled, and private buses.
    A display number or a process name alone is not evidence of that cell.
    """
    uid = os.getuid()
    display = re.fullmatch(r":([1-9][0-9]{0,3})(?:\.0)?", os.environ.get("DISPLAY", ""))
    if display is None or os.environ.get("XDG_SESSION_TYPE") != "x11" or os.environ.get("WAYLAND_DISPLAY"):
        raise ValueError("passive proof requires an explicitly isolated local X11 display (not :0 or Wayland)")
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
    authority = Path(os.environ.get("XAUTHORITY", ""))
    if not runtime.is_absolute() or not authority.is_absolute():
        raise ValueError("passive proof requires private runtime and Xauthority paths")
    rs, xs = runtime.lstat(), authority.lstat()
    if (not stat.S_ISDIR(rs.st_mode) or rs.st_uid != uid or rs.st_mode & 0o077
            or runtime.resolve().is_relative_to(f"/run/user/{uid}")
            or not stat.S_ISREG(xs.st_mode) or xs.st_uid != uid or xs.st_mode & 0o077):
        raise ValueError("passive proof refuses shared runtime or Xauthority")
    for variable in ("DBUS_SESSION_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS"):
        address = re.fullmatch(r"unix:path=([^,;%]+)(?:,guid=[0-9a-fA-F]{32})?", os.environ.get(variable, ""))
        if address is None:
            raise ValueError(f"passive proof requires one private Unix socket for {variable}")
        path = Path(address[1])
        if not path.is_absolute() or not path.resolve().is_relative_to(runtime.resolve()) or not path.is_socket():
            raise ValueError(f"passive proof refuses a {variable} outside the cell")
    number = display[1]
    endpoint = f"/tmp/.X11-unix/X{number}"
    # The private Xvfb on WSL can have only an abstract listener; no TCP or
    # display discovery is attempted. This connection issues no X request.
    for address in ("\0" + endpoint, endpoint):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.25)
            try:
                sock.connect(address)
            except (FileNotFoundError, ConnectionRefusedError):
                continue
            peer = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            pid, owner, group = peer
            proc = Path(f"/proc/{pid}")
            if pid <= 0 or owner != uid or not (proc / "exe").samefile("/usr/bin/Xvfb"):
                raise ValueError("passive proof display is not an owned Xvfb peer")
            start = int((proc / "stat").read_bytes().rsplit(b")", 1)[1].split()[19])
            with (proc / "cmdline").open("rb") as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                raise ValueError("cannot verify private Xvfb arguments")
            argv = raw.rstrip(b"\0").split(b"\0")
            pairs = tuple(zip(argv, argv[1:]))
            if (argv.count(b"-auth") != 1 or (b"-auth", os.fsencode(authority)) not in pairs
                    or (b"-nolisten", b"tcp") not in pairs or (b"-listen", b"tcp") in pairs
                    or b"-ac" in argv or f":{number}".encode() not in argv):
                raise ValueError("Xvfb is not using this cell's private authenticated, no-TCP listener")
            poll = select.poll()
            poll.register(sock, select.POLLRDHUP | select.POLLERR | select.POLLHUP)
            if poll.poll(0):
                raise ValueError("private Xvfb peer disappeared during startup verification")
            return pid, owner, group, start
    raise ValueError("private Xvfb display socket unavailable")
