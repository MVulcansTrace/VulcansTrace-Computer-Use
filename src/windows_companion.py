"""WSL-to-Windows bridge for one source-qualified desktop session.

The Windows backend and JSONL session already run natively on Windows.  This
module launches that existing session through WSL interop, keeps its inherited
stdio pipes private, and adapts only the platform boundary:

* Windows native ``window_id`` values are exposed as explicit ``hwnd`` attach
  objects.
* Every successful result is stamped ``platform=windows``.
* ``attach`` translates the public HWND back to the existing backend's native
  selector without correlating it to any WSLg/X11 identity.

No TCP listener, implicit HWND/X11 correlation, or second desktop protocol is
added here. The optional federated-router correlation gate is a separate,
explicit current-frame proof.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence, TextIO, Tuple

from .sdk import StdioProcessClient, WindowsCompanionClient
from .sdk.client import serve_jsonl


_WINDOWS_PATH = re.compile(r"^[A-Za-z]:[\\/]")
_BOOTSTRAP = (
    "import os,runpy,sys;"
    "os.environ['VTCU_UIA_WORKER']='1';"
    "repo=sys.argv.pop(1);"
    "sys.path.insert(0,repo);"
    "sys.argv[0]='src';"
    "runpy.run_module('src',run_name='__main__')"
)


@dataclass(frozen=True)
class WindowsCompanionConfig:
    """Launch settings for the Windows child session."""

    windows_python: str = "py.exe"
    repo: str = ""
    output: str = "state/windows-companion"
    startup_timeout: float = 30.0
    request_timeout: float = 30.0
    #: The child `session` command admits its startup attach, so
    #: the bridge must state the operator's explicit mode. Empty is NOT a
    #: default: the child then fails its own argparse with "arguments are
    #: required: --mode" instead of running unadmitted.
    mode: str = ""


def _is_windows_path(value: str) -> bool:
    return bool(_WINDOWS_PATH.match(value)) or value.startswith("\\\\")


def wsl_to_windows_path(value: str) -> str:
    """Return a Windows path without guessing a distro's UNC name."""
    if not isinstance(value, str) or not value:
        raise ValueError("path must be a non-empty string")
    if _is_windows_path(value):
        return value
    resolved = str(Path(value).expanduser().resolve())
    try:
        result = subprocess.run(
            ["wslpath", "-w", resolved],
            check=True,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(
            f"cannot translate WSL path for Windows companion: {resolved}"
        ) from exc
    translated = result.stdout.strip()
    if not translated or not _is_windows_path(translated):
        raise RuntimeError(f"wslpath returned an invalid Windows path: {translated!r}")
    return translated


def resolve_windows_python(value: str) -> str:
    """Resolve a Windows executable through WSL's interop-visible PATH."""
    requested = value or os.environ.get("VTCU_WINDOWS_PYTHON", "py.exe")
    found = shutil.which(requested)
    if found:
        return found
    candidate = Path(requested).expanduser()
    if candidate.is_file():
        return str(candidate.resolve())
    if _is_windows_path(requested):
        try:
            converted = subprocess.run(
                ["wslpath", "-u", requested],
                check=True,
                capture_output=True,
                text=True,
                timeout=5.0,
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            converted = ""
        if converted and Path(converted).is_file():
            return converted
    raise RuntimeError(
        f"Windows Python is not reachable from WSL: {requested!r}; "
        "set --windows-python or VTCU_WINDOWS_PYTHON"
    )


def build_windows_session_argv(config: WindowsCompanionConfig) -> Tuple[str, ...]:
    """Build a shell-free WSL-interop argv for the canonical session command."""
    python_exe = resolve_windows_python(config.windows_python)
    repo = config.repo or str(Path(__file__).resolve().parents[1])
    windows_repo = wsl_to_windows_path(repo)
    windows_output = wsl_to_windows_path(config.output)
    argv = [python_exe]
    if Path(python_exe).name.casefold() in {"py", "py.exe"}:
        argv.append("-3")
    argv.extend(
        [
            "-X",
            "utf8",
            "-u",
            "-c",
            _BOOTSTRAP,
            windows_repo,
            "session",
            "--output",
            windows_output,
            "--no-initial-observe",
            "--no-selector-memory",
            "--no-annotate",
            "--verbosity",
            "compact",
        ]
    )
    if config.mode:
        argv.extend(["--mode", config.mode])
    return tuple(argv)


def open_windows_companion(
    config: WindowsCompanionConfig,
    *,
    stderr: Optional[TextIO] = None,
) -> WindowsCompanionClient:
    """Launch, validate, and handshake one Windows companion child."""
    argv: Sequence[str] = build_windows_session_argv(config)
    transport = StdioProcessClient(
        argv,
        startup_timeout=config.startup_timeout,
        request_timeout=config.request_timeout,
        stderr=stderr,
    )
    client = WindowsCompanionClient(transport)
    try:
        client.start()
        client.hello(client.protocol)
        return client
    except Exception:
        client.close()
        raise


def serve_windows_companion(
    config: WindowsCompanionConfig,
    input_stream: TextIO,
    output_stream: TextIO,
    *,
    stderr: Optional[TextIO] = None,
) -> None:
    """Proxy the canonical JSONL surface to one Windows companion child."""
    client = open_windows_companion(config, stderr=stderr)
    serve_jsonl(
        client,
        input_stream,
        output_stream,
        initial_status=client.initial_status,
        initial_observation=None,
    )
