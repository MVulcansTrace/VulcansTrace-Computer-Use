"""
Behavioural tests for ``ops/bootstrap.sh``.

``test_internal_reproducibility.py`` inspects the script's text. These tests
execute the committed script, unmodified, inside a scratch checkout whose
collaborators are stand-ins on ``PATH``: ``apt-get``, ``sudo``, ``python3``
(which lays down a stand-in venv), and scratch copies of ``setup.py`` and
``ops/check_pinned_baseline.py``. Nothing is installed, no network is used and
the host is not touched; what is under test is the script's own control flow -
which stage runs after which, as whom, what stops it, and what it reports.

The package list is additionally checked against the pin manifest and, where
the host has apt package lists, against apt itself.

Not covered here (it needs root and an Ubuntu archive): a real apt
transaction, a real venv, a real compiler.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

REPO_ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP = REPO_ROOT / "ops" / "bootstrap.sh"
PIN_MANIFEST = REPO_ROOT / "ops" / "pin-manifest.yaml"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or not Path("/etc/os-release").is_file(),
    reason="ops/bootstrap.sh is an Ubuntu bash script",
)

FOREIGN_UID = 4242


def _declared_packages() -> list[str]:
    names: list[str] = []
    in_array = False
    for line in BOOTSTRAP.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("PACKAGES=("):
            in_array = True
            continue
        if in_array:
            if stripped == ")":
                break
            names.extend(stripped.split("#", 1)[0].split())
    assert names, "PACKAGES=( ... ) not found in ops/bootstrap.sh"
    return names


# ---------------------------------------------------------------------------
# The package list
# ---------------------------------------------------------------------------


class TestDeclaredPackages:
    def test_declared_packages_are_exactly_the_pinned_packages(self) -> None:
        """A name the manifest does not pin is either not a package (``xset``,
        ``xrandr``: apt-get refuses the whole transaction) or an unpinned
        addition to the baseline; a pinned package the bootstrap does not
        request is one a fresh host never gets."""
        declared = _declared_packages()
        pinned = {p["name"] for p in yaml.safe_load(PIN_MANIFEST.read_text())["packages"]}
        assert len(declared) == len(set(declared))
        assert set(declared) == pinned

    def test_every_declared_package_has_an_install_candidate(self) -> None:
        apt_cache = shutil.which("apt-cache")
        if apt_cache is None:
            pytest.skip("apt-cache not available")

        def candidates(names: list[str]) -> dict[str, str]:
            out = subprocess.run(
                [apt_cache, "policy", *names], capture_output=True, text=True, check=False
            ).stdout
            found: dict[str, str] = {}
            name = None
            for line in out.splitlines():
                if line and not line.startswith(" ") and line.endswith(":"):
                    name = line[:-1]
                elif name and line.strip().startswith("Candidate:"):
                    found[name] = line.split(":", 1)[1].strip()
            return found

        if candidates(["apt"]).get("apt", "(none)") == "(none)":
            pytest.skip("this host has no apt package lists")
        found = candidates(_declared_packages())
        unresolved = [n for n in _declared_packages() if found.get(n, "(none)") == "(none)"]
        assert unresolved == []

    def test_x11_utilities_come_from_a_declared_package(self) -> None:
        # xset and xrandr are programs of x11-xserver-utils.
        assert "x11-xserver-utils" in _declared_packages()


# ---------------------------------------------------------------------------
# Scratch checkout with stand-in collaborators
# ---------------------------------------------------------------------------

_FAKE_APT = """\
#!/usr/bin/env bash
echo "apt-get via=${VIA_OWNER:-self} $*" >> "$CALLS"
if [[ "$1" == "$FAKE_APT_FAIL" ]]; then
  echo "E: Unable to locate package no-such-package" >&2
  exit 100
fi
"""

_FAKE_SUDO = """\
#!/usr/bin/env bash
exec "$@"
"""

# python3: `-m venv` lays down a stand-in venv; anything else is the real one.
_FAKE_PYTHON3 = """\
#!/usr/bin/env bash
if [[ "$1" == "-m" && "$2" == "venv" ]]; then
  echo "venv via=${VIA_OWNER:-self} ${*:3}" >> "$CALLS"
  [[ "$FAKE_VENV" == ok ]] || exit 1
  dir="${@: -1}"
  mkdir -p "$dir/bin"
  cp "$FAKES/venv-python" "$dir/bin/python"
  cp "$FAKES/venv-pip" "$dir/bin/pip"
  exit 0
fi
exec "$REAL_PY" "$@"
"""

_FAKE_VENV_PIP = """\
#!/usr/bin/env bash
echo "pip via=${VIA_OWNER:-self} $*" >> "$CALLS"
[[ "$FAKE_PIP" == ok ]]
"""

_FAKE_VENV_PYTHON = """\
#!/usr/bin/env bash
case "$*" in
  *gi.require_version*)
    echo "gi-check via=${VIA_OWNER:-self}" >> "$CALLS"
    [[ "$FAKE_GI" == ok ]] && exit 0
    echo "ModuleNotFoundError: No module named 'gi'" >&2
    exit 1
    ;;
  "setup.py build_ext --inplace")
    echo "build via=${VIA_OWNER:-self} cwd=$PWD" >> "$CALLS"
    ;;
  *check_pinned_baseline.py)
    echo "probe via=${VIA_OWNER:-self}" >> "$CALLS"
    ;;
esac
exec "$REAL_PY" "$@"
"""

_FAKE_SETUP_PY = """\
import os, pathlib, sys
mode = os.environ["FAKE_BUILD"]
if mode == "fail":
    sys.exit("error: command 'cc' failed")
if mode in ("ok", "display-only"):
    libs = ["src/backends/linux/_xdisplay_custody.so"]
    if mode == "ok":
        libs.append("src/workers/_evidence_guard.so")
    for name in libs:
        lib = pathlib.Path(name)
        lib.parent.mkdir(parents=True, exist_ok=True)
        lib.write_bytes(b"")
"""

_FAKE_PROBE = """\
import json, os, sys
mode = os.environ["FAKE_PROBE"]
if mode == "crash":
    raise RuntimeError("probe could not run")
if mode == "garbage":
    print("not json")
    sys.exit(0)
ok = mode == "ok"
drift = [] if ok else [
    {"name": "curl", "expected": "1", "actual": "2"},
    {"name": "Microsoft.NETCore.App", "expected": "1", "actual": "2"},
]
results = [
    {"name": "apt_packages", "ok": ok, "detail": ""},
    {"name": "dotnet", "ok": ok, "detail": ""},
    {"name": "python", "ok": True, "detail": ""},
]
print(json.dumps({"all_ok": ok, "drift": drift, "results": results}))
sys.exit(0 if ok or mode == "drift-exit-0" else 1)
"""

# Root-run stand-ins: the checkout reads as owned by FOREIGN_UID.
_FAKE_STAT = f"""\
#!/usr/bin/env bash
if [[ "$1" == "-c" && ( "$2" == "%u" || "$2" == "%g" ) ]]; then
  echo {FOREIGN_UID}
  exit 0
fi
exec /usr/bin/stat "$@"
"""

_FAKE_GETENT = f"""\
#!/usr/bin/env bash
[[ "$FAKE_OWNER_KNOWN" == yes ]] || exit 2
echo "dev:x:{FOREIGN_UID}:{FOREIGN_UID}::/home/dev:/bin/bash"
"""

_FAKE_SETPRIV = """\
#!/usr/bin/env bash
opts=()
while [[ "$1" == --* ]]; do opts+=("$1"); shift; done
echo "setpriv ${opts[*]}" >> "$CALLS"
VIA_OWNER=owner exec "$@"
"""


def _write_exe(path: Path, text: str) -> None:
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class Scratch:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "checkout"
        self.fakes = tmp_path / "fakes"
        self.calls_file = tmp_path / "calls.log"
        self.cwd = tmp_path / "elsewhere"
        (self.root / "ops").mkdir(parents=True)
        self.fakes.mkdir()
        self.cwd.mkdir()
        shutil.copy2(BOOTSTRAP, self.root / "ops" / "bootstrap.sh")
        shutil.copy2(PIN_MANIFEST, self.root / "ops" / "pin-manifest.yaml")
        (self.root / "requirements.txt").write_text("")
        (self.root / "setup.py").write_text(_FAKE_SETUP_PY)
        (self.root / "ops" / "check_pinned_baseline.py").write_text(_FAKE_PROBE)
        for name, text in (
            ("apt-get", _FAKE_APT),
            ("sudo", _FAKE_SUDO),
            ("python3", _FAKE_PYTHON3),
            ("venv-python", _FAKE_VENV_PYTHON),
            ("venv-pip", _FAKE_VENV_PIP),
        ):
            _write_exe(self.fakes / name, text)

    def as_root_on_foreign_checkout(self) -> None:
        for name, text in (
            ("stat", _FAKE_STAT),
            ("getent", _FAKE_GETENT),
            ("setpriv", _FAKE_SETPRIV),
        ):
            _write_exe(self.fakes / name, text)

    def run(self, *, prefix: tuple[str, ...] = (), **modes: str) -> subprocess.CompletedProcess:
        env = {
            "PATH": f"{self.fakes}:/usr/bin:/bin",
            "HOME": str(self.cwd),
            "CALLS": str(self.calls_file),
            "FAKES": str(self.fakes),
            "REAL_PY": sys.executable,
            "FAKE_APT_FAIL": "",
            "FAKE_VENV": "ok",
            "FAKE_PIP": "ok",
            "FAKE_GI": "ok",
            "FAKE_BUILD": "ok",
            "FAKE_PROBE": "ok",
            "FAKE_OWNER_KNOWN": "yes",
        }
        env.update(modes)
        # Invoked by a relative path from another directory: the script must
        # not depend on being started from the checkout root.
        script = os.path.relpath(self.root / "ops" / "bootstrap.sh", self.cwd)
        return subprocess.run(
            [*prefix, "bash", script],
            cwd=self.cwd, env=env, capture_output=True, text=True, check=False, timeout=120,
        )

    def calls(self) -> list[str]:
        if not self.calls_file.exists():
            return []
        return self.calls_file.read_text().splitlines()

    def stages(self) -> list[str]:
        return [c.split()[0] for c in self.calls() if not c.startswith("setpriv")]

    @property
    def helper(self) -> Path:
        return self.root / "src" / "backends" / "linux" / "_xdisplay_custody.so"


@pytest.fixture
def scratch(tmp_path: Path) -> Scratch:
    return Scratch(tmp_path)


def _combined(result: subprocess.CompletedProcess) -> str:
    return result.stdout + result.stderr


# ---------------------------------------------------------------------------
# Stage order and stops
# ---------------------------------------------------------------------------


class TestStages:
    def test_clean_run_provisions_in_order_and_completes(self, scratch: Scratch) -> None:
        result = scratch.run()
        assert result.returncode == 0, _combined(result)
        assert scratch.stages() == [
            "apt-get", "apt-get", "venv", "pip", "pip", "gi-check", "build", "probe",
        ]
        assert scratch.helper.is_file()
        assert "==> bootstrap complete" in result.stdout

    def test_venv_can_see_the_system_gi_packages(self, scratch: Scratch) -> None:
        scratch.run()
        (venv_call,) = [c for c in scratch.calls() if c.startswith("venv ")]
        assert "--system-site-packages" in venv_call.split()
        assert venv_call.split()[-1] == str(scratch.root / ".venv")

    def test_build_runs_from_the_checkout_root(self, scratch: Scratch) -> None:
        scratch.run()
        (build_call,) = [c for c in scratch.calls() if c.startswith("build ")]
        assert build_call.endswith(f"cwd={scratch.root}")

    @pytest.mark.parametrize("stage", ["update", "install"])
    def test_apt_failure_is_named_and_nothing_follows(self, scratch: Scratch, stage: str) -> None:
        result = scratch.run(FAKE_APT_FAIL=stage)
        assert result.returncode == 6
        assert f"error: apt-get {stage} failed (exit 100)" in result.stderr
        assert "E: Unable to locate package no-such-package" in result.stderr
        assert set(scratch.stages()) == {"apt-get"}
        assert not (scratch.root / ".venv").exists()
        assert "provisioning complete" not in _combined(result)

    @pytest.mark.parametrize(
        "modes, last_stage",
        [({"FAKE_VENV": "fail"}, "venv"), ({"FAKE_PIP": "fail"}, "pip")],
    )
    def test_venv_or_pip_failure_stops_before_the_build(
        self, scratch: Scratch, modes: dict, last_stage: str
    ) -> None:
        result = scratch.run(**modes)
        assert result.returncode == 7
        assert "the checkout is not provisioned" in result.stderr
        assert scratch.stages()[-1] == last_stage
        assert not scratch.helper.exists()

    def test_missing_gi_bindings_are_an_error_not_a_later_skip(self, scratch: Scratch) -> None:
        result = scratch.run(FAKE_GI="missing")
        assert result.returncode == 8
        assert "python3-gi and python3-pyatspi" in result.stderr
        assert scratch.stages()[-1] == "gi-check"
        assert "provisioning complete" not in _combined(result)

    @pytest.mark.parametrize("mode", ["fail", "no-artifact"])
    def test_helper_that_was_not_built_stops_the_bootstrap(self, scratch: Scratch, mode: str) -> None:
        result = scratch.run(FAKE_BUILD=mode)
        assert result.returncode == 5
        assert "_xdisplay_custody.so" in result.stderr
        assert scratch.stages()[-1] == "build"
        assert not scratch.helper.exists()
        assert "provisioning complete" not in _combined(result)

    def test_missing_evidence_guard_stops_provisioning(self, scratch: Scratch) -> None:
        result = scratch.run(FAKE_BUILD="display-only")
        assert result.returncode == 5
        assert "_evidence_guard.so" in result.stderr
        assert "provisioning complete" not in _combined(result)


# ---------------------------------------------------------------------------
# Provisioning result and baseline result are two results
# ---------------------------------------------------------------------------


class TestCompletionStatus:
    def test_compliant_host(self, scratch: Scratch) -> None:
        result = scratch.run()
        assert result.returncode == 0
        assert "==> provisioning complete" in result.stdout
        assert "baseline compliance: COMPLIANT" in result.stdout

    @pytest.mark.parametrize("mode", ["drift", "drift-exit-0"])
    def test_drifted_host_is_provisioned_and_noncompliant(self, scratch: Scratch, mode: str) -> None:
        result = scratch.run(FAKE_PROBE=mode)
        assert result.returncode == 10
        assert "==> provisioning complete" in result.stdout
        assert "baseline compliance: NONCOMPLIANT" in result.stderr
        assert "failed probes: apt_packages, dotnet; drift rows: 2" in result.stderr
        assert "bootstrap complete" not in _combined(result)
        assert "baseline compliance: COMPLIANT" not in _combined(result)
        # The probe's own report is passed through, not replaced by the summary.
        assert '"all_ok": false' in result.stdout
        assert scratch.helper.is_file()

    @pytest.mark.parametrize("mode", ["crash", "garbage"])
    def test_probe_without_a_verdict_is_neither_compliant_nor_drift(
        self, scratch: Scratch, mode: str
    ) -> None:
        result = scratch.run(FAKE_PROBE=mode)
        assert result.returncode == 11
        assert "==> provisioning complete" in result.stdout
        assert "baseline compliance: NOT VERIFIED" in result.stderr
        assert "NONCOMPLIANT" not in _combined(result)
        assert "bootstrap complete" not in _combined(result)


# ---------------------------------------------------------------------------
# `sudo ./ops/bootstrap.sh`: root for apt, the checkout's owner for the rest
# ---------------------------------------------------------------------------

_UNSHARE = shutil.which("unshare")


def _can_enter_root_namespace() -> bool:
    if _UNSHARE is None:
        return False
    try:
        probe = subprocess.run(
            [_UNSHARE, "-r", "id", "-u"], capture_output=True, text=True, check=False, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0 and probe.stdout.strip() == "0"


@pytest.mark.skipif(
    not _can_enter_root_namespace(),
    reason="needs an unprivileged user namespace to run the script with EUID 0",
)
class TestRootRun:
    """EUID 0 comes from a user namespace; the foreign owner, its passwd entry
    and ``setpriv`` are stand-ins. This shows which stages the script hands to
    the owner - not that a real ``setpriv`` changes the uid."""

    PREFIX = (str(_UNSHARE), "-r")

    def test_only_apt_runs_as_root(self, scratch: Scratch) -> None:
        scratch.as_root_on_foreign_checkout()
        result = scratch.run(prefix=self.PREFIX)
        assert result.returncode == 0, _combined(result)
        via = {}
        for call in scratch.calls():
            if call.startswith("setpriv"):
                continue
            name, who = call.split()[:2]
            via.setdefault(name, set()).add(who)
        assert via == {
            "apt-get": {"via=self"},
            "venv": {"via=owner"},
            "pip": {"via=owner"},
            "gi-check": {"via=owner"},
            "build": {"via=owner"},
            "probe": {"via=owner"},
        }

    def test_owner_identity_is_complete(self, scratch: Scratch) -> None:
        scratch.as_root_on_foreign_checkout()
        scratch.run(prefix=self.PREFIX)
        drops = {c for c in scratch.calls() if c.startswith("setpriv")}
        assert drops == {
            f"setpriv --reuid={FOREIGN_UID} --regid={FOREIGN_UID} --init-groups"
        }

    def test_owner_without_a_passwd_entry_stops_before_apt(self, scratch: Scratch) -> None:
        scratch.as_root_on_foreign_checkout()
        result = scratch.run(prefix=self.PREFIX, FAKE_OWNER_KNOWN="no")
        assert result.returncode == 9
        assert f"uid {FOREIGN_UID}" in result.stderr
        assert scratch.calls() == []

    def test_root_owned_checkout_is_provisioned_as_root(self, scratch: Scratch) -> None:
        # No stand-ins: inside the namespace the scratch checkout is root's.
        result = scratch.run(prefix=self.PREFIX)
        assert result.returncode == 0, _combined(result)
        assert all("via=self" in c for c in scratch.calls())

    def test_refused_uid_change_stops_and_nothing_continues_as_root(self, scratch: Scratch) -> None:
        """A root that cannot become the owner (``setpriv`` exits 127: no
        CAP_SETUID, an unmapped uid) must not provision the checkout as root
        instead: the first handed-over stage fails and the script stops."""
        scratch.as_root_on_foreign_checkout()
        _write_exe(
            scratch.fakes / "setpriv",
            "#!/usr/bin/env bash\n"
            'echo "setpriv refused" >> "$CALLS"\n'
            'echo "setpriv: setresuid failed: Operation not permitted" >&2\n'
            "exit 127\n",
        )
        result = scratch.run(prefix=self.PREFIX)
        assert result.returncode == 7
        assert "setpriv: setresuid failed: Operation not permitted" in result.stderr
        assert "error: python3 -m venv failed (exit 127)" in result.stderr
        assert scratch.stages() == ["apt-get", "apt-get"]
        assert not (scratch.root / ".venv").exists()
        assert not scratch.helper.exists()
        assert "provisioning complete" not in _combined(result)
