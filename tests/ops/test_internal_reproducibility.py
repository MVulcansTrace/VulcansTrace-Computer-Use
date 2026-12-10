"""
Validation tests for the package metadata and the host bootstrap script:

  * ``pyproject.toml`` — local setuptools build metadata.
  * ``ops/bootstrap.sh`` — host provisioning script.

The tests are read-only: they parse files and inspect string content,
but never install dependencies or execute the bootstrap. The metadata
checks use ``tomllib`` (stdlib, Python 3.11+); the bootstrap checks use
``bash -n`` plus literal-line inspection.

Three invariants get enforced:

  1. The local package metadata is internally consistent — name,
     version, Python requirement, console entry point, build backend,
     platform markers, test extra, and setuptools package discovery
     are all what the project expects.

  2. ``ops/bootstrap.sh`` parses YAML *after* installing
     ``python3-yaml``. The original bug was the manifest-ID echo
     happening before apt install, which crashed on a fresh host
     because ``yaml`` was not importable yet.

  3. Every module under ``src/`` is source Python 3.11 parses. The
     ``requires-python`` floor is 3.11 because the Windows companion runs
     this code on regular CPython 3.11; nothing else here runs 3.11.
"""
from __future__ import annotations

import ast
import io
import re
import shutil
import subprocess
import tokenize
import tomllib
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = REPO_ROOT / "pyproject.toml"
BOOTSTRAP = REPO_ROOT / "ops" / "bootstrap.sh"
REQUIREMENTS = REPO_ROOT / "requirements.txt"
REQUIREMENTS_WIN = REPO_ROOT / "requirements-windows-companion.txt"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_pyproject() -> dict:
    """Load ``pyproject.toml`` from the repo root via stdlib tomllib."""
    with open(PYPROJECT, "rb") as fh:
        return tomllib.load(fh)


def _parse_reqs(path: Path) -> dict[str, str]:
    """Parse a frozen ``requirements*.txt`` file into name -> version."""
    out: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "==" not in line:
            continue
        name, _, version = line.partition("==")
        out[name.strip()] = version.strip()
    return out


def _find_main_apt_install(script_lines: list[str]) -> int:
    """Return the 0-indexed line of the main ``apt-get install`` that
    consumes ``${PACKAGES[@]}``.

    ``apt-get update`` lines are ignored.
    """
    for i, line in enumerate(script_lines):
        if "apt-get install" in line and "${PACKAGES[@]}" in line:
            return i
    raise AssertionError(
        "could not locate main apt-get install line in bootstrap.sh"
    )


def _find_first_manifest_field_call(script_lines: list[str]) -> int:
    """Return the 0-indexed line of the first real call to
    ``read_manifest_field``.

    Skips the function definition header and comment lines that merely
    mention the name. The very first invocation (line 141 in the
    current bootstrap.sh) is what we care about for ordering.
    """
    for i, line in enumerate(script_lines):
        if "read_manifest_field" not in line:
            continue
        stripped = line.strip()
        # Skip the function definition header.
        if stripped.startswith("read_manifest_field()"):
            continue
        # Skip pure comment lines that mention the function name.
        if stripped.startswith("#"):
            continue
        return i
    raise AssertionError(
        "could not find any non-comment call to read_manifest_field"
    )


def _fstring_forms_311_rejects(source: str) -> list[str]:
    """Where ``source`` holds an f-string form Python 3.11 cannot parse.

    Python 3.12 (PEP 701) lets a replacement field reuse the quote of an
    f-string around it, hold a backslash or a comment, and run over lines in
    a single-quoted f-string; 3.11 rejects each, while
    ``ast.parse(feature_version=(3, 11))`` lets them all through. The
    tokenizer marks where every f-string starts and ends, so a token met
    while one is open, other than its own text, is part of a replacement
    field.
    """

    def quote_of(token: str) -> str:
        body = token.lstrip("rRbBuUfF")
        return body[:3] if body[:3] in ('"""', "'''") else body[:1]

    def reuses(quote: str, around: list[str]) -> bool:
        # A single-quoted f-string ends at its quote character, a
        # triple-quoted one only at its three.
        return any(quote.startswith(q) if len(q) == 1 else quote == q for q in around)

    found: list[str] = []
    around: list[str] = []  # the quote of each f-string open at this token
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        line = tok.start[0]
        if tok.type == tokenize.FSTRING_START:
            if reuses(quote_of(tok.string), around):
                found.append(f"{line}: an f-string in a replacement field reuses a quote around it")
            around.append(quote_of(tok.string))
        elif tok.type == tokenize.FSTRING_END:
            around.pop()
        elif not around:
            continue
        elif tok.type == tokenize.FSTRING_MIDDLE:
            if len(around) > 1 and "\\" in tok.string:
                found.append(f"{line}: a backslash in a replacement field")
        elif tok.type == tokenize.STRING:
            if reuses(quote_of(tok.string), around):
                found.append(f"{line}: a string in a replacement field reuses a quote around it")
            if "\\" in tok.string:
                found.append(f"{line}: a backslash in a replacement field")
        elif tok.type == tokenize.COMMENT:
            found.append(f"{line}: a comment in a replacement field")
        elif tok.type == tokenize.NL and len(around[-1]) == 1:
            found.append(f"{line}: a replacement field runs over lines in a single-quoted f-string")
    return found


# ---------------------------------------------------------------------------
# pyproject.toml — package metadata
# ---------------------------------------------------------------------------


class TestPackageMetadata:
    @pytest.fixture(scope="class")
    def meta(self) -> dict:
        return _load_pyproject()

    def test_name(self, meta: dict) -> None:
        assert meta["project"]["name"] == "vulcanstrace-computer-use"

    def test_version(self, meta: dict) -> None:
        assert meta["project"]["version"] == "0.1.0"

    def test_requires_python(self, meta: dict) -> None:
        # The floor is 3.11 because the Windows companion runs this code on
        # regular CPython 3.11 (PyWin32 has no wheel for free-threaded 3.14);
        # the bootstrap pins system python3.14.
        assert meta["project"]["requires-python"] == ">=3.11"

    def test_console_entry_point(self, meta: dict) -> None:
        scripts = meta["project"]["scripts"]
        assert scripts.get("vtcu") == "src.cli:main", (
            "expected console script vtcu = src.cli:main, "
            f"got {scripts.get('vtcu')!r}"
        )

    def test_build_backend(self, meta: dict) -> None:
        bs = meta["build-system"]
        assert bs["build-backend"] == "setuptools.build_meta"
        # The build-system requires table must mention setuptools; wheel
        # is optional but conventional.
        reqs = " ".join(bs.get("requires", []))
        assert "setuptools" in reqs


# ---------------------------------------------------------------------------
# pyproject.toml — package discovery
# ---------------------------------------------------------------------------


class TestPackageDiscovery:
    @pytest.fixture(scope="class")
    def meta(self) -> dict:
        return _load_pyproject()

    def test_setuptools_find_is_present(self, meta: dict) -> None:
        find = (
            meta.get("tool", {})
            .get("setuptools", {})
            .get("packages", {})
            .get("find")
        )
        assert find is not None, (
            "pyproject.toml must configure [tool.setuptools.packages.find]"
        )

    def test_setuptools_find_includes_src(self, meta: dict) -> None:
        find = meta["tool"]["setuptools"]["packages"]["find"]
        includes = list(find.get("include", []))
        # Setuptools treats each entry as a glob. We want both the bare
        # ``src`` package and every ``src.*`` subpackage picked up.
        assert "src" in includes
        assert "src.*" in includes


# ---------------------------------------------------------------------------
# pyproject.toml — runtime dependencies
# ---------------------------------------------------------------------------


class TestRuntimeDependencies:
    @pytest.fixture(scope="class")
    def meta(self) -> dict:
        return _load_pyproject()

    def test_cross_platform_capture_and_protocol(self, meta: dict) -> None:
        deps = meta["project"]["dependencies"]
        # mss / numpy / websockets are unpinned-marker — they must apply
        # to every platform, so they have no ``;`` marker suffix.
        required_unconditional = {
            "mss==10.2.0",
            "numpy==2.4.6",
            "websockets==17.0.1",
        }
        assert required_unconditional.issubset(set(deps)), (
            f"missing unconditional deps: "
            f"{required_unconditional - set(deps)}"
        )

    def test_linux_marker_uses_headless_opencv(self, meta: dict) -> None:
        linux_deps = [
            d for d in meta["project"]["dependencies"]
            if 'sys_platform == "linux"' in d or "sys_platform == 'linux'" in d
        ]
        assert any("opencv-python-headless" in d for d in linux_deps), (
            "Linux marker must select opencv-python-headless, "
            f"got {linux_deps!r}"
        )
        # And nothing Linux-side may request the full opencv-python
        # wheel (without the ``headless`` suffix).
        assert not any(
            d.split(";", 1)[0].strip().startswith("opencv-python==")
            for d in linux_deps
        ), "Linux must not pull in the full opencv-python wheel"

    def test_windows_marker_uses_full_opencv_and_uia(self, meta: dict) -> None:
        win_deps = [
            d for d in meta["project"]["dependencies"]
            if 'sys_platform == "win32"' in d or "sys_platform == 'win32'" in d
        ]
        joined = "\n".join(win_deps)
        # Windows gets the full opencv-python wheel and UIA wrappers.
        assert any(
            d.split(";", 1)[0].strip().startswith("opencv-python==")
            for d in win_deps
        ), f"Windows must include the full opencv-python wheel: {win_deps!r}"
        assert any("uiautomation==" in d for d in win_deps), (
            f"Windows must include uiautomation: {win_deps!r}"
        )
        assert any("pywinauto==" in d for d in win_deps), (
            f"Windows must include pywinauto: {win_deps!r}"
        )
        # But never the RapidOCR runtime — that's a companion contract.
        assert "rapidocr" not in joined
        assert "onnxruntime" not in joined

    def test_marker_separation_is_disjoint(self, meta: dict) -> None:
        """No dependency may select both Linux and Windows."""
        for d in meta["project"]["dependencies"]:
            has_lin = ('sys_platform == "linux"' in d) or ("sys_platform == 'linux'" in d)
            has_win = ('sys_platform == "win32"' in d) or ("sys_platform == 'win32'" in d)
            assert not (has_lin and has_win), (
                f"platform marker collision: {d!r}"
            )

    def test_pins_match_frozen_requirements(self, meta: dict) -> None:
        """The Linux pins must agree with requirements.txt verbatim."""
        linux_reqs = _parse_reqs(REQUIREMENTS)
        for d in meta["project"]["dependencies"]:
            head = d.split(";", 1)[0].strip()
            if "==" not in head:
                continue
            name, _, version = head.partition("==")
            if 'sys_platform == "linux"' in d or "sys_platform == 'linux'" in d:
                assert name in linux_reqs, (
                    f"Linux pin {head!r} not declared in requirements.txt"
                )
                assert linux_reqs[name] == version, (
                    f"Linux pin drift for {name}: "
                    f"pyproject={version!r} requirements={linux_reqs[name]!r}"
                )


# ---------------------------------------------------------------------------
# pyproject.toml — test extra
# ---------------------------------------------------------------------------


class TestTestExtra:
    @pytest.fixture(scope="class")
    def meta(self) -> dict:
        return _load_pyproject()

    def test_test_extra_present(self, meta: dict) -> None:
        extras = meta["project"].get("optional-dependencies", {})
        assert "test" in extras, "optional-dependencies.test is missing"

    def test_test_extra_pins(self, meta: dict) -> None:
        extras = meta["project"]["optional-dependencies"]
        joined = "\n".join(extras["test"])
        # Pins match the frozen test deps in requirements.txt.
        assert "pytest==9.0.3" in joined
        assert "pytest-xdist==3.6.1" in joined

    def test_test_extra_no_unconditional_marker(self, meta: dict) -> None:
        # Pin drift prevention — every test pin must be exact (==).
        extras = meta["project"]["optional-dependencies"]
        for d in extras["test"]:
            head = d.split(";", 1)[0].strip()
            assert "==" in head, (
                f"test extra pin must be exact version: {d!r}"
            )


# ---------------------------------------------------------------------------
# src/ — source Python 3.11 parses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("source", "rejected"), [
    # The verdicts of CPython 3.11.15's own compiler; 3.14 accepts them all.
    ('f"{a["b"]}"\n', True),
    ("f'{a['b']}'\n", True),
    ('f"{f"{x}"}"\n', True),
    ('f"{\'\\n\'.join(x)}"\n', True),
    ('f"{x  # note\n}"\n', True),
    ('f"{\nx\n}"\n', True),
    ('f"{a[\'b\']}"\n', False),
    ('f"""{a["b"]}"""\n', False),
    ("f'{d[\"k\"]!r:>10}'\n", False),
    ('f"{{literal}} {x}"\n', False),
    ('rf"\\d{n}"\n', False),
    ('f"""{\nx\n}"""\n', False),
    ('f"{f\'{x}\'}"\n', False),
    ('f"say \\"hi\\" {x}"\n', False),
])
def test_the_f_string_check_finds_the_forms_python_3_11_rejects(source: str, rejected: bool) -> None:
    assert bool(_fstring_forms_311_rejects(source)) is rejected


def test_every_source_module_parses_as_python_3_11() -> None:
    """The Windows companion runs this code on CPython 3.11.

    The 3.11 grammar mode catches the newer syntax (type parameters, ``type``
    aliases); the f-string check catches what that mode lets through.
    ``mutter_visual.py`` failed to import on 3.11 over one reused quote.
    """
    problems = []
    for path in sorted((REPO_ROOT / "src").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        name = path.relative_to(REPO_ROOT)
        try:
            ast.parse(source, filename=str(name), feature_version=(3, 11))
        except SyntaxError as exc:
            problems.append(f"{name}:{exc.lineno}: {exc.msg}")
        problems += [f"{name}:{where}" for where in _fstring_forms_311_rejects(source)]
    assert not problems, "\n".join(problems)


# ---------------------------------------------------------------------------
# ops/bootstrap.sh — contract
# ---------------------------------------------------------------------------


class TestBootstrapContract:
    @pytest.fixture(scope="class")
    def script_text(self) -> str:
        return BOOTSTRAP.read_text()

    @pytest.fixture(scope="class")
    def script_lines(self) -> list[str]:
        return BOOTSTRAP.read_text().splitlines()

    def test_shell_parses(self) -> None:
        """``bash -n`` must accept the script.

        This catches unbalanced braces, unterminated heredocs, and other
        syntax errors without actually executing anything.
        """
        bash = shutil.which("bash")
        if bash is None:  # pragma: no cover — only true on Windows
            pytest.skip("bash not available on this host")
        result = subprocess.run(
            [bash, "-n", str(BOOTSTRAP)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, (
            f"bash -n failed:\nstdout={result.stdout}\nstderr={result.stderr}"
        )

    def test_set_euo_is_present(self, script_text: str) -> None:
        # The script uses ``set -euo pipefail`` at the top.
        assert re.search(r"^\s*set\s+-euo\s+pipefail", script_text, re.MULTILINE), (
            "ops/bootstrap.sh must enable 'set -euo pipefail'"
        )

    def test_python3_yaml_is_in_main_package_set(
        self, script_lines: list[str]
    ) -> None:
        """``python3-yaml`` must live inside the PACKAGES=( ... ) array.

        A standalone ``apt-get install python3-yaml`` outside the array
        is the late-duplicate bug we're guarding against.
        """
        in_array = False
        found = False
        for line in script_lines:
            stripped = line.strip()
            if stripped.startswith("PACKAGES=("):
                in_array = True
                continue
            if in_array:
                if stripped == ")":
                    in_array = False
                    continue
                if "python3-yaml" in stripped:
                    found = True
                    break
        assert found, (
            "python3-yaml must be listed inside the PACKAGES=( ... ) array"
        )

    def test_no_late_duplicate_yaml_install(
        self, script_lines: list[str]
    ) -> None:
        """No ``apt-get install ... python3-yaml`` may appear after the
        venv section. The original bootstrap installed it twice.
        """
        try:
            venv_idx = next(
                i for i, ln in enumerate(script_lines)
                if "Python venv" in ln or "venv at" in ln
            )
        except StopIteration:
            pytest.fail("could not locate the 'Python venv' section header")
        offenders = [
            (i, ln) for i, ln in enumerate(script_lines)
            if i > venv_idx
            and "apt-get install" in ln
            and "python3-yaml" in ln
        ]
        assert not offenders, (
            "duplicate python3-yaml install after venv section: "
            f"{offenders}"
        )

    def test_yaml_before_apt_install_bug_caught(self, script_lines: list[str]) -> None:
        """Regression guard for the original ordering bug.

        The original bootstrap called ``read_manifest_field manifest_id``
        *before* apt installation — before ``python3-yaml`` was on the
        host, which made the first run crash. We assert that the first
        ``read_manifest_field`` call site appears strictly after the
        main ``apt-get install`` of ``${PACKAGES[@]}``.

        We use literal line numbers from the parsed file rather than
        an AST because bash lacks a stable AST tooling pipeline here.
        This narrow positional check would fail on the original
        bootstrap (where the call was at line 43, well before the apt
        install near line 130).
        """
        apt_install_idx = _find_main_apt_install(script_lines)
        first_call_idx = _find_first_manifest_field_call(script_lines)
        assert first_call_idx > apt_install_idx, (
            "yaml-before-install bug regressed: "
            f"first read_manifest_field at line {first_call_idx + 1}, "
            f"main apt-get install at line {apt_install_idx + 1}"
        )

    def test_manifest_id_echo_after_apt_install(
        self, script_lines: list[str]
    ) -> None:
        """The echo of the manifest ID must happen after apt install.

        This is the user-visible symptom of the original bug: the line
        ``==> bootstrap.sh applying pin manifest: ...`` printed before
        installation, which crashed the first run.
        """
        apt_install_idx = _find_main_apt_install(script_lines)
        echo_idx = next(
            (
                i for i, ln in enumerate(script_lines)
                if "bootstrap.sh applying pin manifest" in ln
            ),
            None,
        )
        assert echo_idx is not None, (
            "could not find the 'applying pin manifest' echo"
        )
        assert echo_idx > apt_install_idx, (
            "manifest ID echo must follow main apt install "
            f"(echo={echo_idx + 1}, apt={apt_install_idx + 1})"
        )
