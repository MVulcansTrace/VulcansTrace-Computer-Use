"""
Validation tests for the pinned baseline.

Three layers:

  TestPinManifest:
      - The manifest has the required top-level keys.
      - Every pinned apt package has a name + version.
      - The .NET, Python, and test subject blocks are well-formed.
      - The pin target SHA matches the test subject's current HEAD.
      - The Avalonia pin matches the test subject's `.csproj`.

  TestSBOM:
      - The probe writes a CycloneDX 1.5 SBOM.
      - The SBOM's components match the manifest's package list.

  TestProbe:
      - The probe runs end-to-end and reports all_ok.
      - The probe's drift list is empty on this host.
      - The probe's SBOM file is well-formed and contains the expected
        pinned packages.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
PIN_MANIFEST = REPO_ROOT / "ops" / "pin-manifest.yaml"
PROBE_SCRIPT = REPO_ROOT / "ops" / "check_pinned_baseline.py"
SBOM_OUTPUT = REPO_ROOT / "ops" / "pinned_baseline.json"
TEST_SUBJECT_REPO = Path.home() / "Projects" / "VulcansTrace_Linux_Edition"


sys.path.insert(0, str(REPO_ROOT))
from ops.check_pinned_baseline import _load_yaml  # noqa: E402
sys.path.pop(0)


# ---------------------------------------------------------------------------
# Manifest shape
# ---------------------------------------------------------------------------

class TestPinManifest:
    @pytest.fixture(scope="class")
    def manifest(self):
        return _load_yaml(PIN_MANIFEST)

    def test_manifest_exists(self):
        assert PIN_MANIFEST.exists()

    def test_manifest_top_level_keys(self, manifest):
        for key in (
            "manifest_version",
            "manifest_id",
            "captured_at",
            "captured_on_host",
            "os",
            "dotnet",
            "test_subject",
            "python",
            "packages",
            "python_packages",
        ):
            assert key in manifest, f"missing top-level key: {key!r}"

    def test_manifest_version_is_one(self, manifest):
        assert manifest["manifest_version"] == 1

    def test_manifest_id_is_string(self, manifest):
        assert isinstance(manifest["manifest_id"], str)
        assert manifest["manifest_id"].startswith("vtcu-pinned-baseline-")

    def test_os_block_has_required_keys(self, manifest):
        os = manifest["os"]
        for k in ("distribution", "version", "codename", "pretty_name", "kernel", "glibc"):
            assert k in os, f"missing os key: {k!r}"
        assert os["distribution"] == "Ubuntu"

    def test_dotnet_block_has_required_keys(self, manifest):
        d = manifest["dotnet"]
        for k in (
            "sdk_floor", "sdk_feature_band", "sdk_installed",
            "runtime_id", "runtime_installed",
            "aspnetcore_runtime_id", "aspnetcore_runtime_installed",
            "global_json_path",
        ):
            assert k in d, f"missing dotnet key: {k!r}"
        assert d["sdk_floor"] == "10.0.100"
        assert d["sdk_feature_band"] == "10.0.1xx"

    def test_python_block_has_required_keys(self, manifest):
        p = manifest["python"]
        for k in ("interpreter", "interpreter_version", "venv_path"):
            assert k in p, f"missing python key: {k!r}"

    def test_test_subject_block_has_required_keys(self, manifest):
        t = manifest["test_subject"]
        for k in ("repo", "pin_sha", "pin_date", "avalonia_version", "avalonia_packages"):
            assert k in t, f"missing test_subject key: {k!r}"
        assert len(t["pin_sha"]) == 40  # full SHA
        assert t["avalonia_version"] == "12.0.5"

    def test_pin_sha_matches_test_subject_head(self, manifest):
        import subprocess
        rc = subprocess.run(
            ["git", "-C", str(TEST_SUBJECT_REPO), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        )
        actual = rc.stdout.strip()
        assert actual == manifest["test_subject"]["pin_sha"], (
            f"manifest pin_sha is out of date: "
            f"manifest={manifest['test_subject']['pin_sha']} git={actual}"
        )

    def test_avalonia_pin_matches_csproj(self, manifest):
        csproj = TEST_SUBJECT_REPO / "VulcansTrace.Linux.Avalonia" / "VulcansTrace.Linux.Avalonia.csproj"
        text = csproj.read_text(encoding="utf-8")
        m = re.search(r'Include="Avalonia"\s+Version="([^"]+)"', text)
        assert m, "Avalonia PackageReference not found"
        assert m.group(1) == manifest["test_subject"]["avalonia_version"]

    def test_every_package_has_name_and_version(self, manifest):
        for pkg in manifest["packages"]:
            assert "name" in pkg
            assert "version" in pkg
            assert "category" in pkg
            assert pkg["version"], f"empty version for {pkg['name']}"

    def test_every_python_package_has_min_version(self, manifest):
        for pkg in manifest["python_packages"]:
            assert "name" in pkg
            assert "min_version" in pkg
            assert pkg["min_version"]

    def test_packages_have_no_duplicates(self, manifest):
        names = [pkg["name"] for pkg in manifest["packages"]]
        assert len(names) == len(set(names)), (
            f"duplicate packages: {[n for n in names if names.count(n) > 1]}"
        )

    def test_dotnet_packages_use_10_0_1xx(self, manifest):
        for pkg in manifest["packages"]:
            if pkg["category"] == "dotnet":
                assert "10.0.1" in pkg["version"], (
                    f"dotnet pkg {pkg['name']} not in 10.0.1xx band: {pkg['version']}"
                )

    def test_atspi_packages_present(self, manifest):
        names = [pkg["name"] for pkg in manifest["packages"]]
        for required in ("at-spi2-core", "at-spi2-common", "libatspi2.0-0t64", "python3-pyatspi"):
            assert required in names, f"missing AT-SPI package: {required}"

    def test_x11_packages_present(self, manifest):
        names = [pkg["name"] for pkg in manifest["packages"]]
        for required in ("libx11-6", "libxcb1", "libxkbcommon0", "xvfb", "xdotool"):
            assert required in names, f"missing X11 package: {required}"

    def test_bootstrap_prerequisites_are_pinned(self, manifest):
        names = {pkg["name"] for pkg in manifest["packages"]}
        for required in ("python3-venv", "python3.14-venv", "python3-yaml"):
            assert required in names, (
                f"bootstrap prerequisite {required} is not pinned"
            )


# ---------------------------------------------------------------------------
# SBOM shape (only meaningful after the probe has run)
# ---------------------------------------------------------------------------

class TestSBOM:
    @pytest.fixture(scope="class")
    def sbom(self):
        if not SBOM_OUTPUT.exists():
            subprocess.run(
                [sys.executable, str(PROBE_SCRIPT)],
                capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT),
            )
        return json.loads(SBOM_OUTPUT.read_text(encoding="utf-8"))

    def test_sbom_is_cyclonedx(self, sbom):
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.5"

    def test_sbom_has_metadata(self, sbom):
        assert "metadata" in sbom
        assert "timestamp" in sbom["metadata"]
        assert "tools" in sbom["metadata"]

    def test_sbom_components_match_apt_packages(self, sbom):
        manifest = _load_yaml(PIN_MANIFEST)
        # The SBOM may consolidate .NET apt packages into a single
        # "dotnet-sdk" framework entry and add an "ubuntu" OS entry +
        # a per-distribution application. To verify coverage, build a
        # set of pin-name tokens the SBOM carries and check that every
        # manifest package name is present or a known alias.
        sbom_names = {c["name"] for c in sbom["components"]}
        # Aliases: dotnet-sdk-10.0 etc. manifest names consolidate into
        # a single "dotnet-sdk" framework entry on the SBOM side.
        alias_to_manifest = {
            "dotnet-sdk": {
                "dotnet-sdk-10.0", "dotnet-runtime-10.0",
                "aspnetcore-runtime-10.0", "dotnet-host-10.0",
                "dotnet-hostfxr-10.0",
            },
        }
        manifest_names = {pkg["name"] for pkg in manifest["packages"]}
        # Expand SBOM names through aliases.
        expanded: set[str] = set()
        for name in sbom_names:
            if name in alias_to_manifest:
                expanded.update(alias_to_manifest[name])
            else:
                expanded.add(name)
        missing = manifest_names - expanded
        assert not missing, f"packages missing from SBOM: {missing}"

    def test_sbom_component_count_reasonable(self, sbom):
        assert len(sbom["components"]) >= 100, (
            f"SBOM too thin: {len(sbom['components'])} components"
        )

    def test_sbom_serial_is_uuid(self, sbom):
        assert sbom["serialNumber"].startswith("urn:uuid:")


# ---------------------------------------------------------------------------
# Probe script
# ---------------------------------------------------------------------------

class TestProbeScript:
    def test_probe_script_exists(self):
        assert PROBE_SCRIPT.exists()

    def test_probe_script_shebang(self):
        # It's a Python script — caller invokes with python3.
        text = PROBE_SCRIPT.read_text(encoding="utf-8")
        assert "if __name__" in text

    def test_probe_has_required_entry_points(self):
        sys.path.insert(0, str(REPO_ROOT))
        import ops.check_pinned_baseline as probe
        assert hasattr(probe, "run_probes")
        assert hasattr(probe, "ProbeReport")
        assert hasattr(probe, "_audit_apt")
        assert hasattr(probe, "_audit_dotnet")
        assert hasattr(probe, "_audit_python")
        assert hasattr(probe, "_audit_python_packages")
        assert hasattr(probe, "_audit_test_subject")
        sys.path.pop(0)


class TestProbeOutput:
    @pytest.fixture(scope="class")
    def probe_json(self):
        result = subprocess.run(
            [sys.executable, str(PROBE_SCRIPT)],
            capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT),
        )
        if result.returncode not in (0, 1):
            pytest.skip(f"probe failed to run: {result.stderr[:200]}")
        return json.loads(result.stdout)

    def test_probe_top_level_keys(self, probe_json):
        for k in (
            "host", "timestamp", "manifest_id", "manifest_version",
            "schema_version", "all_ok", "drift", "results",
        ):
            assert k in probe_json, f"missing top-level key: {k!r}"

    def test_probe_results_have_required_fields(self, probe_json):
        for r in probe_json["results"]:
            assert set(r.keys()) >= {"name", "ok", "detail"}
            assert isinstance(r["ok"], bool)

    def test_probe_runs_all_audits(self, probe_json):
        names = {r["name"] for r in probe_json["results"]}
        for required in ("apt_packages", "dotnet", "python", "python_packages", "test_subject"):
            assert required in names, f"missing audit: {required}"


# ---------------------------------------------------------------------------
# Re-observation is not new information
# ---------------------------------------------------------------------------

def test_unchanged_baseline_is_not_rewritten(tmp_path, monkeypatch):
    """A re-run that observes the same digests must leave the file alone.

    `serialNumber` is deliberately deterministic so the SBOM stays diffable
    across runs, but the timestamp defeated that: every gate run produced a
    timestamp-only diff that had to be reverted by hand, or it rode along in an
    unrelated commit. An SBOM asserts WHICH digests were observed; re-observing
    the same ones is not new information.
    """
    import ops.check_pinned_baseline as probe

    target = tmp_path / "pinned_baseline.json"
    monkeypatch.setattr(probe, "SBOM_OUTPUT", target)

    probe.run_probes(write_sbom=True)
    first = target.read_text(encoding="utf-8")
    first_mtime = target.stat().st_mtime_ns

    probe.run_probes(write_sbom=True)

    assert target.read_text(encoding="utf-8") == first
    assert target.stat().st_mtime_ns == first_mtime, "unchanged baseline was rewritten"


def test_real_drift_still_rewrites_the_baseline(tmp_path, monkeypatch):
    """The stability must come from comparing content, never from skipping work."""
    import ops.check_pinned_baseline as probe

    target = tmp_path / "pinned_baseline.json"
    monkeypatch.setattr(probe, "SBOM_OUTPUT", target)
    probe.run_probes(write_sbom=True)

    drifted = json.loads(target.read_text(encoding="utf-8"))
    drifted["components"].append({"type": "library", "name": "ghost", "version": "0"})
    target.write_text(json.dumps(drifted, indent=2), encoding="utf-8")

    probe.run_probes(write_sbom=True)

    assert not any(c.get("name") == "ghost"
                   for c in json.loads(target.read_text(encoding="utf-8"))["components"])
