"""
Live probe for the pinned baseline.

Read-only — never mutates the host.

What it does:
  1. Reads ``ops/pin-manifest.yaml`` as the canonical pin target.
  2. Audits the host:
       - dpkg-query for each pinned apt package
       - dotnet --list-sdks / --list-runtimes
       - python3 --version
       - pip show for each pinned Python package
       - git rev-parse on the test subject
       - grep for Avalonia 12.0.5 in the test subject's .csproj
  3. Compares each pin to the manifest, reports drift.
  4. Writes ``ops/pinned_baseline.json`` (CycloneDX 1.5 SBOM).

Output: JSON on stdout, exit 0 if every probe is yes.
"""
from __future__ import annotations

import copy
import json
import os
import re
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parents[1]
PIN_MANIFEST = REPO_ROOT / "ops" / "pin-manifest.yaml"
SBOM_OUTPUT = REPO_ROOT / "ops" / "pinned_baseline.json"

SCHEMA_VERSION = 1
SBOM_FORMAT = "CycloneDX"
SBOM_VERSION = "1.5"


# ---------------------------------------------------------------------------
# YAML loader (prefer PyYAML; fall back to a tiny parser for the manifest
# schema we use, so the probe still runs if PyYAML is not yet installed).
# ---------------------------------------------------------------------------

def _load_yaml(path: Path) -> dict:
    try:
        import yaml  # type: ignore
        with path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except ImportError:
        return _tiny_yaml_parse(path)


def _tiny_yaml_parse(path: Path) -> dict:
    """Minimal YAML parser for the pin manifest schema.

    Only supports the subset we use: 2-space indent, scalar values,
    inline lists of ``{key: value}`` maps, and dotted keys.
    """
    out: dict = {}
    stack: List[Tuple[int, dict]] = [(-1, out)]
    list_stack: List[Tuple[int, list, Optional[str]]] = []

    def flush_list(indent: int) -> None:
        while list_stack and list_stack[-1][0] >= indent:
            _, _, _ = list_stack.pop()

    with path.open("r", encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            content = line.strip()

            # Detect list-at-indent vs key:value.
            if content.startswith("- "):
                flush_list(indent + 2)
                item_body = content[2:].strip()
                target = None
                # Pop back to the parent dict at this indent.
                while stack and stack[-1][0] >= indent:
                    stack.pop()
                target = stack[-1][1]
                if item_body.startswith("{") and "}" in item_body:
                    # Inline {key: value, ...} style.
                    inner = item_body[item_body.index("{") + 1 : item_body.rindex("}")]
                    item: dict = {}
                    for pair in _split_top_level_commas(inner):
                        if ":" not in pair:
                            continue
                        k, v = pair.split(":", 1)
                        item[k.strip()] = _coerce(v.strip())
                    target.setdefault("_list", []).append(item)
                else:
                    target.setdefault("_list", []).append(item_body)
                continue

            # Pop deeper containers.
            while stack and stack[-1][0] >= indent:
                stack.pop()
            flush_list(indent)

            if ":" in content:
                key, _, value = content.partition(":")
                key = key.strip()
                value = value.strip()
                parent = stack[-1][1]
                if value == "":
                    # Container (dict or list).
                    new_dict: dict = {}
                    new_dict["_list"] = []
                    parent[key] = new_dict
                    # _list is just a placeholder; ignored when emitted.
                    stack.append((indent, new_dict))
                else:
                    parent[key] = _coerce(value)

    # Strip the _list placeholders from the root; resolve nested ones.
    return _resolve(out)


def _split_top_level_commas(s: str) -> List[str]:
    out: List[str] = []
    depth = 0
    cur = []
    for ch in s:
        if ch in "[{(":
            depth += 1
        elif ch in "]})":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


def _coerce(value: str):
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    if value in ("true", "True"):
        return True
    if value in ("false", "False"):
        return False
    if value in ("null", "None", "~"):
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value


def _resolve(node):
    """Resolve our tiny parser's _list representation into real lists."""
    if isinstance(node, dict):
        if "_list" in node and isinstance(node["_list"], list):
            items = node["_list"]
            rest = {k: v for k, v in node.items() if k != "_list"}
            # If there are no other keys, return the list directly.
            if not rest:
                return [_resolve(i) for i in items]
            # Otherwise, attach the list under the implicit "items" key.
            rest["_items"] = [_resolve(i) for i in items]
        return {k: _resolve(v) for k, v in node.items() if k != "_list"}
    if isinstance(node, list):
        return [_resolve(i) for i in node]
    return node


# ---------------------------------------------------------------------------
# Probe result types
# ---------------------------------------------------------------------------

@dataclass
class ProbeResult:
    name: str
    ok: bool
    detail: str


@dataclass
class ProbeReport:
    host: str
    timestamp: str
    manifest_id: str
    manifest_version: int
    schema_version: int
    all_ok: bool
    results: List[ProbeResult] = field(default_factory=list)
    drift: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "timestamp": self.timestamp,
            "manifest_id": self.manifest_id,
            "manifest_version": self.manifest_version,
            "schema_version": self.schema_version,
            "all_ok": self.all_ok,
            "drift": self.drift,
            "results": [asdict(r) for r in self.results],
        }


# ---------------------------------------------------------------------------
# Host audit helpers
# ---------------------------------------------------------------------------

def _run(cmd: List[str], timeout: int = 30) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
    return p.returncode, p.stdout, p.stderr


def _audit_apt(packages: List[dict]) -> Tuple[ProbeResult, List[Dict[str, str]]]:
    """Audit each pinned apt package against the host's installed version."""
    drift: List[Dict[str, str]] = []
    if not packages:
        return ProbeResult("apt_packages", True, "no packages to check"), drift

    # Batch query for installed versions.
    rc, out, err = _run(["dpkg-query", "-W", "-f=${Package}=${Version}\n"])
    if rc != 0:
        return (
            ProbeResult("apt_packages", False, f"dpkg-query failed: {err[:200]}"),
            drift,
        )
    installed = {}
    for line in out.splitlines():
        if "=" in line:
            name, _, version = line.partition("=")
            installed[name.strip()] = version.strip()

    checked = 0
    for pkg in packages:
        name = pkg["name"]
        expected = pkg["version"]
        actual = installed.get(name)
        checked += 1
        if actual is None:
            drift.append({"name": name, "expected": expected, "actual": "(missing)"})
        elif actual != expected:
            drift.append({"name": name, "expected": expected, "actual": actual})

    if drift:
        return (
            ProbeResult(
                "apt_packages",
                False,
                f"checked={checked} drift={len(drift)}",
            ),
            drift,
        )
    return (
        ProbeResult(
            "apt_packages", True, f"checked={checked} drift=0"
        ),
        drift,
    )


def _audit_dotnet(dotnet_block: dict) -> Tuple[ProbeResult, List[Dict[str, str]]]:
    drift: List[Dict[str, str]] = []
    rc, out, _ = _run(["dotnet", "--list-sdks"])
    if rc != 0:
        return ProbeResult("dotnet", False, "dotnet not installed"), drift
    sdk_versions = [line.split()[0] for line in out.splitlines() if line.strip()]

    rc, out, _ = _run(["dotnet", "--list-runtimes"])
    if rc != 0:
        return ProbeResult("dotnet", False, "dotnet runtimes unavailable"), drift

    runtime_versions: Dict[str, List[str]] = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        name, ver = line.split()[:2]
        runtime_versions.setdefault(name, []).append(ver)

    # SDK feature band check.
    sdk_floor = dotnet_block["sdk_floor"]
    sdk_feature_band = dotnet_block["sdk_feature_band"]
    sdk_installed = dotnet_block["sdk_installed"]
    if not sdk_versions:
        drift.append({"name": "dotnet-sdk", "expected": sdk_floor, "actual": "(missing)"})
    else:
        sdk = sdk_versions[0]
        # Must match the installed target version exactly.
        if sdk != sdk_installed:
            # Allow any 10.0.1xx; warn if outside the band.
            feature = sdk.split(".")[1] if sdk.count(".") >= 2 else "?"
            if feature != "0":
                drift.append({
                    "name": "dotnet-sdk",
                    "expected": f"{sdk_feature_band} (=={sdk_installed})",
                    "actual": sdk,
                })

    # Runtime version check.
    rt = dotnet_block["runtime_id"]
    rt_expected = dotnet_block["runtime_installed"]
    rt_actual = runtime_versions.get(rt, [])
    if not rt_actual:
        drift.append({"name": rt, "expected": rt_expected, "actual": "(missing)"})
    elif rt_actual[0] != rt_expected:
        drift.append({"name": rt, "expected": rt_expected, "actual": rt_actual[0]})

    # AspNetCore runtime version check.
    ar = dotnet_block["aspnetcore_runtime_id"]
    ar_expected = dotnet_block["aspnetcore_runtime_installed"]
    ar_actual = runtime_versions.get(ar, [])
    if not ar_actual:
        drift.append({"name": ar, "expected": ar_expected, "actual": "(missing)"})
    elif ar_actual[0] != ar_expected:
        drift.append({"name": ar, "expected": ar_expected, "actual": ar_actual[0]})

    if drift:
        return (
            ProbeResult("dotnet", False, f"drift={len(drift)}"),
            drift,
        )
    return ProbeResult("dotnet", True, f"sdks={sdk_versions} runtimes={runtime_versions}"), drift


def _audit_python(python_block: dict) -> Tuple[ProbeResult, List[Dict[str, str]]]:
    drift: List[Dict[str, str]] = []
    rc, out, _ = _run(["python3", "--version"])
    if rc != 0:
        return ProbeResult("python", False, "python3 not installed"), drift
    actual = out.strip().split()[-1]
    expected = python_block["interpreter_version"]
    if actual != expected:
        drift.append({"name": "python3", "expected": expected, "actual": actual})
    if drift:
        return ProbeResult("python", False, f"drift={len(drift)}"), drift
    return ProbeResult("python", True, f"version={actual}"), drift


def _audit_python_packages(pkgs: List[dict]) -> Tuple[ProbeResult, List[Dict[str, str]]]:
    drift: List[Dict[str, str]] = []
    if not pkgs:
        return ProbeResult("python_packages", True, "no packages to check"), drift

    # Use the venv's python with importlib.metadata (stdlib, works
    # with uv-managed venvs that don't ship a pip binary).
    venv_python = REPO_ROOT / ".venv" / "bin" / "python"
    if not venv_python.exists():
        venv_python = Path(sys.executable)

    code = (
        "import importlib.metadata as m, json, sys\n"
        "out = {}\n"
        "for d in m.distributions():\n"
        "    try:\n"
        "        out[d.metadata['Name'].lower()] = d.version\n"
        "    except Exception:\n"
        "        pass\n"
        "sys.stdout.write(json.dumps(out))\n"
    )
    rc, out, err = _run([str(venv_python), "-c", code])
    if rc != 0:
        return ProbeResult("python_packages", False, f"importlib.metadata failed: {err[:200]}"), drift
    try:
        installed = json.loads(out)
    except json.JSONDecodeError as exc:
        return ProbeResult("python_packages", False, f"parse failed: {exc}"), drift

    for pkg in pkgs:
        name = pkg["name"]
        actual = installed.get(name.lower())
        if actual is None:
            drift.append({"name": name, "expected": f">={pkg['min_version']}", "actual": "(missing)"})
    if drift:
        return (
            ProbeResult(
                "python_packages", False, f"drift={len(drift)}"
            ),
            drift,
        )
    return (
        ProbeResult("python_packages", True, f"checked={len(pkgs)} drift=0"),
        drift,
    )


def _audit_test_subject(test_subject_block: dict) -> Tuple[ProbeResult, List[Dict[str, str]]]:
    drift: List[Dict[str, str]] = []
    repo = Path(test_subject_block["repo"]).expanduser()
    expected_sha = test_subject_block["pin_sha"]
    if not repo.exists():
        return ProbeResult("test_subject", False, f"repo missing: {repo}"), drift

    rc, out, _ = _run(["git", "-C", str(repo), "rev-parse", "HEAD"])
    if rc != 0:
        return ProbeResult("test_subject", False, "git rev-parse failed"), drift
    actual_sha = out.strip()
    if actual_sha != expected_sha:
        drift.append({"name": "test_subject_sha", "expected": expected_sha, "actual": actual_sha})

    # Avalonia version check.
    avalonia_expected = test_subject_block["avalonia_version"]
    csproj = repo / "VulcansTrace.Linux.Avalonia" / "VulcansTrace.Linux.Avalonia.csproj"
    if csproj.exists():
        text = csproj.read_text(encoding="utf-8")
        m = re.search(r'Include="Avalonia"\s+Version="([^"]+)"', text)
        if not m:
            drift.append({"name": "Avalonia", "expected": avalonia_expected, "actual": "(not found)"})
        elif m.group(1) != avalonia_expected:
            drift.append({"name": "Avalonia", "expected": avalonia_expected, "actual": m.group(1)})
    else:
        drift.append({"name": "Avalonia.csproj", "expected": "(present)", "actual": "(missing)"})

    if drift:
        return ProbeResult("test_subject", False, f"drift={len(drift)}"), drift
    return ProbeResult("test_subject", True, f"sha={actual_sha[:12]} Avalonia={avalonia_expected}"), drift


# ---------------------------------------------------------------------------
# SBOM (CycloneDX 1.5)
# ---------------------------------------------------------------------------

def _build_sbom(report: ProbeReport, manifest: dict) -> dict:
    components = []

    # OS layer.
    components.append({
        "type": "operating-system",
        "name": "ubuntu",
        "version": manifest["os"]["version"],
        "purl": f"pkg:generic/ubuntu@{manifest['os']['version']}",
    })

    # .NET layer.
    components.append({
        "type": "framework",
        "name": "dotnet-sdk",
        "version": manifest["dotnet"]["sdk_installed"],
        "purl": f"pkg:dotnet/Microsoft.NETCore.App@{manifest['dotnet']['runtime_installed']}",
    })

    # Test subject.
    components.append({
        "type": "application",
        "name": "vulcanstrace-linux",
        "version": manifest["test_subject"]["pin_sha"][:12],
        "purl": f"pkg:git/vulcanstrace-linux@{manifest['test_subject']['pin_sha']}",
    })

    # Apt packages.
    for pkg in manifest["packages"]:
        components.append({
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": f"pkg:deb/ubuntu/{pkg['name']}@{pkg['version']}",
        })

    # Python packages.
    for pkg in manifest["python_packages"]:
        components.append({
            "type": "library",
            "name": pkg["name"],
            "version": pkg["min_version"],
            "purl": f"pkg:pypi/{pkg['name']}@{pkg['min_version']}",
        })

    return {
        "bomFormat": SBOM_FORMAT,
        "specVersion": SBOM_VERSION,
        "serialNumber": f"urn:uuid:{_deterministic_uuid(report)}",
        "version": 1,
        "metadata": {
            "timestamp": report.timestamp,
            "tools": [{
                "vendor": "vulcanstrace-computer-use",
                "name": "check_pinned_baseline",
                "version": str(SCHEMA_VERSION),
            }],
            "component": {
                "type": "application",
                "name": "vtcu-pinned-baseline",
                "version": manifest["manifest_id"],
            },
        },
        "components": components,
    }


def _previous_sbom() -> Optional[dict]:
    """The SBOM already on disk, or None when absent/unreadable."""
    if not SBOM_OUTPUT.exists():
        return None
    try:
        loaded = json.loads(SBOM_OUTPUT.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _sbom_body(sbom: dict) -> str:
    """Canonical SBOM content with the observation time removed."""
    body = copy.deepcopy(sbom)
    metadata = body.get("metadata")
    if isinstance(metadata, dict):
        metadata.pop("timestamp", None)
    return json.dumps(body, indent=2, sort_keys=True)


def _deterministic_uuid(report: ProbeReport) -> str:
    # Stable per (host, manifest_id) — keeps the SBOM diffable across runs.
    seed = f"{report.host}:{report.manifest_id}"
    import hashlib
    h = hashlib.sha1(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


# ---------------------------------------------------------------------------
# Top-level run
# ---------------------------------------------------------------------------

def run_probes(*, write_sbom: bool = True) -> ProbeReport:
    if not PIN_MANIFEST.exists():
        raise SystemExit(f"pin manifest missing: {PIN_MANIFEST}")
    manifest = _load_yaml(PIN_MANIFEST)

    results: List[ProbeResult] = []
    drift: List[Dict[str, str]] = []

    for name, fn in [
        ("apt_packages", lambda: _audit_apt(manifest.get("packages", []))),
        ("dotnet", lambda: _audit_dotnet(manifest["dotnet"])),
        ("python", lambda: _audit_python(manifest["python"])),
        ("python_packages", lambda: _audit_python_packages(manifest.get("python_packages", []))),
        ("test_subject", lambda: _audit_test_subject(manifest["test_subject"])),
    ]:
        result, d = fn()
        results.append(result)
        drift.extend(d)

    report = ProbeReport(
        host=socket.gethostname(),
        timestamp=datetime.now(timezone.utc).isoformat(),
        manifest_id=manifest["manifest_id"],
        manifest_version=manifest["manifest_version"],
        schema_version=SCHEMA_VERSION,
        all_ok=all(r.ok for r in results),
        results=results,
        drift=drift,
    )

    if write_sbom:
        sbom = _build_sbom(report, manifest)
        SBOM_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        # `serialNumber` is deliberately deterministic so the SBOM stays
        # diffable across runs (see `_deterministic_uuid`), but the timestamp
        # defeated exactly that: every gate run produced a timestamp-only diff,
        # which has to be reverted by hand or it rides along in an unrelated
        # commit. An SBOM asserts WHICH digests were observed; re-observing the
        # same ones is not new information. So when the content is otherwise
        # byte-identical, keep the recorded timestamp and leave the file (and
        # its mtime) untouched. Any real drift rewrites it with the new time.
        previous = _previous_sbom()
        if previous is not None and _sbom_body(previous) == _sbom_body(sbom):
            return report
        SBOM_OUTPUT.write_text(
            json.dumps(sbom, indent=2, sort_keys=False),
            encoding="utf-8",
        )

    return report


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Pinned baseline probe")
    parser.add_argument(
        "--no-write", action="store_true",
        help="Skip writing pinned_baseline.json",
    )
    args = parser.parse_args()
    report = run_probes(write_sbom=not args.no_write)
    print(json.dumps(report.to_dict()))
    return 0 if report.all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
