"""Load and parse JSON/YAML action scripts.

A script is a JSON or YAML file with this shape:

    {
        "exe": "C:\\path\\to\\app.exe",       // optional, can also be in launch action
        "window": {                            // optional default window selector
            "title_re": "VulcansTrace"
        },
        "actions": [
            {"type": "launch"},
            {"type": "find_window", "title_re": "VulcansTrace"},
            {"type": "set_text", "automation_id": "txtInput", "text_value": "hello"},
            {"type": "click", "automation_id": "btnScan"}
        ]
    }
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .schema import ScriptError, validate_script


def load_script(path: str) -> Dict[str, Any]:
    """Load and validate a script file. Returns the full script dict.

    Supports .json, .yaml, .yml. Raises FileNotFoundError if the file
    doesn't exist, ScriptError if validation fails.
    """
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"Script not found: {p}")

    content = p.read_text(encoding="utf-8")
    suffix = p.suffix.lower()

    if suffix in {".yml", ".yaml"}:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise ScriptError(
                "YAML scripts require PyYAML: pip install pyyaml"
            ) from exc
        data = yaml.safe_load(content)
    else:
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ScriptError(f"Invalid JSON in {p.name}: {exc}") from exc

    validate_script(data)
    return data
