"""Unit tests for Command Containment & Environmental Sensors."""

from __future__ import annotations

import os
import pytest
from src.safety.containment import evaluate_command_safety, evaluate_launch_safety, is_safe_mode
from src.safety.sensors import EnvironmentalSensors
from src.safety import RiskTier


# ── Command Containment ──────────────────────────────────────


def test_prohibited_commands_rejected():
    """Verify that prohibited commands are Tier 4 and unsafe."""
    for cmd in [
        "mkfs.ext4 /dev/sda1",
        "dd if=/dev/zero of=/dev/sdb",
        "shutdown -h now",
        "reboot",
        "fdisk /dev/nvme0n1",
        "rm -fr /; echo should-not-run",
        "rm -rf --no-preserve-root / | tee /tmp/log",
        "rm --recursive /",
        "rm -rfv /*",
    ]:
        is_safe, tier, reason = evaluate_command_safety(cmd)
        assert is_safe is False, f"Expected {cmd!r} to be unsafe"
        assert tier == RiskTier.PROHIBITED, f"Expected {cmd!r} to be PROHIBITED, got {tier}"


def test_high_risk_commands_require_approval():
    """Verify that sudo/rm -rf/systemctl stop commands are Tier 3."""
    for cmd in [
        "sudo apt update",
        "rm -rf /tmp/build",
        "rm -fr build",
        "rm --recursive /tmp/build",
        "systemctl stop nginx",
        "killall python3",
        "chmod 777 /opt/app",
    ]:
        is_safe, tier, reason = evaluate_command_safety(cmd)
        assert is_safe is False
        assert tier == RiskTier.HIGH


def test_safe_commands_pass():
    """Verify that benign commands pass containment checks."""
    for cmd in [
        "dotnet build",
        "python -m pytest tests/",
        "ls -la",
        "echo hello",
        "",
    ]:
        is_safe, tier, reason = evaluate_command_safety(cmd)
        assert is_safe is True, f"Expected {cmd!r} to be safe, got {tier}: {reason}"


def test_launch_safety_prohibited():
    """Verify launch safety rejects prohibited executables."""
    verdict = evaluate_launch_safety("mkfs.ext4 /dev/sda1")
    assert verdict.tier == RiskTier.PROHIBITED
    assert verdict.allowed is False


def test_launch_sality_safe():
    """Verify launch safety allows safe executables."""
    verdict = evaluate_launch_safety("dotnet run --project App.csproj")
    assert verdict.tier == RiskTier.LOW
    assert verdict.allowed is True


def test_safe_mode_restricts_shell_metacharacters(monkeypatch):
    """Verify VTCU_SAFE_MODE=1 restricts shell metacharacters in commands."""
    monkeypatch.setenv("VTCU_SAFE_MODE", "1")
    is_safe, tier, reason = evaluate_command_safety("echo $(whoami)")
    assert is_safe is False
    assert tier == RiskTier.HIGH
    assert "SAFE_MODE" in reason


# ── Environmental Sensors ─────────────────────────────────────


def test_sensors_read_host_metrics():
    """Verify EnvironmentalSensors reads memory, CPU, and disk metrics."""
    sensors = EnvironmentalSensors()
    reading = sensors.read(force=True)
    assert "memory_percent" in reading
    assert "cpu_percent" in reading
    assert "disk_percent" in reading
    assert 0.0 <= reading["memory_percent"] <= 100.0
    assert 0.0 <= reading["cpu_percent"] <= 100.0
    assert 0.0 <= reading["disk_percent"] <= 100.0


def test_sensors_healthy_on_normal_host():
    """Verify sensors report healthy on a normal (non-stressed) host."""
    sensors = EnvironmentalSensors(
        memory_pressure_threshold=100.0,  # impossible to trigger
        cpu_pressure_threshold=100.0,
        disk_pressure_threshold=100.0,
    )
    assert sensors.should_throttle() is False
    gate = sensors.check_execution_gate()
    assert gate["allow"] is True


def test_sensors_throttle_under_pressure():
    """Verify sensors report throttled when thresholds are set to 0."""
    sensors = EnvironmentalSensors(
        memory_pressure_threshold=0.0,  # always triggered
    )
    reading = sensors.read(force=True)
    assert reading["throttled"] is True
    assert sensors.should_throttle() is True
    gate = sensors.check_execution_gate()
    assert gate["allow"] is False
    assert "memory" in gate["reason"]


def test_cpu_pressure_is_advisory_not_a_hard_throttle():
    sensors = EnvironmentalSensors(
        memory_pressure_threshold=101.0,
        cpu_pressure_threshold=0.0,
        disk_pressure_threshold=101.0,
    )
    assert sensors.check_execution_gate()["allow"] is True
    assert sensors.should_throttle() is False


def test_sensors_cache():
    """Verify sensor readings are cached within TTL window."""
    sensors = EnvironmentalSensors()
    first = sensors.read(force=True)
    cached = sensors.read()
    assert cached is first  # same object reference (cached)
