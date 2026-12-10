"""Secondary environmental sensors for host system health monitoring."""

from __future__ import annotations

import os
import shutil
import time
from typing import Any, Dict, Optional


class EnvironmentalSensors:
    """Monitor host system resources and provide health-based execution gating."""

    def __init__(
        self,
        memory_pressure_threshold: float = 90.0,
        cpu_pressure_threshold: float = 95.0,
        disk_pressure_threshold: float = 95.0,
    ) -> None:
        self.memory_pressure_threshold = memory_pressure_threshold
        self.cpu_pressure_threshold = cpu_pressure_threshold
        self.disk_pressure_threshold = disk_pressure_threshold
        self._last_reading: Optional[Dict[str, Any]] = None
        self._last_reading_time: float = 0.0
        self._cache_ttl = 1.0  # seconds

    def read(self, *, force: bool = False) -> Dict[str, Any]:
        """Read current host resource utilization.

        Returns dict with:
        - memory_percent: RAM usage percentage (0-100)
        - cpu_percent: CPU utilization (0-100)
        - disk_percent: Root filesystem usage (0-100)
        - healthy: Whether all metrics are below their thresholds
        - throttled: True if any metric exceeds its threshold
        """
        now = time.monotonic()
        if not force and self._last_reading is not None and (now - self._last_reading_time) < self._cache_ttl:
            return self._last_reading

        reading = {
            "memory_percent": self._read_memory(),
            "cpu_percent": self._read_cpu(),
            "disk_percent": self._read_disk(),
            "timestamp": time.time(),
        }
        reading["healthy"] = (
            reading["memory_percent"] < self.memory_pressure_threshold
            and reading["cpu_percent"] < self.cpu_pressure_threshold
            and reading["disk_percent"] < self.disk_pressure_threshold
        )
        reading["throttled"] = not reading["healthy"]

        self._last_reading = reading
        self._last_reading_time = now
        return reading

    def should_throttle(self) -> bool:
        """Return True only when the execution gate would block."""
        return not self.check_execution_gate()["allow"]

    def check_execution_gate(self) -> Dict[str, Any]:
        """Evaluate whether execution should proceed or pause.

        Returns dict with:
        - allow: True if execution can proceed
        - reason: Human-readable explanation if blocked
        - metrics: The full sensor reading
        """
        metrics = self.read()
        blocking_reasons = []
        if metrics["memory_percent"] >= self.memory_pressure_threshold:
            blocking_reasons.append(f"memory at {metrics['memory_percent']:.1f}%")
        if metrics["disk_percent"] >= self.disk_pressure_threshold:
            blocking_reasons.append(f"disk at {metrics['disk_percent']:.1f}%")
        if blocking_reasons:
            return {
                "allow": False,
                "reason": f"Host resource pressure: {', '.join(blocking_reasons)}",
                "metrics": metrics,
            }
        if metrics["cpu_percent"] >= self.cpu_pressure_threshold:
            # Load-average CPU is deliberately advisory: blocking every
            # desktop mutation during a short compile/test burst can deadlock
            # the very workflow that would release the pressure. Memory and
            # disk exhaustion remain hard gates.
            return {
                "allow": True,
                "reason": (
                    f"CPU pressure advisory at {metrics['cpu_percent']:.1f}%"
                ),
                "metrics": metrics,
            }
        return {
            "allow": True,
            "reason": "All sensors within healthy thresholds",
            "metrics": metrics,
        }

    @staticmethod
    def _read_memory() -> float:
        """Read memory usage percentage from /proc/meminfo."""
        try:
            with open("/proc/meminfo", "r") as f:
                lines = f.readlines()
            values = {}
            for line in lines:
                parts = line.split()
                if len(parts) >= 2:
                    values[parts[0].rstrip(":")] = int(parts[1])
            total = values.get("MemTotal", 1)
            available = values.get("MemAvailable", values.get("MemFree", 0))
            used = total - available
            return (used / total) * 100.0 if total > 0 else 0.0
        except Exception:
            return 0.0

    @staticmethod
    def _read_cpu() -> float:
        """Read CPU utilization from /proc/loadavg as a rough proxy."""
        try:
            with open("/proc/loadavg", "r") as f:
                parts = f.read().split()
            load_1min = float(parts[0])
            num_cores = max(1, os.cpu_count() or 1)
            return min(100.0, (load_1min / num_cores) * 100.0)
        except Exception:
            return 0.0

    @staticmethod
    def _read_disk() -> float:
        """Read root filesystem usage percentage."""
        try:
            usage = shutil.disk_usage("/")
            if usage.total > 0:
                return (usage.used / usage.total) * 100.0
        except Exception:
            pass
        return 0.0
