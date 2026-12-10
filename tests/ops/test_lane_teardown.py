"""
Cancelling a lane must end the lane, not just the process holding its name.

Lane b was once cancelled with `pkill -f ops.fresh_pair_round` and
`pkill -f gnome-text-editor`. Neither pattern matched the budget proxy or the
`-I` interpreter, so the survivors kept writing into the lane root, the
relaunch refused a non-empty `--output`, and the round had to be assembled
across two roots. So a lane writes down every pid it owns and stops the
subject processes started from its own environment. These tests use real
processes, because those claims are about processes and a mock would assert
only that we believe it.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from ops.fresh_pair_round import reap_lane_leftovers, write_teardown_manifest


def test_the_manifest_names_every_pid_including_foreign_sessions(tmp_path: Path):
    """The operator-facing half: cancelling a lane must not require guessing
    `pkill` patterns, so the pids are written where the lane can be found."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        path = write_teardown_manifest(
            tmp_path, editor=child, proxy=4242, proxy_child=None,
        )
        manifest = json.loads(path.read_text())
        assert manifest["round_driver_pid"] == os.getpid()
        assert manifest["children"]["editor"] == {
            "pid": child.pid, "running": True, "own_session": False,
        }
        # A bare pid is something we did not fork: it has no `poll()`, and
        # claiming liveness we cannot observe would be the same guesswork
        # the manifest exists to replace.
        assert manifest["children"]["proxy"] == {
            "pid": 4242, "running": None, "own_session": True,
        }
        # An absent child is omitted rather than recorded as a null pid,
        # so every row in the file is something to actually signal.
        assert "proxy_child" not in manifest["children"]
    finally:
        child.kill()


def test_a_subject_started_from_the_lane_environment_is_stopped_and_recorded(tmp_path):
    """A model closed the editor and relaunched it with attach {exe,
    arguments}; the relaunched editor outlived the lane and the next two
    lanes refused a dirty desktop. Only a process carrying the lane's own
    XDG_CONFIG_HOME is the lane's; one without it is left alone."""
    environment = {"XDG_CONFIG_HOME": str(tmp_path / "config")}
    sleep = subprocess.check_output(["sh", "-c", "command -v sleep"], text=True).strip()
    leftover = subprocess.Popen([sleep, "120"], env={**os.environ, **environment})
    stranger = subprocess.Popen([sleep, "120"],
                                env={**os.environ, "XDG_CONFIG_HOME": str(tmp_path / "other")})
    try:
        reaped = reap_lane_leftovers(environment, names=("sleep",), grace=5.0)
        assert leftover.wait(timeout=5) is not None
        assert [(row["pid"], row["signal"]) for row in reaped] == [(leftover.pid, "SIGTERM")]
        assert stranger.poll() is None
    finally:
        for child in (leftover, stranger):
            if child.poll() is None:
                child.kill()
                child.wait()
