"""The secure daemon pre-hold must refuse before release or exec in place with no usable file API."""
import os
import platform
import subprocess
import sys

import pytest

from src.workers import sandbox_birth


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or platform.machine() != "x86_64", reason="secure-cell kernel ABI"
)


def _run(code, *args):
    return subprocess.run([sys.executable, "-I", "-S", "-c", code, *args],
                          text=True, capture_output=True, timeout=10)


def test_refusal_precedes_next_exec(tmp_path):
    marker = tmp_path / "ran"
    # Preload the bootstrap's stdlib, then deny new fds for this child only.
    # Even a host with io_uring administratively disabled must fail closed.
    driver = """
import ctypes, os, resource, signal, struct, sys
source = sys.argv.pop(1)
resource.setrlimit(resource.RLIMIT_NOFILE, (0, 0))
exec(source, {'__name__': '__main__'})
"""
    r = _run(driver, sandbox_birth._cell_daemon_prehold(), "/usr/bin/touch", str(marker))
    assert r.returncode == 125 and "mount hold refused" in r.stderr
    assert not marker.exists()


def test_exec_inherits_only_restricted_mount_reference():
    # This is the unprivileged daemon's own view after exec, not the owner's.
    consumer = """
import ctypes, errno, os, sys
from pathlib import Path
fds = {f: os.readlink(f) for f in Path('/proc/self/fd').iterdir() if f.exists()}
ring, = (int(f.name) for f, target in fds.items() if target == 'anon_inode:[io_uring]')
info = Path(f'/proc/self/fdinfo/{ring}').read_text()
assert 'UserFiles:\\t1' in info and '/mountinfo' in info and 'SqThread:\\t-1' in info
assert not any(target.endswith('/mountinfo') for target in fds.values())
lib = ctypes.CDLL(None, use_errno=True)
assert lib.syscall(427, ring, 3, 0, 0) == -1 and ctypes.get_errno() == errno.EACCES
print(os.getpid())
"""
    with subprocess.Popen([sys.executable, "-I", "-S", "-c", sandbox_birth._cell_daemon_prehold(),
                           os.path.realpath(sys.executable), "-I", "-S", "-c", consumer],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as p:
        out, err = p.communicate(timeout=10)
        if p.returncode == 125 and any(s in err for s in ("[Errno 1]", "[Errno 13]", "[Errno 38]")):
            pytest.skip(f"io_uring unavailable to this test process: {err.strip()}")
        assert p.returncode == 0, err
        assert int(out) == p.pid
