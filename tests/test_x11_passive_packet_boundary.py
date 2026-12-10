"""An exhausted checkpoint must distinguish idle from pending without consuming data."""
import socket
import sys
import time
from contextlib import closing

import pytest

from src.backends.linux.x11_passive_wire import MinimalX11Client, PACKET_BUDGET_PER_CHECKPOINT


@pytest.mark.skipif(sys.platform != "linux", reason="private Linux X11 witness")
def test_exhausted_checkpoint_distinguishes_idle_pending_and_unavailable():
    # A local stream suffices: the decision is about readability, not X11
    # event contents. Linux autobind avoids pathname limits and collisions.
    deadline = time.monotonic() + 5
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind("")
        listener.listen(1)
        with closing(MinimalX11Client([listener.getsockname()], deadline)) as client:
            with listener.accept()[0] as peer:
                client._examined = PACKET_BUDGET_PER_CHECKPOINT
                assert client.read_packets(deadline, 0) == ([], False)
                peer.sendall(b"x")
                assert client.read_packets(deadline, 0) == ([], True)
                # The boundary probe did not consume the unread byte.
                assert client.read_packets(deadline, 0) == ([], True)
            client.close()
            assert client.read_packets(deadline, 0) == ([], True)
