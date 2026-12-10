"""Process-wide test hygiene.

An AT-SPI worker (``A11yClient``) a test module starts and never stops
keeps polling the accessibility bus for the rest of the pytest process.
Enough of them starve a later private-X cell's own worker until its reads
exceed their deadline and the client replaces it *inside* an admitted
operation - which the exact-authority contract then refuses
(``authority_stale``: a replaced provider ends the operation's authority).
That refusal is the contract working; the leak is the test's. Workers a
module started are stopped when the module ends.

A real operation-owned helper domain (``vtcu.helper_domain/1``) executes a
real ``xdotool`` against whatever ``DISPLAY`` the operation bound. Only a
module marked ``real_helper_domain`` - one that brings its own private X
server - may materialize one; everywhere else materialization refuses
(``helper_domain_unavailable``), so a test that fakes the primitive at the
wrong seam fails instead of driving the developer's desktop.

The pointer probe (``WindowMixin._coordinate_pointer_gap``) asks the X
server whether injected clicks land. The developer's WSLg display says
they do not, so it refused every coordinate click in the unit tests on
that host and on no other. It asks only an X server the test supplied -
a faked ``x11_native.connect``, or the private one a ``real_helper_domain``
module brings; everywhere else it answers as on a host without a display
and refuses nothing.
"""

from __future__ import annotations

import weakref

import pytest

from src.backends.linux import windows as _windows
from src.backends.linux import x11_native as _x11_native
from src.platform import a11y_client as _a11y
from src.platform import authority as _authority
from src.platform import helper_domain as _helper_domain

_CLIENTS: "weakref.WeakSet[_a11y.A11yClient]" = weakref.WeakSet()
_ORIGINAL_INIT = _a11y.A11yClient.__init__


def _tracking_init(self: _a11y.A11yClient, *args: object, **kwargs: object) -> None:
    _ORIGINAL_INIT(self, *args, **kwargs)  # type: ignore[arg-type]
    _CLIENTS.add(self)


_a11y.A11yClient.__init__ = _tracking_init  # type: ignore[method-assign]

_REAL_HELPER_DOMAINS = {"allowed": False}
_ORIGINAL_MATERIALIZE = _helper_domain._materialize_kernel_domain


def _guarded_materialize(*args: object, **kwargs: object) -> object:
    if not _REAL_HELPER_DOMAINS["allowed"]:
        raise _helper_domain.refusal(
            _authority.HELPER_DOMAIN_UNAVAILABLE,
            "tests/conftest.py: this module is not marked real_helper_domain, so it may not run real "
            "helpers; fake the primitive at _helpers._run_contained_helper",
            stage="test_guard",
        )
    return _ORIGINAL_MATERIALIZE(*args, **kwargs)  # type: ignore[arg-type]


_helper_domain._materialize_kernel_domain = _guarded_materialize  # type: ignore[assignment]

_ORIGINAL_POINTER_GAP = _windows.WindowMixin._coordinate_pointer_gap
_ORIGINAL_X_CONNECT = _x11_native.connect


def _guarded_pointer_gap(self: _windows.WindowMixin) -> object:
    if _REAL_HELPER_DOMAINS["allowed"] or _x11_native.connect is not _ORIGINAL_X_CONNECT:
        return _ORIGINAL_POINTER_GAP(self)
    return None


_windows.WindowMixin._coordinate_pointer_gap = _guarded_pointer_gap  # type: ignore[method-assign]


@pytest.fixture(autouse=True, scope="module")
def _real_helper_domains_need_a_module_marker(request: pytest.FixtureRequest):
    previous = _REAL_HELPER_DOMAINS["allowed"]
    _REAL_HELPER_DOMAINS["allowed"] = request.node.get_closest_marker("real_helper_domain") is not None
    yield
    _REAL_HELPER_DOMAINS["allowed"] = previous


@pytest.fixture(autouse=True)
def _real_helper_domains_for_marked_tests(request: pytest.FixtureRequest):
    """A class- or test-level marker allows real domains for that test only;
    whatever domain a marked test leaves open is disposed when it ends."""
    marked = request.node.get_closest_marker("real_helper_domain") is not None
    previous = _REAL_HELPER_DOMAINS["allowed"]
    if marked:
        _REAL_HELPER_DOMAINS["allowed"] = True
    yield
    _REAL_HELPER_DOMAINS["allowed"] = previous
    if marked:
        supervisor = _helper_domain.existing_process_supervisor()
        if supervisor is not None:
            supervisor.shutdown()


@pytest.fixture(autouse=True, scope="module")
def _stop_a11y_workers_started_by_this_module():
    before = {id(client) for client in _CLIENTS}
    yield
    for client in list(_CLIENTS):
        if id(client) in before:
            continue
        try:
            client.stop()
        except Exception:
            pass
