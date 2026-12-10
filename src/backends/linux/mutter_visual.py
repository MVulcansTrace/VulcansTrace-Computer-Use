"""Single-use native authority in the opted-in private GNOME compositor.

An image token selects one AT-SPI Click; an action token selects an exact
advertised root action. A separate keyboard token requires the cell's native
dispatch guard and exact window focus, not an inferred accessible root.
All three routes share the unresolved-input latch. Default input is untouched.
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
import time
import uuid
import contextlib
from collections import deque
from typing import Any, Iterator

from ...platform.contracts import CaptureUnavailableError, InputError
from ...platform.dispatch_scope import mark, mark_unknown
from ...platform import authority as _authority
from .mutter_capture import MutterWindowCapture, _binding, _target

_ACCESSIBLE = "org.a11y.atspi.Accessible"
_COMPONENT = "org.a11y.atspi.Component"
_ACTION = "org.a11y.atspi.Action"
_PROPERTIES = "org.freedesktop.DBus.Properties"
# org.a11y.atspi protocol enums; no libatspi registry initialization is needed.
_WINDOW_COORDS = 1
_DEFUNCT = 1 << 6
_SENSITIVE = 1 << 24
_SHOWING = 1 << 25
_MAX_NODES = 512


class VisualSelectionError(InputError):
    def __init__(self, code: str, message: str, *, outcome: str = "not_applied",
                 authority: dict[str, Any] | None = None,
                 route: str | None = None,
                 dispatched: bool | None = None) -> None:
        super().__init__(message, outcome=outcome)
        self.code = code
        # What became of the authority the caller is spending: which lease
        # it was and what retired it (a later capture, focus, catalog, or
        # its own single use). Absent when there was never one to lose.
        self.authority = authority
        # The route that does exist when this one is refused for good.
        self.route = route
        # The dispatch fact travels with the raiser, never derived from the
        # outcome: a DoAction that answered False has crossed, so only the
        # raiser may say YES. Refusals that state nothing fall back to the
        # certainty contract (not_applied proves no dispatch; unknown cannot).
        if dispatched is None:
            dispatched = False if outcome == "not_applied" else None
        self.dispatched = dispatched


def _inside(rect: tuple[int, int, int, int], x: float, y: float) -> bool:
    rx, ry, width, height = rect
    return width > 0 and height > 0 and rx <= x < rx + width and ry <= y < ry + height


def _rect(value: Any) -> tuple[int, int, int, int]:
    if (not isinstance(value, (list, tuple)) or len(value) != 4
            or any(type(v) is not int for v in value)):
        raise VisualSelectionError("geometry_unproven", "Native component returned invalid extents")
    return value[0], value[1], value[2], value[3]


def _point(receipt: dict[str, Any], root_rect: tuple[int, int, int, int], x: Any, y: Any) -> tuple[float, float]:
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in (x, y)):
        raise VisualSelectionError("invalid_point", "Point must contain finite image-pixel coordinates")
    image = receipt["frame"]
    if not _inside((0, 0, image["width"], image["height"]), x, y):
        raise VisualSelectionError("point_outside_frame", "Point is outside the captured PNG")
    window = receipt["window"]
    frame, buffer = window["frame"], window["buffer"]
    # An exact one-to-one buffer receipt is currently the proven transform.
    # Fractional/HiDPI resampling is refused, not guessed from matching ratios.
    if (buffer["width"] != image["width"] or buffer["height"] != image["height"]
            or root_rect != (0, 0, frame["width"], frame["height"])):
        raise VisualSelectionError("geometry_unproven", "Image buffer and native root do not establish a one-to-one transform")
    wx = x - (frame["x"] - buffer["x"])
    wy = y - (frame["y"] - buffer["y"])
    if not _inside(root_rect, wx, wy):
        raise VisualSelectionError("point_outside_root", "Point is in the buffer decoration/shadow, not the accessible window")
    return wx, wy

# The calls that spend a token, as opposed to the calls that mint a new
# lease over a live one (focus, capture with prepare_click, actions).
_SPENDER_OF = {"keyboard": "compositor_key", "image": "compositor_click", "actions": "compositor_invoke"}
_SPENDERS = frozenset(_SPENDER_OF.values())

# One model turn between compositor_focus and compositor_key: a slow
# provider took ~26 s per call and outlived a 30 s lease twice.
# The compositor holds the same bound in keyboard.js.
_KEYBOARD_LEASE_SECONDS = 120.0

# One sentence a receipt says about where an advertised action leads.
# From a controlled counterfactual pair on a save-as task: with only this
# response changed, the agent took compositor focus before typing into the
# search bar and reached the reopen command; the unchanged baseline died
# at the unfocused replace field. A clause
# naming the document edit as the direct route was tried and dropped: the
# native cell refuses that route (GTK 4.22 GrabFocus) and it cost 9 calls.
ACTION_ORIENTATION = {
    "page.begin-replace": (
        "page.begin-replace opened an in-window search bar; "
        "its fields need compositor focus before typing."
    ),
}


class MutterVisualSession(MutterWindowCapture):
    """One retained native authority: image selection or exact root actions."""

    def __init__(self, *, bus_address: str | None = None) -> None:
        super().__init__(bus_address=bus_address)
        self._a11y: MutterWindowCapture | None = None
        self._lease: dict[str, Any] | None = None
        # The last lease of each kind this session retired and what retired
        # it. A refusal for a token that no longer exists names its fate, so
        # an agent learns that its Ctrl+F token died when it captured an
        # image, not just that it
        # should focus again.
        self._retired: dict[str, dict[str, Any]] = {}
        self._input_unknown = False

    def _release(self, lease: dict[str, Any] | None) -> None:
        if lease is None:
            return
        try:
            self._json(lease["owner"], "Release", (lease["receipt"]["binding_id"],), cleanup=True)
        except CaptureUnavailableError as exc:
            # Closing a window or rebinding already retires the native lease.
            if exc.code != "broker_unknown_binding":
                raise

    def _retire(self, lease: dict[str, Any] | None, by: str) -> dict[str, Any] | None:
        """Remember a retired live lease; returns what the next reply names."""
        if lease is None or not lease.get("token"):
            return None
        record = {"kind": lease["kind"], "token": lease["token"], "by": by}
        self._retired[lease["kind"]] = record
        return dict(record)

    def _discard(self, by: str = "discard") -> dict[str, Any] | None:
        lease, self._lease = self._lease, None
        superseded = self._retire(lease, by)
        self._release(lease)
        return superseded

    @contextlib.contextmanager
    def _naming_retired(self, superseded: dict[str, Any] | None) -> Iterator[None]:
        """A refusal raised after this call retired the live lease names it.

        The broker keeps one binding per caller, so the lease is gone the
        moment a new Bind is attempted, refused or not. A refusal that hid
        that left the agent holding a token the next call would reject as
        "superseded by compositor_focus" (a focus refused for a mapped transient).
        """
        try:
            yield
        except VisualSelectionError as exc:
            if superseded is not None and exc.authority is None:
                exc.authority = dict(superseded)
            raise

    def _fate(self, kind: str, token: Any) -> dict[str, Any] | None:
        """What this session did to ``token``, if it is one it retired."""
        retired = self._retired.get(kind)
        if retired is None or retired["token"] != token:
            return None
        return dict(retired)

    def capture(self, target: dict[str, str], timeout: float = 8.0) -> tuple[bytes, dict[str, Any]]:
        """Read-only capture: no lease is retained, but the broker keeps one
        binding per caller, so its Bind retires whatever live lease this
        session holds. Retire it here too and name it in the receipt, or the
        next spend dies at the broker as an unknown binding while the session
        still calls the token live."""
        superseded = self._discard(by="compositor_capture")
        png, receipt = super().capture(target, timeout)
        if superseded is not None:
            receipt["superseded"] = superseded
        return png, receipt

    def _consumed(self, kind: str, token: Any, verb: str) -> VisualSelectionError:
        """The refusal for spending a token when no lease is retained."""
        fate = self._fate(kind, token)
        if fate is None:
            return VisualSelectionError("selection_consumed", verb)
        short, by = fate["token"][:8], fate["by"]
        if by == _SPENDER_OF.get(kind):
            what = f"{kind} token {short}… was already spent by its single use ({by})"
        elif by in _SPENDERS:
            what = (f"{kind} token {short}… was consumed by a mismatched {by} attempt; "
                    f"every attempt spends the retained authority")
        else:
            what = f"{kind} token {short}… was superseded by {by}; the session retains one native authority at a time"
        return VisualSelectionError("selection_consumed", f"{what}. {verb}", authority=fate)

    _MINTER = {"keyboard": "compositor_focus", "image": "compositor_capture", "actions": "compositor_actions"}

    def _mismatch(self, kind: str, token: Any, lease: dict[str, Any], default: str) -> VisualSelectionError:
        """The refusal for a token that is not the retained lease's.

        When the token is the one this session itself retired, say what
        retired it: the live lease was minted over it by another route.
        """
        fate = self._fate(kind, token)
        if fate is not None and fate["by"] not in _SPENDERS:
            what = (f"{kind} token {fate['token'][:8]}… was superseded by {fate['by']}; the session "
                    f"retains one native authority at a time and now holds a newer {lease['kind']} lease "
                    f"from {self._MINTER.get(lease['kind'], lease['kind'])}")
            return VisualSelectionError("selection_token_mismatch", what, authority=fate)
        return VisualSelectionError("selection_token_mismatch", default)

    def close(self) -> None:
        try:
            self._discard()
        finally:
            try:
                if self._a11y is not None:
                    self._a11y.close()
                    self._a11y = None
            finally:
                super().close()

    def _keyboard_rpc(self, owner: str, method: str, arguments: tuple[str, ...]) -> dict[str, Any]:
        """A lost mutating broker reply is never a pre-dispatch refusal.

        ``Focus`` and ``Key`` are compositor effects: each is admitted by
        the ambient operation grant before the broker request is written
        (no grant, no request), and the permit follows the reply -
        ``applied`` on an applied receipt, ``may_have_applied`` on a lost
        or unreadable one.
        """
        kind = _authority.COMPOSITOR_KEY if method == "Key" else _authority.COMPOSITOR_FOCUS
        permit = _authority.require_effect(kind, detail=f"broker {method}")
        self._milliseconds()
        # The lifecycle, not the exception's class,
        # decides this effect's outcome. The handler below catches
        # ``Exception``; a ``BaseException`` used to escape with the permit
        # still open, leaving the finalize to operation teardown. A clean
        # provider decline (``withheld``) and an outcome the sink already
        # resolved both leave this block unchanged, so no classification
        # here moves.
        with _authority.invocation(permit):
            try:
                result = self._json(owner, method, arguments)
                outcome = result.get("outcome")
                if outcome not in {"applied", "not_applied", "unknown"}:
                    raise ValueError("Native keyboard receipt omitted its input outcome")
            except Exception as exc:
                self._input_unknown = True
                permit.uncertain("broker reply lost or unreadable")
                raise VisualSelectionError("keyboard_reply_unknown", str(exc), outcome="unknown") from exc
            if outcome == "applied":
                permit.applied()
            elif outcome == "unknown":
                permit.uncertain("broker reported unknown")
            else:
                permit.withheld(str(result.get("code", "refused")))
            if outcome != "applied":
                self._input_unknown |= outcome == "unknown"
                raise VisualSelectionError(
                    result.get("code", "keyboard_refused"),
                    result.get("message", result.get("code", "Native keyboard operation refused")),
                    outcome=outcome,
                )
            return result

    def focus(self, target: dict[str, str], timeout: float = 8.0) -> tuple[dict[str, Any], bytes | None, dict[str, Any] | None]:
        """Activate one exact native window and publish a keyboard-only lease."""
        if self._input_unknown:
            raise VisualSelectionError("input_unknown", "Prior input is unresolved", outcome="unknown")
        superseded = self._discard(by="compositor_focus")
        with self._naming_retired(superseded):
            target = _target(target)
            if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                    or not math.isfinite(timeout) or not 0 < timeout <= 30):
                raise VisualSelectionError("invalid_timeout", "Focus timeout must be finite and in (0, 30]")
            self._deadline = time.monotonic() + timeout
            lease = None
            result = None
            retained = False
            try:
                self._connect()
                pin = self._pin()
                bound = self._json(pin[0], "Bind", (json.dumps(target),))
                binding_id = _binding(bound, target)
                lease = {"kind": "keyboard", "receipt": bound, "owner": pin[0], "pin": pin}
                result = self._keyboard_rpc(pin[0], "Focus", (binding_id,))
                result["target"] = target
                if superseded is not None:
                    result["superseded"] = superseded
                result["postcondition"] = {
                    "verified": False, "terminal": False, "retry_allowed": False,
                    "mutation_outcome": "applied", "claim_blocker": "window_focus_is_not_task_completion",
                }
                try:
                    token, keys = result.get("keyboard_token"), result.get("keys")
                    if (not isinstance(token, str) or not token or result.get("focus_verified") is not True
                            or not isinstance(keys, list) or not 0 < len(keys) <= 32
                            or any(not isinstance(key, str) or not key for key in keys)):
                        raise ValueError("Native focus receipt did not establish keyboard authority")
                    png, receipt = self._png(pin[0], binding_id)
                    _binding(receipt, target, binding_id)
                    _binding(self._json(pin[0], "Validate", (binding_id,)), target, binding_id)
                    if self._pin() != pin:
                        raise ValueError("Compositor changed while publishing focus evidence")
                    receipt["compositor"] = {"broker_owner": pin[0], "shell_owner": pin[1], "pid": pin[2]}
                    lease.update(receipt=receipt, token=token, keys=tuple(keys),
                                 expires=time.monotonic() + _KEYBOARD_LEASE_SECONDS)
                    self._lease = lease
                    retained = True
                    return result, png, receipt
                except Exception as exc:
                    # Focus already applied. Failure to publish its image cannot
                    # relabel that mutation or leave usable ungrounded authority.
                    result.pop("keyboard_token", None)
                    result["keyboard_ready"] = False
                    result["post_capture_error"] = str(exc)
                    return result, None, None
            finally:
                primary_error = sys.exc_info()[0] is not None
                self._deadline = None
                if not retained:
                    try:
                        self._release(lease)
                    except Exception as exc:
                        if result is not None:
                            result["cleanup_error"] = str(exc)
                        elif not primary_error:
                            raise

    def key(self, keyboard_token: str, key: str, timeout: float = 8.0) -> tuple[dict[str, Any], bytes | None, dict[str, Any] | None]:
        """Consume focus/image authority for one advertised navigation chord."""
        if self._input_unknown:
            raise VisualSelectionError("input_unknown", "Prior input is unresolved", outcome="unknown")
        lease, self._lease = self._lease, None
        if lease is None:
            raise self._consumed("keyboard", keyboard_token, "Focus the exact window again before a key")
        result = None
        try:
            if lease.get("kind") != "keyboard" or keyboard_token != lease["token"]:
                error = self._mismatch("keyboard", keyboard_token, lease, "Keyboard token is foreign, consumed or superseded")
                self._retire(lease, "compositor_key")
                raise error
            self._retire(lease, "compositor_key")
            if not isinstance(key, str) or key not in lease["keys"]:
                raise VisualSelectionError("invalid_key", "Use one exact chord advertised by compositor_focus")
            if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                    or not math.isfinite(timeout) or not 0 < timeout <= 30):
                raise VisualSelectionError("invalid_timeout", "Key timeout must be finite and in (0, 30]")
            self._deadline = time.monotonic() + timeout
            if time.monotonic() >= lease["expires"]:
                raise VisualSelectionError("keyboard_expired", "Keyboard authority expired; focus and capture again")
            receipt = lease["receipt"]
            current = self._json(lease["owner"], "Validate", (receipt["binding_id"],))
            _binding(current, receipt["target"], receipt["binding_id"])
            if self._pin() != lease["pin"] or any(
                current["window"].get(field) != receipt["window"].get(field)
                for field in ("buffer", "frame", "pid")
            ):
                raise VisualSelectionError("selection_stale", "Exact window metadata changed since focus")
            # No pixel digest here: a key targets the window holding focus,
            # not an image. The compositor re-verifies that focus, the seat,
            # grabs and transients at dispatch. A byte-exact digest refused
            # ~60% of advertised focus->key pairs on the GTK picker
            # because a row highlight animates after each key.
            result = self._keyboard_rpc(lease["owner"], "Key", (receipt["binding_id"], keyboard_token, key))
            result.update(target=receipt["target"], keyboard_token=keyboard_token)
            result["postcondition"] = {
                "verified": False, "terminal": False, "retry_allowed": False,
                "mutation_outcome": "applied", "claim_blocker": "native_key_unverified",
            }
            try:
                inventory = self._json(lease["owner"], "ListWindows")
                if inventory["compositor_instance"] != receipt["target"]["compositor_instance"]:
                    raise ValueError("Compositor changed after input")
                present = any(window["target"] == receipt["target"] for window in inventory["windows"])
                result["post_observation"] = {"target_present": present, "windows": inventory["windows"]}
                if present:
                    post_png, post_receipt = self._png(lease["owner"], receipt["binding_id"])
                    return result, post_png, post_receipt
            except Exception as exc:
                result["post_observation_error"] = str(exc)
            return result, None, None
        finally:
            primary_error = sys.exc_info()[0] is not None
            self._deadline = None
            try:
                self._release(lease)
            except Exception as exc:
                if result is not None:
                    result["cleanup_error"] = str(exc)
                elif not primary_error:
                    raise

    def _rpc(self, owner: str, path: str, interface: str, method: str,
             signature: str = "()", values: tuple[Any, ...] = ()) -> Any:
        from gi.repository import Gio, GLib

        if self._a11y is None:
            raise VisualSelectionError("a11y_binding_unavailable", "No bound accessibility connection")
        return self._a11y._connection.call_sync(
            owner, path, interface, method, GLib.Variant(signature, values), None,
            Gio.DBusCallFlags.NONE, self._milliseconds(), None,
        ).unpack()

    def _native_address(self, receipt: dict[str, Any]) -> tuple[str, str]:
        from gi.repository import Gio

        address = receipt["window"].get("a11y_address") or {}
        owner, path = address.get("bus_name"), address.get("object_path")
        if (not isinstance(owner, str) or not Gio.dbus_is_unique_name(owner)
                or not isinstance(path, str) or not path.startswith("/") or path == "/"):
            # Qt announces no per-window AT-SPI root to the compositor: the
            # named-action route does not exist for it, so the refusal must
            # name the one that does.
            raise VisualSelectionError(
                "a11y_binding_unavailable",
                "The retained native surface publishes no exact AT-SPI root; "
                "this toolkit announces none to the compositor, so its commands "
                "are reached through its menus: find role 'menu item' by name, "
                "then act click on the item",
                route="find role 'menu item' by name, then act click",
            )
        return owner, path

    def _connect_a11y(self, receipt: dict[str, Any]) -> str:
        address = self._call("org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus", "GetAddress")[0]
        if self._a11y is not None and self._a11y._address != address:
            self._a11y.close()
            self._a11y = None
        if self._a11y is None:
            self._a11y = MutterWindowCapture(bus_address=address)
        self._a11y._deadline = self._deadline
        self._a11y._connect()
        owner, _ = self._native_address(receipt)
        pid = self._a11y._call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                "org.freedesktop.DBus", "GetConnectionUnixProcessID", (owner,))[0]
        # This checks bus realm/ownership only. It never chooses a window/root.
        if pid != receipt["window"]["pid"]:
            raise VisualSelectionError("a11y_owner_mismatch", "Published accessible owner is not the native surface's process")
        return self._a11y._call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                               "org.freedesktop.DBus", "GetId")[0]

    def _node(self, address: tuple[str, str]) -> dict[str, Any]:
        props = self._rpc(*address, _PROPERTIES, "GetAll", "(s)", (_ACCESSIBLE,))[0]
        interfaces = self._rpc(*address, _ACCESSIBLE, "GetInterfaces")[0]
        rect = None
        if _COMPONENT in interfaces:
            rect = _rect(self._rpc(*address, _COMPONENT, "GetExtents", "(u)", (_WINDOW_COORDS,))[0])
        actions = []
        if _ACTION in interfaces:
            actions = self._rpc(*address, _ACTION, "GetActions")[0]
        state = self._rpc(*address, _ACCESSIBLE, "GetState")[0]
        flags = int(state[0]) | (int(state[1]) << 32)
        if flags & _DEFUNCT:
            raise VisualSelectionError("tree_changed", "Accessible snapshot contains a defunct object")
        return {"parent": tuple(props["Parent"]), "name": props.get("Name", ""),
                "rect": rect, "actions": tuple(tuple(a) for a in actions), "state": flags,
                "child_count": props["ChildCount"]}

    def _tree(self, receipt: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
        root = self._native_address(receipt)
        queue: deque[tuple[tuple[str, str], tuple[str, str] | None]] = deque([(root, None)])
        nodes: dict[tuple[str, str], dict[str, Any]] = {}
        while queue:
            address, parent = queue.popleft()
            if address in nodes or len(nodes) >= _MAX_NODES:
                raise VisualSelectionError("tree_inconclusive", "Accessible tree is cyclic or exceeds the bounded snapshot")
            owner, path = address
            if owner != root[0]:
                raise VisualSelectionError("tree_boundary", "Embedded accessibility buses are not authorized by this surface")
            node = self._node(address)
            if parent is not None and node["parent"] != parent:
                raise VisualSelectionError("tree_changed", "Native child no longer belongs to its observed parent")
            nodes[address] = node
            children = self._rpc(owner, path, _ACCESSIBLE, "GetChildren")[0]
            if len(children) != node["child_count"]:
                raise VisualSelectionError("tree_changed", "Accessible child population changed during observation")
            queue.extend(((child[0], child[1]), address) for child in children)
        if nodes[root]["rect"] is None:
            raise VisualSelectionError("geometry_unproven", "Published accessible root has no component geometry")
        return nodes

    def _recheck_path(self, address: tuple[str, str], root: tuple[str, str],
                      nodes: dict[tuple[str, str], dict[str, Any]]) -> None:
        visited = set()
        while address in nodes and address not in visited:
            if self._node(address) != nodes[address]:
                raise VisualSelectionError("selection_stale", "Selected control or its ancestry changed before dispatch")
            if address == root:
                return
            visited.add(address)
            address = nodes[address]["parent"]
        raise VisualSelectionError("tree_boundary", "Selected control no longer reaches the bound root")

    def _validate_lease(self, lease: dict[str, Any]) -> dict[str, Any]:
        receipt = lease["receipt"]
        current = self._json(lease["owner"], "Validate", (receipt["binding_id"],))
        _binding(current, receipt["target"], receipt["binding_id"])
        for key in ("a11y_address", "buffer", "frame", "pid"):
            if current["window"].get(key) != receipt["window"].get(key):
                raise VisualSelectionError("selection_stale", f"Native {key} changed since capture")
        pin = self._pin()
        if pin != lease["pin"]:
            raise VisualSelectionError("selection_stale", "Compositor owner changed since capture")
        inventory = self._json(lease["owner"], "ListWindows")
        matches = [w for w in inventory["windows"]
                   if w.get("a11y_address") == receipt["window"]["a11y_address"]]
        if (inventory["compositor_instance"] != receipt["target"]["compositor_instance"]
                or len(matches) != 1 or matches[0]["target"] != receipt["target"]):
            raise VisualSelectionError("a11y_binding_ambiguous", "Published AT-SPI root is not unique to the retained native window")
        return current

    def observe(self, target: dict[str, str], timeout: float = 8.0) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
        if self._input_unknown:
            raise VisualSelectionError("input_unknown", "Prior input is unresolved; start no further actions in this session", outcome="unknown")
        superseded = self._discard(by="compositor_capture")
        with self._naming_retired(superseded):
            started = time.monotonic()
            png, receipt = self._capture_window(target, timeout, retain_binding=True)
            self._deadline = started + timeout
            lease: dict[str, Any] = {
                "receipt": receipt, "owner": receipt["compositor"]["broker_owner"],
                "pin": (receipt["compositor"]["broker_owner"], receipt["compositor"]["shell_owner"], receipt["compositor"]["pid"]),
            }
            try:
                lease["a11y_bus_id"] = self._connect_a11y(receipt)
                nodes = self._tree(receipt)
                root = self._native_address(receipt)
                # Validate the transform even before issuing any point authority.
                frame, buffer = receipt["window"]["frame"], receipt["window"]["buffer"]
                _point(receipt, nodes[root]["rect"], frame["x"] - buffer["x"], frame["y"] - buffer["y"])
                second, _ = self._png(lease["owner"], receipt["binding_id"])
                if second != png:
                    raise VisualSelectionError("scene_changed", "Window pixels changed while binding the accessible snapshot")
                self._validate_lease(lease)
                token = str(uuid.uuid4())
                lease.update(kind="image", token=token, nodes=nodes, digest=hashlib.sha256(png).digest())
                self._lease = lease
                selection = {"capture_id": token, "method": "atspi_click",
                             "single_use": True, "coordinate_space": "window_buffer",
                             "a11y_root": receipt["window"]["a11y_address"]}
                if superseded is not None:
                    selection["superseded"] = superseded
                return png, receipt, selection
            except Exception:
                self._release(lease)
                raise
            finally:
                self._deadline = None

    def actions(self, target: dict[str, str], timeout: float = 8.0) -> dict[str, Any]:
        """Advertise exact root actions without capturing or authorizing pixels."""
        if self._input_unknown:
            raise VisualSelectionError("input_unknown", "Prior input is unresolved", outcome="unknown")
        superseded = self._discard(by="compositor_actions")
        with self._naming_retired(superseded):
            target = _target(target)
            if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                    or not math.isfinite(timeout) or not 0 < timeout <= 30):
                raise VisualSelectionError("invalid_timeout", "Action timeout must be finite and in (0, 30]")
            self._deadline = time.monotonic() + timeout
            lease = None
            try:
                self._connect()
                pin = self._pin()
                receipt = self._json(pin[0], "Bind", (json.dumps(target),))
                _binding(receipt, target)
                lease = {"kind": "actions", "receipt": receipt, "owner": pin[0], "pin": pin}
                lease["a11y_bus_id"] = self._connect_a11y(receipt)
                root = self._native_address(receipt)
                node = self._node(root)
                advertised = node["actions"]
                if not advertised:
                    raise VisualSelectionError("native_actions_unavailable", "The exact native root advertises no actions")
                if len(advertised) > 128 or any(
                    len(action) != 3 or not all(isinstance(value, str) for value in action) or not action[0]
                    for action in advertised
                ):
                    raise VisualSelectionError("native_actions_invalid", "Native action catalog is invalid or exceeds 128 entries")
                if len({action[0] for action in advertised}) != len(advertised):
                    raise VisualSelectionError("native_actions_ambiguous", "Native action names are not unique")
                if not node["state"] & _SENSITIVE or not node["state"] & _SHOWING:
                    raise VisualSelectionError("native_root_unavailable", "Native root is not showing and sensitive")
                self._validate_lease(lease)
                if self._node(root) != node:
                    raise VisualSelectionError("selection_stale", "Native root changed during action discovery")
                token = str(uuid.uuid4())
                lease.update(token=token, root_node=node)
                self._lease = lease
                catalog = {
                    "status": "ok", "target": target,
                    "a11y_root": receipt["window"]["a11y_address"],
                    "action_token": token, "single_use": True,
                    "actions": [
                        {"name": name, "description": description, "keybinding": binding}
                        for name, description, binding in advertised
                    ],
                }
                if superseded is not None:
                    catalog["superseded"] = superseded
                return catalog
            except Exception:
                self._release(lease)
                raise
            finally:
                self._deadline = None

    def invoke(self, action_token: str, action: str, timeout: float = 8.0) -> dict[str, Any]:
        """Consume one catalog token; invoke only its exact, unchanged root action."""
        if self._input_unknown:
            raise VisualSelectionError("input_unknown", "Prior input is unresolved", outcome="unknown")
        lease, self._lease = self._lease, None
        if lease is None:
            raise self._consumed("actions", action_token, "Discover fresh native actions before invoking")
        result = None
        dispatch_started = False
        try:
            if lease.get("kind") != "actions" or action_token != lease["token"]:
                error = self._mismatch("actions", action_token, lease, "Action token belongs to another or superseded catalog")
                self._retire(lease, "compositor_invoke")
                raise error
            self._retire(lease, "compositor_invoke")
            if not isinstance(action, str) or not action:
                raise VisualSelectionError("invalid_action", "Use an exact advertised action name")
            if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                    or not math.isfinite(timeout) or not 0 < timeout <= 30):
                raise VisualSelectionError("invalid_timeout", "Action timeout must be finite and in (0, 30]")
            self._deadline = time.monotonic() + timeout
            receipt = lease["receipt"]
            self._validate_lease(lease)
            if self._connect_a11y(receipt) != lease["a11y_bus_id"]:
                raise VisualSelectionError("selection_stale", "Accessibility bus changed since action discovery")
            root = self._native_address(receipt)
            node = self._node(root)
            if node != lease["root_node"]:
                raise VisualSelectionError("selection_stale", "Native root or action catalog changed since discovery")
            indices = [i for i, entry in enumerate(node["actions"]) if entry[0] == action]
            if len(indices) != 1:
                raise VisualSelectionError("action_not_advertised", "The exact action name is not uniquely advertised")
            self._validate_lease(lease)
            if self._node(root) != node:
                raise VisualSelectionError("selection_stale", "Native action changed before dispatch")
            dispatch_started = True
            accepted = self._dispatch_action(root, indices[0], kind=_authority.COMPOSITOR_ACTION)
            if accepted is not True:
                # The DoAction crossed: a real invocation reached the root and
                # the application answered False. The single-use authority is
                # spent over a possibly-partial action, so the session latches
                # shut and the receipt is post-dispatch unknown, never a
                # pre-dispatch refusal inviting a blind replay.
                self._input_unknown = True
                raise VisualSelectionError(
                    "action_rejected", "Native root refused the named action",
                    outcome="unknown", dispatched=True,
                )
            result = {
                "status": "ok", "outcome": "applied", "dispatched": True,
                "method": "atspi_action", "target": receipt["target"],
                "action": action, "action_token": action_token, "verified": False,
                "postcondition": {
                    "verified": False, "terminal": False, "retry_allowed": False,
                    "mutation_outcome": "applied", "claim_blocker": "native_action_unverified",
                },
            }
            orientation = ACTION_ORIENTATION.get(action)
            if orientation is not None:
                result["orientation"] = orientation
            try:
                inventory = self._json(lease["owner"], "ListWindows")
                if inventory["compositor_instance"] != receipt["target"]["compositor_instance"]:
                    raise VisualSelectionError("owner_changed", "Compositor changed after input")
                result["post_observation"] = {"windows": inventory["windows"]}
            except Exception as exc:
                result["post_observation_error"] = str(exc)
            return result
        except (CaptureUnavailableError, VisualSelectionError):
            raise
        except Exception as exc:
            if dispatch_started:
                self._input_unknown = True
            raise VisualSelectionError(
                "native_action_failed", str(exc),
                outcome="unknown" if dispatch_started else "not_applied",
            ) from exc
        finally:
            primary_error = sys.exc_info()[0] is not None
            self._deadline = None
            try:
                self._release(lease)
            except Exception as exc:
                if result is not None:
                    result["cleanup_error"] = str(exc)
                elif not primary_error:
                    raise

    def _dispatch_action(self, address: tuple[str, str], index: int, *, kind: str) -> bool:
        from gi.repository import Gio, GLib

        if self._a11y is None:
            raise VisualSelectionError("a11y_binding_unavailable", "No bound accessibility connection")
        # The DoAction is an effect: admitted by the ambient operation grant
        # before anything is written to the bus. No grant, no dispatch.
        permit = _authority.require_effect(kind, detail=f"DoAction[{index}] via broker a11y")
        parameters = GLib.Variant("(i)", (index,))
        milliseconds = self._milliseconds()  # Expiry here dispatched nothing.
        # The synchronous DoAction is the canonical dispatch boundary: it is
        # marked at invocation, never conditioned on the reply - a DoAction
        # that answers False has still crossed.
        mark()
        try:
            with permit.guarding():
                return self._a11y._connection.call_sync(
                    address[0], address[1], _ACTION, "DoAction", parameters,
                    GLib.VariantType("(b)"), Gio.DBusCallFlags.NONE, milliseconds, None,
                ).unpack()[0]
        except Exception as exc:
            mark_unknown()
            self._input_unknown = True
            raise VisualSelectionError("dispatch_unknown", f"Native action reply was lost: {exc}", outcome="unknown") from exc

    def click(self, capture_id: str, x: Any, y: Any, timeout: float = 8.0) -> tuple[dict[str, Any], bytes | None, dict[str, Any] | None]:
        if self._input_unknown:
            raise VisualSelectionError("input_unknown", "Prior input is unresolved", outcome="unknown")
        lease, self._lease = self._lease, None  # Every attempt consumes authority.
        if lease is None:
            raise self._consumed("image", capture_id, "Capture a fresh image before selecting a point")
        result: dict[str, Any] | None = None
        try:
            if lease.get("kind") != "image" or capture_id != lease["token"]:
                error = self._mismatch("image", capture_id, lease, "Image token belongs to another or superseded observation")
                self._retire(lease, "compositor_click")
                raise error
            self._retire(lease, "compositor_click")
            if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                    or not math.isfinite(timeout) or not 0 < timeout <= 30):
                raise VisualSelectionError("invalid_timeout", "Selection timeout must be finite and in (0, 30]")
            self._deadline = time.monotonic() + timeout
            receipt = lease["receipt"]
            self._validate_lease(lease)
            if self._connect_a11y(receipt) != lease["a11y_bus_id"]:
                raise VisualSelectionError("selection_stale", "Accessibility bus generation changed since capture")
            nodes = self._tree(receipt)
            if nodes != lease["nodes"]:
                raise VisualSelectionError("selection_stale", "Accessible scene changed since the captured image")
            root = self._native_address(receipt)
            wx, wy = _point(receipt, nodes[root]["rect"], x, y)
            candidates = []
            for address, node in nodes.items():
                if node["rect"] is None or not _inside(node["rect"], wx, wy):
                    continue
                indices = [i for i, action in enumerate(node["actions"]) if action[0].casefold() == "click"]
                if len(indices) == 1 and node["state"] & _SENSITIVE and node["state"] & _SHOWING:
                    candidates.append((address, indices[0]))
            if len(candidates) != 1:
                raise VisualSelectionError("point_ambiguous", "Point must identify exactly one enabled native Click action")
            address, index = candidates[0]
            hit = tuple(self._rpc(*root, _COMPONENT, "GetAccessibleAtPoint", "(iiu)", (math.floor(wx), math.floor(wy), _WINDOW_COORDS))[0])
            ancestors = set()
            while hit in nodes and hit not in ancestors:
                ancestors.add(hit)
                if hit == root:
                    break
                hit = nodes[hit]["parent"]
            if address not in ancestors or root not in ancestors:
                raise VisualSelectionError("point_occluded", "Native hit test does not reach the selected control through the bound root")
            fresh, _ = self._png(lease["owner"], receipt["binding_id"])
            if hashlib.sha256(fresh).digest() != lease["digest"]:
                raise VisualSelectionError("selection_stale", "Window pixels changed since the captured image")
            self._validate_lease(lease)
            self._recheck_path(address, root, nodes)
            accepted = self._dispatch_action(address, index, kind=_authority.COMPOSITOR_CLICK)
            if accepted is not True:
                # Same canonical boundary as the catalog invoke: the Click
                # DoAction was really issued and the control refused it, so
                # this is post-dispatch unknown with the session latched.
                self._input_unknown = True
                raise VisualSelectionError(
                    "action_rejected", "Native control refused its Click action",
                    outcome="unknown", dispatched=True,
                )
            result = {"status": "ok", "outcome": "applied", "dispatched": True,
                      "method": "atspi_click", "target": receipt["target"],
                      "control": {"bus_name": address[0], "object_path": address[1], "name": nodes[address]["name"]},
                      "capture_id": capture_id, "verified": False}
            # Observe after dispatch; failure here must never erase known input.
            try:
                inventory = self._json(lease["owner"], "ListWindows")
                if inventory["compositor_instance"] != receipt["target"]["compositor_instance"]:
                    raise VisualSelectionError("owner_changed", "Compositor changed after input")
                present = any(w["target"] == receipt["target"] for w in inventory["windows"])
                result["post_observation"] = {"target_present": present, "windows": inventory["windows"]}
                if present:
                    post_png, post_receipt = self._png(lease["owner"], receipt["binding_id"])
                    result["post_observation"]["pixels_changed"] = hashlib.sha256(post_png).digest() != lease["digest"]
                    return result, post_png, post_receipt
            except Exception as exc:
                result["post_observation_error"] = str(exc)
            return result, None, None
        finally:
            primary_error = sys.exc_info()[0] is not None
            self._deadline = None
            try:
                self._release(lease)
            except Exception as exc:
                # A cleanup failure cannot turn acknowledged/unknown input
                # into a false pre-dispatch refusal.
                if result is not None:
                    result["cleanup_error"] = str(exc)
                elif not primary_error:
                    raise
