"""
Window management mixin for the Windows backend.

Parallel to ``src/backends/linux/windows.py``. Houses the
Win32 window-ref path: launch, find/resolve/activate window,
list desktop windows, native owner/foreground lookups, modal
detection, window-type normalization, and the typed
``WindowRef`` records the driver consumes cross-platform.

The mixin is **stateful**: ``find_window`` adopts a window
into ``self._window``; subsequent actions target that window.
Native HWND lookups live in ``_helpers`` and are called via
module-qualified access so existing tests can monkeypatch
``src.backends.win._helpers._native_owner_window``.
"""
from __future__ import annotations
import hashlib
import os

import re
import subprocess
import time
from collections.abc import Sequence
from typing import Any, Dict, List, Optional

from ...platform import authority
from ...platform.contracts import ApplicationIdentity, WindowRef
from ...platform.dispatch_scope import YES, current_evidence, current_scope, mark
from .. import MirrorWindowRefused
from . import _helpers
from .owned_process import WindowsOwnedProcessTree

#: What a top-level window switch produces on the window itself: its activation (SetActive, the native
#: foreground request), the restore that activation may need (ShowWindow), and its focus.
_TOP_LEVEL_FOCUS = frozenset({authority.FOCUS_ACTIVATE, authority.UIA_WINDOW, authority.UIA_FOCUS})
_WINDOW_FOCUS = frozenset({authority.UIA_FOCUS})


class WindowMixin:
    """Window discovery, adoption, activation, and metadata on Windows."""

    # ── Launch / window management ───────────────────────────────────

    def launch(
        self,
        exe: str,
        wait: float = 3.0,
        env: Optional[Dict[str, str]] = None,
        arguments: Optional[Sequence[str]] = None,
    ) -> int:
        """Launch without activation inside one exact owned Job Object."""
        receipt = self.launch_owned(
            exe,
            arguments=arguments or (),
            wait=wait,
            env=env,
        )
        return int(receipt["root_pid"])

    def launch_owned(
        self,
        exe: str,
        *,
        arguments: Sequence[str] = (),
        wait: float = 0.0,
        env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Create a suspended, job-bound process tree and return provenance."""
        previous = getattr(self, "_owned_process_tree", None)
        if previous is not None:
            previous_status = previous.status()
            active = list(
                (previous_status.get("job") or {}).get("process_ids") or []
            )
            if active:
                raise RuntimeError(
                    "an owned Windows launch is still active; close it before "
                    "starting another"
                )
            previous.close(timeout=0.0, force=False)
            self._owned_process_tree = None

        tree = WindowsOwnedProcessTree.launch(
            exe,
            arguments=arguments,
            environment=env,
        )
        self._owned_process_tree = tree
        self._launch_pid = tree.root_pid
        self._pid = tree.root_pid
        provenance = dict(getattr(self, "_pid_provenance", {}) or {})
        provenance["launch_pid"] = (
            "CreateProcessW suspended + Job Object before ResumeThread"
        )
        self._pid_provenance = provenance
        if wait > 0:
            time.sleep(wait)
        return tree.status()

    def owned_launch_status(self) -> Optional[Dict[str, Any]]:
        """Return the current exact Job Object process set, if VTCU launched one."""
        tree = getattr(self, "_owned_process_tree", None)
        return tree.status() if tree is not None else None

    def close_owned_launch(
        self,
        *,
        timeout: float = 5.0,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Close only VTCU-owned descendants and release the private job."""
        tree = getattr(self, "_owned_process_tree", None)
        if tree is None:
            return {
                "status": "closed",
                "already_closed": True,
                "remaining_process_ids": [],
                "forced": False,
            }
        receipt = tree.close(timeout=timeout, force=force)
        if receipt.get("status") == "closed":
            self._owned_process_tree = None
            self._pid = None
            self._launch_pid = None
            self._agent_pid = None
            self._clear_window_binding()
        return receipt

    def _window_controls(self) -> List[Any]:
        """Enumerate desktop roots plus direct UIA-owned native windows."""
        root = self._uia().GetRootControl()
        top_level = list(root.GetChildren())
        controls: List[Any] = []
        seen: set[str] = set()

        def add(control: Any) -> None:
            try:
                window_id = int(control.NativeWindowHandle)
            except Exception:
                return
            if window_id <= 0 or str(window_id) in seen:
                return
            seen.add(str(window_id))
            controls.append(control)

        for control in top_level:
            add(control)
            try:
                children = control.GetChildren()
            except Exception:
                continue
            for child in children:
                try:
                    if (
                        str(child.ControlTypeName or "") == "WindowControl"
                        and _helpers._native_owner_window(
                            child.NativeWindowHandle
                        )
                        is not None
                    ):
                        add(child)
                except Exception:
                    continue
        return controls

    def _bind_window(self, control: Any) -> None:
        """Adopt one HWND/PID and advance the process-local window generation."""
        hwnd = int(getattr(control, "NativeWindowHandle"))
        pid = int(getattr(control, "ProcessId"))
        if hwnd <= 0 or pid <= 0:
            raise RuntimeError("Windows attachment requires positive HWND/PID")
        identity = (hwnd, pid)
        if identity != getattr(self, "_window_identity", None):
            self.window_generation = int(getattr(self, "window_generation", 0)) + 1
        self._window_identity = identity
        self._window = control
        self._window_pid = pid
        self._pid = pid

    def _clear_window_binding(self) -> None:
        self._window = None
        self._window_pid = None
        self._window_identity = None

    #: What a target selection provisionally replaces on this backend: the window ``_bind_window`` adopts, its
    #: identity and generation, and the PID facts the session's attach sets beside it.
    _BINDING_FIELDS = ("_window", "_window_pid", "_window_identity", "window_generation", "_pid", "_agent_pid",
                       "_pid_provenance")

    def _snapshot_binding(self) -> Dict[str, Any]:
        """Capture the binding a target selection may provisionally replace.

        The session snapshots it before an ``attach`` or a selecting ``act`` and restores it with
        :meth:`_restore_binding` when the selection does not reach its success boundary, as for the Linux backend.
        Without it a refused attach whose switch had already adopted the window kept that window adopted under a
        reply that said the prior binding was preserved, and the next effect reached the refused window.
        """
        snapshot = {field: getattr(self, field, None) for field in self._BINDING_FIELDS}
        snapshot["window_generation"] = int(snapshot["window_generation"] or 0)
        snapshot["_pid_provenance"] = dict(snapshot["_pid_provenance"] or {})
        return snapshot

    def _restore_binding(self, snapshot: Dict[str, Any]) -> None:
        """Put back a binding :meth:`_snapshot_binding` captured; keys that are not this backend's are ignored."""
        for field in self._BINDING_FIELDS:
            if field in snapshot:
                value = snapshot[field]
                setattr(self, field, dict(value or {}) if field == "_pid_provenance" else value)


    def find_window(
        self,
        title: Optional[str] = None,
        title_re: Optional[str] = None,
        automation_id: Optional[str] = None,
        class_name: Optional[str] = None,
        **_: Any,
    ) -> None:
        """Attach to a top-level window by any combination of criteria."""
        deadline = time.time() + 10.0
        self._ambiguous_title_matches: List[Dict[str, Any]] = []
        while time.time() < deadline:
            matches = []
            for child in self._window_controls():
                if self._pid and child.ProcessId != self._pid:
                    continue
                if title and child.Name != title:
                    continue
                if title_re and not re.search(title_re, child.Name or ""):
                    continue
                if automation_id and child.AutomationId != automation_id:
                    continue
                if class_name and child.ClassName != class_name:
                    continue
                matches.append(child)
            if len(matches) == 1:
                # A selection that resolved to a WSLg mirror is refused before it is adopted.
                _helpers._refuse_wslg_mirror(matches[0])
                self._bind_window(matches[0])
                return
            if len(matches) > 1:
                self._ambiguous_title_matches = [
                    {
                        "window_id": getattr(child, "NativeWindowHandle", None),
                        "pid": int(child.ProcessId),
                        "title": child.Name or "",
                    }
                    for child in matches
                ]
                choices = ", ".join(
                    str(item["window_id"])
                    for item in self._ambiguous_title_matches
                )
                raise RuntimeError(
                    "Window query is ambiguous "
                    f"({choices}); attach by native window_id"
                )
            time.sleep(0.5)

        raise RuntimeError(
            f"Window not found (title={title}, title_re={title_re}, "
            f"automation_id={automation_id}, class_name={class_name}, "
            f"pid={self._pid})"
        )

    def resolve_window(
        self,
        title: str = "",
        title_re: str = "",
        pid: Optional[int] = None,
        **_: Any,
    ) -> List[WindowRef]:
        """Read-only UIA top-level window resolution."""
        target_pid = pid if pid is not None else self._pid
        refs: List[WindowRef] = []
        foreground = _helpers._native_foreground_window()
        for child in self._window_controls():
            try:
                if target_pid and int(child.ProcessId) != int(target_pid):
                    continue
                child_title = child.Name or ""
                if title and child_title != title:
                    continue
                if title_re and not re.search(title_re, child_title):
                    continue
                record = self._window_record(
                    child, foreground_window=foreground
                )
                geometry = record.get("geometry") or {}
                refs.append(
                    WindowRef(
                        platform="win32",
                        native_id=str(record.get("window_id") or ""),
                        pid=int(child.ProcessId),
                        title=child_title,
                        bbox={
                            "left": int(geometry.get("x", 0)),
                            "top": int(geometry.get("y", 0)),
                            "width": int(geometry.get("width", 0)),
                            "height": int(geometry.get("height", 0)),
                        },
                        owner=(
                            str(record.get("transient_for"))
                            if record.get("transient_for") is not None
                            else None
                        ),
                        modal=bool(record.get("modal", False)),
                        focused=bool(record.get("focused", False)),
                        source="uia",
                        generation=int(getattr(self, "window_generation", 0)),
                    )
                )
            except Exception:
                continue
        return refs

    def activate_window(self, ref: WindowRef) -> None:
        """Adopt and focus a resolved Win32/UIA window."""
        for child in self._window_controls():
            try:
                if str(getattr(child, "NativeWindowHandle", "")) != ref.native_id:
                    continue
                # A WSLg mirror is refused before the window is decided.
                _helpers._refuse_wslg_mirror(child)
                # Focusing a top-level window runs whatever its
                # application does on activation. In a restricting operation
                # the window is decided before it is adopted, and its focus
                # enters only where the operation's effect boundary
                # establishes its effects disjoint from the protected
                # container (re-read at the focus's own entry).
                verdict = self._protected_recipient(child, "activate_window", _WINDOW_FOCUS, window=True)
                self._bind_window(child)
                # A real focus mutation, and the only unmarked one left in
                # this module: `switch_window` marks its own SetFocus and
                # this sibling did not. Ownership is inherited, because an
                # `attach` that adopts a window IS the requested mutation
                # while an outer command using it to prepare a target is
                # not - the call site decides, not this helper. It focuses
                # the top-level window itself, never an element in it.
                _helpers._dispatch_leg(
                    YES, "uia.SetFocus", detail="activate_window", window=True, recipient=verdict, target=child
                )
                # Admitted: dispatched from here, never ahead of the guard.
                mark()
                child.SetFocus()
                return
            except Exception as exc:
                if _helpers._is_protected_refusal(exc) or isinstance(exc, MirrorWindowRefused):
                    # Refused before entry: never read as a window that went away.
                    raise
                continue
        raise RuntimeError(f"Window no longer exists: {ref.native_id}")

    @staticmethod
    def _window_is_modal(control: Any) -> bool:
        """Read UIA WindowPattern.IsModal with conservative fallback."""
        try:
            value = getattr(control.GetWindowPattern(), "IsModal", False)
            return bool(value() if callable(value) else value)
        except Exception:
            return False

    @staticmethod
    def _window_type(control: Any) -> str:
        """Normalize top-level UIA popup controls to the scene vocabulary."""
        try:
            control_type = str(control.ControlTypeName or "").casefold()
        except Exception:
            control_type = ""
        try:
            class_name = str(control.ClassName or "").casefold()
        except Exception:
            class_name = ""
        combined = f"{control_type} {class_name}"
        if "tooltip" in combined or "tool tip" in combined:
            return "tooltip"
        if "combolbox" in combined or "combo popup" in combined:
            return "combo"
        if "menu" in control_type or "#32768" in class_name:
            return "popup_menu"
        return "normal"

    def _window_record(
        self,
        control: Any,
        *,
        foreground_window: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Uniform native identity/owner/modal/type record for one control."""
        rect = control.BoundingRectangle
        window_id = getattr(control, "NativeWindowHandle", None)
        focused = bool(getattr(control, "HasKeyboardFocus", False))
        if foreground_window is not None and window_id is not None:
            focused = str(window_id) == str(foreground_window)
        pid = int(control.ProcessId)
        window_class = (
            str(getattr(control, "ClassName", "") or "")
            or _helpers._native_window_class(window_id)
        )
        return {
            "window_id": window_id,
            "pid": pid,
            "pid_source": "uia",
            "process_name": _helpers._native_process_name(pid),
            "title": control.Name or "",
            "automation_id": control.AutomationId or "",
            "window_class": window_class or None,
            "kind": _helpers._window_kind(_helpers._exact_window_class(control)),
            "focused": focused,
            "modal": self._window_is_modal(control),
            "transient_for": _helpers._native_owner_window(window_id),
            "window_type": self._window_type(control),
            "geometry": {
                "x": rect.left,
                "y": rect.top,
                "width": rect.right - rect.left,
                "height": rect.bottom - rect.top,
            },
            "generation": int(getattr(self, "window_generation", 0)),
        }

    def get_window_info(self) -> Dict[str, Any]:
        """Return native identity, ownership, modality, and type metadata."""
        info: Dict[str, Any] = {"pid": self._pid}
        if self._window:
            try:
                info.update(
                    self._window_record(
                        self._window,
                        foreground_window=_helpers._native_foreground_window(),
                    )
                )
            except Exception:
                pass
        title = str(info.get("title") or "")
        window_pid = (
            int(info["pid"]) if info.get("pid") is not None else None
        )
        identity = ApplicationIdentity(
            window_id=(
                str(info.get("window_id"))
                if info.get("window_id") is not None
                else None
            ),
            title=title,
            launch_pid=getattr(self, "_launch_pid", None),
            agent_pid=getattr(self, "_agent_pid", None),
            window_pid=window_pid,
            provenance={
                **(
                    {"window_pid": "Win32/UIA ProcessId"}
                    if window_pid is not None
                    else {}
                ),
                **(
                    {
                        "launch_pid": (
                            "CreateProcessW suspended + Job Object before "
                            "ResumeThread"
                            if getattr(self, "_owned_process_tree", None)
                            is not None
                            else "subprocess.Popen"
                        )
                    }
                    if getattr(self, "_launch_pid", None) is not None
                    else {}
                ),
            },
        )
        info["identity"] = identity.to_dict()
        return info

    def list_desktop_windows(self) -> List[Dict[str, Any]]:
        """List all UIA top-level windows without requiring attachment."""
        windows: List[Dict[str, Any]] = []
        foreground_window = _helpers._native_foreground_window()
        launch = self.owned_launch_status()
        launch_job = (launch or {}).get("job") or {}
        owned_pids = {int(pid) for pid in launch_job.get("process_ids") or []}
        activation = (
            self.active_activation_status()
            if hasattr(self, "active_activation_status")
            else None
        )
        act_bound_hwnds = {
            int(item.get("window_id") or 0)
            for item in (activation or {}).get("bound_windows") or []
            if isinstance(item, dict)
        }
        act_created_hwnds = {
            int(item.get("window_id") or 0)
            for item in (activation or {}).get("created_windows") or []
            if isinstance(item, dict)
        }
        for child in self._window_controls():
            try:
                item = self._window_record(
                    child, foreground_window=foreground_window
                )
                item["attach"] = {"window_id": item.get("window_id")}
                if int(item.get("pid") or 0) in owned_pids:
                    item["launch"] = {
                        "launch_id": launch.get("launch_id"),
                        "root_pid": launch.get("root_pid"),
                        "owned": True,
                    }
                if activation is not None:
                    window_id = int(item.get("window_id") or 0)
                    if window_id in act_bound_hwnds:
                        item["activation"] = {
                            "activation_id": activation.get("activation_id"),
                            "lifecycle": activation.get("lifecycle"),
                            "owned": False,
                            "created_by_activation": window_id in act_created_hwnds,
                        }
                windows.append(item)
            except Exception:
                continue
        return windows



    def list_windows(self) -> List[Dict[str, Any]]:
        """List every native window owned by the attached process."""
        windows = self.list_desktop_windows()
        if not self._pid:
            return [] if self._window is None else [
                item
                for item in windows
                if str(item.get("window_id"))
                == str(getattr(self._window, "NativeWindowHandle", ""))
            ]
        return [
            item for item in windows
            if item.get("pid") == self._pid
        ]

    def switch_window(
        self,
        window_id: Any = None,
        title: str = "",
        title_re: str = "",
        active: bool = False,
        index: int = 0,
        *,
        expected_title: Optional[str] = None,
        expected_title_re: Optional[str] = None,
        **_: Any,
    ) -> str:
        """Attach + focus a top-level window by id, title, or active.

        ``title``/``title_re`` select the window. ``expected_title``/``expected_title_re`` are an attach's explicit
        title constraints on the window its native identity (``window_id`` or ``active``) selected: decided on that
        window's own title before anything adopts, admits, marks or activates it, so a window that does
        not carry the title is refused with nothing sent to it.
        """
        matches: List[Any] = []
        titles: List[str] = []
        if active:
            window_id = _helpers._native_foreground_window()
        for child in self._window_controls():
            try:
                if (
                    window_id is None
                    and not active
                    and self._pid
                    and child.ProcessId != self._pid
                ):
                    continue
                native_id = getattr(child, "NativeWindowHandle", None)
                child_title = child.Name or ""
                if window_id is not None and str(native_id) != str(window_id):
                    continue
                if title and child_title != title:
                    continue
                if title_re and not re.search(title_re, child_title):
                    continue
                matches.append(child)
                titles.append(child_title)
            except Exception:
                continue
        if index < 0 or index >= len(matches):
            raise RuntimeError(
                f"Window not found (window_id={window_id!r}, title={title!r}, "
                f"title_re={title_re!r}, index={index})"
            )
        window = matches[index]
        # The selected window's own Win32 class is read here, and a WSLg RAIL mirror is refused before
        # the title constraint or anything else decides, adopts, marks or activates it - by HWND, by title or as
        # the foreground window alike, and whether or not any inventory ever listed it.
        _helpers._refuse_wslg_mirror(window)
        # The attach's title constraint is decided on the title read with the window its native identity
        # selected - before the protected-recipient gate decides the window and before anything adopts, admits, marks or activates it. Deciding
        # it after the activation (the session's own check, which stays for a window that retitles itself once
        # activated) refused an attach whose SetActive and SetForegroundWindow had already moved the foreground.
        window_title = titles[index]
        if (expected_title is not None and window_title != expected_title) or (
            expected_title_re is not None and re.search(expected_title_re, window_title) is None
        ):
            raise RuntimeError("explicit title constraint does not match the selected native window")
        # Activating or focusing a top-level window runs whatever its
        # application does on activation, and no position of the window - it
        # holds the protected container - establishes that disjoint from it.
        # In a restricting operation the window is decided before it is
        # adopted, and each primitive below enters only where the operation's
        # effect boundary establishes its effects disjoint, re-read at that
        # primitive's own entry; a refusal adopts, marks and enters nothing.
        verdict = self._protected_recipient(window, "switch_window", _TOP_LEVEL_FOCUS, window=True)
        self._bind_window(window)
        scope = current_scope()
        baseline = len(scope) if scope is not None else 0
        owned_tree = getattr(self, "_owned_process_tree", None)
        allow_activation = getattr(owned_tree, "allow_activation", None)
        if callable(allow_activation):
            allow_activation()
        # UIA ``SetFocus`` can move keyboard focus inside a background
        # top-level window without changing Win32 foreground ownership.  A
        # platform switch (and, in particular, the federated correlation
        # challenge) needs the stronger native transition.  uiautomation's
        # TopLevel.SetActive wraps ShowWindow/SetForegroundWindow; retain the
        # older SetFocus call as the control-level follow-up.
        set_active = getattr(self._window, "SetActive", None)
        if callable(set_active):
            _helpers._dispatch_leg(YES, "uia.TopLevel.SetActive", detail="switch_window", recipient=verdict,
                                   window=True, target=self._window)
            # Admitted, and marked at invocation: the OS may refuse foreground
            # (the caller re-proves it from a fresh inventory) but the attempt
            # crossed. Never ahead of the guard.
            mark()
            try:
                set_active(waitTime=0)
            except TypeError:
                set_active()
            except Exception:
                # The caller verifies foreground authority from a fresh
                # native inventory.  Do not turn an OS focus refusal into a
                # false success here, but preserve attach compatibility.
                pass
        # _native_activate_window marks its own SetForegroundWindow dispatch,
        # and passes a protected-scope refusal through typed.
        native_activation = _helpers._native_activate_window(
            getattr(self._window, "NativeWindowHandle", None), recipient=verdict, target=self._window
        )
        try:
            # The top-level window itself, never an element in it.
            _helpers._dispatch_leg(YES, "uia.SetFocus", detail="switch_window", window=True, recipient=verdict,
                                   target=self._window)
            # Admitted: dispatched from here, never ahead of the guard.
            mark()
            self._window.SetFocus()
        except Exception as exc:
            if _helpers._is_protected_refusal(exc):
                # A protected-scope refusal is never swallowed: it ends the switch.
                raise
            if verdict is not None and current_evidence(since=baseline).dispatched is False:
                # In a restricting operation a switch none of whose
                # primitives entered is this refusal, never a success - the
                # follow-up focus is not swallowed into an applied switch.
                raise
        self._last_window_activation = {
            "method": "win32_set_foreground+uia_focus",
            "native_dispatch_accepted": native_activation,
        }
        return "uia:window_active_focus"

    def close_app(self) -> None:
        if getattr(self, "_owned_process_tree", None) is not None:
            self.close_owned_launch(timeout=1.0, force=True)
            return
        if self._pid:
            # Terminating the attached application has no gate that
            # could present an effect boundary for it, so a restricting
            # operation refuses it here - before its mark, and with the process
            # and the binding left as they were.
            _helpers._refuse_ungated("win32.taskkill")
            try:
                # Marked at invocation: whether taskkill actually terminates
                # the tree is a postcondition, not the dispatch fact.
                mark()
                _helpers._dispatch_leg(YES, "win32.taskkill", detail="close_app /F")
                subprocess.run(
                    ["taskkill", "/PID", str(self._pid), "/F"],
                    capture_output=True, timeout=5,
                )
            except Exception:
                pass
            finally:
                self._pid = None
                self._launch_pid = None
                self._agent_pid = None
                self._clear_window_binding()

    def close_platform_services(self) -> None:
        """Reap every descendant still owned by this backend's private job."""
        if getattr(self, "_owned_process_tree", None) is not None:
            receipt = self.close_owned_launch(timeout=1.0, force=True)
            if receipt.get("status") != "closed":
                raise RuntimeError(
                    "owned Windows process tree remained live during teardown: "
                    f"{receipt}"
                )
        broker = getattr(self, "_capture_broker", None)
        if broker is not None:
            broker.close()
            self._capture_broker = None

    def qualification_read_text(self) -> Dict[str, Any]:
        """Read exact current-window UIA TextPattern text for native qualification."""
        if os.environ.get("VTCU_QUALIFICATION_NATIVE_READBACK") != "1":
            raise RuntimeError("native qualification readback is disabled")
        if self._window is None:
            raise RuntimeError("native qualification readback requires attachment")
        pending = [self._window]
        visited = 0
        while pending and visited < 1024:
            control = pending.pop(0)
            visited += 1
            getter = getattr(control, "GetTextPattern", None)
            if callable(getter):
                try:
                    pattern = getter()
                    document_range = getattr(pattern, "DocumentRange", None)
                    text_getter = getattr(document_range, "GetText", None)
                    if callable(text_getter):
                        text = str(text_getter(-1))
                        if text:
                            encoded = text.encode("utf-8")
                            return {
                                "status": "ok",
                                "provider": "UIAutomation TextPattern.DocumentRange",
                                "window_id": int(
                                    getattr(
                                        self._window,
                                        "NativeWindowHandle",
                                        0,
                                    )
                                    or 0
                                ),
                                "text": text,
                                "text_bytes": len(encoded),
                                "text_sha256": hashlib.sha256(encoded).hexdigest(),
                                "controls_visited": visited,
                            }
                except Exception:
                    pass
            children_getter = getattr(control, "GetChildren", None)
            if callable(children_getter):
                try:
                    children = children_getter()
                    if isinstance(children, list):
                        pending.extend(children)
                except Exception:
                    pass
        raise RuntimeError("attached window exposes no readable UIA TextPattern")

    def close_window(self) -> None:
        if self._window:
            # Alt+F4 is keyboard input to whatever holds the
            # focus; a restricting operation refuses it before its mark.
            _helpers._refuse_unaddressed("uia.SendKeys")
            try:
                # Marked at invocation: the Alt+F4 keystrokes are the dispatch
                # whether or not the window answers them.
                mark()
                _helpers._dispatch_leg(YES, "uia.SendKeys", detail="close_window {Alt}{F4}")
                self._window.SendKeys("{Alt}{F4}")
            except Exception:
                pass

    def maximize(self) -> None:
        if self._window:
            # A window's state is changed through its application's
            # handlers, and this sink has no gate that could present an effect
            # boundary for it: a restricting operation refuses it before its
            # mark.
            _helpers._refuse_ungated("uia.SetWindowState")
            try:
                mark()
                _helpers._dispatch_leg(YES, "uia.SetWindowState", detail="maximize")
                self._window.SetWindowState("Maximized")
            except Exception:
                pass

    def resize_window(self, width: int, height: int) -> str:
        """Resize the managed window via TransformPattern. Returns 'transform_pattern'."""
        if not self._window:
            raise RuntimeError("No window attached. Use 'find_window' action first.")
        try:
            pattern = self._window.GetTransformPattern()
        except Exception as exc:
            raise RuntimeError(
                f"Window exposes no TransformPattern: {exc}"
            ) from exc
        if not pattern:
            raise RuntimeError("Window exposes no TransformPattern")
        # No gate presents an effect boundary for a window's size, so
        # in a restricting operation this leg's guard refuses it, unmarked.
        _helpers._dispatch_leg(YES, "uia.TransformPattern.Resize", detail="resize_window")
        # Admitted: dispatched from here, never ahead of the guard.
        mark()
        pattern.Resize(int(width), int(height))
        return "transform_pattern"
