"""Windows text transactions: one native control, one write, complete readback.

UIA Value/Text patterns are content authority. Scintilla uses literal WM_SETTEXT
and complete WM_GETTEXT document readback; arbitrary window captions and Names
are not content. Only CRLF/LF equivalence is allowed when comparing text.
"""
from __future__ import annotations

import ctypes
import math
import re
import os
import time
from typing import Any, Optional

from ...platform import authority
from ...platform.contracts import AuthorityRefusedError, InputError
from ...platform.dispatch_scope import mark
from . import _helpers

# Shared with discovery: navigation advertises only the native adapter that
# this transaction can actually bind and read back; it does not grant dispatch.
NATIVE_TEXT_CLASS = "Scintilla"
# RichEdit documents own a native text window, so they accept the same literal
# WM_SETTEXT transaction Scintilla uses. Notepad 11's editor is one
# (`RichEditD2DPT`, its own HWND) and is why this set exists: its UIA
# `ValuePattern.SetValue` never returns for a multi-line payload, while
# WM_SETTEXT applies atomically and reads back byte-exact.
# Plain `Edit` is deliberately absent: multi-line SetValue is proven working
# there and needs no new route.
_RICH_TEXT_WINDOW_CLASSES = frozenset({"RichEditD2DPT", "RichEdit20W", "RichEdit50W"})
_NEWLINES = re.compile(r"\r\n|\r")
_MAX_TEXT_UNITS = (1 << 19) - 1  # At most 1 MiB including the UTF-16 terminator.


class _ComboBoxInfo(ctypes.Structure):
    """Win32 COMBOBOXINFO, with fixed-width DWORD/RECT fields on every host."""

    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("rcItem", ctypes.c_int32 * 4),
        ("rcButton", ctypes.c_int32 * 4),
        ("stateButton", ctypes.c_uint32),
        ("hwndCombo", ctypes.c_void_p),
        ("hwndItem", ctypes.c_void_p),
        ("hwndList", ctypes.c_void_p),
    ]


_USER32 = ctypes.WinDLL("user32", use_last_error=True) if os.name == "nt" else None
_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True) if os.name == "nt" else None
if _KERNEL32 is not None:
    _KERNEL32.GetACP.argtypes = []
    _KERNEL32.GetACP.restype = ctypes.c_uint

# Scintilla's Windows CodePageOfDocument uses STYLE_DEFAULT's character set
# outside UTF-8 mode. DEFAULT, SYMBOL and unknown charsets use the document page.
_SCINTILLA_CHARSET_CODECS = {
    0: "cp1252", 186: "cp1257", 136: "cp950", 238: "cp1250", 134: "cp936",
    161: "cp1253", 129: "cp949", 77: "mac_roman", 255: "cp437", 204: "cp1251",
    128: "cp932", 162: "cp1254", 130: "cp1361", 177: "cp1255", 178: "cp1256",
    163: "cp1258", 222: "cp874", 1000: "iso8859_15",
}
if _USER32 is not None:
    _USER32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    _USER32.GetWindowThreadProcessId.restype = ctypes.c_ulong
    _USER32.GetClassNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
    _USER32.GetClassNameW.restype = ctypes.c_int
    _USER32.IsChild.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _USER32.IsChild.restype = ctypes.c_int
    _USER32.IsWindowUnicode.argtypes = [ctypes.c_void_p]
    _USER32.IsWindowUnicode.restype = ctypes.c_int
    _USER32.GetParent.argtypes = [ctypes.c_void_p]
    _USER32.GetParent.restype = ctypes.c_void_p
    _USER32.SendMessageTimeoutW.argtypes = [
        ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_size_t),
    ]
    _USER32.SendMessageTimeoutW.restype = ctypes.c_ssize_t


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if not remaining > 0:
        raise TimeoutError("native text transaction deadline exceeded")
    return remaining


def _native_pid(hwnd: int) -> int:
    if _USER32 is None or not hwnd:
        raise RuntimeError("native HWND ownership unavailable")
    pid = ctypes.c_ulong()
    if not _USER32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)):
        raise RuntimeError("native text HWND disappeared")
    return pid.value


def _identity(backend: Any, control: Any) -> tuple[Any, ...]:
    window = backend._window
    hwnd, pid = int(control.NativeWindowHandle or 0), int(control.ProcessId)
    root_hwnd, root_pid = int(window.NativeWindowHandle), int(window.ProcessId)
    runtime_id = tuple(control.GetRuntimeId())
    root_runtime_id = tuple(window.GetRuntimeId())
    if not runtime_id or not root_runtime_id or pid <= 0 or pid != root_pid:
        raise RuntimeError("text control has no exact attached-window identity")
    if _native_pid(root_hwnd) != root_pid or (hwnd and _native_pid(hwnd) != pid):
        raise RuntimeError("native text process ownership changed")
    # Names (and window titles) can change with text; they are not identity.
    return (root_hwnd, root_pid, root_runtime_id, backend.window_generation,
            hwnd, pid, runtime_id, str(control.ClassName))


def _send(hwnd: int, message: int, count: int, buffer: Any, deadline: float) -> int:
    if _USER32 is None:
        raise RuntimeError("native text messages unavailable")
    timeout_ms = max(1, int(_remaining(deadline) * 1000))
    result = ctypes.c_size_t()
    # Abort hung receivers and detect exit; never treat a failed call as empty.
    if not _USER32.SendMessageTimeoutW(
        hwnd, message, count, buffer, 0x22, timeout_ms, ctypes.byref(result),
    ):
        raise RuntimeError("native text message failed or timed out")
    return result.value


def _require_native_text(hwnd: int, root_hwnd: int) -> None:
    if _USER32 is None:
        raise RuntimeError("native text messages unavailable")
    native_class = ctypes.create_unicode_buffer(256)
    if not _USER32.GetClassNameW(hwnd, native_class, 256):
        raise RuntimeError("native text class unavailable")
    if (native_class.value != NATIVE_TEXT_CLASS or not _USER32.IsWindowUnicode(hwnd)
            or not _USER32.IsChild(root_hwnd, hwnd)):
        raise RuntimeError("HWND has no qualified native document-text interface")


def _scintilla_state(hwnd: int, root_hwnd: int, deadline: float) -> tuple[int, int]:
    _require_native_text(hwnd, root_hwnd)
    if _send(hwnd, 2140, 0, None, deadline):  # SCI_GETREADONLY
        raise RuntimeError("native text document is read-only")
    page = _send(hwnd, 2137, 0, None, deadline)  # SCI_GETCODEPAGE
    if page not in {0, 65001, 932, 936, 949, 950, 1361}:
        raise RuntimeError("native text document code page is unsupported")
    charset = _send(hwnd, 2490, 32, None, deadline) if page != 65001 else 0
    return page, charset  # SCI_STYLEGETCHARACTERSET(STYLE_DEFAULT)


def _scintilla_buffer(text: str, state: tuple[int, int]) -> Any:
    page, charset = state
    if page == 65001:
        payload = text.encode("utf-8")
    else:
        codec = _SCINTILLA_CHARSET_CODECS.get(charset)
        if codec is None:
            if not page:
                if _KERNEL32 is None:
                    raise RuntimeError("native ANSI code page unavailable")
                page = int(_KERNEL32.GetACP())
            codec = f"cp{page}"
        payload = text.encode(codec, errors="strict")
        if payload.decode(codec, errors="strict") != text:
            raise RuntimeError("text cannot round-trip through the native document encoding")
    # The Unicode-window WM_SETTEXT marshaler copies 16-bit words, but Scintilla
    # consumes char* in its document encoding. Do NOT encode the payload as
    # UTF-16: retain bytes and add an aligned whole-word NUL after the C string.
    # A system message lets user32 own the receiver's copy even on timeout;
    # private SCI_* pointer messages would require unsafe remote-buffer lifetime.
    return ctypes.create_string_buffer(payload, len(payload) + 2 + (len(payload) & 1))


def _native_read(hwnd: int, root_hwnd: int, deadline: float) -> str:
    _require_native_text(hwnd, root_hwnd)
    length = _send(hwnd, 0xE, 0, None, deadline)
    if length > _MAX_TEXT_UNITS:
        raise RuntimeError("native text exceeds bounded readback capacity")
    buffer = ctypes.create_unicode_buffer(length + 1)
    copied = _send(hwnd, 0xD, length + 1, ctypes.cast(buffer, ctypes.c_void_p), deadline)
    after = _send(hwnd, 0xE, 0, None, deadline)
    text = buffer.value
    if copied != length or after != length or len(text.encode("utf-16-le")) // 2 != copied:
        raise RuntimeError("native text changed or was truncated during readback")
    return text


def _combo_edit_pair(
    hwnd: int, root_hwnd: int, expected_pid: int, deadline: float,
) -> tuple[int, int] | None:
    """Bind only a standard combo's reported Edit child, never a descendant search."""
    if _USER32 is None or not hwnd:
        return None
    native_class = ctypes.create_unicode_buffer(256)
    if not _USER32.GetClassNameW(hwnd, native_class, 256):
        raise RuntimeError("native text class unavailable")
    targeted_edit = native_class.value == "Edit"
    if targeted_edit:
        parent = int(_USER32.GetParent(hwnd) or 0)
        if not parent or not _USER32.GetClassNameW(parent, native_class, 256):
            raise RuntimeError("native edit parent unavailable")
        if native_class.value != "ComboBox":
            return None
    elif native_class.value == "ComboBox":
        parent = hwnd
    else:
        return None
    if (_native_pid(parent) != expected_pid or not _USER32.IsWindowUnicode(parent)
            or (parent != root_hwnd and not _USER32.IsChild(root_hwnd, parent))):
        raise RuntimeError("combo parent is outside the native text authority")
    info = _ComboBoxInfo(cbSize=ctypes.sizeof(_ComboBoxInfo))
    # CB_GETCOMBOBOXINFO is a marshalled system message. Share the transaction
    # deadline rather than making an unbounded cross-process discovery call.
    if not _send(parent, 0x164, 0, ctypes.cast(ctypes.byref(info), ctypes.c_void_p), deadline):
        raise RuntimeError("native combo edit identity unavailable")
    child = int(info.hwndItem or 0)
    if targeted_edit and child != hwnd:
        # The caller already resolved the native `Edit` itself, with its own
        # HWND, its own Value provider, parented to this combo and rooted in
        # this window - every property the pair lookup exists to establish. The
        # pair is only needed when the TARGET is the combo and the edit has to
        # be found. Windows' Open dialog uses an autocomplete combo that answers
        # CB_GETCOMBOBOXINFO with `hwndItem == hwndCombo` - itself - so
        # demanding a matching pair refused a fully identified target and made
        # the dialog's filename field unwritable, while the identical query on
        # the Save As dialog wrote byte-exact (measured model-free:
        # combo 985646 reports
        # hwndItem 985646, the real Edit is 13174274).
        #
        # No pair means no combo-specific route: the write falls through to the
        # ordinary path on the exact control the caller resolved, never an
        # inferred peer, so nothing is addressed more loosely than before.
        return None
    if (int(info.hwndCombo or 0) != parent or not child or child == parent):
        raise RuntimeError("native combo does not identify the exact edit child")
    if not _USER32.GetClassNameW(child, native_class, 256):
        raise RuntimeError("native combo edit class unavailable")
    if (native_class.value != "Edit" or _native_pid(child) != expected_pid
            or not _USER32.IsWindowUnicode(child)
            or int(_USER32.GetParent(child) or 0) != parent
            or not _USER32.IsChild(root_hwnd, child)):
        raise RuntimeError("combo edit is outside the native text authority")
    return parent, child


def _pattern(control: Any, name: str) -> Any:
    try:
        return getattr(control, name)()
    except Exception:
        return None


def _same_text(actual: str, expected: str) -> bool:
    """Compare text modulo the line separator the control chose to store.

    A writable control owns its line-ending convention and may re-encode ours:
    Notepad 11's RichEdit accepts a `\r\n` document and reads it back with lone
    `\r`, so a CRLF-only tolerance called a byte-perfect 231-character write a
    failure, burned the whole transaction deadline retrying, and raised
    `unknown`/terminal - a successful mutation reported as an unowned stop.
    Content, order and every other character
    still have to match exactly.
    """
    return _NEWLINES.sub("\n", actual) == _NEWLINES.sub("\n", expected)


def enter_text(
    backend: Any, control: Any, text: str, *, replace: bool,
    verify: Any, timeout: float, semantic_focus_only: bool,
    recipient: Optional[_helpers.ProtectedRecipient] = None,
) -> dict[str, Any]:
    """Keep the same UIA peer through dispatch, polling, and final identity check.
    ``recipient`` is the protected-scope gate's token for ``control``,
    which every write leg on it presents; a combo's own edit child
    is a recipient of its own, decided by its own gate."""
    dispatched = False
    deadline = time.monotonic() + max(0.1, float(timeout))
    verify_enabled = not (verify is False or str(verify).lower() in {"false", "none", "off"})
    try:
        if not math.isfinite(timeout):
            raise RuntimeError("native text timeout must be finite")
        if control is None:
            raise RuntimeError("native text target not found")
        binding = _identity(backend, control)
        if not control.IsEnabled or "\0" in text:
            raise RuntimeError("text target disabled or input contains NUL")
        if len(text.encode("utf-16-le")) // 2 > _MAX_TEXT_UNITS:
            raise RuntimeError("text exceeds bounded transaction capacity")
        scintilla = binding[7] == NATIVE_TEXT_CLASS
        value = _pattern(control, "GetValuePattern") if not scintilla else None
        document = _pattern(control, "GetTextPattern") if value is None and not scintilla else None
        native_state = None
        source = "value_pattern" if value is not None else "text_pattern"
        if value is None and document is None:
            if control.ClassName != NATIVE_TEXT_CLASS or not binding[4]:
                raise RuntimeError("target exposes no authoritative text readback")
            source = "native_wm_gettext"
            native_state = _scintilla_state(binding[4], binding[0], deadline)
        combo_pair = (
            _combo_edit_pair(binding[4], binding[0], binding[1], deadline)
            if value is not None else None
        )
        edit_control = edit_binding = edit_value = None
        if combo_pair is not None:
            edit_control = (
                control if combo_pair[1] == binding[4]
                else backend._uia().ControlFromHandle(combo_pair[1])
            )
            if edit_control is None:
                raise RuntimeError("native combo edit peer unavailable")
            edit_binding = binding if edit_control is control else _identity(backend, edit_control)
            if edit_binding[4] != combo_pair[1] or edit_binding[7] != "Edit":
                raise RuntimeError("native combo edit peer does not match its HWND")
            edit_value = value if edit_control is control else _pattern(edit_control, "GetValuePattern")
            if edit_value is None:
                raise RuntimeError("native combo edit has no authoritative value pattern")

        def check() -> None:
            _remaining(deadline)
            if _identity(backend, control) != binding:
                raise RuntimeError("native text control identity changed")
            if combo_pair is not None:
                if _combo_edit_pair(binding[4], binding[0], binding[1], deadline) != combo_pair:
                    raise RuntimeError("native combo edit relationship changed")
                if edit_control is not control and _identity(backend, edit_control) != edit_binding:
                    raise RuntimeError("native combo edit control identity changed")
                if not edit_control.IsEnabled or getattr(edit_value, "IsReadOnly", False):
                    raise RuntimeError("native combo edit is disabled or read-only")
            if native_state is not None and _scintilla_state(binding[4], binding[0], deadline) != native_state:
                raise RuntimeError("native text document encoding changed")

        def read() -> str:
            check()
            if value is not None:
                current = value.Value
            elif document is not None:
                current = document.DocumentRange.GetText(_MAX_TEXT_UNITS + 1)
            else:
                current = _native_read(binding[4], binding[0], deadline)
            if not isinstance(current, str) or len(current.encode("utf-16-le")) // 2 > _MAX_TEXT_UNITS:
                raise RuntimeError("native text readback unavailable or over capacity")
            check()
            return current

        # Prove readability before an enabled-verification write. Append cannot
        # fall back to an empty preimage when the document cannot be read.
        before = read() if verify_enabled or not replace else ""
        expected = text if replace else before + text
        if expected != text:
            # Appending writes the preimage read from the field plus the
            # admitted fragment; register that verified relation (append:
            # the composed value equals the observed preimage plus the
            # admitted text) so the sinks below may present the document
            # they actually write.
            authority.derive_material("text", expected, basis="append", source=text, before=before)
        if len(expected.encode("utf-16-le")) // 2 > _MAX_TEXT_UNITS:
            raise RuntimeError("appended text exceeds bounded transaction capacity")
        check()
        if native_state is not None:
            buffer = _scintilla_buffer(expected, native_state)
            check()
            with _helpers._guarded_leg(
                "win32.WM_SETTEXT", detail="native document replace",
                material={"text": expected}, recipient=recipient, target=control,
            ) as permit:
                # Crossed into the write: dispatched from here, never ahead of the guard.
                dispatched = True
                mark()
                if _send(binding[4], 0xC, 0, ctypes.cast(buffer, ctypes.c_void_p), deadline) != 1:
                    raise RuntimeError("native document-text replacement was not acknowledged")
                permit.applied("wm_settext acknowledged")
            method = "native_wm_settext"
        elif value is not None:
            if getattr(value, "IsReadOnly", False):
                raise RuntimeError("native text value is read-only")
            if combo_pair is not None:
                # ValuePattern.SetValue changes a combo's Edit text without
                # CBN_EDITCHANGE. EM_REPLACESEL preserves the native user-edit
                # notification contract, including the dialog's filename model.
                #
                # Two messages, one leg each: EM_SETSEL selects the
                # whole field, EM_REPLACESEL replaces the selection. Both legs
                # are admitted - as the value effect, for the text this write
                # carries - before either message is sent, so a refusal (no
                # grant, a text the operation does not carry) leaves the field
                # and its selection untouched: nothing precedes the guard.
                # A selection that was delivered, or that may have been, keeps
                # its own row when the replacement is then not sent: the
                # receipt's prefix, never a clean miss.
                #
                # Admission is not dispatch: each leg records its
                # dispatch fact only as it crosses into its own send, so a
                # refusal, a withheld selection or a replacement that is never
                # sent reads as not invoked in the request scope.
                buffer = ctypes.create_unicode_buffer(expected)
                edit_recipient = recipient
                if edit_control is not control:
                    # The edit child the combo reported is the
                    # recipient of both messages; the combo's decision never
                    # covers it, so it is decided by a gate of its own.
                    edit_recipient = backend._protected_recipient(
                        edit_control, "enter_text", frozenset({authority.UIA_VALUE}))
                selection = _helpers._admit_leg(
                    "win32.EM_SETSEL", detail="combo edit select all",
                    material={"text": expected}, recipient=edit_recipient, target=edit_control,
                )
                try:
                    permit = _helpers._admit_leg(
                        "win32.EM_REPLACESEL", detail="combo edit replace",
                        material={"text": expected}, recipient=edit_recipient, target=edit_control,
                    )
                except BaseException:
                    selection.withheld("combo edit replace was not admitted; nothing was sent")
                    raise
                try:
                    # From the first send on, a stop is not a clean miss.
                    dispatched = True
                    with _helpers._crossing(selection, "win32.EM_SETSEL",
                                            detail="combo edit select all"):
                        mark()
                        # _send raises unless the message was delivered, so
                        # returning is the acknowledgement. A raise - a
                        # timeout included - cannot exclude delivery: the
                        # guard leaves the selection may_have_applied and
                        # latches the operation.
                        _send(combo_pair[1], 0xB1, 0, ctypes.c_void_p(-1), deadline)  # EM_SETSEL
                        selection.applied("em_setsel sent")
                    check()
                    # Admitted before EM_SETSEL was sent, the
                    # replacement is re-established at its own entry.
                    _helpers._recheck_recipient("win32.EM_REPLACESEL", edit_recipient, edit_control)
                except BaseException as exc:
                    # Stopped before the replacement was sent: the value
                    # write is a known miss; the selection keeps its row.
                    permit.withheld(f"stopped after EM_SETSEL, before EM_REPLACESEL: {exc}")
                    raise
                with _helpers._crossing(permit, "win32.EM_REPLACESEL", detail="combo edit replace"):
                    # _send raises unless the message was delivered, so
                    # reaching here is the provider's acknowledgement.
                    _send(combo_pair[1], 0xC2, 1, ctypes.cast(buffer, ctypes.c_void_p), deadline)
                    permit.applied("em_replacesel sent")
                method = "native_edit_replace"
            elif (
                binding[4]
                and binding[7] in _RICH_TEXT_WINDOW_CLASSES
                and ("\n" in expected or "\r" in expected)
            ):
                # This document owns a native text window, so the literal
                # WM_SETTEXT transaction is available and atomic - one message,
                # one acknowledgement, then the same verified readback as any
                # other route. It is used for MULTI-LINE payloads only, which
                # keeps the single-line behaviour already proven live on this
                # host byte-identical: `ValuePattern.SetValue` handles those
                # fine, and never returns for a multi-line one
                # (240 chars on one line
                # applies and verifies, 17 chars on two hangs inside the
                # provider until the companion stops answering, in LF and CRLF
                # alike). There is deliberately no keyboard fallback: the
                # guarantee is one atomic write and a complete readback, or a
                # refusal.
                buffer = ctypes.create_unicode_buffer(expected)
                check()
                with _helpers._guarded_leg(
                    "win32.WM_SETTEXT", detail="rich multi-line replace",
                    material={"text": expected}, recipient=recipient, target=control,
                ) as permit:
                    # Crossed into the write: dispatched from here, never ahead of the guard.
                    dispatched = True
                    mark()
                    if _send(binding[4], 0xC, 0, ctypes.cast(buffer, ctypes.c_void_p), deadline) != 1:
                        raise RuntimeError("native document-text replacement was not acknowledged")
                    permit.applied("wm_settext acknowledged")
                method = "native_wm_settext"
            else:
                with _helpers._guarded_leg(
                    "uia.ValuePattern.SetValue", detail="enter_text",
                    material={"text": expected}, recipient=recipient, target=control,
                ) as permit:
                    # Crossed into the write: dispatched from here, never ahead of the guard.
                    dispatched = True
                    mark()
                    value.SetValue(expected)
                    # UIA SetValue returns void and raises on refusal, so a
                    # return is the provider having performed the write.
                    permit.applied("value_pattern_set")
                method = "value_pattern"
        else:
            if semantic_focus_only:
                raise RuntimeError("target requires keyboard delivery; semantic-only entry refused")
            # Keys land on whatever holds the focus when they
            # arrive - no recipient - so a restricting operation refuses this
            # tier before it focuses, clicks or marks anything; no recipient
            # authority is ever presented for its focus.
            _helpers._refuse_unaddressed("pyautogui.typewrite")
            import pyautogui
            # GrabFocus-equivalent UIA write: in-boundary even as tier prep.
            with _helpers._guarded_leg("uia.SetFocus", detail="enter_text keyboard tier"):
                # Crossed into the write: dispatched from here, never ahead of the guard.
                mark()
                control.SetFocus()
            if control.HasKeyboardFocus is not True:
                backend._coord_click(control)
            check()
            if control.HasKeyboardFocus is not True or _helpers._native_foreground_window() != binding[0]:
                raise RuntimeError("exact native text focus/foreground could not be proved")
            if not expected.isascii():
                # Preserve the existing Unicode delivery method, not a readback
                # authority. Do not retain or read clipboard contents.
                import subprocess
                with authority.effect(authority.CLIPBOARD_WRITE, detail="clip.exe",
                                      material={"text": expected}) as permit:
                    subprocess.run(["clip.exe"], input=expected.encode("utf-16le"),
                                   timeout=_remaining(deadline), check=True, capture_output=True)
                    # The clipboard now holds exactly what this operation
                    # wrote; that acquisition is what any later restore
                    # must prove ownership with.
                    permit.acquired("clipboard", "clipboard", state=expected)
            elif len(expected) * 0.01 + 0.3 > _remaining(deadline):
                raise RuntimeError("keyboard entry cannot fit the transaction deadline")
            check()
            if control.HasKeyboardFocus is not True or _helpers._native_foreground_window() != binding[0]:
                raise RuntimeError("native keyboard focus changed before dispatch")
            dispatched = True
            mark()
            # One leg per primitive: ctrl+a, the clearing keystroke, the
            # typed text and the paste are distinct effects (chord vs text
            # entry) and each carries its own material.
            with _helpers._guarded_leg("pyautogui.hotkey", detail="enter_text select all",
                                       material={"key": "ctrl+a"}):
                pyautogui.hotkey("ctrl", "a")
            if not expected:
                with _helpers._guarded_leg("pyautogui.press", detail="enter_text clear field",
                                           material={"key": "backspace"}):
                    pyautogui.press("backspace")
            elif expected.isascii():
                with _helpers._guarded_leg("pyautogui.typewrite", detail="enter_text type",
                                           material={"text": expected}):
                    pyautogui.typewrite(expected, interval=0.01)
            else:
                with _helpers._guarded_leg("pyautogui.hotkey", detail="enter_text paste",
                                           material={"key": "ctrl+v"}):
                    pyautogui.hotkey("ctrl", "v")
            method = "keyboard"
        check()
        result = {"method": method, "length": len(text), "replace": replace,
                  "verified": False, "verification": "disabled", "readback": None}
        if not verify_enabled:
            return result
        while True:
            actual = read()
            if _same_text(actual, expected):
                return {**result, "verified": True, "verification": source, "readback": actual}
            time.sleep(min(0.05, _remaining(deadline)))
    except Exception as exc:
        if isinstance(exc, AuthorityRefusedError) and exc.code == authority.PROTECTED_SELECTION_REFUSED:
            # A protected-scope refusal crosses typed, as every sink's does.
            raise
        raise InputError(f"native text transaction failed: {exc}",
                         outcome="unknown" if dispatched else "not_applied") from exc
