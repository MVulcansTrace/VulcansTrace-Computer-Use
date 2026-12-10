"""Validated keyboard batches bound to an already-foreground Windows target.

SendInput is a foreground input primitive, not an HWND-addressed transport.
Never activate a target here: require exact native focus immediately before
one balanced batch, refuse held keys, and retain uncertainty after dispatch.
"""
from __future__ import annotations

import ctypes as c
import os
from typing import Any

from ...platform.contracts import InputError, InputResult
from ...platform.dispatch_scope import (
    AUXILIARY,
    NO,
    YES,
    mark,
    record_unresolved,
)
from . import _helpers


class _Rect(c.Structure):
    _fields_ = [(name, c.c_int32) for name in ('left', 'top', 'right', 'bottom')]


class _GuiInfo(c.Structure):
    _fields_ = [('size', c.c_uint32), ('flags', c.c_uint32),
                *[(name, c.c_void_p) for name in ('active', 'focus', 'capture', 'menu_owner', 'move_size', 'caret')],
                ('rect', _Rect)]


class _KeyboardInput(c.Structure):
    _fields_ = [('vk', c.c_uint16), ('scan', c.c_uint16), ('flags', c.c_uint32),
                ('time', c.c_uint32), ('extra', c.c_size_t)]


class _MouseInput(c.Structure):
    _fields_ = [('dx', c.c_int32), ('dy', c.c_int32), ('data', c.c_uint32),
                ('flags', c.c_uint32), ('time', c.c_uint32), ('extra', c.c_size_t)]


class _InputUnion(c.Union):
    _fields_ = [('keyboard', _KeyboardInput), ('mouse', _MouseInput)]


class _Input(c.Structure):
    _fields_ = [('type', c.c_uint32), ('value', _InputUnion)]


_USER32: Any = c.WinDLL('user32', use_last_error=True) if os.name == 'nt' else None
if _USER32 is not None:
    _USER32.GetWindowThreadProcessId.argtypes = [c.c_void_p, c.POINTER(c.c_uint32)]
    _USER32.GetWindowThreadProcessId.restype = c.c_uint32
    _USER32.GetForegroundWindow.restype = c.c_void_p
    _USER32.GetGUIThreadInfo.argtypes = [c.c_uint32, c.POINTER(_GuiInfo)]
    _USER32.GetGUIThreadInfo.restype = c.c_int
    _USER32.IsChild.argtypes = [c.c_void_p, c.c_void_p]
    _USER32.IsChild.restype = c.c_int
    _USER32.IsWindowEnabled.argtypes = [c.c_void_p]
    _USER32.IsWindowEnabled.restype = c.c_int
    _USER32.GetWindow.argtypes = [c.c_void_p, c.c_uint]
    _USER32.GetWindow.restype = c.c_void_p
    _USER32.GetKeyboardLayout.argtypes = [c.c_uint32]
    _USER32.GetKeyboardLayout.restype = c.c_void_p
    _USER32.VkKeyScanExW.argtypes = [c.c_wchar, c.c_void_p]
    _USER32.VkKeyScanExW.restype = c.c_short
    _USER32.GetAsyncKeyState.argtypes = [c.c_int]
    _USER32.GetAsyncKeyState.restype = c.c_short
    _USER32.SendInput.argtypes = [c.c_uint, c.POINTER(_Input), c.c_int]
    _USER32.SendInput.restype = c.c_uint

_MODIFIERS = {'ctrl': 0x11, 'ctrlleft': 0xA2, 'ctrlright': 0xA3,
              'shift': 0x10, 'shiftleft': 0xA0, 'shiftright': 0xA1,
              'alt': 0x12, 'altleft': 0xA4, 'altright': 0xA5}
_EXTENDED = frozenset({0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                       0x2D, 0x2E, 0x6F, 0x90, 0xA3, 0xA5})


def _tokens(key: str) -> list[str]:
    if not isinstance(key, str) or not key or len(key) > 128:
        raise ValueError('key must be a non-empty bounded key name or chord')
    tokens = [part.strip().lower() for part in key.split('+')]
    if not all(tokens) or len(tokens) > 4:
        raise ValueError('chord requires modifiers followed by one key')
    groups = [part.removesuffix('left').removesuffix('right') for part in tokens[:-1]]
    if any(part not in _MODIFIERS for part in tokens[:-1]) or len(set(groups)) != len(groups):
        raise ValueError('chord modifiers must be distinct ctrl, alt or shift keys')
    if len(tokens) > 1 and tokens[-1] in _MODIFIERS:
        raise ValueError('chord has no non-modifier key')
    return tokens


def _native_identity(hwnd: int) -> tuple[int, int]:
    pid = c.c_uint32()
    thread = int(_USER32.GetWindowThreadProcessId(hwnd, c.byref(pid)))
    if not hwnd or not thread or not pid.value:
        raise RuntimeError('native keyboard window identity unavailable')
    return thread, pid.value


def _target(backend: Any) -> tuple[Any, ...]:
    if _USER32 is None:
        raise RuntimeError('native Windows keyboard authority unavailable')
    window = backend._window
    hwnd, pid = int(window.NativeWindowHandle), int(window.ProcessId)
    runtime_id = tuple(window.GetRuntimeId())
    generation = backend.window_generation
    thread, native_pid = _native_identity(hwnd)
    if not runtime_id or pid != native_pid or not _USER32.IsWindowEnabled(hwnd):
        raise RuntimeError('attached keyboard window is stale or blocked')
    if int(_USER32.GetForegroundWindow() or 0) != hwnd:
        raise RuntimeError('attached window does not own native foreground; no activation attempted')
    gui = _GuiInfo(size=c.sizeof(_GuiInfo))
    if not _USER32.GetGUIThreadInfo(thread, c.byref(gui)) or int(gui.active or 0) != hwnd:
        raise RuntimeError('attached window does not own the active input thread')
    focus = int(gui.focus or 0)
    if (focus != hwnd and not _USER32.IsChild(hwnd, focus)) or _native_identity(focus) != (thread, pid):
        raise RuntimeError('native keyboard focus is outside the exact attached window')
    layout = int(_USER32.GetKeyboardLayout(thread) or 0)
    if not layout:
        raise RuntimeError('target keyboard layout unavailable')
    current = backend._window
    if (int(current.NativeWindowHandle), int(current.ProcessId), tuple(current.GetRuntimeId()),
            backend.window_generation) != (hwnd, pid, runtime_id, generation):
        raise RuntimeError('attached keyboard identity changed during native focus inspection')
    return hwnd, pid, thread, runtime_id, generation, focus, layout


def _virtual_keys(tokens: list[str], mapping: dict[str, Any], layout: int) -> list[int]:
    modifiers = [_MODIFIERS[part] for part in tokens[:-1]]
    leaf = tokens[-1]
    encoded = int(_USER32.VkKeyScanExW(leaf, layout)) if len(leaf) == 1 else mapping.get(leaf)
    if not isinstance(encoded, int) or encoded <= 0 or encoded > 0x7FF or not encoded & 0xFF:
        raise ValueError(f'unsupported Windows key: {leaf!r}')
    vk = encoded & 0xFF
    groups = {part.removesuffix('left').removesuffix('right') for part in tokens[:-1]}
    for bit, group, modifier in ((1, 'shift', 0x10), (2, 'ctrl', 0x11), (4, 'alt', 0x12)):
        if (encoded >> 8) & bit and group not in groups:
            modifiers.append(modifier)
            groups.add(group)
    # These are desktop/shell commands, not input scoped to the attached app.
    if (vk in {0x2C, 0x5B, 0x5C, 0x5F} or 0xA6 <= vk <= 0xB7
            or ('alt' in groups and vk in {0x09, 0x1B})
            or ('ctrl' in groups and vk == 0x1B)
            or ({'ctrl', 'alt'} <= groups and vk == 0x2E)):
        raise ValueError('desktop-global shortcut is not an attached-window action')
    return modifiers + [vk]


def _event(vk: int, *, up: bool = False) -> _Input:
    return _Input(type=1, value=_InputUnion(keyboard=_KeyboardInput(
        vk=vk, flags=(1 if vk in _EXTENDED else 0) | (2 if up else 0))))


def _release(keys: list[int]) -> None:
    """Release only keys this batch may have pressed; never replay key-downs."""
    if keys:
        events = (_Input * len(keys))(*(_event(vk, up=True) for vk in reversed(keys)))
        # Recovery input on the failing request's behalf: real key-up events
        # reach the desktop, so the fact is recorded, and it is AUXILIARY so
        # it can never be mistaken for the requested keystroke landing.
        mark(ownership=AUXILIARY)
        _helpers._dispatch_leg(
            YES,
            'win32.SendInput',
            detail='key-up cleanup',
            ownership=AUXILIARY,
        )
        if _USER32.SendInput(len(events), events, c.sizeof(_Input)) != len(events):
            record_unresolved('keyboard_key_up_cleanup_incomplete')
            raise RuntimeError('native keyboard key-up cleanup incomplete')


def _owned_foreground(binding: tuple[Any, ...]) -> bool:
    """Accept an action-created owned modal, but not a different app/window."""
    hwnd, pid, thread = binding[:3]
    if _native_identity(hwnd) != (thread, pid):
        return False
    foreground = int(_USER32.GetForegroundWindow() or 0)
    for _ in range(32):
        if not foreground or _native_identity(foreground)[1] != pid:
            return False
        if foreground == hwnd:
            return True
        foreground = int(_USER32.GetWindow(foreground, 4) or 0)  # GW_OWNER
    return False


def press_key(backend: Any, key: str, repeat: int = 1) -> str:
    """Deliver one balanced native batch without changing foreground/focus:
    the chord's key-downs and key-ups, ``repeat`` times over."""
    repeat = max(1, int(repeat))
    requested: dict[str, Any] = {'key': key}
    if repeat > 1:
        requested['repeat'] = repeat
    receipt = InputResult(driver='win32_sendinput', action='press_key', outcome='not_applied',
                          requested=requested, window_generation=int(getattr(backend, 'window_generation', 0)),
                          dispatched=NO)
    backend._last_input_result = receipt
    pending: list[int] = []
    try:
        tokens = _tokens(key)
        binding = _target(backend)
        import pyautogui
        keys = _virtual_keys(tokens, getattr(pyautogui, 'platformModule').keyboardMapping, binding[-1])
        group = [*(_event(vk) for vk in keys), *(_event(vk, up=True) for vk in reversed(keys))]
        events = (_Input * (len(group) * repeat))(*(group * repeat))
        pyautogui.failSafeCheck()
        if any(_USER32.GetAsyncKeyState(vk) & 0x8000 for vk in range(8, 256)):
            raise RuntimeError('keyboard keys are already held; no input dispatched')
        if _target(backend) != binding:
            raise RuntimeError('native keyboard target or focus changed before dispatch')
        requested.update({'keys': tokens, 'window_id': str(binding[0]), 'focus_hwnd': str(binding[5])})
        receipt.focus_verified = True
        _helpers._dispatch_leg(YES, 'win32.SendInput', detail='press_key', material={'repeat': repeat})
        # Admitted: dispatched from here, never ahead of the guard.
        receipt.outcome = 'unknown'
        pending = keys
        # Marked at invocation, never conditioned on the return: SendInput
        # reporting zero insertions pairs not-applied effect with a YES fact.
        mark()
        receipt.dispatched = True
        inserted = int(_USER32.SendInput(len(events), events, c.sizeof(_Input)))
        if inserted == 0:
            pending = []
            # SendInput was invoked and the OS reported that it inserted
            # nothing. That is an INVOKED primitive with a KNOWN zero
            # effect, and the two facts are independent: the invocation
            # stays YES and the effect is honestly `not_applied`. This used
            # to be relabelled `unknown` purely because the validator of the
            # day treated `not_applied` as a claim that nothing was
            # dispatched - manufacturing world-uncertainty, and with it a
            # terminal stop, out of a keystroke that provably did nothing.
            receipt.outcome = 'not_applied'
            raise RuntimeError('native keyboard batch was not inserted')
        if inserted != len(events):
            # SendInput inserts the array serially. Only the accepted prefix
            # can have outstanding key-downs, and only within the group it
            # stopped in; an invalid count remains unknown.
            if 0 < inserted < len(events):
                offset = inserted % len(group)
                pending = keys[:offset] if offset <= len(keys) else keys[:len(group) - offset]
            raise RuntimeError('native keyboard batch was only partially inserted')
        pending = []
        if not _owned_foreground(binding):
            raise RuntimeError('native foreground authority changed during keyboard dispatch')
        receipt.outcome = 'applied'
        receipt.method = 'native_keyboard'
        receipt.detail = 'balanced batch inserted; application postcondition still requires observation'
        return receipt.method
    except Exception as exc:
        cleanup_error = ''
        if pending:
            try:
                _release(pending)
            except Exception as cleanup:
                cleanup_error = f'; {cleanup}'
        receipt.detail = f'{exc}{cleanup_error}'
        raise InputError(f'native keyboard refused or incomplete: {receipt.detail}', outcome=receipt.outcome) from exc
