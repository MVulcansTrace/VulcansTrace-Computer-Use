"""Shared helpers for the Linux backend.

Module-level utility functions, constants, and conditional imports used
by all backend mixins (windows, input, atspi, capture, tree).  Keeping
them here avoids circular imports between the mixin modules.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, NoReturn, Optional, Sequence, Tuple

from ..roles import normalize_atspi_role, normalize_role_name, is_actionable, is_input
from ...timing import record_process_timing, timing_enabled
from ...platform.contracts import (
    AccessibilityInventoryError,
    ActionRefusedError,
    AuthorityRefusedError,
    InputError,
)
from ...platform.dispatch_scope import confirmation_horizon, mark, mark_unknown, record_effect, record_unresolved
from ...platform import authority as _authority
from ...platform import helper_domain as _helper_domain
from . import _icccm_close
from ._event_source import EventSource


# ── xdotool single-command grammar ──────────────────────────────
# The first token used to classify the whole argv, so
# ``getwindowfocus key c`` ran real key events with no grant at all.
# Every invocation is now parsed against this table BEFORE any subprocess:
# exactly ONE command, fixed arity, only the listed option flags. Any token
# the command did not consume is refused as a command chain
# (``xdotool_command_chain_refused``).
#
# xdotool's own parser chains on command words: ``key a mousemove 350 350``
# presses ``a`` and then MOVES THE POINTER, because ``key`` stops reading
# keystrokes at the first token that names a command (proven against a real
# X server). So key/keydown/keyup take
# exactly ONE keystroke, which must be keystroke-shaped
# (:data:`_XDOTOOL_KEYSTROKE`) and must not be any xdotool command word
# (:data:`_XDOTOOL_ALL_COMMANDS`); every real call site sends one. ``type``
# is the one verb xdotool never chains out of (it types every remaining
# argument, verified the same way), so its text is data.
#
# Reads are observation and never marked. Each mutating verb maps to exactly
# one closed-vocabulary effect kind. keyup/mouseup are releases: cleanup of
# one concrete resource this execution acquired (its own keydown/mousedown).
# keydown/mousedown/windowactivate/windowfocus acquire the resource they put
# windowminimize/windowraise/windowmap/windowunmap/set_window have
# no honest kind in the closed vocabulary and no call site, so they stay
# refused as unknown verbs - fail closed, never mis-credited to a neighbour
# kind. windowclose/windowkill are refused the same way: xdotool's close
# destroys the client ungracefully (or sends a kill request), so the one
# close route is the ICCCM WM_DELETE_WINDOW request carried by
# ``_icccm_close`` - never a destructive fallback.
_XDOTOOL_COMMANDS: Dict[str, Dict[str, Any]] = {
    # reads: fixed arity, observation only
    "getwindowfocus":     dict(kind=None, args=(0, 0), flags=("-f",), valued=()),
    "getactivewindow":    dict(kind=None, args=(0, 0), flags=(), valued=()),
    "getdisplaygeometry": dict(kind=None, args=(0, 0), flags=(), valued=()),
    "getwindowname":      dict(kind=None, args=(1, 1), flags=(), valued=()),
    "getwindowpid":       dict(kind=None, args=(1, 1), flags=(), valued=()),
    "getwindowclassname": dict(kind=None, args=(1, 1), flags=(), valued=()),
    "getwindowgeometry":  dict(kind=None, args=(1, 1), flags=("--shell",), valued=()),
    "getmouselocation":   dict(kind=None, args=(0, 0), flags=("--shell",), valued=()),
    # --pid/--name/--class/--classname are mode flags: the PATTERN itself is
    # the single positional (`xdotool search --pid 123`, capture/windows use
    # exactly that shape). Only --maxdepth/--limit take values.
    "search": dict(kind=None, args=(1, 1),
                   flags=("--pid", "--name", "--class", "--classname",
                          "--onlyvisible", "--sync"),
                   valued=("--maxdepth", "--limit")),
    # mutations: one effect kind each, admitted before the subprocess.
    # ``--repeat`` is refused: it multiplies the effect behind one admitted
    # button (3 clicks under a 1-click grant); callers loop and present the
    # admitted count instead.
    "click":          dict(kind=_authority.POINTER_BUTTON, args=(1, 1), flags=(),
                           valued=("--window", "--delay")),
    "mousedown":      dict(kind=_authority.POINTER_BUTTON, args=(1, 1), flags=(),
                           valued=("--window",), acquire="pointer.button"),
    "mouseup":        dict(kind=_authority.POINTER_BUTTON, args=(1, 1), flags=(),
                           valued=("--window",), cleanup="pointer.button"),
    "mousemove":      dict(kind=_authority.POINTER_MOTION, args=(2, 2), flags=("--sync",),
                           valued=("--window",)),
    "key":            dict(kind=_authority.KEYBOARD_KEY, args=(1, 1), flags=(),
                           valued=("--window", "--delay"), keystroke=True),
    "keydown":        dict(kind=_authority.KEYBOARD_KEY, args=(1, 1), flags=(),
                           valued=("--window", "--delay"), keystroke=True,
                           acquire="keyboard.modifier"),
    "keyup":          dict(kind=_authority.KEYBOARD_MODIFIER_RELEASE, args=(1, 1), flags=(),
                           valued=("--window", "--delay"), keystroke=True,
                           cleanup="keyboard.modifier"),
    "type":           dict(kind=_authority.KEYBOARD_TEXT, args=(1, None), flags=(),
                           valued=("--window", "--delay"), rest="text", separator=True),
    "windowactivate": dict(kind=_authority.FOCUS_ACTIVATE, args=(1, 1), flags=("--sync",),
                           valued=(), acquire="focus"),
    "windowfocus":    dict(kind=_authority.FOCUS_ACTIVATE, args=(1, 1), flags=("--sync",),
                           valued=(), acquire="focus"),
    "windowsize":     dict(kind=_authority.WINDOW_RESIZE, args=(3, 3), flags=("--sync",), valued=()),
    "windowmove":     dict(kind=_authority.WINDOW_RESIZE, args=(3, 3), flags=("--sync",), valued=()),
}

#: X11 core-protocol wheel buttons (up, down, left, right): ``xdotool click``
#: with one of these is a wheel step, the only way xdotool scrolls.
_XDOTOOL_WHEEL_BUTTONS = frozenset({"4", "5", "6", "7"})

#: The mutating subset - the verbs that must never run without a grant.
#: Kept as a name because callers and tests enumerate exactly these.
_XDOTOOL_MUTATING_VERBS = frozenset(
    verb for verb, spec in _XDOTOOL_COMMANDS.items() if spec["kind"] is not None
)

#: Every command word the xdotool binary itself recognises (``xdotool
#: --help``), supported here or not: a keystroke argument that spells one
#: would start a second command inside the first, so it is refused as data.
_XDOTOOL_ALL_COMMANDS = frozenset({
    "getactivewindow", "getwindowfocus", "getwindowname", "getwindowclassname",
    "getwindowpid", "getwindowgeometry", "getdisplaygeometry", "search",
    "selectwindow", "help", "version", "behave", "behave_screen_edge", "click",
    "getmouselocation", "key", "keydown", "keyup", "mousedown", "mousemove",
    "mousemove_relative", "mouseup", "type", "windowactivate", "windowfocus",
    "windowkill", "windowclose", "windowquit", "windowmap", "windowminimize",
    "windowmove", "windowraise", "windowlower", "windowreparent", "windowsize",
    "windowstate", "windowunmap", "set_window", "set_num_desktops",
    "get_num_desktops", "set_desktop", "get_desktop", "set_desktop_for_window",
    "get_desktop_for_window", "get_desktop_viewport", "set_desktop_viewport",
    "exec", "sleep",
})

#: One xdotool keystroke: keysym names joined by ``+`` (``ctrl+shift+t``,
#: ``Alt+F10``, ``XF86AudioPlay``, ``Return``). Nothing else - no spaces,
#: no options, no command words - can reach the ``key`` verbs.
_XDOTOOL_KEYSTROKE = re.compile(r"^[A-Za-z0-9_]+(\+[A-Za-z0-9_]+)*$")


def _check_keystroke(verb: str, token: str) -> None:
    """Refuse a ``key``/``keydown``/``keyup`` argument that is not one
    keystroke, before any subprocess."""
    if not _XDOTOOL_KEYSTROKE.match(token):
        raise ValueError(
            f"xdotool_bad_keystroke: xdotool {verb} takes one keystroke "
            f"(keysyms joined by '+'), got {token!r}"
        )
    if token.lower() in _XDOTOOL_ALL_COMMANDS or any(
        part.lower() in _XDOTOOL_ALL_COMMANDS for part in token.split("+")
    ):
        raise ValueError(
            f"xdotool_command_chain_refused: xdotool {verb} {token!r} names an "
            "xdotool command, which xdotool would run as a second command; "
            "the grammar allows exactly one command per invocation"
        )


def _parse_xdotool(args: Tuple[str, ...]) -> Dict[str, Any]:
    """Structurally parse one xdotool argv into its single command.

    Returns ``{"verb", "kind", "effects"}`` where ``effects`` lists one
    entry per effect the command produces (``key a b`` is one invocation
    with two chord effects), each carrying its ``material`` and, for
    releases, ``cleanup_of``; for acquisitions, ``acquire``.

    Raises ``ValueError`` with a code-like message prefix BEFORE any
    subprocess for: an unknown verb (``xdotool_unknown_command``), an
    unsupported option (``xdotool_bad_option``), a wrong argument count
    (``xdotool_command_arity``), or tokens left over after the command
    consumed its arguments (``xdotool_command_chain_refused``) - which is
    how a read-first chain like ``getwindowfocus key c`` dies now.
    """
    tokens = [str(a) for a in args]
    if not tokens:
        raise ValueError("xdotool_empty_command: xdotool invoked without a command")
    verb = tokens[0]
    spec = _XDOTOOL_COMMANDS.get(verb)
    if spec is None:
        raise ValueError(
            f"xdotool_unknown_command: {verb!r} is not in the supported "
            "single-command grammar; refusing before any subprocess"
        )
    valued = set(spec["valued"])
    boolean = set(spec["flags"])
    rest = tokens[1:]
    separator_seen = False
    index = 0
    while index < len(rest):
        token = rest[index]
        if spec.get("separator") and token == "--" and not separator_seen:
            separator_seen = True
            index += 1
            break
        if token in valued:
            if index + 1 >= len(rest):
                raise ValueError(f"xdotool_bad_option: {token} needs a value")
            index += 2
            continue
        if token in boolean:
            index += 1
            continue
        if token.startswith("--") and not separator_seen:
            raise ValueError(
                f"xdotool_bad_option: {token!r} is not supported by xdotool {verb}"
            )
        break
    positionals = rest[index:]
    low, high = spec["args"]
    if spec.get("rest"):
        # type consumes every remaining token as material: xdotool never
        # chains out of it, so verb words in text are data. No leftover
        # rule, only a minimum.
        if len(positionals) < low:
            raise ValueError(
                f"xdotool_command_arity: xdotool {verb} takes at least {low} "
                f"argument(s), got {len(positionals)}"
            )
    else:
        if len(positionals) > high:
            leftover = positionals[high:]
            raise ValueError(
                "xdotool_command_chain_refused: xdotool "
                + " ".join(tokens[:1 + index + high])
                + f" leaves unconsumed argument(s) {' '.join(leftover)!r}; "
                "the grammar allows exactly one command per invocation"
            )
        if len(positionals) < low:
            raise ValueError(
                f"xdotool_command_arity: xdotool {verb} takes {low} "
                f"argument(s), got {len(positionals)}"
            )

    kind = spec["kind"]
    effects: List[Dict[str, Any]] = []
    if kind is None:
        return {"verb": verb, "kind": None, "effects": effects}
    detail_base = f"xdotool {verb}"
    if verb == "mousemove":
        try:
            coords = [int(positionals[0]), int(positionals[1])]
        except ValueError:
            raise ValueError(
                f"xdotool_bad_argument: xdotool mousemove needs integer "
                f"coordinates, got {positionals!r}"
            ) from None
        effects.append({"material": {"coords": coords}})
    elif verb == "click":
        effects.append({"material": {"button": positionals[0]}})
        if positionals[0] in _XDOTOOL_WHEEL_BUTTONS:
            # X11 buttons 4-7 are wheel steps, not presses: recorded and
            # admitted as the wheel effect the scroll sinks already checked.
            # As pointer.button, a scroll_into_view grant (wheel, no button)
            # refused its own wheel after the pointer had already moved.
            kind = _authority.POINTER_WHEEL
    elif verb == "mousedown":
        effects.append({"material": {"button": positionals[0]},
                        "acquire": ("pointer.button", positionals[0])})
    elif verb == "mouseup":
        # A release is only meaningful for a button this execution holds:
        # the primary click shape is the `click` verb, so mouseup is always
        # the cleanup of the owned button.
        effects.append({"material": {"button": positionals[0]},
                        "cleanup_of": positionals[0]})
    elif verb in ("key", "keydown", "keyup"):
        chord = positionals[0]
        _check_keystroke(verb, chord)
        effect: Dict[str, Any] = {
            "material": {"key": chord},
            "detail": f"{detail_base} {chord}",
        }
        if spec.get("acquire"):
            effect["acquire"] = (spec["acquire"], chord)
        if spec.get("cleanup"):
            effect["cleanup_of"] = chord
        effects.append(effect)
    elif verb == "type":
        effects.append({"material": {"text": " ".join(positionals)}})
    elif verb in ("windowactivate", "windowfocus"):
        effect = {"material": {"window_id": positionals[0]},
                  "detail": f"{detail_base} {positionals[0]}"}
        if spec.get("acquire"):
            effect["acquire"] = (spec["acquire"], positionals[0])
        effects.append(effect)
    elif verb in ("windowsize", "windowmove"):
        try:
            numbers = [int(p) for p in positionals[1:]]
        except ValueError:
            raise ValueError(
                f"xdotool_bad_argument: xdotool {verb} needs integer "
                f"arguments, got {positionals[1:]!r}"
            ) from None
        material = {"window_id": positionals[0]}
        if verb == "windowsize":
            material.update(width=numbers[0], height=numbers[1])
        else:
            material.update(coords=numbers)
        effects.append({"material": material,
                        "detail": f"{detail_base} {positionals[0]}"})
    return {"verb": verb, "kind": kind, "effects": effects}


_HAS_ATSPI = False
_ATSPI_ERR = "AT-SPI is available only through the isolated worker"
Atspi = None



def _select_atspi_identity(
    apps: List[Dict[str, Any]],
    *,
    title: str,
    window_pid: Optional[int],
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], str]:
    """Select one AT-SPI app from exact title/PID evidence without mutation.

    A title that one application carries is evidence only when every
    registered application was read: one that is listed without its windows
    (``read`` other than ``complete``) may show the same title, so "unique
    among those that answered" selects nothing. A pid the X
    server and the registry agree on needs no such proof."""
    title_is_evidence = AccessibilityInventoryError.for_unread(apps) is None

    normalized_title = title.strip().casefold()
    title_matches = []
    pid_matches = []
    for app in apps:
        app_pid = app.get("pid")
        names = [
            str(app.get("name") or ""),
            *(str(value or "") for value in app.get("windows") or []),
        ]
        if normalized_title and any(
            name.strip().casefold() == normalized_title for name in names
        ):
            title_matches.append(app)
        if window_pid is not None and app_pid == window_pid:
            pid_matches.append(app)

    exact_titled = [
        app for app in title_matches if app.get("pid") == window_pid
    ]
    if len(exact_titled) == 1:
        return exact_titled[0], exact_titled, "AT-SPI title and window PID"
    if len(title_matches) == 1 and title_is_evidence:
        return (
            title_matches[0],
            title_matches,
            "AT-SPI unique top-level title",
        )
    if len(pid_matches) == 1:
        return pid_matches[0], pid_matches, "AT-SPI exact window PID"
    if len(title_matches) == 1 and not title_is_evidence:
        # Not ambiguous, not selected: unproven.
        title_matches = []
    return None, title_matches or pid_matches, ""

def _load_atspi_in_worker() -> None:
    """Import GI only in the supervised worker process."""
    global _HAS_ATSPI, _ATSPI_ERR, Atspi
    if _HAS_ATSPI:
        return
    if os.environ.get("VTCU_ATSPI_WORKER") != "1":
        raise RuntimeError(_ATSPI_ERR)
    try:
        import gi

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi as _Atspi

        Atspi = _Atspi
        _HAS_ATSPI = True
        _ATSPI_ERR = ""
        from ...discover.linux import _configure_atspi_timeouts

        _configure_atspi_timeouts()
    except Exception as exc:
        _ATSPI_ERR = str(exc)
        Atspi = None
        raise


if os.environ.get("VTCU_ATSPI_WORKER") == "1":
    _load_atspi_in_worker()

# Seconds a flattened AT-SPI tree stays valid for control searches. Bounds
# staleness while avoiding a full re-walk (tens of seconds) per find.
_TREE_CACHE_TTL = 3.0


def _accessible_address(accessible: Any) -> Optional[Dict[str, str]]:
    """An accessible's D-Bus address, or None when either half is unreadable.

    The bus name and object path are fields libatspi already holds (no D-Bus
    call). Unlike a title or an ``atspi_path`` position they name one object:
    two same-titled GNOME Text Editor frames differ only here, and when one
    closes its sibling inherits its index.
    """
    try:
        bus_name = getattr(getattr(accessible, "app", None), "bus_name", None)
        object_path = getattr(accessible, "path", None)
    except Exception:
        return None
    if not isinstance(bus_name, str) or not bus_name:
        return None
    if not isinstance(object_path, str) or not object_path.startswith("/"):
        return None
    return {"bus_name": bus_name, "object_path": object_path}

#: Position sweeps one registry read makes while looking for two that agree.
_REGISTRY_SWEEPS = 4


def _registry_applications(desktop: Any) -> List[Any]:
    """The applications registered on ``desktop``, as objects, from two
    consecutive position sweeps that agree.

    The registry is addressed by position, and a position names whichever
    application holds it at that instant: one that exits moves every later
    application down, so a walk that interleaves positions with questions
    to the applications can skip a live one. A sweep here
    asks the desktop only - libatspi answers its child list from the
    registry it mirrors - and is accepted when the next sweep returns the
    same objects in the same positions. Callers keep the objects and never
    go back to a position. Raises when no two consecutive sweeps agree."""
    previous: Optional[List[Any]] = None
    for _ in range(_REGISTRY_SWEEPS):
        count = max(0, int(desktop.get_child_count()))
        sweep = [desktop.get_child_at_index(index) for index in range(count)]
        if (
            previous is not None
            and len(sweep) == len(previous)
            and all(a is b for a, b in zip(sweep, previous))
        ):
            return [app for app in sweep if app is not None]
        previous = sweep
    raise RuntimeError(
        f"the accessibility registry changed during each of {_REGISTRY_SWEEPS} sweeps"
    )




# ── xdotool helpers ──────────────────────────────────────────────────

# VTCU_PROC_TIMING is collected inside the active action/observation context,
# not in a process-global read-and-clear dictionary.  That prevents concurrent
# sessions from consuming or merging one another's subprocess costs.


def _run_timed_subprocess(binary: str, cmd: List[str], **kwargs: Any):
    timing_on = timing_enabled("VTCU_PROC_TIMING")
    started = time.monotonic() if timing_on else 0.0
    failed = True
    try:
        result = subprocess.run(cmd, **kwargs)
        failed = result.returncode != 0
        return result
    finally:
        if timing_on:
            record_process_timing(
                binary,
                (time.monotonic() - started) * 1000.0,
                failed=failed,
            )


def _validate_xdotool_effect_argv(argv: Sequence[str]) -> None:
    """The xdotool helper contract (``vtcu.helper_domain/1``): ``xdotool``
    and exactly ONE mutating command of the closed single-command grammar
    (:func:`_parse_xdotool`). Reads are observation, not covered effect
    helpers, and ``exec``/``behave``/chains are outside the grammar, so the
    contracted role cannot delegate execution. Raises ``ValueError``."""
    if not argv or argv[0] != "xdotool":
        raise ValueError(f"xdotool_contract: argv must start with 'xdotool', got {list(argv[:1])!r}")
    if any("\x00" in part for part in argv):
        raise ValueError("xdotool_contract: an argument carries a NUL byte, which no execve can pass")
    parsed = _parse_xdotool(tuple(argv[1:]))
    if parsed["kind"] is None:
        raise ValueError(
            f"xdotool_contract: {parsed['verb']!r} is a read; only effect verbs run as covered helpers"
        )


#: Closed xdotool effect role shared by the session and its AT-SPI worker.
XDOTOOL_HELPER_CONTRACT = _helper_domain.HelperContract(
    name="xdotool", command="xdotool", validate=_validate_xdotool_effect_argv,
)

#: The fixed ICCCM close-request helper role (session-side only). It is not
#: an xdotool verb: ``windowclose``/``windowkill`` are refused by the grammar
#: below, and only this one program ever carries a close request.
ICCCM_CLOSE_HELPER_CONTRACT = _icccm_close.ICCCM_CLOSE_HELPER_CONTRACT


def _run_contained_helper(binary: str, cmd: List[str], *, timeout: float,
                          on_release: Callable[[], None]) -> "subprocess.CompletedProcess[str]":
    """Run one covered helper inside the current operation's helper domain
    (``vtcu.helper_domain/1``) and return its completed process.

    The ONLY execution path of a covered helper: there is no uncontained
    fallback. With no domain bound to the operation (none admitted it) - or,
    in an AT-SPI worker, no usable channel to its supervisor (never adopted,
    or broken: a refusal that names which and lasts until the worker is
    replaced) - or when the domain cannot be materialized, the helper's
    membership cannot be proven, its contract refuses the argv, or the domain
    was closed - it raises :class:`AuthorityRefusedError` (``helper_*``)
    before the helper process was released, so nothing ran. ``on_release`` is
    called exactly when the helper crosses into effect-capable execution; any
    other exception after that leaves its effect unresolved."""
    context = _authority.current_context()
    if context is None or context.helper_domain is None:
        raise _helper_domain.refusal(
            _authority.HELPER_DOMAIN_UNAVAILABLE,
            f"no operation-owned helper domain is bound to this {binary} invocation",
            stage="binding",
        )
    domain = context.helper_domain
    timing_on = timing_enabled("VTCU_PROC_TIMING")
    started = time.monotonic() if timing_on else 0.0
    failed = True
    try:
        result = domain.run(binary, list(cmd), origin=context.origin, timeout=timeout,
                            on_release=on_release)
        failed = result.returncode != 0
        return result
    finally:
        if timing_on:
            record_process_timing(binary, (time.monotonic() - started) * 1000.0, failed=failed)


def _xdotool(*args, check: bool = False, material: Optional[Dict[str, Any]] = None) -> str:
    """Run exactly one xdotool command and return stdout.

    The argv is parsed against :func:`_parse_xdotool` BEFORE any subprocess:
    an unknown verb, an unsupported option, a wrong arity or leftover tokens
    (a command chain) raise ``ValueError`` and nothing runs. A mutating
    command is an effect sink: every effect it names is admitted by
    :func:`authority.require_effect` first - with the material parsed from
    the argv (``material=`` overrides it, used for motion along a path where
    waypoints are ``motion_to``, not the destination ``coords``) - and
    refused before the subprocess exists otherwise. ``keyup``/``mouseup``
    are cleanups of one concrete resource and record the release;
    ``keydown``/``mousedown``/``windowactivate``/``windowfocus`` record the
    resource they acquired.

    A mutating command then runs ONLY as a covered helper in the operation's
    helper domain (:func:`_run_contained_helper`): a containment refusal
    withholds every permit (``not_applied``, nothing ran). Reads stay plain
    observation subprocesses.

    Marked at invocation, not on success: a click that xdotool answers
    with exit 1 has still injected at the X server boundary. Invocation is
    the domain releasing the helper into ``execve``.
    """
    parsed = _parse_xdotool(args)
    cmd = ["xdotool", *args]
    if parsed["kind"] is None:
        try:
            result = _run_timed_subprocess(
                "xdotool",
                cmd,
                capture_output=True, text=True, timeout=10,
            )
        except subprocess.TimeoutExpired:
            mark_unknown(f"xdotool {parsed['verb']} timed out")
            raise
        if check and result.returncode != 0:
            raise RuntimeError(f"xdotool {' '.join(args)} failed: {result.stderr}")
        return result.stdout.strip()
    permits: List[tuple] = []
    for effect in parsed["effects"]:
        permit = _authority.require_effect(
            parsed["kind"],
            role=_authority.CLEANUP if effect.get("cleanup_of") is not None else None,
            detail=effect.get("detail") or f"xdotool {parsed['verb']}",
            material=material if material is not None else effect["material"],
            cleanup_of=effect.get("cleanup_of"),
        )
        permits.append((permit, effect))
    # Every prerequisite that can fail BEFORE the primitive is completed
    # first. A missing binary means no event could possibly have reached
    # the X server, and marking ahead of that check manufactured an
    # invocation out of a dependency error.
    if shutil.which("xdotool") is None:
        for permit, _effect in permits:
            permit.withheld("xdotool_not_installed")
        raise FileNotFoundError(
            "xdotool is not installed; no input was dispatched"
        )
    released = False

    def _on_release() -> None:
        nonlocal released
        released = True
        mark()

    # From here the boundary is crossed. The helper run AND
    # everything that interprets it - decoding its output, reading its exit
    # code, the ``check`` verdict - run inside the lifecycle, so an exception
    # of ANY type that leaves this block finalizes every open permit
    # ``may_have_applied`` and latches the operation before it reaches the
    # caller. The timeout is not special: it is one such exit. The one
    # exception is the domain's own refusal BEFORE release: nothing ran, so
    # every permit is withheld and stays ``not_applied``.
    with _authority.invocation(*(permit for permit, _effect in permits)):
        try:
            result = _run_contained_helper("xdotool", cmd, timeout=10, on_release=_on_release)
        except AuthorityRefusedError as exc:
            if not released:
                for permit, _effect in permits:
                    permit.withheld(exc.code)
                raise
            for permit, _effect in permits:
                if permit.open:
                    permit.uncertain(f"xdotool refused after its release ({exc.code})")
            raise
        except BaseException as exc:
            timed_out = isinstance(exc, subprocess.TimeoutExpired)
            lost = isinstance(exc, _helper_domain.HelperDomainLost)
            release_unknown = lost and getattr(exc, "helper_released", True) is None
            if not released and not release_unknown:
                # Every pre-release failure is a refusal, so a runner that
                # raised anything else had invoked the helper (the dispatch
                # recorder's YES, as for any primitive past its guard).
                mark()
            if timed_out or lost:
                # Events may have been injected before the hang or the loss;
                # invocation cannot be confirmed either way.
                mark_unknown(f"xdotool {parsed['verb']} "
                             + ("timed out" if timed_out else "ended unobserved"))
            # Name the exit in the receipt; the classification does not depend
            # on it - ``invocation`` finalizes whatever is still open.
            cause = ("xdotool timed out after invocation" if timed_out
                     else f"xdotool raised {type(exc).__name__} after invocation")
            for permit, _effect in permits:
                if permit.open:
                    permit.uncertain(cause)
            raise
        if not released:
            # A runner that returned ran the helper.
            mark()
        for permit, effect in permits:
            permit.applied(f"exit {result.returncode}")
            acquire = effect.get("acquire")
            if acquire is not None:
                permit.acquired(acquire[0], acquire[1])
            if effect.get("cleanup_of") is not None:
                permit.released()
        if check and result.returncode != 0:
            raise RuntimeError(f"xdotool {' '.join(args)} failed: {result.stderr}")
        return result.stdout.strip()


# ── ICCCM WM_DELETE_WINDOW close request ────────────────────────────
#
# ``windowclose``/``windowkill`` are gone from the xdotool grammar: the
# first destroys the client ungracefully, the second may not exist at all.
# Closing is an ICCCM protocol request (``WM_DELETE_WINDOW``) sent to the
# client and confirmed by that exact window's real, non-synthetic
# destruction. The fixed helper role in ``_icccm_close`` carries it inside
# the operation's helper domain; there is no uncontained fallback and no
# destructive fallback.

def _request_window_close(xid: int) -> None:
    """Ask one exact X11 window to close itself by ICCCM ``WM_DELETE_WINDOW``.

    Returns ``None`` only when the same watched X connection observed a real
    (non-synthetic) ``DestroyNotify`` for exactly ``xid`` after the server
    accepted the single send. Raises a typed :class:`InputError`:

    * ``outcome="not_applied"`` for a proven pre-send refusal (no authority,
      contract/domain refusal before release, helper exec failure, or the
      helper's own positive ``PRESEND_REFUSED``). Nothing was dispatched.
    * ``outcome="unknown"`` when the send is ambiguous (only
      ``ABOUT_TO_SEND``, lost output, interruption) or when it was accepted
      but removal was not confirmed. A server rejection after dispatch also
      surfaces as ``unknown``: the request reached the server and was
      refused, which is not a pre-send refusal and never claims a close.

    The sink owns its accounting: ``mark()`` only for an acknowledged send,
    ``mark_unknown()`` for an ambiguous one, ``record_effect(...)`` for the
    request's effect, and a terminal restriction after an accepted-but-
    unconfirmed send. A dispatch-only ``window.close`` permit stays
    ``applied`` for an acknowledged send even when completion is unknown.
    """
    if isinstance(xid, bool) or not isinstance(xid, int) or not 0 < xid <= _icccm_close.MAX_XID:
        raise InputError(
            f"window.close target {xid!r} is not one X11 window id", outcome="not_applied",
        )
    context = _authority.current_context()
    if context is not None and context.origin == _helper_domain.ORIGIN_WORKER:
        raise _helper_domain.refusal(
            _authority.HELPER_CONTRACT_REFUSED,
            "the ICCCM window.close helper runs only in a session-side helper domain",
            stage="contract", helper=_icccm_close.HELPER_NAME,
        )
    permit = _authority.require_effect(
        _authority.WINDOW_CLOSE,
        detail=f"window.close request 0x{xid:x}",
        material={"window_id": str(xid)},
    )
    assert permit is not None
    grant = context.grant if context is not None else None
    if grant is None:  # defensive: require_effect cannot succeed without one
        permit.withheld("authority_missing")
        raise AuthorityRefusedError(_authority.AUTHORITY_MISSING,
                                    "no operation grant is in force")
    # One ABSOLUTE monotonic horizon sampled BEFORE any preparation work
    # (the trust scan below included): later work consumes it and can never
    # refresh or extend it. A shorter perform budget also binds nested closes.
    now_ns = time.monotonic_ns()
    horizon_ns = confirmation_horizon(now_ns + int((grant.expires_at - time.time()) * 1_000_000_000))
    remaining = (horizon_ns - now_ns) / 1_000_000_000
    if horizon_ns <= now_ns:
        permit.withheld("authority_deadline_elapsed")
        raise AuthorityRefusedError(
            _authority.AUTHORITY_EXPIRED,
            f"the operation deadline elapsed before the window.close request 0x{xid:x} could be sent",
            receipt={"effect": _authority.WINDOW_CLOSE, "detail": f"0x{xid:x}"},
        )
    xlib_reason = _icccm_close.system_xlib_refusal()
    if xlib_reason is not None:
        permit.withheld("system_xlib_untrusted")
        record_effect("not_applied")
        raise InputError(
            f"window.close helper unavailable: {xlib_reason}", outcome="not_applied",
        )
    cmd = _icccm_close.helper_argv(xid, horizon_ns)
    # Short setup + confirmation bound, capped by the grant. The extra margin
    # covers process supervision/collection only.
    timeout = max(1.0, min(remaining, _icccm_close.SETUP_ALLOWANCE_S)
                  + _icccm_close.CONFIRM_WINDOW_NS / 1_000_000_000
                  + _icccm_close.STARTUP_ALLOWANCE_S)
    released = False

    def on_release() -> None:
        nonlocal released
        released = True

    def settle_ambiguous(reason: str) -> None:
        permit.uncertain(f"window.close 0x{xid:x} {reason}")
        mark_unknown()
        record_effect("unknown", unresolved=True)

    def finish(verdict: Dict[str, Any]) -> None:
        outcome = verdict.get("outcome")
        acknowledged = bool(verdict.get("acknowledged"))
        detail = str(verdict.get("detail") or "no_verdict")
        if outcome == "presend_refused":
            permit.withheld(detail)
            record_effect("not_applied")
            raise InputError(
                f"window.close 0x{xid:x} was not sent: {detail}", outcome="not_applied",
            )
        if outcome == "confirmed" and acknowledged:
            permit.applied("window.close confirmed by a real DestroyNotify for the target")
            mark()
            record_effect("applied")
            return
        if outcome == "server_rejected" and verdict.get("about"):
            # The request reached the server and was refused. Not a pre-send
            # refusal, and never a claimed close or a claimed disappearance.
            permit.declined(f"the X server rejected the window.close SendEvent ({detail})")
            mark()
            # Our request was not delivered, but the target's state is not
            # established (an unrelated disappearance looks identical here):
            # the requested close is not completed/unknown, not applied.
            record_effect("unknown", unresolved=True)
            record_unresolved(
                f"window.close 0x{xid:x} SendEvent was rejected by the server ({detail}); "
                "the target's state is not established"
            )
            _authority.restrict_execution(
                f"window.close 0x{xid:x} SendEvent rejected by the server; target state not established"
            )
            raise InputError(
                f"window.close 0x{xid:x} was rejected by the X server after dispatch ({detail}); "
                "completion unknown",
                outcome="unknown",
            )
        if acknowledged or outcome == "not_completed":
            # Acknowledged prefix: the send is proven (permit + mark), the
            # requested close is not - its effect stays unknown.
            permit.applied("window.close SendEvent accepted by the server; removal not confirmed")
            mark()
            record_effect("unknown", unresolved=True)
            _authority.restrict_execution(
                f"window.close 0x{xid:x} was dispatched; removal was not confirmed"
            )
            raise InputError(
                f"window.close 0x{xid:x} was dispatched but removal was not confirmed ({detail})",
                outcome="unknown",
            )
        # ABOUT_TO_SEND alone, no output, illegal output, or a lost release:
        # the send may or may not have reached the server.
        settle_ambiguous(f"dispatch is ambiguous ({detail})")
        raise InputError(
            f"window.close 0x{xid:x} may or may not have been dispatched ({detail}); "
            "re-observe before any further request",
            outcome="unknown",
        )

    with _authority.invocation(permit):
        try:
            result = _run_contained_helper(
                _icccm_close.HELPER_NAME, cmd, timeout=timeout, on_release=on_release,
            )
        except _helper_domain.HelperExecFailed as exc:
            # Released but never became its program: nothing was sent.
            permit.withheld("helper_exec_failed")
            record_effect("not_applied")
            raise InputError(
                f"window.close helper never became its program: {exc}", outcome="not_applied",
            ) from exc
        except _helper_domain.HelperDomainLost:
            return finish({"outcome": None, "about": True, "acknowledged": False,
                           "detail": "helper_domain_lost", "valid": True})
        except subprocess.TimeoutExpired as exc:
            # A killed helper's flushed lines are the only evidence; a valid
            # CONFIRMED/SERVER_ACCEPTED prefix is kept, with no invented
            # zero-send just because the process did not exit.
            return finish(_icccm_close.parse_output(getattr(exc, "output", None)))
        except AuthorityRefusedError as exc:
            if not released:
                permit.withheld(exc.code)
                record_effect("not_applied")
                raise
            return finish({"outcome": None, "about": True, "acknowledged": False,
                           "detail": "refused_after_release", "valid": True})
        except BaseException as exc:
            if not released:
                permit.withheld(type(exc).__name__)
                record_effect("not_applied")
                raise
            if not isinstance(exc, Exception):
                # KeyboardInterrupt/SystemExit: record the ambiguity, then
                # let the caller's control flow exception through unchanged.
                settle_ambiguous(f"was interrupted ({type(exc).__name__})")
                raise
            return finish({"outcome": None, "about": True, "acknowledged": False,
                           "detail": type(exc).__name__, "valid": True})
        finish(_icccm_close.parse_output(result.stdout))
    return None


def _xprop(*args, check: bool = False) -> str:
    """Run xprop and return stdout."""
    cmd = ["xprop", *args]
    result = _run_timed_subprocess(
        "xprop",
        cmd,
        capture_output=True, text=True, timeout=10,
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"xprop {' '.join(args)} failed: {result.stderr}")
    return result.stdout.strip()


def _xwininfo(*args, check: bool = False) -> str:
    """Run xwininfo and return stdout."""
    cmd = ["xwininfo", *args]
    result = _run_timed_subprocess(
        "xwininfo",
        cmd,
        capture_output=True, text=True, timeout=10,
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"xwininfo {' '.join(args)} failed: {result.stderr}")
    return result.stdout.strip()


#: xwininfo's target-specific verdict for an XID the server does not know:
#: ``xwininfo: error: No such window with id 0x...``. It is printed only after
#: a display connection was opened and the server answered BadWindow /
#: BadDrawable for that id. Display, parse, auth or transport failures print
#: other lines (``unable to open display``, ``unable to parse display name
#: "..."``), whose quoted text is caller-controlled and proves nothing.
_XWININFO_NO_SUCH_WINDOW_RE = re.compile(
    r"^xwininfo: error: No such window with id (0x[0-9a-fA-F]+|\d+)\.?\s*$"
)
#: The X error block's own resource line, naming the XID the server refused.
_X_ERROR_RESOURCE_RE = re.compile(
    r"^\s*Resource ?ID in failed request:\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE
)
_X_ERROR_ABSENT_RE = re.compile(r"^X Error:\s*(3|9)\b")


def _xwininfo_reports_absent(stderr: str, xid: int) -> bool:
    """True only for the server's own no-such-window answer about ``xid``.

    Requires the target-specific xwininfo verdict line naming exactly this
    id, and, when an X error block is present, that block to be BadWindow
    (3) or BadDrawable (9) for the same resource. Anything touching display
    setup is never absence.
    """
    verdict = None
    resource = None
    error_code_ok = None
    for raw in (stderr or "").splitlines():
        line = raw.rstrip()
        if "unable to open display" in line or "unable to parse display" in line:
            return False
        match = _XWININFO_NO_SUCH_WINDOW_RE.match(line)
        if match:
            verdict = int(match.group(1), 0)
            continue
        match = _X_ERROR_RESOURCE_RE.match(line)
        if match:
            resource = int(match.group(1), 0)
            continue
        if line.startswith("X Error:"):
            error_code_ok = bool(_X_ERROR_ABSENT_RE.match(line))
    if verdict != xid:
        return False
    if error_code_ok is False:
        return False
    if resource is not None and resource != xid:
        return False
    return True


def _x11_window_liveness(window_id: Any) -> str:
    """Tri-state existence of one exact XID: ``live``, ``absent`` or
    ``inconclusive``.

    Asks the X server directly (``xwininfo -id``), never an inventory: a
    window missing from a filtered or cached listing, an empty title, or an
    unmapped/minimized window are all still ``live``. Only the server's own
    no-such-window answer is ``absent``.
    """
    try:
        xid = int(str(window_id), 0)
    except (TypeError, ValueError):
        return "inconclusive"
    if xid <= 0:
        return "inconclusive"
    try:
        result = _run_timed_subprocess(
            "xwininfo",
            ["xwininfo", "-id", str(xid)],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return "inconclusive"
    if result.returncode == 0:
        match = re.search(
            r"^xwininfo: Window id: (0x[0-9a-fA-F]+|\d+)\b", result.stdout or "", re.M
        )
        return "live" if match and int(match.group(1), 0) == xid else "inconclusive"
    if _xwininfo_reports_absent(result.stderr or "", xid):
        return "absent"
    return "inconclusive"



_XWININFO_GEO_RE = {
    "x": re.compile(r"Absolute upper-left X:\s*(-?\d+)"),
    "y": re.compile(r"Absolute upper-left Y:\s*(-?\d+)"),
    "width": re.compile(r"Width:\s*(\d+)"),
    "height": re.compile(r"Height:\s*(\d+)"),
}


def _xwininfo_geometry(wid: str) -> Optional[Dict[str, int]]:
    """Client-area {x, y, width, height} via xwininfo, or None on failure.

    xwininfo reports the true client origin, not the WM-decorated origin
    that xdotool getwindowgeometry returns. The window ids from
    ``xdotool search --pid`` are the app's own top-level client windows
    (WM frames are a different pid), so xwininfo on them yields client
    geometry.
    """
    try:
        output = _xwininfo("-id", wid)
        vals: Dict[str, int] = {}
        for key, pattern in _XWININFO_GEO_RE.items():
            m = pattern.search(output)
            if m:
                vals[key] = int(m.group(1))
        if len(vals) == 4 and vals["width"] > 0 and vals["height"] > 0:
            return vals
    except Exception:
        pass
    return None

_XWININFO_TREE_LINE_RE = re.compile(
    r"^\s*(?P<id>0x[0-9a-fA-F]+)\s+"
    r'(?:"(?P<title>[^"]*)"|\(has no name\))'
    r".*?:\s*(?:\([^)]*\)\s*)?"
    r"(?P<width>\d+)x(?P<height>\d+)"
    r"(?P<relx>[-+]-?\d+)(?P<rely>[-+]-?\d+)\s+"
    r"(?P<absx>[-+]-?\d+)(?P<absy>[-+]-?\d+)\s*$"
)


def _xwininfo_window_tree() -> Dict[int, Dict[str, Any]]:
    """Parse ``xwininfo -root -tree`` into a window-id lookup table.

    One exec returns title + client geometry for every window in the
    hierarchy, replacing the per-window ``getwindowname`` +
    ``xwininfo -id`` pair (4-5 subprocesses per window otherwise). The
    absolute ``+X+Y`` pair in each line matches what per-window
    ``xwininfo -id`` reports as ``Absolute upper-left``, so geometry
    semantics are unchanged. Unparseable output yields ``{}`` and callers
    fall back to the per-window probes.
    """
    try:
        output = _xwininfo("-root", "-tree")
    except Exception:
        return {}
    tree: Dict[int, Dict[str, Any]] = {}
    for line in output.splitlines():
        match = _XWININFO_TREE_LINE_RE.match(line)
        if match is None:
            continue
        width = int(match.group("width"))
        height = int(match.group("height"))
        if width <= 0 or height <= 0:
            continue
        tree[int(match.group("id"), 16)] = {
            "title": match.group("title") or "",
            "geometry": {
                "x": int(match.group("absx").lstrip("+")),
                "y": int(match.group("absy").lstrip("+")),
                "width": width,
                "height": height,
            },
        }
    return tree


_TEXT_CLIPBOARD_TARGETS = {
    "UTF8_STRING",
    "STRING",
    "TEXT",
    "COMPOUND_TEXT",
    "text/plain",
}


def _clipboard_targets() -> Optional[List[str]]:
    """Targets the X11 clipboard owner offers, or None when unreadable."""
    if not shutil.which("xclip"):
        return None
    try:
        result = subprocess.run(
            ["xclip", "-selection", "clipboard", "-t", "TARGETS", "-o"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2,
        )
        if result.returncode != 0:
            return None
        return [
            line.strip() for line in result.stdout.splitlines() if line.strip()
        ]
    except Exception:
        return None


def _targets_offer_text(targets: List[str]) -> bool:
    return any(
        target in _TEXT_CLIPBOARD_TARGETS or target.startswith("text/")
        for target in targets
    )



def _x11_clipboard_has_owner() -> Optional[bool]:
    """Whether the X11 CLIPBOARD selection has an owner window right now:
    ``True``/``False`` when the server answered, ``None`` when it could not
    be asked (no DISPLAY, no Xlib, connection failed). Read-only."""
    display_name = os.environ.get("DISPLAY")
    if not display_name:
        return None
    try:
        from Xlib import X, display as xlib_display

        conn = xlib_display.Display(display_name)
        try:
            owner = conn.get_selection_owner(conn.intern_atom("CLIPBOARD"))
            return owner != X.NONE and getattr(owner, "id", owner) not in (0, X.NONE)
        finally:
            conn.close()
    except Exception:
        return None


def _clipboard_ownership_state() -> Any:
    """The clipboard's present state in the vocabulary the cleanup guard
    compares against what this execution wrote:

    - ``str``: the text the current owner serves (compared byte-exact);
    - :func:`authority.resource_unowned`: the server positively reports NO
      selection owner (an ``xclip -loops 1`` owner exited after its paste);
    - ``{"format": "non-text", "formats": [...]}``: another actor's non-text
      content (an image, files) - never ours, so the restore is withheld;
    - :func:`authority.ownership_unknown`: the state could not be read.

    Inability to read is reported as unknown, never as "still ours".
    """
    has_owner = _x11_clipboard_has_owner()
    if has_owner is False:
        return _authority.resource_unowned()
    targets = _clipboard_targets()
    if targets is None:
        if has_owner is None:
            return _authority.ownership_unknown("clipboard targets unreadable and selection owner unknown")
        return _authority.ownership_unknown("clipboard has an owner but its targets could not be read")
    if not targets:
        return _authority.ownership_unknown("clipboard owner offers no targets")
    if not _targets_offer_text(targets):
        return {"format": "non-text", "formats": list(targets)}
    try:
        result = subprocess.run(
            ["xclip", "-selection", "clipboard", "-o"],
            capture_output=True, text=True, errors="replace", timeout=2,
        )
    except Exception as exc:
        return _authority.ownership_unknown(f"clipboard text read failed: {type(exc).__name__}")
    if result.returncode != 0:
        return _authority.ownership_unknown(f"xclip -o exited {result.returncode}")
    return result.stdout


def _read_clipboard_text() -> Optional[str]:
    """Best-effort UTF-8 clipboard read without exposing it to callers.

    Non-text clipboards (images, files) report None: reading them as text
    would decode binary data into mojibake that a later restore would write
    back over the user's real clipboard content.
    """
    targets = _clipboard_targets()
    if targets is None or not _targets_offer_text(targets):
        return None
    try:
        result = subprocess.run(
            ["xclip", "-selection", "clipboard", "-o"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2,
        )
        return result.stdout if result.returncode == 0 else None
    except Exception:
        return None


#: Why the last :func:`_restore_clipboard_text` call withheld or failed.
#: Module-level because the boolean return is the callers' stable contract
#: and the reason must still reach the caller's method string; read it with
#: :func:`_clipboard_restore_receipt` immediately after a False return.
_CLIPBOARD_RESTORE_RECEIPT: Dict[str, Any] = {}


def _clipboard_restore_receipt() -> Dict[str, Any]:
    """Why the last :func:`_restore_clipboard_text` returned False."""
    return dict(_CLIPBOARD_RESTORE_RECEIPT)


def _restore_clipboard_text(text: Optional[str]) -> bool:
    """Restore text previously read from the X11 clipboard.

    A cleanup effect: it runs only when THIS execution wrote the clipboard
    (``require_effect`` cleanup ownership: ``cleanup_of="clipboard"`` must
    match the ``permit.acquired("clipboard", ...)`` record the write made)
    and the clipboard still holds that value - read first, so a copy another
    actor took in the meantime withholds the restore and reports the hazard
    instead of overwriting their state. ``text`` is presented as the
    restore's payload and is admitted only when it is exactly the preimage
    that write bound at acquisition: any other text is refused
    (``cleanup_unauthorized``) and nothing is written. ``False`` says
    withheld or failed; :func:`_clipboard_restore_receipt` names why
    (``code`` is the refusal code, e.g. ``cleanup_ownership_lost``).

    Mirrors the paste path's Popen idiom: xclip forks and keeps serving the
    selection in the background until something else takes ownership, so we
    must NOT wait on it — and must not capture its pipes either (the forked
    child inherits them, which blocks ``subprocess.run`` until its timeout
    fires even though the restore succeeded).
    """
    _CLIPBOARD_RESTORE_RECEIPT.clear()
    if text is None:
        _CLIPBOARD_RESTORE_RECEIPT.update(code="nothing_to_restore")
        return False
    if not shutil.which("xclip"):
        _CLIPBOARD_RESTORE_RECEIPT.update(code="xclip_not_installed")
        return False
    # Ownership is judged against the clipboard's PRESENT content, so the
    # current owner's copy decides, never our intention - and a reading
    # that failed is presented as unknown, which the guard withholds. The
    # read is worth a subprocess only when this execution owns a clipboard
    # value; otherwise the guard withholds regardless (never acquired).
    if _authority.owned_resources("clipboard"):
        try:
            current = _clipboard_ownership_state()
        except Exception as exc:  # pragma: no cover - defensive
            current = _authority.ownership_unknown(f"clipboard state read raised {type(exc).__name__}")
    else:
        current = _authority.ownership_unknown("this execution owns no clipboard value")
    try:
        permit = _authority.require_effect(
            _authority.CLIPBOARD_RESTORE, role=_authority.CLEANUP,
            cleanup_of="clipboard", current_state=current, detail="xclip restore",
            restore_payload=text,
        )
    except AuthorityRefusedError as exc:
        _CLIPBOARD_RESTORE_RECEIPT.update(code=exc.code, detail=str(exc))
        return False
    # The lifecycle, not the exception's class, decides
    # this cleanup's outcome. The handler below catches ``Exception``; a
    # ``BaseException`` (an interrupt during the spawn) used to escape with
    # the permit still open, leaving the finalize to operation teardown.
    # ``invocation`` finalizes it ``may_have_applied`` and latches here,
    # before control escapes. The restore still issues no ``mark()`` (an
    # open residual); its payload is the preimage the guard just bound.
    with _authority.invocation(permit):
        try:
            proc = subprocess.Popen(
                ["xclip", "-selection", "clipboard"],
                stdin=subprocess.PIPE,
                text=True,
            )
            assert proc.stdin is not None
            proc.stdin.write(text)
            proc.stdin.close()
            permit.applied()
            # The restore served its purpose: the resource is no longer ours.
            permit.released()
            return True
        except Exception as exc:
            permit.uncertain("xclip restore raised after invocation")
            _CLIPBOARD_RESTORE_RECEIPT.update(code="restore_failed", detail=str(exc))
            return False


def _proc_parent_pid(pid: int) -> Optional[int]:
    """Parent pid from /proc/<pid>/stat, or None when unreadable.

    The comm field may contain spaces or parens, so parse after the last ')'.
    """
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return int(stat[stat.rindex(")") + 2:].split()[1])
    except Exception:
        return None


def _proc_pid_aliases(pid: int) -> List[int]:
    """Return the kernel-reported PID namespace chain for ``pid``.

    ``NSpid`` is ordered from the outermost visible namespace to the
    innermost one.  An empty list means this process is not readable from the
    caller's ``/proc`` view; callers must treat that as unknown, not foreign.
    """
    try:
        status = Path(f"/proc/{int(pid)}/status").read_text()
    except Exception:
        return []
    for line in status.splitlines():
        if line.startswith("NSpid:"):
            aliases = []
            for value in line.split(":", 1)[1].split():
                if value.isdigit():
                    aliases.append(int(value))
            return aliases
    return [int(pid)]


def _pid_relation(candidate_pid: int, target_pid: int) -> str:
    """Relate two PIDs without assuming they share a namespace.

    Returns ``same``, ``descendant``, ``different``, or ``unknown``.  A
    missing ``/proc`` entry is deliberately ``unknown`` because desktop
    services can expose a host PID while VTCU runs in a nested namespace.
    """
    candidate_pid = int(candidate_pid)
    target_pid = int(target_pid)
    if candidate_pid == target_pid:
        return "same"

    candidate_aliases = _proc_pid_aliases(candidate_pid)
    target_aliases = _proc_pid_aliases(target_pid)
    if candidate_pid in target_aliases or target_pid in candidate_aliases:
        return "same"

    current: Optional[int] = candidate_pid
    seen = set()
    readable = bool(candidate_aliases and target_aliases)
    for _ in range(32):
        if current is None or current <= 1 or current in seen:
            break
        seen.add(current)
        aliases = _proc_pid_aliases(current)
        if target_pid in aliases or current in target_aliases:
            return "descendant"
        current = _proc_parent_pid(current)
    return "different" if readable else "unknown"


def _window_stacking_order() -> Dict[int, int]:
    """Map X11 window ids to bottom-to-top EWMH stacking positions."""
    try:
        output = _xprop("-root", "_NET_CLIENT_LIST_STACKING")
    except Exception:
        return {}
    line = next(
        (
            value for value in output.splitlines()
            if value.startswith("_NET_CLIENT_LIST_STACKING")
        ),
        "",
    )
    ids = [int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]+", line)]
    return {window_id: index for index, window_id in enumerate(ids)}

def _root_window_state() -> Tuple[str, Dict[int, int]]:
    """Active window id (decimal string) + stacking map from one xprop exec.

    Merges the ``_NET_ACTIVE_WINDOW`` and ``_NET_CLIENT_LIST_STACKING``
    root queries the window listings previously paid for separately.
    Returns ``("", {})`` when neither root atom parsed, so callers can
    fall back to the legacy per-query helpers (bare WMs, odd xprop).
    """
    try:
        output = _xprop(
            "-root", "_NET_ACTIVE_WINDOW", "_NET_CLIENT_LIST_STACKING"
        )
    except Exception:
        return "", {}
    active = ""
    stacking: Dict[int, int] = {}
    for line in output.splitlines():
        if line.startswith("_NET_ACTIVE_WINDOW"):
            # WINDOW-type atoms print "window id # 0x..." with no "=";
            # absent atoms print ":  not found." and fail the regex.
            match = re.search(r"window id # (0x[0-9a-fA-F]+|\d+)", line)
            if match:
                token = match.group(1)
                active = (
                    str(int(token, 16))
                    if token.startswith("0x")
                    else token
                )
        elif line.startswith("_NET_CLIENT_LIST_STACKING"):
            ids = [
                int(value, 16)
                for value in re.findall(r"0x[0-9a-fA-F]+", line)
            ]
            stacking = {
                window_id: index for index, window_id in enumerate(ids)
            }
    return active, stacking


def _animated_move(x: int, y: int, duration: float = 0.4) -> None:
    """Move the mouse cursor in visible steps so a human can see it move.

    Uses xdotool mousemove with multiple intermediate steps + delays.
    The cursor starts from its current position and glides to (x, y).
    """
    import random

    steps = max(8, int(duration / 0.03))
    # Get current cursor position
    pos = _xdotool("getmouselocation")
    if not pos:
        _xdotool("mousemove", str(x), str(y), check=True)
        return
    parts = pos.split()
    start_x = start_y = 0
    for p in parts:
        if p.startswith("x:"):
            start_x = int(p[2:])
        elif p.startswith("y:"):
            start_y = int(p[2:])

    step_delay = duration / steps
    for i in range(1, steps + 1):
        # Ease-in-out interpolation
        t = i / steps
        mid_x = int(start_x + (x - start_x) * t)
        mid_y = int(start_y + (y - start_y) * t)
        if i < steps:
            # A waypoint on the visible path, not the destination: recorded
            # as motion_to (never compared), while the final point is the
            # destination and parses to the comparable coords material.
            _xdotool(
                "mousemove", str(mid_x), str(mid_y),
                material={"motion_to": [mid_x, mid_y]},
            )
        else:
            _xdotool("mousemove", str(mid_x), str(mid_y))
        time.sleep(step_delay)


def _action_count(acc: Any) -> int:
    """Number of available actions across pyatspi API shapes (0 if none)."""
    try:
        get_n = getattr(acc, "get_n_actions", None)
        if get_n is not None:
            return int(get_n())
        action = acc.get_action()
        if action is not None:
            return int(action.n_actions)
    except Exception:
        pass
    return 0

def _action_count_strict(acc: Any) -> int:
    """Return advertised action count without hiding provider failures.

    A missing Action interface is a real zero and may use coordinate
    fallback. An exception while interrogating an advertised interface is
    uncertain and must propagate instead of being mislabeled as no actions.
    """
    get_interfaces = getattr(acc, "get_interfaces", None)
    if callable(get_interfaces) and "Action" not in (get_interfaces() or ()):
        # GObject AT-SPI gives every object get_n_actions, and on one without
        # the interface it is a D-Bus Get the provider fails: Mousepad's tabs
        # (Accessible, Collection, Component) raised "Get failed" there.
        return 0
    get_n = getattr(acc, "get_n_actions", None)
    if get_n is not None:
        return max(0, int(get_n()))

    get_action = getattr(acc, "get_action", None)
    if get_action is None:
        return 0
    action = get_action()
    return max(0, int(action.n_actions)) if action is not None else 0


def _action_names(acc: Any) -> List[str]:
    """Action names across pyatspi API shapes, preserving read failures.

    pyatspi ≥ 2.46 mixes the Action interface into the Accessible itself
    (``get_n_actions``/``get_action_name``/``do_action``); older versions
    expose a separate Action object via ``get_action()`` with
    ``n_actions``/``get_name``/``doAction``. A genuinely missing interface
    returns ``[]``. Provider or transport failures propagate as uncertain.
    """
    get_n = getattr(acc, "get_n_actions", None)
    if get_n is not None:
        count = max(0, int(get_n()))
        return [str(acc.get_action_name(i) or "") for i in range(count)]

    get_action = getattr(acc, "get_action", None)
    if get_action is None:
        return []
    action = get_action()
    if action is None:
        return []
    count = max(0, int(action.n_actions))
    return [str(action.get_name(i) or "") for i in range(count)]


def _is_element_not_enabled_refusal(exc: Exception) -> bool:
    """Recognize the standard AT-SPI pre-dispatch provider refusal.

    Avalonia's ``ElementNotEnabledException`` crosses its D-Bus bridge as
    ``GLib.Error(domain='atspi_error', code=1, message='Element not enabled.')``.
    The domain, code, and exact standard message are all required; other
    provider/transport exceptions remain uncertain.
    """
    return (
        str(getattr(exc, "domain", "")) == "atspi_error"
        and getattr(exc, "code", None) == 1
        and str(getattr(exc, "message", "")).strip() == "Element not enabled."
    )


def _is_accessible_enabled(acc: Any) -> bool:
    """Return False only when live accessibility states prove the control is disabled."""
    if acc is None:
        return True
    get_state_set = getattr(acc, "get_state_set", None)
    if get_state_set is None:
        return True
    state_set = get_state_set()
    if state_set is None:
        return True
    if _HAS_ATSPI and Atspi is not None:
        enabled_t = getattr(Atspi.StateType, "ENABLED", None)
        sensitive_t = getattr(Atspi.StateType, "SENSITIVE", None)
        return bool(
            (enabled_t is not None and state_set.contains(enabled_t))
            or (sensitive_t is not None and state_set.contains(sensitive_t))
        )
    try:
        import pyatspi

        return bool(
            state_set.contains(pyatspi.STATE_ENABLED)
            or state_set.contains(pyatspi.STATE_SENSITIVE)
        )
    except Exception:
        pass
    from ...discover.linux import _get_states

    states = _get_states(acc)
    return "enabled" in states or "sensitive" in states


def _primary_action_index(
    acc: Any,
    preferred: tuple[str, ...] = ("click", "press", "activate", "select", "toggle"),
) -> Optional[int]:
    """Return the index of the primary action matching preference order, or 0."""
    names = [name.casefold() for name in _action_names(acc)]
    if not names:
        return None
    for wanted in preferred:
        wanted_cf = wanted.casefold()
        match = next(
            (idx for idx, name in enumerate(names) if wanted_cf == name),
            None,
        )
        if match is not None:
            return match
    return 0

def _row_index_of_cell(acc: Any) -> Optional[int]:
    """Return the 0-based row index if the accessible is a table cell."""
    if _HAS_ATSPI and Atspi is not None:
        try:
            if hasattr(Atspi, "TableCell"):
                get_cell = getattr(acc, "get_table_cell", None)
                if callable(get_cell) and get_cell() is None:
                    return None
                pos = Atspi.TableCell.get_position(acc)
                if isinstance(pos, (tuple, list)) and not pos[0]:
                    return None
                if hasattr(pos, "row"):
                    return int(pos.row)
                if isinstance(pos, (tuple, list)) and len(pos) > 1:
                    return int(pos[1])
        except (AttributeError, TypeError):
            pass
    return None


def _table_interface(acc: Any) -> Any:
    """Return an advertised Table interface, not merely callable Table methods."""
    getter = getattr(acc, "get_table_iface", None) or getattr(acc, "get_table", None)
    return getter() if callable(getter) else None


def _table_row_of_cell(acc: Any) -> Optional[Tuple[Any, int]]:
    """Resolve a cell's native row against its owning table, past renderer peers."""
    row_index = None
    current = acc
    for _ in range(64):
        if row_index is None:
            candidate = _row_index_of_cell(current)
            if candidate is not None and candidate >= 0:
                row_index = candidate
        table = _table_interface(current)
        if table is not None:
            return (table, row_index) if row_index is not None else None
        get_parent = getattr(current, "get_parent", None)
        current = get_parent() if callable(get_parent) else None
        if current is None:
            break
    return None


# ── Index-addressed selection is withheld ──────────
#
# Every AT-SPI selection-set mutator addresses its recipient by a mutable
# index on the container: ``Table.add_row_selection(row)`` /
# ``remove_row_selection(row)``, ``Selection.select_child(i)`` /
# ``deselect_child(i)`` / ``deselect_selected_child(i)``; ``clear_selection``
# names no recipient at all. The interfaces take no object, token or
# generation, and AT-SPI publishes no structural-stability boundary for the
# index -> object mapping. Proving that object A sits at index ``i`` and then
# calling ``mutate(i)`` are two unrelated provider round trips: a provider
# that remaps ``i`` in between applies the write to whatever is there, while
# the authority ledger still names A (reproduced). Re-reading A closer to the call narrows that window and
# proves nothing, so no index-addressed selection write is dispatched under
# an operation grant: the route refuses ``route_unqualified`` before any
# provider read. Availability cost: exclusive native row/child selection
# (``select_row`` on a Table or Selection container, a click on a table cell
# or on an item of a Selection container) is unavailable on Linux. An item
# with neither interface keeps its object-addressed DoAction route.
#
# One object-addressed selection exists and is admitted:
# see ``_select_addressed_cell`` below. It never
# presents an index to the provider, so nothing above is relaxed.

_INDEX_SELECTION_WITHHELD = (
    "AT-SPI {detail} addresses its recipient only by a container index, and no AT-SPI "
    "primitive binds that index to the object the operation admitted (no object-addressed "
    "mutator, no provider token or generation), so the recipient the provider would change "
    "cannot be proved to be the admitted one. The index-addressed selection route is not "
    "qualified; nothing was read or selected"
)


_OBJECT_SELECTION_DECLINED = (
    "The provider declined the object-addressed selection of the admitted cell "
    "(Component.grab_focus returned False), and the only other route is index-addressed: "
)


def _withhold_index_selection(detail: str, *, object_route_declined: bool = False) -> NoReturn:
    """Refuse an index-addressed AT-SPI selection write before any provider
    read. The grant and restriction are checked first (dry, records nothing),
    so an operation without authority still refuses as such.

    ``object_route_declined`` says the object-addressed route was asked first
    and the provider answered no (its declined row is in the ledger); the
    refusal then says so instead of claiming nothing was read."""
    _authority.check_effect(_authority.ATSPI_SELECTION, detail=detail)
    message = _INDEX_SELECTION_WITHHELD.format(detail=detail)
    receipt = {"effect": _authority.ATSPI_SELECTION, "detail": detail,
               "reason": "index_addressed_recipient_unbound"}
    if object_route_declined:
        message = _OBJECT_SELECTION_DECLINED + message.replace(
            "nothing was read or selected", "nothing was selected")
        receipt["object_addressed_route"] = "declined"
    raise AuthorityRefusedError(_authority.ROUTE_UNQUALIFIED, message, receipt=receipt)


def _select_table_row(table: Any, row_index: int) -> None:
    """Select one row of a Table-interface container: withheld (see above)."""
    _withhold_index_selection("Table.add_row_selection")


# ── Object-addressed cell selection ───────────────────────────────────
#
# A table that MANAGES ITS DESCENDANTS owns the focus of its cells: the
# provider implements ``Component.grab_focus`` on a cell object as "move the
# table's cursor to the row this object belongs to" (GTK3's tree view:
# ``gtk_tree_view_set_cursor`` on the path it derives from the cell object
# itself), and in that provider the cursor row is the selected row. The call
# names its recipient by the OBJECT - the instance the operation admitted and
# the worker resolved - and the provider derives the row from that object at
# call time, so a row that moved, was inserted above or re-sorted cannot
# redirect it: there is no index for a remap to act on.
#
# What the provider did with the call is proved, never assumed. The route is
# offered only to a cell that itself declares SELECTABLE and FOCUSABLE inside
# a MANAGES_DESCENDANTS table; the effect is admitted at the selection sink
# with the cell's own live name and role as material (a renamed or replaced
# object refuses there); and the selection counts only when the SAME object
# then reports SELECTED while its table reports exactly one selected row,
# the row that object's own TableCell position names. A provider that
# declines leaves the withheld index route as the only one, and it stays
# withheld. A provider that answered and proved nothing is an unresolved
# mutation, never a selection.

_OBJECT_SELECTION_DETAIL = "Component.grab_focus"
_OBJECT_SELECTION_SETTLE_SECONDS = 1.0


def _live_states(acc: Any, *names: str) -> Optional[bool]:
    """Whether ``acc`` reports every named ``Atspi.StateType`` now; ``None``
    when its state set cannot be read (never treated as a yes)."""
    if not (_HAS_ATSPI and Atspi is not None):
        return None
    try:
        state_set = acc.get_state_set()
        if state_set is None:
            return None
        return all(state_set.contains(getattr(Atspi.StateType, name)) for name in names)
    except Exception:
        return None


def _selected_tab_clause(acc: Any) -> str:
    """``, and 'Untitled 1' is still the selected tab``: the sibling of the
    page tab ``acc`` that reports SELECTED now, for a refusal that clicked
    nothing. Empty when no sibling reports it or the tabs cannot be read,
    which leaves the refusal as it was."""
    try:
        parent = acc.get_parent()
        own = acc.get_index_in_parent()
        tabs = [parent.get_child_at_index(index) for index in range(parent.get_child_count())]
        selected = next(
            (index for index, tab in enumerate(tabs) if tab is not None and _live_states(tab, "SELECTED")),
            None,
        )
        if selected is None:
            return ""
        if selected == own:
            return ", and this tab is already the selected one"
        name = str(tabs[selected].get_name() or "").strip()
    except Exception:
        return ""
    return f", and '{name}' is still the selected tab" if name else ""


def _managing_table_of(acc: Any) -> Any:
    """The nearest ancestor of ``acc`` that advertises Table, when that
    ancestor manages its descendants; else ``None``."""
    current = acc
    for _ in range(64):
        get_parent = getattr(current, "get_parent", None)
        current = get_parent() if callable(get_parent) else None
        if current is None:
            return None
        if _table_interface(current) is not None:
            return current if _live_states(current, "MANAGES_DESCENDANTS") else None
    return None


def _selection_proof(acc: Any, table: Any) -> Tuple[bool, Dict[str, Any]]:
    """Is ``acc`` the one selected row of ``table``? Reads only."""
    facts: Dict[str, Any] = {"object_selected": _live_states(acc, "SELECTED")}
    located = _table_row_of_cell(acc)
    facts["object_row"] = located[1] if located is not None else None
    try:
        iface = _table_interface(table)
        facts["selected_rows"] = [int(row) for row in (iface.get_selected_rows() or [])]
    except Exception as exc:
        facts["selected_rows"] = None
        facts["selected_rows_error"] = f"{type(exc).__name__}: {exc}"[:160]
    proved = bool(
        facts["object_selected"] is True
        and facts["object_row"] is not None
        and facts["selected_rows"] == [facts["object_row"]]
    )
    return proved, facts


def _select_addressed_cell(acc: Any) -> Optional[bool]:
    """Select the row of table cell ``acc`` by addressing ``acc`` itself.

    ``None`` - before any provider write - when the object-addressed route
    does not apply (the cell does not declare SELECTABLE and FOCUSABLE, its
    table does not manage its descendants, it exposes no Component).
    ``False`` when the provider was asked and declined. Either way the
    caller meets the withheld index route. ``True`` only with the
    same-object proof above. A call the provider answered (or may have
    received) without that proof raises ``unknown`` and ends the operation:
    no other selection route may run over it.
    """
    table = _managing_table_of(acc)
    if table is None or not _live_states(acc, "SELECTABLE", "FOCUSABLE"):
        return None
    component_getter = getattr(acc, "get_component_iface", None) or getattr(acc, "get_component", None)
    try:
        component = component_getter() if callable(component_getter) else None
    except Exception:
        component = None
    grab = getattr(component, "grab_focus", None)
    if not callable(grab):
        return None
    watermark = _authority.effect_watermark()
    answered = False
    try:
        with _authority.effect(
            _authority.ATSPI_SELECTION, detail=_OBJECT_SELECTION_DETAIL,
            material=_accessible_material(acc),
        ) as permit:
            mark()  # The grab is the dispatch fact, whatever it answers.
            answered = bool(grab())
            if answered:
                permit.applied("Component.grab_focus answered True")
            else:
                permit.declined("Component.grab_focus returned False")
    except AuthorityRefusedError:
        raise
    except Exception as exc:
        # Past the guard and no reply: it may have landed. Only the proof
        # below can turn that into a fact; otherwise it is terminal.
        try:
            _authority.stop_if_uncertain_since(watermark, exc, "select", latch=False)
        except InputError as uncertain:
            proved, facts = _selection_proof(acc, table)
            if proved:
                return True
            _authority.restrict_execution(
                f"selection: {_OBJECT_SELECTION_DETAIL} unresolved ({uncertain})")
            raise InputError(
                f"object-addressed selection is unresolved: {_OBJECT_SELECTION_DETAIL} raised after "
                f"dispatch ({type(exc).__name__}: {exc}) and the admitted object is not proved "
                f"selected ({facts}); no other selection route was tried",
                outcome="unknown",
            ) from exc
        return None
    if not answered:
        return False
    deadline = time.monotonic() + _OBJECT_SELECTION_SETTLE_SECONDS
    while True:
        proved, facts = _selection_proof(acc, table)
        if proved:
            return True
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    _authority.restrict_execution(
        f"selection: {_OBJECT_SELECTION_DETAIL} answered True without a proven selection")
    raise InputError(
        f"object-addressed selection is unproven: {_OBJECT_SELECTION_DETAIL} on the admitted cell "
        "answered True, but that same object is not the one selected row of its table "
        f"({facts}); it is not reported as a selection and no other selection route was tried",
        outcome="unknown",
    )


def _native_select(acc: Any) -> bool:
    """Select an item through a native selection interface.

    ``True`` means the admitted object itself was selected and proved so
    (``_select_addressed_cell``). ``False`` means the item has no Table or
    Selection container, so its own advertised action remains the route.
    Otherwise the container's index-addressed write is withheld (see above)
    and this raises; it never falls through to another route."""
    if acc is None:
        return False
    if not _is_accessible_enabled(acc):
        raise ActionRefusedError(
            "AT-SPI action was refused before dispatch: element not enabled"
        )
    if _table_row_of_cell(acc) is not None:
        # Grant and restriction first, dry: an operation without authority
        # refuses as such and reads nothing further.
        _authority.check_effect(_authority.ATSPI_SELECTION, detail=_OBJECT_SELECTION_DETAIL)
        selected = _select_addressed_cell(acc)
        if selected:
            return True
        _withhold_index_selection(
            "Table.add_row_selection", object_route_declined=selected is False)

    parent_getter = getattr(acc, "get_parent", None)
    parent = parent_getter() if callable(parent_getter) else None
    # GTK4 column views expose Selection on a list above the native row,
    # not Table on the view or Selection on the cell's immediate parent. Do
    # not climb arbitrary containers into an unrelated outer selection.
    cell_role = getattr(acc, "get_role_name", None)
    parent_role = getattr(parent, "get_role_name", None)
    if (
        callable(cell_role) and callable(parent_role)
        and normalize_atspi_role(cell_role() or "") == "table cell"
        and normalize_atspi_role(parent_role() or "") in {"table row", "row"}
    ):
        parent_getter = getattr(parent, "get_parent", None)
        parent = parent_getter() if callable(parent_getter) else None
    selection_getter = getattr(parent, "get_selection_iface", None) or getattr(
        parent, "get_selection", None
    )
    selection = selection_getter() if callable(selection_getter) else None
    if selection is None:
        return False
    _withhold_index_selection("Selection.select_child")


def _accessible_material(acc: Any, action_index: Optional[int] = None) -> Dict[str, Any]:
    """Best-effort target material for an AT-SPI effect, from fields the
    accessible already carries (name, role, and the advertised action's own
    name). Only cheap reads: no tree walk, no second dispatch. A field that
    cannot be read is simply absent - never guessed.

    The role is presented as the platform reads it, with one exception that
    keeps both sides of the comparison in one vocabulary: raw
    ``text`` is AT-SPI's editable text widget (GTK4's entry), which the walk
    maps to ``edit`` - but the generic normalizer the guard applies would
    read it as the static-label ``text`` and refuse every write to it. Such
    a raw name, whose AT-SPI meaning differs from its normalized meaning, is
    presented as the walk's role."""
    material: Dict[str, Any] = {}
    try:
        name = acc.get_name()
        if name:
            material["name"] = str(name)
    except Exception:
        pass
    try:
        role = acc.get_role_name()
        if role:
            raw = str(role)
            mapped = normalize_atspi_role(raw)
            collides = mapped != "unknown" and normalize_role_name(raw) != mapped
            material["role"] = mapped if collides else raw
    except Exception:
        pass
    if action_index is not None:
        try:
            names = _action_names(acc)
            if 0 <= action_index < len(names) and names[action_index]:
                material["action_name"] = str(names[action_index])
        except Exception:
            pass
    return material


def _do_action(acc: Any, index: int, material: Optional[Mapping[str, Any]] = None) -> bool:
    """Perform one advertised action and preserve dispatch certainty.

    ``False`` and the standardized element-not-enabled provider error are
    explicit pre-dispatch refusals. Other exceptions propagate unchanged so
    the worker classifies the mutation as ``unknown``. ``False`` is returned
    only when the accessible exposes no callable Action method.

    The provider's reply is interpreted: DoAction answering False is a
    declined effect (the record stays not_applied and names the reply),
    never an applied one.
    """
    if not _is_accessible_enabled(acc):
        raise ActionRefusedError(
            "AT-SPI action was refused before dispatch: element not enabled"
        )

    # The Action interface is an effect sink: admitted by the grant before
    # the provider is asked. A refused permit is a pre-dispatch refusal.
    permit = _authority.require_effect(
        _authority.ATSPI_ACTION, detail=f"DoAction[{index}]",
        material=dict(material) if material is not None else _accessible_material(acc, index),
    )
    try:
        do = getattr(acc, "do_action", None)
        if do is not None:
            mark()  # DoAction invocation is the dispatch fact, whatever it answers.
            with permit.guarding():
                result = do(index)
                if result is False or (isinstance(result, (bool, int)) and result == 0):
                    permit.declined("DoAction returned False")
                else:
                    permit.applied("DoAction answered True")
        else:
            get_action = getattr(acc, "get_action", None)
            action = get_action() if get_action is not None else None
            if action is None:
                permit.withheld("no Action interface")
                return False
            mark()
            with permit.guarding():
                result = action.doAction(index)
                if result is False or (isinstance(result, (bool, int)) and result == 0):
                    permit.declined("DoAction returned False")
                else:
                    permit.applied("DoAction answered True")
    except Exception as exc:
        if _is_element_not_enabled_refusal(exc):
            raise ActionRefusedError(
                "AT-SPI action was refused before dispatch: element not enabled"
            ) from exc
        raise

    if result is False or (isinstance(result, (bool, int)) and result == 0):
        raise ActionRefusedError(
            "AT-SPI action provider returned false before dispatch"
        )

    return True

def _text_character_count(acc: Any) -> Optional[int]:
    """Character count for a text-ish accessible across pyatspi API shapes.

    pyatspi ≥ 2.46 mixes the Text interface into the Accessible itself
    (``get_character_count()``); older versions return a separate Text
    object from ``get_text()`` with a ``character_count`` attribute.
    Returns None when the accessible exposes no readable text.
    """
    try:
        get_count = getattr(acc, "get_character_count", None)
        if get_count is not None:
            count = int(get_count())
            if count >= 0:
                return count
    except Exception:
        pass
    try:
        text_iface = acc.get_text()
        count = getattr(text_iface, "character_count", None)
        if count is not None and int(count) >= 0:
            return int(count)
    except Exception:
        pass
    return None


def _text_read(acc: Any, start: int, end: int) -> Optional[str]:
    """Read ``[start, end)`` text from an accessible across pyatspi shapes.

    On pyatspi ≥ 2.46 the bound ``acc.get_text(start, end)`` collides with
    a deprecated zero-arg shim, so the unbound interface call
    ``Atspi.Text.get_text(acc, start, end)`` is the working shape; older
    versions read through the object returned by ``acc.get_text()``.
    """
    try:
        if isinstance(acc, EventSource):
            text = acc.call_unbound(Atspi.Text.get_text, start, end)
        else:
            text = Atspi.Text.get_text(acc, start, end)
        if text is not None:
            return str(text)
    except Exception:
        pass
    try:
        text_iface = acc.get_text()
        return text_iface.get_text(start, end)
    except Exception:
        return None


def _editable_text_available(acc: Any) -> bool:
    """Does the accessible advertise the EditableText interface?

    Read BEFORE any dispatch, and dispatching nothing: libatspi answers from
    the interfaces the object advertised (no D-Bus call). A binding without
    the probe cannot say, so it leaves the decision to the write itself.
    """
    if not _HAS_ATSPI or Atspi is None:
        return False
    probe = getattr(acc, "get_editable_text_iface", None)
    if not callable(probe):
        return True
    try:
        return probe() is not None
    except Exception:
        return False


def _editable_set_text(acc: Any, text: str) -> bool:
    """Replace an editable control's contents across Atspi API shapes.

    The worker's accessibles are GIR ``gi.repository.Atspi.Accessible``
    objects (not ``pyatspi`` wrappers), so there is no ``queryEditableText``
    convenience — the working shape is the unbound interface call, exactly
    like ``Atspi.Text.get_text(acc, ...)`` above. This is the canonical
    programmatic write: works on GTK4, Avalonia, and any accessible
    editable, including Wayland-native windows where xdotool keystroke
    injection cannot land. Returns False when the accessible exposes no
    EditableText interface or the write fails.
    """
    # Interface presence is read BEFORE dispatch. Absent -> False, nothing
    # sent, the caller's other routes stay eligible.
    if not _editable_text_available(acc):
        return False
    # The target is presented WITH the text: the guard binds them as one
    # tuple, so the text admitted for field A cannot be written into B. The
    # channel is named: after an unverified focus this is the one write an
    # operation may still make, and only on the object that focus addressed.
    permit = _authority.require_effect(
        _authority.ATSPI_TEXT, detail="EditableText.set_text_contents",
        material={**_accessible_material(acc), "text": text},
        channel=_authority.CHANNEL_DIRECT_EDITABLE_TEXT,
    )
    try:
        # Mark at invocation: setContents answering False has still crossed.
        mark()
        with permit.guarding():
            result = Atspi.EditableText.set_text_contents(acc, text)
            # Interpret BEFORE the guarding block closes: the reply is the
            # acknowledgement, and an uninterpreted return reads as
            # may_have_applied.
            if result is False or result == 0:
                permit.declined("EditableText.set_text_contents returned False")
            else:
                permit.applied("EditableText.set_text_contents answered True")
    except (AuthorityRefusedError, InputError):
        raise
    except Exception as exc:
        # The write was dispatched and the call raised, so it
        # MAY have applied (``guarding`` recorded that). Returning False here
        # used to send the caller on to setContents and then keystrokes - a
        # second and third write after one that may already have landed.
        raise InputError(
            f"EditableText.set_text_contents was dispatched and its completion is unknown "
            f"({type(exc).__name__}: {exc}); the text may be written. No other write route was "
            "tried; re-observe before acting.",
            outcome="unknown",
        ) from exc
    return not (result is False or result == 0)


def _component_is_focused(acc: Any) -> bool:
    """Read the live FOCUSED state of an accessible across API shapes.

    GTK4 refuses (D-Bus error) a GrabFocus request on an already-focused
    editable instead of answering True, so "grab said False/raised" is not
    evidence about focus. Callers must consult the live state before
    deciding focus failed.
    """
    if acc is None:
        return False
    if _HAS_ATSPI and Atspi is not None:
        try:
            state_set = acc.get_state_set()
            if state_set is not None and state_set.contains(
                Atspi.StateType.FOCUSED
            ):
                return True
        except Exception:
            pass
    try:
        from ...discover.linux import _get_states

        if "focused" in _get_states(acc):
            return True
    except Exception:
        pass
    return False


def _app_toolkit(app: Any) -> str:
    """``"<toolkit> <version>"`` as the application registers it, else ``""``.

    One process can register two AT-SPI applications (a Qt app and the GTK
    platform theme that owns its native file chooser), so two rows share a
    pid, title and role; the toolkit name is the only field that tells them
    apart.
    """
    try:
        name = str(app.get_toolkit_name() or "").strip()
    except Exception:
        return ""
    if not name:
        return ""
    try:
        version = str(app.get_toolkit_version() or "").strip()
    except Exception:
        version = ""
    return f"{name} {version}".strip()


def _gtk3_control(acc: Any) -> bool:
    """Whether ``acc`` belongs to an application that registers as GTK 3.

    A GTK 3 button's accessibility action emits ``clicked`` inside the
    accessibility call. A handler that opens a modal dialog then runs the
    dialog's own loop there, and once that dialog is dismissed the
    application never answers again while any accessibility client listens
    for events: Mousepad 0.7 froze in 9 of 9 tries. ``False`` when the
    application or its toolkit cannot be read, which says nothing either way.
    """
    try:
        app = acc.get_application()
    except Exception:
        return False
    if app is None:
        return False
    name, _, version = _app_toolkit(app).partition(" ")
    return name.casefold() == "gtk" and version.startswith("3.")


def _inside_combo_box(acc: Any, depth: int = 4) -> bool:
    """Whether ``acc`` sits in a combo box's popup within ``depth`` parents.

    A GTK 3 combo box lists its options as menu items of a menu beneath it;
    choosing one selects a value and runs no command. ``False`` when a parent
    or its role cannot be read.
    """
    node = acc
    for _ in range(depth):
        try:
            node = node.get_parent()
            if node is None:
                return False
            role = normalize_atspi_role(node.get_role_name() or "")
        except Exception:
            return False
        if role == "combo box":
            return True
    return False


def _mnemonic(acc: Any) -> str:
    """The mnemonic a GTK 3 menu or menu item publishes, lower-case and
    without its modifier, else ``""``: a menu of Mousepad's menu bar
    publishes ``<Alt>v;<Alt>v;``, an item of that menu ``t;<Alt>v:t;``."""
    from ...discover.linux import first_key_binding

    binding = first_key_binding(acc)
    if ";" not in binding:
        return ""
    return re.sub(r"<[^>]+>", "", binding.split(";", 1)[0]).strip().casefold()


def _menu_path_keys(acc: Any) -> Optional[List[str]]:
    """The menu path GTK 3 menu item ``acc`` publishes, as keys that reach it
    alone, else ``None``.

    One letter of the path picks one item at its level only when no other
    item there shares it: GTK then moves the highlight between them instead
    of activating one. The levels are read from the item up to its menu bar,
    which must be showing, since a hidden menu bar takes no mnemonic.
    """
    from ...discover.linux import _get_states, first_key_binding, menu_path_from_key_binding

    path = menu_path_from_key_binding(first_key_binding(acc))
    if path is None:
        return None
    node = acc
    try:
        for letter in reversed([path[0][-1].casefold(), *path[1:]]):
            parent = node.get_parent()
            if parent is None or _mnemonic(node) != letter:
                return None
            siblings = (parent.get_child_at_index(index) for index in range(parent.get_child_count()))
            if sum(1 for sibling in siblings if sibling is not None and _mnemonic(sibling) == letter) != 1:
                return None
            node = parent
        menu_bar = str(node.get_role_name() or "").strip().casefold() == "menu bar"
    except Exception:
        return None
    return path if menu_bar and "showing" in _get_states(node) else None



# --- focus journal -----------------------------------------------------
# Why this exists: on this stack BOTH AT-SPI grab legs fail, so the
# coordinate fallback carries the entire focus contract, and when it
# refuses the artifact records neither the grab errors nor the WM's
# active window - the one signal that separates "the click missed" from
# "the compositor gave focus to nothing". Written only
# on the failure path, to a file, never to a tool response: the payload
# diet has no slack. Observation only; no verdict depends on it.

_FOCUS_JOURNAL_EVENTS: List[Dict[str, Any]] = []
_FOCUS_JOURNAL_LISTENER: Any = None
_FOCUS_JOURNAL_T0 = time.monotonic()


# Set from each request envelope before dispatch. The worker is SHARED
# between sessions, so the destination cannot live on the worker or in its
# environment: whoever spawned it first would own every later session's
# evidence. Per request, the caller that made the call owns the record.
_FOCUS_JOURNAL_REQUEST_PATH: Optional[str] = None


def set_focus_journal_request_path(path: Optional[str]) -> None:
    """Bind the journal destination for the request about to be dispatched."""
    global _FOCUS_JOURNAL_REQUEST_PATH
    _FOCUS_JOURNAL_REQUEST_PATH = path or None


def _focus_journal_path() -> Optional[str]:
    return _FOCUS_JOURNAL_REQUEST_PATH or os.environ.get(
        "VTCU_FOCUS_JOURNAL") or None


def _focus_journal_ms() -> float:
    return round((time.monotonic() - _FOCUS_JOURNAL_T0) * 1000, 2)


def _focus_journal_write(record: Dict[str, Any]) -> None:
    path = _focus_journal_path()
    if not path:
        return
    record["at_ms"] = _focus_journal_ms()
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")
    except Exception:
        pass


def _focus_journal_wm_active() -> Optional[str]:
    """WM ground truth, independent of AT-SPI. None where no X server."""
    if not _focus_journal_path():
        return None
    try:
        out = subprocess.run(
            ["xprop", "-root", "_NET_ACTIVE_WINDOW"],
            capture_output=True, text=True, timeout=2,
        ).stdout
        return out.strip().split()[-1] or None
    except Exception:
        return None


def _focus_journal_arm_events() -> None:
    """Register focus/activate listeners at the FIRST grab failure.

    Armed here rather than at import so healthy sessions pay nothing: the
    fallback click that decides the call happens immediately after this
    point, so its events are still captured.
    """
    global _FOCUS_JOURNAL_LISTENER
    if _FOCUS_JOURNAL_LISTENER is not None or not _focus_journal_path():
        return
    if not _HAS_ATSPI or Atspi is None:
        _FOCUS_JOURNAL_LISTENER = False
        return

    def _on(event: Any) -> None:
        try:
            source = event.source
            _FOCUS_JOURNAL_EVENTS.append({
                "ms": _focus_journal_ms(),
                "type": event.type,
                "detail1": getattr(event, "detail1", None),
                "role": source.get_role_name() if source is not None else None,
                "name": (source.get_name() or "")[:40] if source is not None else None,
            })
        except Exception:
            pass

    try:
        listener = Atspi.EventListener.new(_on)
        for name in ("object:state-changed:focused",
                     "window:activate", "window:deactivate"):
            listener.register(name)
        _FOCUS_JOURNAL_LISTENER = listener
    except Exception:
        _FOCUS_JOURNAL_LISTENER = False


def _focus_journal_drain() -> List[Dict[str, Any]]:
    drained = list(_FOCUS_JOURNAL_EVENTS)
    _FOCUS_JOURNAL_EVENTS.clear()
    return drained


def _focus_journal_pump(iterations: int = 40) -> int:
    """Bounded main-context pump: the worker runs no GLib loop of its own."""
    pumped = 0
    try:
        from gi.repository import GLib
        context = GLib.MainContext.default()
        while pumped < iterations and context.pending():
            context.iteration(False)
            pumped += 1
    except Exception:
        pass
    return pumped


def _focus_journal_poll(acc: Any, since: float,
                        budget_s: float = 0.5) -> tuple:
    """Sample FOCUSED after a failed read. OBSERVATION ONLY.

    The caller's verdict is already decided and is NOT revisited: this
    answers, for the next reader, whether focus arrived late.
    """
    samples: List[Dict[str, Any]] = []
    first_true: Optional[float] = None
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        pumped = _focus_journal_pump()
        state = _component_is_focused(acc)
        samples.append({
            "ms": round((time.monotonic() - since) * 1000, 2),
            "focused": bool(state), "pumped": pumped,
        })
        if state:
            first_true = samples[-1]["ms"]
            break
        time.sleep(0.05)
    return samples, first_true


def _component_grab_focus(acc: Any) -> bool:
    """Focus an accessible across GIR and legacy AT-SPI API shapes.

    The return value is a focus *fact*, not merely "some grab call was
    happy": an already-focused control reports True without a grab call,
    and after any grab attempt (successful or failed) the live FOCUSED
    state is re-read so a provider that grabbed-but-lied (or errored on a
    redundant grab, as GTK4 does) cannot be misreported as unfocused.
    """
    if acc is None:
        return False
    if _component_is_focused(acc):
        # Short circuit: no grab is attempted, so a run that reaches here
        # says nothing about whether GrabFocus works. Journalling it would
        # only record silence, so healthy sessions write nothing at all.
        return True
    # Armed BEFORE either attempt, so the grab's OWN interval is captured:
    # armed afterwards it could only ever record silence for the very
    # transition being investigated. Drained immediately so nothing from an
    # earlier call can leak into this one.
    _focus_journal_arm_events()
    _focus_journal_drain()
    entered = time.monotonic()
    record: Dict[str, Any] = {
        "leg": "grab",
        "enter_abs_ms": _focus_journal_ms(),
        "pre_focused": False,
        "wm_active_before": _focus_journal_wm_active(),
        "gir_attempted": False, "gir_result": None, "gir_error": None,
        "legacy_attempted": False, "legacy_result": None, "legacy_error": None,
    }

    def _finish(value: bool, outcome: str) -> bool:
        """Every exit that ATTEMPTED a grab is recorded, success included.

        Writing only failures left a successful GrabFocus returning with its
        armed interval never drained and never persisted - so the one
        ordering the investigation asks for would have been thrown away at
        the moment it finally occurred. The already-focused short circuit
        returns before this and is still never recorded, so healthy lanes
        remain payload- and artifact-neutral.
        """
        record["outcome"] = outcome
        record["helper_return"] = bool(value)
        record["immediate_focused"] = bool(value)
        record["elapsed_ms"] = round((time.monotonic() - entered) * 1000, 2)
        if not value:
            # Bounded readback only where the answer is in doubt; a
            # success needs no defence and pays no latency.
            samples, first_true = _focus_journal_poll(acc, entered)
            record["samples"] = samples
            record["first_true_ms"] = first_true
        record["wm_active_after"] = _focus_journal_wm_active()
        # This interval belongs to the GRAB. The fallback arms a fresh one,
        # so grab-period events can never be read as evidence about the
        # click. Drained on every path, or a later record inherits it.
        record["events"] = _focus_journal_drain()
        _focus_journal_write(record)
        return value

    # GrabFocus changes focus: a preparation effect the grant must list.
    # Refused before either provider call; each attempt is its own effect,
    # and the provider's bool reply is interpreted (False = declined).
    _authority.check_effect(_authority.ATSPI_FOCUS, detail="Component.grab_focus")
    watermark = _authority.effect_watermark()

    def _stop_if_uncertain(exc: Exception, leg: str) -> bool:
        """A grab that was admitted and applied (answered
        True, then its focus readback raised) or may have applied (raised
        after dispatch) is not a clean miss. The other grab leg, and every
        caller's coordinate fallback, is a second mutation channel over it -
        so no further route runs. A focus readback that now proves the
        target focused is a verified fact and returns True (the row keeps
        its state); a readback that fails or says no leaves the stop
        terminal. A pre-dispatch failure or decline (no applied/uncertain
        row) returns False: the next leg is still eligible."""
        try:
            _authority.stop_if_uncertain_since(watermark, exc, f"focus: {leg} GrabFocus", latch=False)
        except InputError as uncertain:
            try:
                focused = _component_is_focused(acc)
            except Exception:
                focused = False
            if focused:
                return _finish(True, f"{leg}_uncertain_then_focused")
            record["outcome"] = f"{leg}_uncertain"
            record["helper_return"] = False
            record["events"] = _focus_journal_drain()
            _focus_journal_write(record)
            # Unresolved by the readback: terminal for the whole operation,
            # whatever a caller does with this error.
            _authority.restrict_execution(f"focus: {leg} GrabFocus unresolved ({uncertain})")
            raise
        return False

    if _HAS_ATSPI and Atspi is not None:
        record["gir_attempted"] = True
        try:
            with _authority.effect(_authority.ATSPI_FOCUS, detail="Atspi.Component.grab_focus") as permit:
                # Marked inside the admitted effect, at invocation: a grab the
                # guard refused (a revoked or expired grant) was never invoked
                # and leaves no dispatch fact.
                mark()  # GrabFocus invocation is the dispatch fact.
                record["gir_result"] = bool(Atspi.Component.grab_focus(acc))
                if record["gir_result"]:
                    permit.applied("Component.grab_focus answered True")
                else:
                    permit.declined("Component.grab_focus returned False")
            if record["gir_result"]:
                return _finish(_component_is_focused(acc), "gir_grab_true")
        except Exception as exc:
            record["gir_error"] = f"{type(exc).__name__}: {exc}"[:200]
            if _stop_if_uncertain(exc, "gir"):
                return True
    try:
        component = acc.get_component()
        record["legacy_attempted"] = bool(component)
        if component:
            with _authority.effect(_authority.ATSPI_FOCUS, detail="Component.grab_focus") as permit:
                mark()  # at invocation, never ahead of the guard
                record["legacy_result"] = bool(component.grab_focus())
                if record["legacy_result"]:
                    permit.applied("Component.grab_focus answered True")
                else:
                    permit.declined("Component.grab_focus returned False")
            if record["legacy_result"]:
                return _finish(_component_is_focused(acc), "legacy_grab_true")
    except Exception as exc:
        record["legacy_error"] = f"{type(exc).__name__}: {exc}"[:200]
        if _stop_if_uncertain(exc, "legacy"):
            return True
    return _finish(_component_is_focused(acc), "both_attempts_exhausted")


def _match_options(named: List[tuple], value: str) -> List[tuple]:
    """Best-match combo options by name, returning the winning tier's ties.

    Ranking: exact, case-insensitive exact, starts-with, substring — the
    first non-empty tier wins; within it the shortest labels win. ``named``
    is a list of ``(key, name, obj)`` triples; the key is whatever the
    caller needs back (child index or the object itself). Ties are all
    returned so the caller can disambiguate (e.g. by distance to the combo).
    """
    if not value:
        return []
    lowered = value.casefold()
    tiers = (
        [entry for entry in named if entry[1] == value],
        [entry for entry in named if entry[1].casefold() == lowered],
        [entry for entry in named if entry[1].casefold().startswith(lowered)],
        [entry for entry in named if lowered in entry[1].casefold()],
    )
    for tier in tiers:
        if tier:
            best = min(len(entry[1]) for entry in tier)
            return [entry for entry in tier if len(entry[1]) == best]
    return []
