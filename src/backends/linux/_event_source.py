"""Read one event's optional metadata without retrying a vanished accessible,
and recognise a provider's answer that it has no object at a path."""
from __future__ import annotations

from importlib import import_module
from typing import Any, Callable, final


def answered_no_such_object(exc: BaseException, receiver: Any) -> bool:
    """Whether ``exc`` is a provider's answer that it has no object at
    ``receiver``'s own D-Bus path, so that no handler ran.

    libatspi flattens every remote error into ``atspi_error`` code 1, so only
    the provider's full text for the path the call was sent to counts: the
    same text naming another path comes from a handler that did run. A
    provider gives this answer for an object it no longer has, and Qt 6 also
    for a method or interface the object does not implement: KCalc 25.12.3
    (Qt 6.10.2) gave it to ScrollTo on its shown edit and on a button, and to
    the Text interface on that button.
    """
    if getattr(exc, "domain", None) != "atspi_error" or getattr(exc, "code", None) != 1:
        return False
    try:
        # GI exposes GLib dynamically, and only the worker needs it.
        error_type = import_module("gi.repository.GLib").Error
        path = receiver.path  # Atspi.Object field, not a remote read
    except (AttributeError, ImportError, RuntimeError):
        return False  # Without a path and a native error there is no answer to read.
    return (isinstance(exc, error_type) and isinstance(path, str) and path.startswith("/")
            and getattr(exc, "message", None) == f"No such object path '{path}'")


@final
class EventSource:
    """A read-only view for one callback. Legacy interfaces share only its live scope."""

    __slots__ = ("_raw", "_owner", "gone")

    def __init__(self, raw: Any, owner: EventSource | None = None) -> None:
        self._raw = raw
        self._owner = owner
        self.gone = False

    def _failure(self, exc: Exception) -> None:
        # The provider's own answer that it has no object at this event
        # object's path. A vanished object gives it; Qt also gives it for an
        # interface the object lacks, which ends this one view's reads too.
        owner = self._owner or self
        if answered_no_such_object(exc, owner._raw):
            owner.gone = True

    def _call(self, method: Callable[..., Any], *args: Any) -> Any:
        if (self._owner or self).gone:
            raise AttributeError("event source no longer exists")
        try:
            return method(*args)
        except Exception as exc:
            self._failure(exc)
            raise

    def call_unbound(self, method: Callable[..., Any], *args: Any) -> Any:
        # GI's unbound Text method requires the native receiver, not this view.
        return self._call(method, self._raw, *args)

    def __getattr__(self, name: str) -> Any:
        owner = self._owner or self
        if owner.gone:
            raise AttributeError(name)
        try:
            member = getattr(self._raw, name)
        except Exception as exc:
            self._failure(exc)
            raise
        if not callable(member):
            return member

        def read(*args: Any) -> Any:
            value = self._call(member, *args)
            if value is self._raw:
                return self
            # These older binding shapes return a second interface on the same
            # source. A parent is a different accessible; never transfer the view.
            if not args and value is not None and name in ("get_component", "get_value", "get_text"):
                return EventSource(value, owner)
            return value

        return read
