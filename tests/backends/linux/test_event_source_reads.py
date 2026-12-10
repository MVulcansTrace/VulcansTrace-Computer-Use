"""A dead event source can lose optional metadata, never its event or a later read."""
from types import SimpleNamespace

import pytest

from src.backends.linux.events import LinuxAtspiEventWatcher


class Source:
    path = '/org/a11y/atspi/accessible/42'

    def __init__(self, fail_at: str | None, exc: Exception) -> None:
        self.fail_at: str | None = fail_at
        self.exc = exc
        self.calls: list[str] = []

    def _get(self, field, result):
        self.calls.append(field)
        if field == self.fail_at:
            raise self.exc
        return result

    def get_process_id(self): return 42
    def get_name(self): return self._get('name', 'Note')
    def get_role_name(self): return self._get('role', 'push button')
    def get_extents(self, coord):
        return self._get('bounds', SimpleNamespace(x=2, y=3, width=5, height=6))
    def get_component(self): return self._get('component', None)
    def get_attributes(self): return self._get('attributes', {'automation-id': 'note42'})
    def get_id(self): return self._get('id', 'legacy42')
    def get_index_in_parent(self): return self._get('index', 2)
    def get_parent(self): return SimpleNamespace(get_role_name=lambda: 'application')
    def get_character_count(self): return self._get('count', 4)
    def get_text(self): return self._get('legacy-text', None)


def native_error(message, domain='atspi_error', code=1):
    glib = pytest.importorskip('gi.repository.GLib')
    return glib.Error.new_literal(glib.quark_from_string(domain), message, code)


def publish(watcher, src, kind='object:state-changed:showing', data=None):
    watcher._on_event(SimpleNamespace(source=src, type=kind, detail1=1, detail2=0, any_data=data))


@pytest.mark.parametrize('stop,expected', [
    ('name', ['name']), ('role', ['name', 'role']),
    ('bounds', ['name', 'role', 'bounds']),
    ('attributes', ['name', 'role', 'bounds', 'attributes']),
])
def test_confirmed_missing_source_preserves_event_and_does_not_poison_next_one(stop, expected):
    src = Source(stop, native_error(f"No such object path '{Source.path}'"))
    received = []
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    publish(watcher, src)
    assert src.calls == expected
    assert received[0]['payload'] == {'detail1': 1, 'detail2': 0, 'value': True}
    assert received[0]['structural'] and watcher.get_revision_snapshot(0) == (1, [])
    assert received[0]['target'].get('name') == (None if stop == 'name' else 'Note')
    assert bool(received[0]['dirty_region']) == (stop == 'attributes')
    assert watcher.wait_transition_signal(timeout=0)

    src.fail_at = None  # same source and path in a distinct event
    publish(watcher, src)
    assert received[1]['target']['automation_id'] == 'note42'
    assert received[1]['payload']['path'] == [2]
    assert watcher.get_event_count() == 2 and watcher.get_revision_snapshot(0) == (2, [[2]])


@pytest.mark.parametrize('message,domain,code', [
    ("Interface org.a11y.atspi.Accessible was not found in object " + Source.path, 'atspi_error', 1),
    ("No such object path '/org/a11y/atspi/accessible/420'", 'atspi_error', 1),
    (f"No such object path '{Source.path}' (timed out)", 'atspi_error', 1),
    (f"No such object path '{Source.path}'", 'g-io-error-quark', 1),
    (f"No such object path '{Source.path}'", 'atspi_error', 2),
])
def test_ambiguous_or_different_object_error_keeps_independent_fields(message, domain, code):
    src = Source('name', native_error(message, domain, code))
    received = []
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    publish(watcher, src)
    assert 'name' not in received[0]['target']
    assert received[0]['target']['automation_id'] == 'note42'
    assert received[0]['dirty_region']['width'] == 5 and received[0]['payload']['path'] == [2]


def test_read_failure_keeps_value_supplied_by_the_event():
    src = Source('role', native_error(f"No such object path '{Source.path}'"))
    received = []
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    publish(watcher, src, 'object:property-change:accessible-value', 17)
    assert received[0]['payload']['value'] == 17 and received[0]['target']['name'] == 'Note'


def test_unbound_text_reads_the_native_receiver_and_stops_legacy_fallback_on_loss(monkeypatch):
    from src.backends.linux import _helpers

    src = Source(None, native_error(f"No such object path '{Source.path}'"))
    def get_text(receiver, start, end):
        assert receiver is src and (start, end) == (0, 4)
        return src._get('text', 'Note')

    monkeypatch.setattr(_helpers, 'Atspi', SimpleNamespace(Text=SimpleNamespace(get_text=get_text)))
    received = []
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    publish(watcher, src, 'object:text-changed:insert')
    src.fail_at = 'text'
    publish(watcher, src, 'object:text-changed:delete')
    assert [e['payload']['text'] for e in received] == ['Note', None]
    assert 'legacy-text' not in src.calls


def test_legacy_component_error_stops_attributes_but_not_the_event():
    class LegacySource(Source):
        def get_extents(self, coord):
            raise AttributeError("use the component interface")

        def get_component(self):
            return SimpleNamespace(get_extents=lambda coord: self._get('legacy-bounds', None))

    src = LegacySource('legacy-bounds', native_error(f"No such object path '{Source.path}'"))
    received = []
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    publish(watcher, src)
    assert src.calls == ['name', 'role', 'legacy-bounds']
    assert received[0]['target']['name'] == 'Note' and received[0]['structural']


def test_plain_exception_with_matching_text_does_not_prove_disappearance():
    src = Source('name', RuntimeError(f"No such object path '{Source.path}'"))
    received = []
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    publish(watcher, src)
    assert received[0]['target']['automation_id'] == 'note42' and received[0]['payload']['path'] == [2]
