"""Cross-request close custody. Native sends stop at a non-delivering test boundary."""
import pytest

from src.backends.linux import _helpers
from src.backends.linux.windows import WindowMixin
from src.platform.contracts import InputError
from src.platform.dispatch_scope import mark, mark_unknown
from tests.test_exact_native_binding import A, B, D, _World, _body, _bound, _observe


class _Native(WindowMixin):
    def __init__(self, world):
        self.world = world
        self._native_window_pid = 101

    def native_window_liveness(self, xid):
        return self.world.native_window_liveness(xid)

    def _window_pid(self, xid):
        return 101


class _CloseWorld(_World):
    def __init__(self):
        super().__init__()
        self.native = _Native(self)

    @property
    def _pending_native_closes(self):
        return self.native._pending_native_closes

    def pending_close_records(self):
        return self.native.pending_close_records()

    def _numeric_attach_close_records(self):
        return self.native._numeric_attach_close_records()

    def close_window(self):
        self.native._window_id = int(self.window_id)
        self.native._exact_native_anchor = getattr(self, '_exact_native_anchor', None)
        self.native.close_window()


def _call(session, command, **arguments):
    return _body(session.process({'command': command, 'mode': 'best_effort', **arguments}))


def _refused(result):
    assert result['status'] == 'refused' and result['outcome'] == 'not_applied'
    assert result['refusal']['code'] == 'pending_close_recipient'
    assert result['retry_allowed'] is False


@pytest.mark.parametrize('known_dispatch', [True, False], ids=['accepted-not-removed', 'uncertain-dispatch'])
def test_unresolved_recipient_survives_selection_changes_and_separate_operations(tmp_path, monkeypatch, known_dispatch):
    world = _CloseWorld()
    monkeypatch.setattr('src.vision.ocr.list_text', lambda *a, **kw: [])
    session, _ = _bound(tmp_path, world)
    requests = []

    def close(xid):
        requests.append(xid)
        if xid == int(A):
            world.windows[D] = {'title': 'Unsaved changes', 'transient_for': A, 'mapped': True,
                                'modal': True, 'window_type': 'dialog'}
            world.focused = D
            (mark if known_dispatch else mark_unknown)()
            raise InputError('Document removal unconfirmed', outcome='unknown')
        assert xid == int(D)
        mark()
        world.destroy(D, focus=A)

    monkeypatch.setattr(_helpers, '_request_window_close', close)
    try:
        result = _call(session, 'act', action={'type': 'close_window'}, observe=False)
        assert result['outcome'] == 'unknown'
        assert result['execution']['primary']['dispatched'] is (True if known_dispatch else None)
        for focus in (D, B, D):
            world.focused = focus
            _observe(session)
            assert world.window_id == A
        assert D in {str(row['window_id']) for row in world.list_windows()}
        binding = session.exact_binding_state()
        assert binding is not None and binding['native_id'] == int(A)
        before = list(world.switch_calls)
        for cmd, args in (
            ('act', {'action': {'type': 'close_window'}, 'retry': {'max': 2, 'recover': True, 'close': True}}),
            ('act', {'action': {'type': 'dismiss_dialog'}}),
            ('act', {'action': {'type': 'press_key', 'key': 'Escape'}}),
            ('recover', {}), ('recover', {'close': True}), ('attach', {'active': True}),
            ('type', {'text': 'test'}), ('fill_form', {'fields': []}),
            ('perform', {'plan': {'steps': [{'id': 'close', 'action': {'type': 'close_window'},
                                            'on_error': {'action': 'stop'}}]}}),
        ):
            _refused(_call(session, cmd, **args))
        assert world.switch_calls == before and not world.dispatches and requests == [int(A)]
        # A separate ID selects a new context. Returning to the previous one
        # cannot clear its fence, even if the owned prompt no longer exists.
        assert _call(session, 'attach', window_id=D)['status'] == 'ok'
        assert _call(session, 'act', action={'type': 'close_window'}, observe=False)['status'] == 'ok'
        assert requests == [int(A), int(D)] and D not in world.windows and A in world.windows
        assert _call(session, 'attach', window_id=A)['status'] == 'ok'
        _refused(_call(session, 'act', action={'type': 'close_window'}))
        assert requests == [int(A), int(D)]
    finally:
        session.close()


@pytest.mark.parametrize('continuous', [True, False], ids=['own-destroy-witness', 'observation-gap'])
def test_presend_refusal_cannot_retire_an_earlier_unconfirmed_send(tmp_path, monkeypatch, continuous):
    from src.backends.linux import x11_native
    from tests.backends.linux.test_pending_close_watch import _Conn, _Server

    server = _Server()
    monkeypatch.setattr(x11_native, 'NativeX', lambda: _Conn(server))
    monkeypatch.setattr('src.vision.ocr.list_text', lambda *a, **kw: [])
    world = _CloseWorld()
    session, _ = _bound(tmp_path, world)
    outcomes = iter(('not_applied', 'unknown', 'not_applied', 'confirmed'))

    def close(xid):
        assert xid == int(A)
        outcome = next(outcomes)
        if outcome != 'confirmed':
            raise InputError('close not complete', outcome=outcome)
        world.destroy(A, focus=B)
        server.emit(x11_native._DESTROY_NOTIFY, int(A))

    monkeypatch.setattr(_helpers, '_request_window_close', close)
    try:
        def named_attempt():
            return _call(session, 'recover', window_id=A, close=True)

        assert _call(session, 'act', action={'type': 'close_window'}, observe=False)['outcome'] == 'not_applied'
        assert _call(session, 'act', action={'type': 'close_window'}, observe=False)['outcome'] == 'unknown'
        if not continuous:
            next(iter(world._pending_native_closes.values())).watch.close()
        named_attempt()  # a different request proves only that *it* did not send
        _refused(_call(session, 'act', action={'type': 'press_key', 'key': 'Tab'}))
        named_attempt()  # positive sink confirmation for precisely A
        stale = _call(session, 'act', action={'type': 'press_key', 'key': 'Tab'}, observe=False)
        assert stale['error'] == ('exact_binding_stale' if continuous else 'pending_close_recipient')
        assert not world.dispatches
    finally:
        session.close()


def _unresolved_closes(monkeypatch, world):
    """A real record table and watch over a modelled X connection."""
    from src.backends.linux import x11_native
    from tests.backends.linux.test_pending_close_watch import _Conn, _Server

    server = _Server()
    monkeypatch.setattr(x11_native, 'NativeX', lambda: _Conn(server))
    monkeypatch.setattr('src.vision.ocr.list_text', lambda *a, **kw: [])

    def close(xid):
        mark()
        raise InputError('removal unconfirmed', outcome='unknown')

    monkeypatch.setattr(_helpers, '_request_window_close', close)
    return server, x11_native._DESTROY_NOTIFY


@pytest.mark.parametrize(('recipient', 'origin', 'retire', 'suspended'), [
    pytest.param(A, B, False, True, id='recipient-only'),
    pytest.param(B, A, False, True, id='origin-only'),
    pytest.param(B, B, False, False, id='only-restored-id-is-suspended'),
    pytest.param(A, A, True, False, id='own-destruction-witness'),
])
def test_stale_guidance_follows_attempted_id_not_restored_binding(
        tmp_path, monkeypatch, recipient, origin, retire, suspended):
    world = _CloseWorld()
    server, destroy = _unresolved_closes(monkeypatch, world)
    session, _ = _bound(tmp_path, world)
    try:
        world.native._window_id = int(recipient)
        world.native._exact_native_anchor = int(origin)
        with pytest.raises(InputError, match='removal unconfirmed'):
            world.native.close_window()
        row, = _call(session, 'status')['pending_closes']
        assert (row['window_id'], row['origin_window_id']) == (int(recipient), int(origin))
        if retire:
            server.emit(destroy, int(recipient))

        world.liveness_override = 'absent'
        observed = _observe(session)
        assert observed['error'] == 'exact_binding_stale'
        world.liveness_override = None
        assert _call(session, 'attach', window_id=B)['attached']
        world.liveness_override = 'absent'
        failed = _call(session, 'attach', window_id=A)
        assert failed['refusal']['code'] == 'exact_binding_stale'
        assert not failed['attached'] and failed['exact_binding']['native_id'] == int(B)
        assert failed['next']['command'] is None
        for reply in (observed, failed):
            for text in (reply['refusal']['message'], reply['next']['reason']):
                assert A in text
                assert ('remains suspended' in text) == suspended
                assert ('Start a new VT-CU session' in text) == (not suspended)
        assert _call(session, 'status').get('pending_closes', []) == ([] if retire else [row])
        assert not world.dispatches
    finally:
        session.close()


def test_unreadable_close_custody_is_not_an_empty_table_on_numeric_attach(tmp_path):
    world = _CloseWorld()
    session, _ = _bound(tmp_path, world)
    try:
        record = world.native._pending_close_table().new_record(int(B), int(A))
        world.native._pending_native_closes = {}  # the authoritative record is no longer reachable this way
        before = list(world.switch_calls)
        reply = _call(session, "attach", window_id=B, observe=False)
        assert reply["error"] == "pending_close_state_unavailable" and reply["outcome"] == "not_applied"
        assert not reply["attached"] and reply["binding_preserved"] and not reply["retry_allowed"]
        assert reply["next"]["command"] is None and reply["exact_binding"]["native_id"] == int(A)
        assert all("Start a new VT-CU session" not in s for s in (reply["refusal"]["message"], reply["next"]["reason"]))
        assert world.switch_calls == before and world.native.pending_close_records() == [record]
    finally:
        session.close()


def test_status_and_refusal_describe_the_suspension_without_a_recovery(tmp_path, monkeypatch):
    world = _CloseWorld()
    server, destroy = _unresolved_closes(monkeypatch, world)
    session, _ = _bound(tmp_path, world)
    try:
        assert 'pending_closes' not in _call(session, 'status')
        assert _call(session, 'act', action={'type': 'close_window'}, observe=False)['outcome'] == 'unknown'
        row, = _call(session, 'status')['pending_closes']
        assert row == {'pending_close_id': row['pending_close_id'], 'window_id': int(A),
                       'origin_window_id': int(A), 'state': 'unresolved'}
        refused = _call(session, 'type', text='test')
        _refused(refused)
        assert refused['refusal']['pending_close_id'] == row['pending_close_id']
        assert refused['next']['command'] == 'windows'
        text = (refused['refusal']['message'] + ' ' + refused['next']['reason']).lower()
        assert 'suspended' in text and 'does not restore' in text and 'not a recovery' in text
        assert 'no supported operation resumes it' in text and 'resume_document' not in text
        # Reattaching the same document commits a selection and keeps the fence.
        assert _call(session, 'attach', window_id=A)['status'] == 'ok'
        _refused(_call(session, 'type', text='test'))
        assert not world.dispatches
        # Only the record's own witnessed destruction ends the listing.
        world.destroy(A, focus=B)
        server.emit(destroy, int(A))
        assert 'pending_closes' not in _call(session, 'status')
    finally:
        session.close()


def test_one_witnessed_destruction_retires_one_of_two_unresolved_closes(tmp_path, monkeypatch):
    world = _CloseWorld()
    server, destroy = _unresolved_closes(monkeypatch, world)
    world.windows[D] = {'title': 'Other document', 'transient_for': None, 'mapped': True}
    session, _ = _bound(tmp_path, world)
    try:
        assert _call(session, 'act', action={'type': 'close_window'}, observe=False)['outcome'] == 'unknown'
        assert _call(session, 'attach', window_id=D)['status'] == 'ok'
        assert _call(session, 'act', action={'type': 'close_window'}, observe=False)['outcome'] == 'unknown'
        assert {r['window_id'] for r in _call(session, 'status')['pending_closes']} == {int(A), int(D)}
        world.destroy(D, focus=A)
        server.emit(destroy, int(D))
        survivor, = _call(session, 'status')['pending_closes']
        assert survivor['window_id'] == int(A) and survivor['state'] == 'unresolved'
        assert _call(session, 'attach', window_id=A)['status'] == 'ok'
        _refused(_call(session, 'type', text='test'))
        assert not world.dispatches
    finally:
        session.close()
