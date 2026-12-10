"""Exercise actual child dispatch, protocol traffic, deadlines, and cleanup."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
import uuid

import pytest

REPO = Path(__file__).resolve().parents[2]
PROXY = REPO / "ops/dispatch_budget_proxy.py"


@contextmanager
def _proxy(tmp_path, *, requests=2, mutations=1, seconds=5, child=None,
            collection_id=None, started_monotonic=None):
    dispatches = tmp_path / 'child-dispatches.jsonl'
    if child is None:
         child = (
             'import json,sys\n'
             'from pathlib import Path\n'
             f'log=Path({str(dispatches)!r}).open("a")\n'
             'for line in sys.stdin:\n'
             '    request=json.loads(line)\n'
             '    log.write(json.dumps(request)+"\\n"); log.flush()\n'
             '    if "id" in request:\n'
             '        print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":{}}),flush=True)\n'
         )
    cid = collection_id or uuid.uuid4().hex
    started = started_monotonic if started_monotonic is not None else time.monotonic()
    process = subprocess.Popen(
         [sys.executable, str(PROXY), '--max-requests', str(requests),
          '--max-mutations', str(mutations), '--started-monotonic', repr(started),
          '--deadline-monotonic', repr(started + seconds),
          '--log', str(tmp_path / 'budget-proxy.jsonl'),
          '--receipt', str(tmp_path / 'budget-proxy-receipt.json'),
          '--collection-id', cid,
          '--', sys.executable, '-c', child],
         cwd=tmp_path, env={key: value for key, value in os.environ.items() if key != 'PYTHONPATH'},
         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
    )
    try:
         yield process, cid
    finally:
         if process.poll() is None:
            process.stdin.close()
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()


def _request(identifier, name='find', arguments=None):
    return {'jsonrpc': '2.0', 'id': identifier, 'method': 'tools/call',
            'params': {'name': name, 'arguments': arguments or {}}}


def _send(process, *requests):
    process.stdin.write(b''.join(json.dumps(row).encode() + b'\n' for row in requests))


def _read(process):
    assert select.select([process.stdout], [], [], 5)[0], 'proxy did not respond'
    return json.loads(process.stdout.readline())


def _receipt(tmp_path):
     return json.loads((tmp_path / 'budget-proxy-receipt.json').read_text())


def _verify_clean(task, tmp_path, *, collection_id, deadline_seconds=5.0):
    from ops.budget_proxy_evidence import (
        read_budget_proxy_evidence, task_budget_exceeded,
    )
    evidence = read_budget_proxy_evidence(tmp_path)
    return not task_budget_exceeded(
        task, {}, budget_proxy_evidence=evidence, collection_id=collection_id,
    )


def _verify_exceeded(task, tmp_path, *, collection_id, deadline_seconds=5.0):
    from ops.budget_proxy_evidence import (
        read_budget_proxy_evidence, task_budget_exceeded,
    )
    evidence = read_budget_proxy_evidence(tmp_path)
    return task_budget_exceeded(
        task, {}, budget_proxy_evidence=evidence, collection_id=collection_id,
    )


def _dispatched(tmp_path):
    path = tmp_path / 'child-dispatches.jsonl'
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _alive(pid):
    try:
        # Orphaned zombies cannot execute work and await the host init's reap.
        return Path(f'/proc/{pid}/stat').read_text().split(') ', 1)[1][0] != 'Z'
    except FileNotFoundError:
        return False


def test_multi_call_turn_cannot_dispatch_past_request_limit(tmp_path):
    with _proxy(tmp_path) as (process, cid):
        _send(process, _request(1), _request(2), _request(3))
        responses = [_read(process) for _ in range(3)]
        assert [row['id'] for row in responses] == [1, 2, 3]
        refusal = responses[2]['result']['structuredContent']
        assert refusal['error'] == 'max_requests'
        assert refusal['outcome'] == 'not_applied' and refusal['child_dispatched'] is False
    assert [row['id'] for row in _dispatched(tmp_path)] == [1, 2]
    assert _receipt(tmp_path)['refusal_count'] == 1


def test_zero_requests_refuses_before_any_child_dispatch(tmp_path):
    with _proxy(tmp_path, requests=0) as (process, cid):
        _send(process, _request(1, 'type', {'text': 'never write'}))
        assert _read(process)['result']['structuredContent']['child_dispatched'] is False
    assert _dispatched(tmp_path) == []


def test_mutation_limit_preserves_read_only_actions(tmp_path):
    with _proxy(tmp_path, requests=3, mutations=0) as (process, cid):
        _send(process,
              _request(1, 'act', {'action': {'type': 'assert_text', 'name': 'result'}}),
              _request(2, 'act', {'action': {'type': 'click', 'name': 'mutate'}}),
              _request(3, 'type', {'text': 'never write'}))
        responses = [_read(process) for _ in range(3)]
        assert all(row['result']['structuredContent']['error'] == 'max_mutations' for row in responses[1:])
    assert [row['id'] for row in _dispatched(tmp_path)] == [1]
    assert _receipt(tmp_path)['mutation_count'] == 0


def test_notifications_do_not_consume_budget_or_change_response_ids(tmp_path):
    child = (
        'import json,sys\n'
        'for line in sys.stdin:\n'
        '    request=json.loads(line)\n'
        '    if "id" not in request: continue\n'
        '    print(json.dumps({"jsonrpc":"2.0","method":"notifications/progress","params":{"n":request["id"]}}),flush=True)\n'
        '    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":{}}),flush=True)\n'
    )
    with _proxy(tmp_path, child=child) as (process, cid):
        _send(process, {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, _request('a'), _request('b'))
        responses = [_read(process) for _ in range(4)]
        assert [row.get('id') for row in responses] == [None, 'a', None, 'b']
        assert [row['params']['n'] for row in responses if 'method' in row] == ['a', 'b']
    assert _receipt(tmp_path)['request_count'] == 2


@pytest.mark.parametrize('partial', [b'', b'{"jsonrpc":'])
def test_idle_and_partial_input_cannot_extend_deadline(tmp_path, partial):
    with _proxy(tmp_path, seconds=0.6) as (process, cid):
        process.stdin.write(partial)
        process.wait(timeout=4)
    assert _receipt(tmp_path)['termination_reason'] == 'deadline_exceeded'
    assert _dispatched(tmp_path) == []


def test_inflight_mutation_timeout_reports_unknown_without_replay(tmp_path):
    marker = tmp_path / 'applied'
    child = (
        'import sys,time\nfrom pathlib import Path\n'
        'sys.stdin.readline()\n'
        f'Path({str(marker)!r}).write_text("one write")\n'
        'time.sleep(60)\n'
    )
    with _proxy(tmp_path, child=child, seconds=1.2) as (process, cid):
        _send(process, _request(1, 'type', {'text': 'controlled'}))
        response = _read(process)
        body = response['result']['structuredContent']
        assert body['outcome'] == 'unknown'
        assert body['child_dispatched'] is True and body['retry_allowed'] is False
        process.wait(timeout=4)
    assert marker.read_text() == 'one write'
    receipt = _receipt(tmp_path)
    assert receipt['mutation_count'] == 1 and receipt['inflight_outcome'] == 'unknown'
    assert receipt['forced'] is True


def test_blocked_parent_output_cannot_extend_deadline(tmp_path):
    child = 'import sys,json\nrequest=json.loads(sys.stdin.readline())\nprint(json.dumps({"id":request["id"],"result":{"large":"x"*2000000}}),flush=True)\nsys.stdin.read()'
    with _proxy(tmp_path, child=child, seconds=1.2) as (process, cid):
        _send(process, _request(1))
        # Never drain stdout: the OS pipe must not hold the relay past its deadline.
        process.wait(timeout=5)
    assert _receipt(tmp_path)['termination_reason'] == 'deadline_exceeded'


def test_malformed_tool_parameters_never_reach_child(tmp_path):
    with _proxy(tmp_path) as (process, cid):
        process.stdin.write(b'not-json\n')
        _send(process, {'jsonrpc': '2.0', 'id': 8, 'method': 'tools/call', 'params': 'invalid'}, _request(1))
        responses = [_read(process) for _ in range(3)]
        assert [row['error']['code'] for row in responses[:2]] == [-32700, -32602]
        assert responses[2]['id'] == 1
    assert [row['id'] for row in _dispatched(tmp_path)] == [1]


def test_exited_leader_cannot_leave_a_running_descendant(tmp_path):
    pidfile = tmp_path / 'grandchild.pid'
    grandchild = 'import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)'
    child = (
        'import subprocess,sys,os\nfrom pathlib import Path\n'
        f'p=subprocess.Popen([sys.executable,"-c",{grandchild!r}],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n'
        f'Path({str(pidfile)!r}).write_text(str(p.pid))\n'
        'os._exit(0)\n'
    )
    with _proxy(tmp_path, child=child) as (process, cid):
        process.wait(timeout=5)
    pid = int(pidfile.read_text())
    until = time.monotonic() + 2
    while _alive(pid) and time.monotonic() < until:
        time.sleep(.01)
    assert not _alive(pid)
    assert _receipt(tmp_path)['forced'] is True


def test_terminated_relay_still_closes_owned_child_and_records_receipt(tmp_path):
    pidfile = tmp_path / 'child.pid'
    child = f'import os,time\nfrom pathlib import Path\nPath({str(pidfile)!r}).write_text(str(os.getpid()))\ntime.sleep(60)'
    with _proxy(tmp_path, child=child) as (process, cid):
        until = time.monotonic() + 3
        while not pidfile.exists() and time.monotonic() < until:
            time.sleep(.01)
        pid = int(pidfile.read_text())
        process.terminate()
        process.wait(timeout=8)
    assert not _alive(pid)
    assert _receipt(tmp_path)['forced'] is True


def test_collector_cannot_accept_missing_or_tampered_dispatch_proof(tmp_path):
     cid = uuid.uuid4().hex
     task = {'budget': {'max_requests': 2, 'max_mutations': 1, 'deadline_seconds': 5.0}}
     assert _verify_exceeded(task, tmp_path, collection_id=cid)
     with _proxy(tmp_path, collection_id=cid) as (process, _cid):
         _send(process, _request(1))
         _read(process)
     assert _verify_clean(task, tmp_path, collection_id=cid)
     # Tamper: an unsigned row mid-journal breaks the digest binding.
     with (tmp_path / 'budget-proxy.jsonl').open('a') as log:
         log.write('{}\n')
     assert _verify_exceeded(task, tmp_path, collection_id=cid)

def test_settled_harness_shutdown_allows_child_eof_cleanup(tmp_path):
     cid = uuid.uuid4().hex
     child = (
         'import json,sys\n'
         'for line in sys.stdin:\n'
         '    request=json.loads(line)\n'
         '    print(json.dumps({"id":request["id"],"result":{}}),flush=True)\n'
         '    print(json.dumps({"method":"notifications/settled"}),flush=True)\n'
    )
     with _proxy(tmp_path, child=child, collection_id=cid) as (process, _cid):
         _send(process, _request(1))
         assert _read(process)['id'] == 1
         assert _read(process)['method'] == 'notifications/settled'
         process.terminate()
         process.wait(timeout=8)
     receipt = _receipt(tmp_path)
     assert receipt['child_return_code'] == 0
     assert receipt['forced'] is False and receipt['inflight_outcome'] is None
     task = {'budget': {'max_requests': 2, 'max_mutations': 1, 'deadline_seconds': 5.0}}
     assert _verify_clean(task, tmp_path, collection_id=cid)


def test_inflight_harness_shutdown_cannot_become_clean_completion(tmp_path):
     cid = uuid.uuid4().hex
     marker = tmp_path / 'applied'
     child = (
         'import sys,time\nfrom pathlib import Path\n'
         'sys.stdin.readline()\n'
         f'Path({str(marker)!r}).write_text("applied")\n'
         'time.sleep(60)\n'
    )
     with _proxy(tmp_path, child=child, collection_id=cid) as (process, _cid):
         _send(process, _request(1, 'type', {'text': 'only once'}))
         until = time.monotonic() + 3
         while not marker.exists() and time.monotonic() < until:
             time.sleep(.01)
         assert marker.read_text() == 'applied'
         process.terminate()
         process.wait(timeout=4)
     assert _receipt(tmp_path)['inflight_outcome'] == 'unknown'
     task = {'budget': {'max_requests': 2, 'max_mutations': 1, 'deadline_seconds': 5.0}}
     assert _verify_exceeded(task, tmp_path, collection_id=cid)


 # ---------------------------------------------------------------------------
 # ManagedBudgetProxy lifecycle regressions
 # ---------------------------------------------------------------------------

def _managed_environment():
    """Snapshot the test process environment so ManagedBudgetProxy never
    inherits anything from ``os.environ`` implicitly.

    We strip ``PYTHONPATH`` so the proxy subprocess doesn't pick up the
    wrapper's pytest-injected paths, then return a fresh ``dict`` copy.
    """
    return {key: value for key, value in os.environ.items()
            if key != "PYTHONPATH"}


@contextmanager
def _managed(tmp_path, *, requests=2, mutations=1, seconds=10.0, child=None):
    """Wrap a ManagedBudgetProxy around the same default child MCP stub."""
    from ops.dispatch_budget_proxy import (
        ManagedBudgetProxy, _resolve_proxy_command,
    )
    dispatches = tmp_path / 'child-dispatches.jsonl'
    if child is None:
         child = (
             'import json,sys\n'
             'from pathlib import Path\n'
             f'log=Path({str(dispatches)!r}).open("a")\n'
             'for line in sys.stdin:\n'
             '    request=json.loads(line)\n'
             '    log.write(json.dumps(request)+"\\n"); log.flush()\n'
             '    if "id" in request:\n'
             '        print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":{}}),flush=True)\n'
         )
    raw_config = {
         'mcpServers': {
             'vtcu': {
                 'command': sys.executable,
                 'args': ['-c', child],
             },
         },
     }
    started = time.monotonic()
    deadline = started + seconds
    probe_cid = uuid.uuid4().hex
    wrapped = _resolve_proxy_command(
        repo=REPO,
        config=raw_config,
        max_requests=int(requests), max_mutations=int(mutations),
        deadline_monotonic=deadline, started_monotonic=started,
        log_path=tmp_path / "budget-proxy.jsonl",
        receipt_path=tmp_path / "budget-proxy-receipt.json",
        collection_id=probe_cid,
    )
    budget_proxy = ManagedBudgetProxy(
        config=wrapped, work_root=tmp_path,
        deadline_monotonic=deadline,
        environment=_managed_environment(),
    )
    budget_proxy.start()
    try:
        yield budget_proxy
    finally:
        budget_proxy.close()


def _adapter(proxy):
    entry = proxy.config["mcpServers"]["vtcu"]
    return subprocess.Popen(
        [entry["command"], *entry["args"]], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, start_new_session=True,
    )


def test_managed_host_kill_preserves_bound_proof_and_refuses_reconnection(tmp_path):
    work = tmp_path / ("long-private-work-" + "x" * 100)
    work.mkdir()
    child = (
        'import json,sys\n'
        'for line in sys.stdin:\n'
        '    request=json.loads(line)\n'
        '    print(json.dumps({"id":request["id"],"result":{}}),flush=True)\n'
        '    print(json.dumps({"method":"notifications/settled"}),flush=True)\n'
    )
    with _managed(work, child=child) as proxy:
        adapter = _adapter(proxy)
        try:
            _send(adapter, _request(7))
            assert _read(adapter)["id"] == 7
            assert _read(adapter)["method"] == "notifications/settled"
            replacement = _adapter(proxy)
            try:
                assert replacement.wait(timeout=5) != 0
            finally:
                if replacement.poll() is None:
                    replacement.kill()
                    replacement.wait(timeout=5)
                for stream in (replacement.stdin, replacement.stdout, replacement.stderr):
                    stream.close()
            os.killpg(adapter.pid, signal.SIGKILL)
            adapter.wait(timeout=5)
        finally:
            if adapter.poll() is None:
                adapter.kill()
                adapter.wait(timeout=5)
            for stream in (adapter.stdin, adapter.stdout, adapter.stderr):
                stream.close()
    task = {"budget": {"max_requests": 2, "max_mutations": 1, "deadline_seconds": 10.0}}
    assert _verify_clean(task, work, collection_id=proxy.collection_id)
    assert _receipt(work)["request_count"] == 1
    original = proxy.receipt_path.read_bytes()
    proxy.close()
    assert proxy.receipt_path.read_bytes() == original
    assert not proxy._socket_path.exists()


def test_managed_inflight_host_loss_records_unknown_and_reaps_child(tmp_path):
    from ops.budget_proxy_evidence import read_budget_proxy_evidence, validate_budget_proxy_evidence

    marker = tmp_path / "applied"
    child = (
        'import sys,time,os\nfrom pathlib import Path\n'
        'sys.stdin.readline()\n'
        f'Path({str(marker)!r}).write_text(str(os.getpid()))\n'
        'time.sleep(60)\n'
    )
    with _managed(tmp_path, child=child, requests=1, mutations=1) as proxy:
        adapter = _adapter(proxy)
        try:
            _send(adapter, _request(1, "type", {"text": "once"}))
            until = time.monotonic() + 4
            while not marker.exists() and time.monotonic() < until:
                time.sleep(.01)
            pid = int(marker.read_text())
            os.killpg(adapter.pid, signal.SIGKILL)
            adapter.wait(timeout=5)
        finally:
            if adapter.poll() is None:
                adapter.kill()
                adapter.wait(timeout=5)
            for stream in (adapter.stdin, adapter.stdout, adapter.stderr):
                stream.close()
    task = {"budget": {"max_requests": 1, "max_mutations": 1, "deadline_seconds": 10.0}}
    proof = read_budget_proxy_evidence(tmp_path)
    assert validate_budget_proxy_evidence(proof, task=task, collection_id=proxy.collection_id) == []
    assert proof["receipt"]["inflight_outcome"] == "unknown"
    assert _verify_exceeded(task, tmp_path, collection_id=proxy.collection_id)
    assert not _alive(pid)


def test_managed_socket_wait_cannot_extend_original_deadline(tmp_path):
    with _managed(tmp_path, seconds=1.2) as proxy:
        proxy._process.wait(timeout=4)
    assert _receipt(tmp_path)["termination_reason"] == "deadline_exceeded"
    assert _receipt(tmp_path)["request_count"] == 0
    assert _dispatched(tmp_path) == []


def _decision_child(tmp_path, first_result):
    """A deterministic MCP peer with observable dispatches and EOF cleanup."""
    return (
        "import json,sys\nfrom pathlib import Path\n"
        f"log=Path({str(tmp_path / 'child-dispatches.jsonl')!r}).open('a')\n"
        f"first=json.loads({json.dumps(first_result)!r})\n"
        "try:\n"
        " for line in sys.stdin:\n"
        "  request=json.loads(line)\n"
        "  log.write(json.dumps(request)+'\\n'); log.flush()\n"
        "  if 'id' not in request: continue\n"
        "  result=first if request['id']==1 else {'structuredContent':{'status':'ok'}}\n"
        "  print(json.dumps({'jsonrpc':'2.0','id':request['id'],'result':result}),flush=True)\n"
        "finally:\n"
        f" Path({str(tmp_path / 'child-cleaned')!r}).write_text('closed')\n"
    )


@pytest.mark.parametrize("first_result", [
    {"structuredContent": {"postcondition": {"mutation_outcome": "unknown", "terminal": True}}},
    {"content": [{"type": "text", "text": '{"outcome":"ambiguous"}'}]},
    {"isError": True, "content": [{"type": "text", "text": "unreadable delivery result"}]},
    {"structuredContent": {"outcome": "not_applied",
                           "postcondition": {"mutation_outcome": "applied"}}},
])
def test_task_stop_blocks_different_input_and_authority_but_keeps_bounded_reads(tmp_path, first_result):
    child = _decision_child(tmp_path, first_result)
    with _proxy(tmp_path, requests=8, mutations=8, child=child) as (process, cid):
        _send(process,
              _request(1, "type", {"text": "first"}),
              _request(2, "act", {"action": {"type": "click", "name": "different"}}),
              _request(3, "attach", {"platform": "windows", "hwnd": "123"}),
              _request(4, "find", {"realization": {"enabled": True}}),
              _request(5, "close_launch", {"cleanup": True}),
              _request(6, "observe", {"include_screenshot": False}),
              _request(7, "find", {"realization": {"enabled": False}}),
              _request(8, "type", {"text": "still blocked", "cleanup": True}))
        responses = [_read(process) for _ in range(8)]
        for index in (1, 2, 3, 4, 7):
            refused = responses[index]["result"]["structuredContent"]
            assert refused["error_code"] == "task_stopped"
            assert refused["child_dispatched"] is False and refused["outcome"] == "not_applied"
        assert responses[5]["result"]["structuredContent"]["status"] == "ok"
        assert responses[6]["result"]["structuredContent"]["status"] == "ok"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 6, 7]
    assert (tmp_path / "child-cleaned").read_text() == "closed"
    assert _receipt(tmp_path)["task_stopped"] is True
    task = {"budget": {"max_requests": 8, "max_mutations": 8, "deadline_seconds": 5}}
    assert _verify_clean(task, tmp_path, collection_id=cid) is True


@pytest.mark.parametrize("native_tool,native_arguments", [
    ("compositor_click", {"capture_id": "t", "x": 3, "y": 4}),
    ("compositor_invoke", {"action_token": "t", "action": "win.open"}),
    ("compositor_focus", {"target": {"compositor_instance": "u", "window_id": "1"}}),
    ("compositor_key", {"keyboard_token": "t", "key": "Ctrl+L"}),
])
def test_unknown_chooser_click_stops_task_but_keeps_exact_pixel_reads(tmp_path, native_tool, native_arguments):
    """A lost native dispatch reply is terminal across the mixed lane."""
    first = {"structuredContent": {
        "status": "error", "outcome": "unknown", "dispatched": None,
        "postcondition": {
            "verified": False, "terminal": True, "retry_allowed": False,
            "mutation_outcome": "unknown",
        },
    }}
    child = _decision_child(tmp_path, first)
    with _proxy(tmp_path, requests=8, mutations=8, child=child) as (process, cid):
        _send(process,
              _request(1, native_tool, native_arguments),
              _request(2, "compositor_windows"),
              _request(3, "compositor_capture", {
                  "target": {"compositor_instance": "u", "window_id": "1"}}),
              _request(4, "compositor_invoke", {"action_token": "other", "action": "win.close"}),
              _request(5, "act", {"action": {"type": "click", "name": "different"}}))
        responses = [_read(process) for _ in range(5)]
        assert responses[0]["result"]["structuredContent"]["postcondition"]["terminal"] is True
        assert responses[1]["result"]["structuredContent"]["status"] == "ok"
        assert responses[2]["result"]["structuredContent"]["status"] == "ok"
        for response in responses[3:]:
            refused = response["result"]["structuredContent"]
            assert refused["error_code"] == "task_stopped"
            assert refused["child_dispatched"] is False
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 2, 3]
    task = {"budget": {"max_requests": 8, "max_mutations": 8, "deadline_seconds": 5}}
    assert _verify_clean(task, tmp_path, collection_id=cid) is True


def test_compositor_click_spends_mutation_budget_reads_do_not(tmp_path):
    dispatches = tmp_path / 'child-dispatches.jsonl'
    child = (
        'import json,sys\n'
        'from pathlib import Path\n'
        f'log=Path({str(dispatches)!r}).open("a")\n'
        'for line in sys.stdin:\n'
        '    request=json.loads(line)\n'
        '    log.write(json.dumps(request)+"\\n"); log.flush()\n'
        '    if "id" in request:\n'
        '        print(json.dumps({"jsonrpc":"2.0","id":request["id"],'
        '"result":{"structuredContent":{"status":"ok"}}}),flush=True)\n'
    )
    with _proxy(tmp_path, requests=5, mutations=1, child=child) as (process, cid):
        _send(process,
              _request(1, "compositor_actions", {"target": {"compositor_instance": "u", "window_id": "1"}}),
              _request(2, "compositor_capture", {
                  "target": {"compositor_instance": "u", "window_id": "1"},
                  "prepare_click": True}),
              _request(3, "compositor_invoke", {"action_token": "t", "action": "win.open"}),
              _request(4, "compositor_click", {"capture_id": "other", "x": 3, "y": 4}),
              _request(5, "compositor_windows"))
        responses = [_read(process) for _ in range(5)]
    assert all(response["result"]["structuredContent"]["status"] == "ok"
               for response in responses[:3])
    exceeded = responses[3]["result"]["structuredContent"]
    assert exceeded["error_code"] == "dispatch_budget_exhausted"
    assert responses[4]["result"]["structuredContent"]["status"] == "ok"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 2, 3, 5]
    receipt = _receipt(tmp_path)
    assert receipt["mutation_count"] == 1 and receipt["refusal_count"] == 1


def test_terminal_read_refusal_latches_task_even_without_a_mutation(tmp_path):
    first = {"structuredContent": {"outcome": "not_applied", "postcondition": {"terminal": True}}}
    with _proxy(tmp_path, child=_decision_child(tmp_path, first)) as (process, cid):
        _send(process, _request(1), _request(2, "type", {"text": "no"}), _request(3, "windows"))
        responses = [_read(process) for _ in range(3)]
        assert responses[1]["result"]["structuredContent"]["error_code"] == "task_stopped"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 3]


@pytest.mark.parametrize("condition", [
    {"mutation_outcome": "not_applied", "terminal": False, "retry_allowed": True},
    {"mutation_outcome": "applied", "terminal": False, "retry_allowed": False},
])
def test_safe_refusal_or_pending_verification_does_not_end_task(tmp_path, condition):
    first = {"isError": True, "structuredContent": {"status": "error", "postcondition": condition}}
    with _proxy(tmp_path, requests=2, mutations=2, child=_decision_child(tmp_path, first)) as (process, cid):
        _send(process, _request(1, "type", {"text": "first"}), _request(2, "type", {"text": "different"}))
        _read(process)
        assert _read(process)["result"]["structuredContent"]["status"] == "ok"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 2]
    assert _receipt(tmp_path)["task_stopped"] is False


def test_ui_text_cannot_latch_task(tmp_path):
    first = {"structuredContent": {"status": "ok", "observation": {"terminal": True}}}
    with _proxy(tmp_path, child=_decision_child(tmp_path, first)) as (process, cid):
        _send(process, _request(1, "observe"), _request(2, "type", {"text": "allowed"}))
        _read(process)
        assert _read(process)["result"]["structuredContent"]["status"] == "ok"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 2]


def test_structured_status_preserves_transport_and_task_authority(tmp_path):
    first = {"content": [{"type": "text", "text": json.dumps({
        "status": {"connected": True, "outcome": "unknown"},
    })}]}
    with _proxy(tmp_path, child=_decision_child(tmp_path, first)) as (process, cid):
        _send(process, _request(1, "status"), _request(2, "type", {"text": "allowed"}))
        assert _read(process)["result"] == first
        assert _read(process)["result"]["structuredContent"]["status"] == "ok"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 2]
    assert _receipt(tmp_path)["task_stopped"] is False
    assert _verify_clean(
        {"budget": {"max_requests": 2, "max_mutations": 1, "deadline_seconds": 5}},
        tmp_path, collection_id=cid,
    )


def test_task_stop_evidence_rejects_forged_resumption(tmp_path):
    from ops.budget_proxy_evidence import read_budget_proxy_evidence, validate_budget_proxy_evidence
    from src.sdk.navigation_contract import canonical_json_bytes
    import hashlib

    first = {"structuredContent": {"postcondition": {"terminal": True}}}
    with _proxy(tmp_path, child=_decision_child(tmp_path, first)) as (process, cid):
        _send(process, _request(1), _request(2, "observe"))
        _read(process)
        _read(process)
    evidence = read_budget_proxy_evidence(tmp_path)
    task = {"budget": {"max_requests": 2, "max_mutations": 1, "deadline_seconds": 5}}
    assert validate_budget_proxy_evidence(evidence, task=task, collection_id=cid) == []
    admissions = [row for row in evidence["events"] if row["kind"] == "admission"]
    admissions[1]["post_stop_read"] = False
    log_hash = hashlib.sha256(b"".join(canonical_json_bytes(row) + b"\n" for row in evidence["events"])).hexdigest()
    evidence["receipt"]["log_sha256"] = evidence["log_sha256"] = log_hash
    evidence["receipt_sha256"] = hashlib.sha256(canonical_json_bytes(evidence["receipt"]) + b"\n").hexdigest()
    errors = validate_budget_proxy_evidence(evidence, task=task, collection_id=cid)
    assert "budget proxy admitted task input after terminal stop" in errors


def test_post_stop_read_cannot_override_the_dispatched_command(tmp_path):
    first = {"structuredContent": {"postcondition": {"terminal": True}}}
    with _proxy(tmp_path, child=_decision_child(tmp_path, first)) as (process, cid):
        _send(process, _request(1), _request(2, "observe", {
            "command": "act", "action": {"type": "press_key", "key": "Return"},
        }), _request(3, "observe"))
        _read(process)
        assert _read(process)["error"]["code"] == -32602
        assert _read(process)["result"]["structuredContent"]["status"] == "ok"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1, 3]


def test_unknown_realization_stops_input_until_a_new_collection(tmp_path):
    first = {"structuredContent": {"status": "inconclusive", "searched_windows": [{
        "realization": {"dispatch": {"outcome": "unknown"}, "post": {"verified": False}},
    }]}}
    with _proxy(tmp_path, mutations=2, child=_decision_child(tmp_path, first)) as (process, cid):
        _send(process, _request(1, "find", {"realization": {"enabled": True}}),
              _request(2, "type", {"text": "blocked"}))
        _read(process)
        assert _read(process)["result"]["structuredContent"]["error_code"] == "task_stopped"
    assert [row["id"] for row in _dispatched(tmp_path)] == [1]
    fresh = tmp_path / "new-collection"
    fresh.mkdir()
    with _proxy(fresh, child=_decision_child(fresh, {"structuredContent": {"outcome": "applied"}})) as (process, new_cid):
        _send(process, _request(1, "type", {"text": "newly admitted task"}))
        assert _read(process)["result"]["structuredContent"]["outcome"] == "applied"
    assert new_cid != cid and [row["id"] for row in _dispatched(fresh)] == [1]


def test_budget_refusal_cannot_omit_its_stop_transition_in_evidence(tmp_path):
    from ops.budget_proxy_evidence import read_budget_proxy_evidence, validate_budget_proxy_evidence
    from src.sdk.navigation_contract import canonical_json_bytes
    import hashlib

    with _proxy(tmp_path, mutations=0) as (process, cid):
        _send(process, _request(1, "type", {"text": "no budget"}), _request(2, "observe"))
        _read(process)
        _read(process)
    evidence = read_budget_proxy_evidence(tmp_path)
    task = {"budget": {"max_requests": 2, "max_mutations": 0, "deadline_seconds": 5}}
    assert validate_budget_proxy_evidence(evidence, task=task, collection_id=cid) == []
    evidence["events"] = [row for row in evidence["events"] if row["kind"] != "task_stop"]
    evidence["receipt"]["task_stopped"] = False
    log_hash = hashlib.sha256(b"".join(canonical_json_bytes(row) + b"\n" for row in evidence["events"])).hexdigest()
    evidence["receipt"]["log_sha256"] = evidence["log_sha256"] = log_hash
    evidence["receipt_sha256"] = hashlib.sha256(canonical_json_bytes(evidence["receipt"]) + b"\n").hexdigest()
    errors = validate_budget_proxy_evidence(evidence, task=task, collection_id=cid)
    assert "budget proxy budget refusal omitted its immediate task stop" in errors
