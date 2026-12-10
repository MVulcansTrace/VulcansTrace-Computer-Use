# AGENTS.md — VulcansTrace-Computer-Use

AI-driven desktop automation: see the screen, click, type, read the result,
and report honestly when an action did not land.

## Start here

- The repository is `~/Projects/VulcansTrace-Computer-Use`; work happens on
  `main`, the only development line.
- Read `STATUS.md` first: what works, what does not, the test for each.
- Any other checkout of this repository in the home folder is old. Never
  read from it or write to it; use absolute paths under the repository.

## How to work

1. Find the problem and reproduce it with a test or a recorded run.
2. Fix it on a short branch from `main`.
3. Run the tests that cover the change, then the fast lane.
4. Merge to `main` and delete the branch in the same sitting.
5. In the same commit, update the matching row in `STATUS.md` with the test
   that proves it.

Act on evidence; reversible work needs no permission. A claim that something
works is a test result or a recorded run, never an agent's word. When a step
is blocked, record the blocker in `STATUS.md`. Never start a second line,
checkout or instructions file to get around it.

## Hard limits

These cannot be undone, so they need Mike's explicit word first:

- Deleting branches, worktrees, review kits, preservation sets or backups.
- Killing a process you did not start; sweeping `/tmp` or shared caches.
- Anything destructive on the Windows host or to a WSL distribution,
  including `vtcu-cell`.
- Publishing anything off this machine.
- Changing what the product is or what "done" means.

Never weaken or delete a test to make a change pass.

## How to run

From the repository root, with its own interpreter:

```bash
./scripts/run_test_pyramid.sh fast      # routine smoke
./scripts/run_test_pyramid.sh full      # complete serial lane
.venv/bin/python -m src doctor --self-test --json   # live slice: 0 ready, 1 failure, 2 refused
.venv/bin/python -m src capabilities    # what this build can do on this host
.venv/bin/python -m src mcp --window-id <ID> --output state/   # MCP server
```

- Once after a fresh checkout: `.venv/bin/python setup.py build_ext --inplace`.
- Check what a run imports, from a neutral directory:
  `cd / && <repo>/.venv/bin/python -I -B -c 'import src; print(src.__file__)'`.
- Test lanes and live desktop runs hold the host lock, one at a time
  (`docs/TEST_PYRAMID.md`, "The host lock").
- A result that is scored or released comes from a built wheel installed
  non-editable, never from the source tree.

## Driving the tool

1. **Cold start:** `windows`, then `attach` with the returned attach object
   unchanged, plus `mode`. Native `window_id`/`hwnd` is the identity, never a
   PID. Switch windows by passing another row's attach object.
2. **Text entry is `type`** (verified readback). Add `submit` in the same
   call only when submission is intended. Never type-then-click as two calls
   for a submission, and never the `type_text` keystroke action.
3. **Re-observe after any view-changing action** (`observe`, `wait_delta`,
   or `wait_for` in a session). Never guess sleeps.

Every effectful call names `mode`. `best_effort` is the working mode; `exact`
refuses with `route_unqualified` because no route is qualified.

## Where to look

`README.md` lists every document. Record observable changes in
`CHANGELOG.md`. Code and tests never read or cite a file under `docs/`.
