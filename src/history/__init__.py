"""History subsystem: indexed cross-run queries over events and RunJournal.

Builds a queryable history layer over the existing event journal
(``events.jsonl``) and the L1 RunJournal (``runjournal.jsonl``). The JSONL
files remain the source of truth; the SQLite index is a disposable derivative.
"""
