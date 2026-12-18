"""Append-only SQLite storage for one node's copy of the chain."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY,
    hash   TEXT NOT NULL,
    body   TEXT NOT NULL,
    qc     TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS blocks_no_update BEFORE UPDATE ON blocks
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS blocks_no_delete BEFORE DELETE ON blocks
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
"""


class BlockStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.executescript(SCHEMA)
        self._db.commit()

    def load_all(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT height, hash, body, qc FROM blocks ORDER BY height").fetchall()
        return [{"block": json.loads(b), "qc": json.loads(q), "hash": h} for _, h, b, q in rows]

    def append(self, height: int, bhash: str, block: dict, qc: dict) -> None:
        with self._lock:
            self._db.execute("INSERT INTO blocks (height, hash, body, qc) VALUES (?, ?, ?, ?)",
                             (height, bhash, json.dumps(block, sort_keys=True), json.dumps(qc, sort_keys=True)))
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()
