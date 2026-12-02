from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing

from .config import Settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT, finished_at TEXT, fingerprint TEXT,
    provider TEXT, model TEXT, persona TEXT,
    tickets_total INTEGER DEFAULT 0, tickets_done INTEGER DEFAULT 0,
    sent_to_human INTEGER DEFAULT 0, status TEXT
);
CREATE TABLE IF NOT EXISTS results (
    run_id TEXT, ticket_id TEXT, correlation_id TEXT, data TEXT,
    PRIMARY KEY (run_id, ticket_id)
);
CREATE TABLE IF NOT EXISTS token_maps (
    correlation_id TEXT, token TEXT, value TEXT, type TEXT, role TEXT,
    PRIMARY KEY (correlation_id, token)
);
CREATE TABLE IF NOT EXISTS work_items (
    work_id TEXT PRIMARY KEY, run_id TEXT, correlation_id TEXT, ticket_id TEXT,
    queue TEXT, tool TEXT, path TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS review_items (
    review_id TEXT PRIMARY KEY, run_id TEXT, ticket_id TEXT, correlation_id TEXT,
    status TEXT, payload TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS review_decisions (
    decision_id TEXT PRIMARY KEY, review_id TEXT, correlation_id TEXT, reviewer TEXT,
    decision TEXT, outcome TEXT, record TEXT, decided_at TEXT
);
"""


class Store:
    def __init__(self, settings: Settings):
        self.path = settings.db_path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._lock, closing(self._connect()) as conn:
            conn.executescript(SCHEMA)
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def _run(self, sql: str, params: tuple = ()) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(sql, params)
            conn.commit()

    def _all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock, closing(self._connect()) as conn:
            return conn.execute(sql, params).fetchall()

    def _one(self, sql: str, params: tuple = ()):
        rows = self._all(sql, params)
        return rows[0] if rows else None

    def clear_run_data(self) -> None:
        """A new batch replaces the previous batch's results, token maps, work items and reviews."""
        with self._lock, closing(self._connect()) as conn:
            for table in ("results", "token_maps", "work_items", "review_items", "review_decisions"):
                conn.execute(f"DELETE FROM {table}")
            conn.commit()

    def create_run(self, run: dict) -> None:
        cols = ", ".join(run)
        marks = ", ".join("?" for _ in run)
        self._run(f"INSERT INTO runs ({cols}) VALUES ({marks})", tuple(run.values()))

    def update_run(self, run_id: str, **fields) -> None:
        sets = ", ".join(f"{k} = ?" for k in fields)
        self._run(f"UPDATE runs SET {sets} WHERE run_id = ?", (*fields.values(), run_id))

    def latest_run(self) -> dict | None:
        row = self._one("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
        return dict(row) if row else None

    def save_result(self, run_id: str, ticket_id: str, correlation_id: str, data: dict) -> None:
        self._run(
            "INSERT OR REPLACE INTO results (run_id, ticket_id, correlation_id, data) VALUES (?, ?, ?, ?)",
            (run_id, ticket_id, correlation_id, json.dumps(data)),
        )

    def get_result(self, run_id: str, ticket_id: str) -> dict | None:
        row = self._one("SELECT data FROM results WHERE run_id = ? AND ticket_id = ?", (run_id, ticket_id))
        return json.loads(row["data"]) if row else None

    def list_results(self, run_id: str) -> list[dict]:
        rows = self._all("SELECT data FROM results WHERE run_id = ? ORDER BY ticket_id", (run_id,))
        return [json.loads(r["data"]) for r in rows]

    def save_token_map(self, correlation_id: str, redaction) -> None:
        with self._lock, closing(self._connect()) as conn:
            for token, value in redaction.token_map.items():
                conn.execute(
                    "INSERT OR REPLACE INTO token_maps (correlation_id, token, value, type, role) VALUES (?, ?, ?, ?, ?)",
                    (correlation_id, token, value, redaction.token_types[token], redaction.roles.get(token, "")),
                )
            conn.commit()

    def get_token_map(self, correlation_id: str) -> dict[str, str]:
        rows = self._all("SELECT token, value FROM token_maps WHERE correlation_id = ?", (correlation_id,))
        return {r["token"]: r["value"] for r in rows}

    def add_work_item(self, row: dict) -> None:
        cols = ", ".join(row)
        marks = ", ".join("?" for _ in row)
        self._run(f"INSERT OR REPLACE INTO work_items ({cols}) VALUES ({marks})", tuple(row.values()))

    def list_work_items(self, correlation_id: str | None = None) -> list[dict]:
        if correlation_id:
            rows = self._all("SELECT * FROM work_items WHERE correlation_id = ? ORDER BY created_at", (correlation_id,))
        else:
            rows = self._all("SELECT * FROM work_items ORDER BY created_at")
        return [dict(r) for r in rows]

    def add_review(self, review_id: str, run_id: str, ticket_id: str, correlation_id: str, payload: dict, created_at: str) -> None:
        self._run(
            "INSERT OR REPLACE INTO review_items (review_id, run_id, ticket_id, correlation_id, status, payload, created_at)"
            " VALUES (?, ?, ?, ?, 'waiting', ?, ?)",
            (review_id, run_id, ticket_id, correlation_id, json.dumps(payload), created_at),
        )

    def _review_row(self, row) -> dict:
        data = json.loads(row["payload"])
        data["status"] = row["status"]
        data["review_id"] = row["review_id"]
        return data

    def get_review(self, review_id: str) -> dict | None:
        row = self._one("SELECT * FROM review_items WHERE review_id = ?", (review_id,))
        return self._review_row(row) if row else None

    def list_reviews(self) -> list[dict]:
        rows = self._all("SELECT * FROM review_items ORDER BY created_at, ticket_id")
        return [self._review_row(r) for r in rows]

    def set_review_status(self, review_id: str, status: str) -> None:
        self._run("UPDATE review_items SET status = ? WHERE review_id = ?", (status, review_id))

    def add_decision(self, decision_id: str, review_id: str, correlation_id: str, reviewer: str, decision: str, outcome: str, record: dict, decided_at: str) -> None:
        self._run(
            "INSERT OR REPLACE INTO review_decisions (decision_id, review_id, correlation_id, reviewer, decision, outcome, record, decided_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (decision_id, review_id, correlation_id, reviewer, decision, outcome, json.dumps(record), decided_at),
        )

    def list_decisions(self) -> list[dict]:
        rows = self._all("SELECT * FROM review_decisions ORDER BY decided_at")
        out = []
        for r in rows:
            d = dict(r)
            d["record"] = json.loads(d["record"])
            out.append(d)
        return out
