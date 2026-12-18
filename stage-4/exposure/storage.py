"""Durable records: (kind, key) -> canonical JSON document, in SQLite.

A call that returns has reached the disk; a process killed during a call leaves
either all of its records or none.
"""
import json
import sqlite3


class Storage:
    def __init__(self, path: str):
        # One connection, used by one thread at a time (the application lock).
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("CREATE TABLE IF NOT EXISTS record ("
                         "kind TEXT, key TEXT, doc TEXT NOT NULL, PRIMARY KEY (kind, key))")

    def records(self) -> list:
        """All records as (kind, key, doc text), in a stable order."""
        return [(kind, json.loads(key), doc) for kind, key, doc in self.rows()]

    def rows(self) -> list:
        """`records`, with each key still as the JSON string it is stored as."""
        return self._db.execute("SELECT kind, key, doc FROM record ORDER BY kind, key").fetchall()

    def write(self, records, replace_all: bool = False) -> None:
        """Atomically insert or replace records, optionally dropping all others."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            if replace_all:
                self._db.execute("DELETE FROM record")
            self._db.executemany(
                "INSERT OR REPLACE INTO record VALUES (?, ?, ?)",
                [(kind, json.dumps(key), doc) for kind, key, doc in records])
            self._db.execute("COMMIT")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise

    def get(self, kind: str, key: str):
        row = self._db.execute("SELECT doc FROM record WHERE kind = ? AND key = ?",
                               (kind, json.dumps(key))).fetchone()
        return None if row is None else row[0]
