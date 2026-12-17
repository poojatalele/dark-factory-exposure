"""Durable journal in SQLite (WAL, synchronous=FULL). Callers hold the service lock."""
import json
import os
import sqlite3

EMPTY_CONFIG = {"teams": [], "deployments": [], "feed_token": "\0feed",
                "scanner_token": "\0scanner", "ops_token": "\0ops"}


class Store:
    def __init__(self, directory):
        os.makedirs(directory, exist_ok=True)
        self.db = sqlite3.connect(os.path.join(directory, "exposure.db"),
                                  check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal "
                        "(seq INTEGER PRIMARY KEY AUTOINCREMENT, entry TEXT NOT NULL)")

    def load(self):
        row = self.db.execute("SELECT v FROM meta WHERE k='config'").fetchone()
        config = json.loads(row[0]) if row else EMPTY_CONFIG
        floor = self.db.execute("SELECT v FROM meta WHERE k='history_floor'").fetchone()
        return config, self.entries(), int(floor[0]) if floor else 0

    def entries(self):
        return [json.loads(row[0]) for row in
                self.db.execute("SELECT entry FROM journal ORDER BY seq")]

    def append(self, entry):
        self.db.execute("INSERT INTO journal (entry) VALUES (?)", (json.dumps(entry),))

    def replace(self, config, entries, history_floor=0):
        """Atomically replace the whole journal (reset and import)."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM journal")
            self.db.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('config', ?)",
                            (json.dumps(config),))
            self.db.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('history_floor', ?)",
                            (str(history_floor),))
            self.db.executemany("INSERT INTO journal (entry) VALUES (?)",
                                [(json.dumps(entry),) for entry in entries])
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
