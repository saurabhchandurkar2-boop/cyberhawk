"""Scan history in SQLite."""
import json
import sqlite3
from contextlib import closing


class Store:
    def __init__(self, path):
        self.path = str(path)
        self._run("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, name TEXT, "
                  "created TEXT DEFAULT CURRENT_TIMESTAMP, result TEXT)")

    def _run(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            cur = db.execute(sql, args)
            return cur.fetchall(), cur.lastrowid

    def add(self, name, result):
        return self._run("INSERT INTO scans (name, result) VALUES (?, ?)", (name, json.dumps(result)))[1]

    def get(self, scan_id):
        rows, _ = self._run("SELECT id, name, created, result FROM scans WHERE id = ?", (scan_id,))
        if not rows:
            return None
        i, name, created, result = rows[0]
        return {"id": i, "name": name, "created": created, **json.loads(result)}

    def history(self):
        rows, _ = self._run("SELECT id, name, created, result FROM scans ORDER BY id DESC LIMIT 20")
        return [{"id": i, "name": n, "created": c, **json.loads(r)["summary"]} for i, n, c, r in rows]

    def set_status(self, scan_id, incident_id, status):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")  # no lost updates between quick clicks
            row = db.execute("SELECT result FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return False
            result = json.loads(row[0])
            for inc in result["incidents"]:
                if inc["id"] == incident_id:
                    inc["status"] = status
                    db.execute("UPDATE scans SET result = ? WHERE id = ?", (json.dumps(result), scan_id))
                    return True
        return False
