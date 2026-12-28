
"""SQLite persistence for AgentTrust."""

import json
import sqlite3
from pathlib import Path


class Storage:
    def __init__(self, db_path="agenttrust.db", import_legacy=True):
        self.db_path = str(db_path)

        with self.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_json TEXT NOT NULL
                )
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS proofs (
                    proof_id TEXT PRIMARY KEY,
                    proof_json TEXT NOT NULL
                )
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS scores (
                    agent_name TEXT PRIMARY KEY,
                    score INTEGER NOT NULL
                )
            """)

        if import_legacy:
            self.import_legacy_data()

    def connect(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def import_legacy_data(self):
        """Import the saved demo once, when the database is empty."""

        with self.connect() as db:
            audit_count = db.execute(
                "SELECT COUNT(*) FROM audit"
            ).fetchone()[0]

            if audit_count == 0:
                source = Path("audit_before_sqlite.json")

                if source.exists():
                    data = json.loads(
                        source.read_text(encoding="utf-8")
                    )

                    for entry in data.get("entries", []):
                        db.execute(
                            "INSERT INTO audit (entry_json) VALUES (?)",
                            (
                                json.dumps(
                                    entry,
                                    ensure_ascii=False,
                                ),
                            ),
                        )

                        what = entry.get("what", "")

                        if what.startswith("score ") and " -> " in what:
                            try:
                                score = int(what.rsplit(" -> ", 1)[1])

                                db.execute(
                                    """
                                    INSERT INTO scores (agent_name, score)
                                    VALUES (?, ?)
                                    ON CONFLICT(agent_name)
                                    DO UPDATE SET score=excluded.score
                                    """,
                                    (entry.get("who", ""), score),
                                )
                            except ValueError:
                                pass

            proof_count = db.execute(
                "SELECT COUNT(*) FROM proofs"
            ).fetchone()[0]

            if proof_count == 0:
                source = Path("proofs_before_sqlite.json")

                if source.exists():
                    data = json.loads(
                        source.read_text(encoding="utf-8")
                    )

                    for proof in data.get("proofs", []):
                        db.execute(
                            """
                            INSERT OR IGNORE INTO proofs
                            (proof_id, proof_json)
                            VALUES (?, ?)
                            """,
                            (
                                proof["proof_id"],
                                json.dumps(
                                    proof,
                                    ensure_ascii=False,
                                ),
                            ),
                        )

    def load_audit(self):
        with self.connect() as db:
            rows = db.execute(
                "SELECT entry_json FROM audit ORDER BY id"
            ).fetchall()

        return [
            json.loads(row["entry_json"])
            for row in rows
        ]

    def append_audit(self, entry):
        with self.connect() as db:
            db.execute(
                "INSERT INTO audit (entry_json) VALUES (?)",
                (
                    json.dumps(
                        entry,
                        ensure_ascii=False,
                    ),
                ),
            )

    def load_proofs(self):
        with self.connect() as db:
            rows = db.execute(
                "SELECT proof_json FROM proofs ORDER BY rowid"
            ).fetchall()

        return [
            json.loads(row["proof_json"])
            for row in rows
        ]

    def save_proof(self, proof):
        with self.connect() as db:
            db.execute(
                """
                INSERT OR REPLACE INTO proofs
                (proof_id, proof_json)
                VALUES (?, ?)
                """,
                (
                    proof["proof_id"],
                    json.dumps(
                        proof,
                        ensure_ascii=False,
                    ),
                ),
            )

    def get_score(self, agent_name, default=50):
        with self.connect() as db:
            row = db.execute(
                "SELECT score FROM scores WHERE agent_name = ?",
                (agent_name,),
            ).fetchone()

        return row["score"] if row else default

    def save_score(self, agent_name, score):
        with self.connect() as db:
            db.execute(
                """
                INSERT INTO scores (agent_name, score)
                VALUES (?, ?)
                ON CONFLICT(agent_name)
                DO UPDATE SET score=excluded.score
                """,
                (agent_name, int(score)),
            )
