"""Privacy-minimal persistent storage for explicit history and feedback."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(os.getenv("SATARK_DB_PATH", Path(__file__).resolve().parents[2] / "satark.sqlite3"))
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USE_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))
PARAM = "%s" if USE_POSTGRES else "?"


@contextmanager
def connect():
    if USE_POSTGRES:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as error:
            raise RuntimeError("PostgreSQL requires the optional package in requirements-postgres.txt") from error
        db = psycopg.connect(DATABASE_URL, row_factory=dict_row)
    else:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db():
    with connect() as db:
        identity = "BIGSERIAL PRIMARY KEY" if USE_POSTGRES else "INTEGER PRIMARY KEY AUTOINCREMENT"
        timestamp = "TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP" if USE_POSTGRES else "TEXT DEFAULT CURRENT_TIMESTAMP"
        db.execute(f"""CREATE TABLE IF NOT EXISTS analyses (
            id {identity},
            created_at {timestamp},
            source TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            signal_codes TEXT NOT NULL DEFAULT '[]'
        )""")
        columns = ({row["column_name"] for row in db.execute("""SELECT column_name FROM information_schema.columns
            WHERE table_name='analyses' AND table_schema=current_schema()""")} if USE_POSTGRES else
            {row[1] for row in db.execute("PRAGMA table_info(analyses)")})
        if "signal_codes" not in columns:
            db.execute("ALTER TABLE analyses ADD COLUMN signal_codes TEXT NOT NULL DEFAULT '[]'")
        db.execute(f"""CREATE TABLE IF NOT EXISTS feedback (
            id {identity},
            created_at {timestamp},
            analysis_id INTEGER,
            helpful INTEGER NOT NULL CHECK (helpful IN (0, 1)),
            FOREIGN KEY(analysis_id) REFERENCES analyses(id) ON DELETE SET NULL
        )""")


def record_analysis(source: str, risk_level: str, signal_codes: list[str] | None = None) -> int:
    # Only source, risk band, and rule identifiers are persisted. Submitted text is never stored.
    with connect() as db:
        query = "INSERT INTO analyses(source,risk_level,signal_codes) VALUES (%s,%s,%s) RETURNING id" if USE_POSTGRES else "INSERT INTO analyses(source,risk_level,signal_codes) VALUES (?,?,?)"
        cursor = db.execute(query, (source, risk_level, json.dumps(signal_codes or [])))
        return int(cursor.fetchone()["id"] if USE_POSTGRES else cursor.lastrowid)


def history(limit: int = 50):
    with connect() as db:
        rows = db.execute(
            f"SELECT id,created_at,source,risk_level,signal_codes FROM analyses ORDER BY id DESC LIMIT {PARAM}",
            (max(1, min(limit, 100)),),
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["signals"] = json.loads(item.pop("signal_codes"))
            except (TypeError, json.JSONDecodeError):
                item["signals"] = []
                item.pop("signal_codes", None)
            result.append(item)
        return result


def get_analysis(analysis_id: int):
    with connect() as db:
        row = db.execute(
            f"SELECT id,created_at,source,risk_level,signal_codes FROM analyses WHERE id={PARAM}",
            (analysis_id,),
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        try:
            item["signals"] = json.loads(item.pop("signal_codes"))
        except (TypeError, json.JSONDecodeError):
            item["signals"] = []
            item.pop("signal_codes", None)
        return item


def delete_analysis(analysis_id: int) -> bool:
    with connect() as db:
        cursor = db.execute(f"DELETE FROM analyses WHERE id={PARAM}", (analysis_id,))
        return cursor.rowcount > 0


def clear_history():
    with connect() as db:
        db.execute("DELETE FROM analyses")


def add_feedback(analysis_id: int | None, helpful: bool):
    with connect() as db:
        if analysis_id is not None and not db.execute(f"SELECT 1 FROM analyses WHERE id={PARAM}", (analysis_id,)).fetchone():
            analysis_id = None
        insert = f"INSERT INTO feedback(analysis_id,helpful) VALUES ({PARAM},{PARAM})"
        db.execute(insert, (analysis_id, int(helpful)))


def stats():
    with connect() as db:
        totals = db.execute("""SELECT COUNT(*) AS total,
            SUM(CASE WHEN risk_level IN ('HIGH_RISK_SIGNALS','SUSPICIOUS','HIGH','CRITICAL') THEN 1 ELSE 0 END) AS high_risk
            FROM analyses""").fetchone()
        distribution = db.execute("SELECT risk_level,COUNT(*) AS count FROM analyses GROUP BY risk_level").fetchall()
        signal_counts: dict[str, int] = {}
        for row in db.execute("SELECT signal_codes FROM analyses"):
            raw = row["signal_codes"]
            try:
                for code in set(json.loads(raw or "[]")):
                    signal_counts[code] = signal_counts.get(code, 0) + 1
            except (TypeError, json.JSONDecodeError):
                continue
        votes = db.execute("SELECT helpful,COUNT(*) AS count FROM feedback GROUP BY helpful").fetchall()
        return {
            "totalAnalyses": totals["total"] or 0,
            "highRiskAnalyses": totals["high_risk"] or 0,
            "riskDistribution": {row["risk_level"]: row["count"] for row in distribution},
            "commonSignals": sorted(
                ({"code": code, "count": count} for code, count in signal_counts.items()),
                key=lambda item: (-item["count"], item["code"]),
            )[:8],
            "feedback": {"helpful": 0, "notHelpful": 0, **{
                ("helpful" if row["helpful"] else "notHelpful"): row["count"] for row in votes
            }},
        }
