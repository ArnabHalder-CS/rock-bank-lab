"""
Dual-database compatibility adapter for ROCK BANK LAB Platform.

- Local / offline default: SQLite (`PLATFORM_DB`, e.g. `platform.db`).
- Online / cloud deployment: PostgreSQL (`DATABASE_URL`, e.g. Neon Always-Free PostgreSQL).
"""
import os
import re
import sqlite3

try:
    import psycopg
    INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError)
except ImportError:  # pragma: no cover - local offline mode without psycopg
    INTEGRITY_ERRORS = (sqlite3.IntegrityError,)

PG_ID_TABLES = {
    "cohorts",
    "platform_users",
    "student_completions",
    "submissions",
    "hint_unlocks",
    "lesson_views",
    "activity_logs",
    "student_achievements",
    "notifications",
    "reset_events",
    "daily_activity",
    "user_follows",
    "direct_messages",
    "support_tickets",
    "certificates",
    "platform_sessions",
    "social_posts",
    "social_likes",
    "social_comments",
    "social_saves",
}


class HybridRow(dict):
    """Row mapping supporting both column-name lookup (`row['id']`) and index (`row[0]`)."""

    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


def _replace_qmarks(sql: str) -> str:
    out = []
    in_quote = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_quote and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_quote = not in_quote
        elif ch == "?" and not in_quote:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class PgCursor:
    def __init__(self, raw_cur, lastrowid=None):
        self._cur = raw_cur
        self.lastrowid = lastrowid

    def fetchone(self):
        row = self._cur.fetchone()
        return HybridRow(row) if row is not None else None

    def fetchall(self):
        return [HybridRow(r) for r in self._cur.fetchall()]

    def close(self):
        self._cur.close()


class PgCompatConnection:
    def __init__(self, dsn: str):
        import psycopg
        from psycopg.rows import dict_row

        if dsn.startswith("postgres://"):
            dsn = "postgresql://" + dsn[len("postgres://"):]
        self._conn = psycopg.connect(dsn, row_factory=dict_row)

    def execute(self, sql: str, params=()):
        s = sql.strip()
        low = s.lower()

        if low.startswith("pragma foreign_keys"):
            return PgCursor(_DummyResult())

        m_pragma = re.match(r"^pragma\s+table_info\(\s*([a-zA-Z0-9_]+)\s*\)$", low)
        if m_pragma:
            tbl = m_pragma.group(1)
            cur = self._conn.execute(
                "SELECT column_name AS name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position",
                (tbl,),
            )
            return PgCursor(cur)

        if low.startswith("insert or ignore into "):
            s = "INSERT INTO " + s[len("insert or ignore into "):]
            if "on conflict" not in low:
                s = s.rstrip(";") + " ON CONFLICT DO NOTHING"

        s_pg = _replace_qmarks(s)
        low_pg = s_pg.lower()
        want_id = False
        m_ins = re.match(r"^insert\s+into\s+([a-zA-Z0-9_]+)\b", low_pg)
        if m_ins and m_ins.group(1) in PG_ID_TABLES and "on conflict" not in low_pg and "returning " not in low_pg:
            s_pg = s_pg.rstrip(";") + " RETURNING id"
            want_id = True

        cur = self._conn.execute(s_pg, tuple(params) if params is not None else ())
        lastrowid = None
        if want_id:
            row = cur.fetchone()
            if row is not None:
                lastrowid = row["id"]
        return PgCursor(cur, lastrowid=lastrowid)

    def executescript(self, script_sql: str):
        pg_sql = re.sub(
            r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b",
            "SERIAL PRIMARY KEY",
            script_sql,
            flags=re.IGNORECASE,
        )
        for stmt in pg_sql.split(";"):
            stmt = stmt.strip()
            if stmt:
                self._conn.execute(stmt)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


class _DummyResult:
    def fetchone(self):
        return None

    def fetchall(self):
        return []

    def close(self):
        pass


def open_platform_connection(sqlite_path: str):
    dsn = os.environ.get("DATABASE_URL", "").strip()
    if dsn.startswith(("postgres://", "postgresql://")):
        return PgCompatConnection(dsn)
    conn = sqlite3.connect(sqlite_path, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def is_postgres_enabled() -> bool:
    dsn = os.environ.get("DATABASE_URL", "").strip()
    return dsn.startswith(("postgres://", "postgresql://"))
