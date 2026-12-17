"""
Dual-database compatibility adapter for ROCK BANK LAB Platform.

- Local / offline default: SQLite (`PLATFORM_DB`, e.g. `platform.db`).
- Online / cloud deployment: PostgreSQL (`DATABASE_URL`, e.g. Neon Always-Free PostgreSQL).
"""
import os
import queue
import re
import sqlite3
import threading

_PG_POOLS = {}
_PG_POOL_LOCK = threading.Lock()
_PG_POOL_MAX = int(os.environ.get("PG_POOL_MAX", "12"))
_POOL_STATS = {"created": 0, "reused": 0, "discarded": 0}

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
    "siem_completions",
    "target_completions",
    "exam_attempts",
    "exam_events",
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
        elif ch == "%":
            out.append("%%")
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


def _normalize_dsn(dsn: str) -> str:
    if dsn.startswith("postgres://"):
        return "postgresql://" + dsn[len("postgres://"):]
    return dsn


def _get_pg_pool(dsn: str) -> queue.LifoQueue:
    with _PG_POOL_LOCK:
        pool = _PG_POOLS.get(dsn)
        if pool is None:
            pool = queue.LifoQueue(maxsize=_PG_POOL_MAX)
            _PG_POOLS[dsn] = pool
        return pool


def _open_raw_pg(dsn: str):
    import psycopg
    from psycopg.rows import dict_row

    conn = psycopg.connect(
        dsn,
        row_factory=dict_row,
        connect_timeout=5,
        options="-c statement_timeout=8000",
    )
    _POOL_STATS["created"] += 1
    return conn


def get_pool_stats() -> dict:
    idle = sum(q.qsize() for q in _PG_POOLS.values())
    return {
        "backend": "postgres" if is_postgres_enabled() else "sqlite",
        "pool_max": _PG_POOL_MAX,
        "pooled_idle": idle,
        "created": _POOL_STATS["created"],
        "reused": _POOL_STATS["reused"],
        "discarded": _POOL_STATS["discarded"],
    }


class PgCompatConnection:
    def __init__(self, dsn: str):
        self._dsn = _normalize_dsn(dsn)
        self._pool = _get_pg_pool(self._dsn)
        self._conn = None
        while not self._pool.empty():
            try:
                cand = self._pool.get_nowait()
            except queue.Empty:
                break
            if not getattr(cand, "closed", False) and not getattr(cand, "broken", False):
                try:
                    cand.rollback()
                    self._conn = cand
                    _POOL_STATS["reused"] += 1
                    break
                except Exception:
                    pass
            _POOL_STATS["discarded"] += 1
            try:
                cand.close()
            except Exception:
                pass
        if self._conn is None:
            self._conn = _open_raw_pg(self._dsn)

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

        try:
            cur = self._conn.execute(s_pg, tuple(params) if params is not None else ())
        except Exception:
            # Recycle dropped idle Neon sockets cleanly on read/idempotent query start
            if getattr(self._conn, "closed", False) or getattr(self._conn, "broken", False):
                _POOL_STATS["discarded"] += 1
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = _open_raw_pg(self._dsn)
                cur = self._conn.execute(s_pg, tuple(params) if params is not None else ())
            else:
                raise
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
        if self._conn is None:
            return
        conn = self._conn
        self._conn = None
        try:
            if not getattr(conn, "closed", False) and not getattr(conn, "broken", False):
                conn.rollback()
                self._pool.put_nowait(conn)
                return
        except queue.Full:
            pass
        except Exception:
            _POOL_STATS["discarded"] += 1
        try:
            conn.close()
        except Exception:
            pass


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
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def is_postgres_enabled() -> bool:
    dsn = os.environ.get("DATABASE_URL", "").strip()
    return dsn.startswith(("postgres://", "postgresql://"))
