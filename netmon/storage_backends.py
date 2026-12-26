"""Pluggable telemetry export backends: SQLite (default), ClickHouse HTTP, DuckDB, and PostgreSQL.

Select via ``NETMON_STORAGE_BACKEND=sqlite|clickhouse|duckdb|postgres``.
- ``sqlite``: zero-config embedded WAL database (default; local history remains SQLite).
- ``clickhouse``: zero-dependency HTTP JSONEachRow ingestion to ``NETMON_CLICKHOUSE_URL``.
- ``duckdb``: optional local DuckDB export when the ``duckdb`` package is installed.
- ``postgres``: uses ``psycopg`` / ``psycopg2`` when installed and ``NETMON_POSTGRES_DSN`` is set.

When a non-SQLite backend is selected, ``store.Store.flush()`` mirrors queued
alerts/DNS/HTTP telemetry to that backend while keeping SQLite as the local UI store.
"""
import importlib.util
import json
import os
import urllib.parse
import urllib.request


class TelemetryBackend:
    name = 'base'

    def write_events(self, table, rows):
        raise NotImplementedError

    def status(self):
        return {'backend': self.name, 'configured': True}


class SQLiteBackend(TelemetryBackend):
    name = 'sqlite'

    def __init__(self, db_path=None):
        from netmon import config
        self.db_path = db_path or config.DB_PATH

    def write_events(self, table, rows):
        return {'backend': self.name, 'written': len(rows or [])}

    def status(self):
        return {'backend': self.name, 'configured': True, 'path': self.db_path}


class ClickHouseHTTPBackend(TelemetryBackend):
    name = 'clickhouse'

    def __init__(self, url=None, database=None, user=None, password=None):
        self.url = (url or os.environ.get('NETMON_CLICKHOUSE_URL', '')).strip().rstrip('/')
        self.database = database or os.environ.get('NETMON_CLICKHOUSE_DB', 'netmon')
        self.user = user or os.environ.get('NETMON_CLICKHOUSE_USER', '')
        self.password = password or os.environ.get('NETMON_CLICKHOUSE_PASSWORD', '')

    def write_events(self, table, rows, sender=None):
        if not self.url:
            raise RuntimeError('NETMON_CLICKHOUSE_URL is not configured')
        safe_table = ''.join(c for c in str(table) if c.isalnum() or c == '_')
        if not safe_table:
            raise ValueError('invalid table name')
        ndjson = '\n'.join(json.dumps(r, default=str) for r in (rows or [])) + '\n'
        query = urllib.parse.urlencode({'database': self.database, 'query': f'INSERT INTO {safe_table} FORMAT JSONEachRow'})
        endpoint = f'{self.url}/?{query}'
        if sender:
            status_code = sender(endpoint, ndjson.encode('utf-8'))
            return {'backend': self.name, 'written': len(rows or []), 'http_status': status_code}
        headers = {'Content-Type': 'application/x-ndjson'}
        if self.user:
            headers['X-ClickHouse-User'] = self.user
        if self.password:
            headers['X-ClickHouse-Key'] = self.password
        req = urllib.request.Request(endpoint, data=ndjson.encode('utf-8'), headers=headers, method='POST')
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {'backend': self.name, 'written': len(rows or []), 'http_status': resp.status}

    def status(self):
        return {
            'backend': self.name,
            'configured': bool(self.url),
            'url': self.url,
            'database': self.database,
        }


class DuckDBBackend(TelemetryBackend):
    name = 'duckdb'

    def __init__(self, path=None):
        from netmon import config
        self.path = (path or os.environ.get('NETMON_DUCKDB_PATH', '') or
                     os.path.join(config.DATA_DIR, 'telemetry.duckdb')).strip()

    @staticmethod
    def driver_available():
        return importlib.util.find_spec('duckdb') is not None

    def write_events(self, table, rows):
        if not self.driver_available():
            raise RuntimeError('install duckdb to use the DuckDB storage backend')
        import duckdb
        safe_table = ''.join(c for c in str(table) if c.isalnum() or c == '_')
        if not safe_table:
            raise ValueError('invalid table name')
        con = duckdb.connect(self.path)
        try:
            con.execute(
                f'CREATE TABLE IF NOT EXISTS {safe_table} '
                '(ingested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, payload JSON)')
            for row in (rows or []):
                con.execute(f'INSERT INTO {safe_table} (payload) VALUES (?)',
                            [json.dumps(row, default=str)])
        finally:
            con.close()
        return {'backend': self.name, 'written': len(rows or []), 'path': self.path}

    def status(self):
        return {
            'backend': self.name,
            'configured': bool(self.path),
            'driver': self.driver_available(),
            'path': self.path,
        }


class PostgresBackend(TelemetryBackend):
    name = 'postgres'

    def __init__(self, dsn=None):
        self.dsn = (dsn or os.environ.get('NETMON_POSTGRES_DSN', '')).strip()

    @staticmethod
    def driver_available():
        for mod in ('psycopg', 'psycopg2'):
            try:
                __import__(mod)
                return mod
            except ImportError:
                continue
        return None

    def write_events(self, table, rows):
        if not self.dsn:
            raise RuntimeError('NETMON_POSTGRES_DSN is not configured')
        drv = self.driver_available()
        if not drv:
            raise RuntimeError('install psycopg or psycopg2 to use the postgres storage backend')
        safe_table = ''.join(c for c in str(table) if c.isalnum() or c == '_')
        if not safe_table:
            raise ValueError('invalid table name')
        if drv == 'psycopg':
            import psycopg
            conn = psycopg.connect(self.dsn)
        else:
            import psycopg2 as psycopg
            conn = psycopg.connect(self.dsn)
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f'CREATE TABLE IF NOT EXISTS {safe_table} ('
                        'id BIGSERIAL PRIMARY KEY, ingested_at TIMESTAMPTZ DEFAULT now(), payload JSONB)')
                    for row in (rows or []):
                        cur.execute(f'INSERT INTO {safe_table} (payload) VALUES (%s::jsonb)',
                                    (json.dumps(row, default=str),))
        finally:
            conn.close()
        return {'backend': self.name, 'driver': drv, 'written': len(rows or [])}

    def status(self):
        return {
            'backend': self.name,
            'configured': bool(self.dsn),
            'driver': self.driver_available(),
        }


def get_backend(kind=None):
    selected = (kind or os.environ.get('NETMON_STORAGE_BACKEND', 'sqlite')).strip().lower()
    if selected == 'clickhouse':
        return ClickHouseHTTPBackend()
    if selected == 'duckdb':
        return DuckDBBackend()
    if selected == 'postgres':
        return PostgresBackend()
    return SQLiteBackend()
