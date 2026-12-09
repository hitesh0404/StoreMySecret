import os
import sqlite3
from pathlib import Path
from contextlib import contextmanager

DB_PATH = Path(os.getenv('DB_PATH', str(Path(__file__).resolve().parent.parent / 'data/app.db')))

@contextmanager
def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    with get_db() as conn:
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS portal_settings (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          is_open INTEGER NOT NULL CHECK (is_open IN (0, 1))
        );
        INSERT OR IGNORE INTO portal_settings (id, is_open) VALUES (1, 1);
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS user_data (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id),
          name TEXT NOT NULL, content TEXT NOT NULL,
          UNIQUE(user_id, name)
        );
        CREATE TABLE IF NOT EXISTS activity_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
          username TEXT,
          action TEXT NOT NULL,
          data_name TEXT,
          status INTEGER NOT NULL
        );
        ''')


def portal_is_open():
    with get_db() as conn:
        row = conn.execute('SELECT is_open FROM portal_settings WHERE id=1').fetchone()
    return row is not None and bool(row['is_open'])
