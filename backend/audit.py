from contextlib import contextmanager
from fastapi import HTTPException
from backend.database import get_db

# Never pass request bodies, passwords, token contents or headers here.
def log_event(action, status, username=None, data_name=None):
    with get_db() as conn:
        conn.execute('INSERT INTO activity_log (username, action, data_name, status) VALUES (?, ?, ?, ?)',
                     (username, action, data_name, status))

@contextmanager
def audit(action, username=None, data_name=None, success=200):
    try:
        yield
    except HTTPException as exc:
        log_event(action, exc.status_code, username, data_name)
        raise
    except Exception:
        log_event(action, 500, username, data_name)
        raise
    else:
        log_event(action, success, username, data_name)
