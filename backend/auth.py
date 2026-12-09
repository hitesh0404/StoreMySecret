import hashlib
import secrets
import hmac
from fastapi import HTTPException
from backend.database import get_db

ITERATIONS = 600_000

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return f'{salt}:{hashed}'

def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, original = stored_hash.split(':', 1)
        calculated = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
        return hmac.compare_digest(calculated, original)
    except (ValueError, TypeError):
        return False

# Same cost for unknown accounts; do not return whether the username exists.
DUMMY_HASH = '00'*16 + ':' + '00'*32

def authenticate(username: str, password: str) -> int:
    with get_db() as conn:
        user = conn.execute('SELECT id, password_hash FROM users WHERE username = ?', (username,)).fetchone()
    ok = verify_password(password, user['password_hash'] if user else DUMMY_HASH)
    if not user or not ok:
        raise HTTPException(status_code=401, detail='Incorrect username or password')
    return user['id']
