import hashlib
import secrets
import hmac

from fastapi import HTTPException

from database import get_db


ITERATIONS = 600_000


def hash_password(password: str) -> str:

    salt = secrets.token_hex(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        ITERATIONS
    ).hex()

    return f"{salt}:{hashed}"


def verify_password(password: str, stored_hash: str) -> bool:

    salt, original_hash = stored_hash.split(":", 1)

    calculated_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        ITERATIONS
    ).hex()

    return hmac.compare_digest(
        calculated_hash,
        original_hash
    )


def authenticate(username: str, password: str) -> int:

    with get_db() as conn:

        user = conn.execute(
            """
            SELECT id, password_hash
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

    if user is None or not verify_password(
        password,
        user["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password"
        )

    return user["id"]