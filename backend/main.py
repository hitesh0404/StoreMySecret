import sqlite3

from pathlib import Path
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, HTTPException, Path as ApiPath
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.responses import FileResponse, PlainTextResponse

from database import get_db, init_db
from auth import hash_password, authenticate

from models import (
    Credentials,
    RegisterRequest,
    CreateData,
    UpdateData,
    NAME_PATTERN
)


DataName = Annotated[
    str,
    ApiPath(
        min_length=1,
        max_length=100,
        pattern=NAME_PATTERN
    )
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="User Data API",
    version="1.0.0",
    lifespan=lifespan
)


# -----------------------------
# User Registration
# -----------------------------

@app.post("/api/register", status_code=201)
def register(payload: RegisterRequest):

    try:
        with get_db() as conn:

            conn.execute(
                """
                INSERT INTO users
                    (username, password_hash)
                VALUES (?, ?)
                """,
                (
                    payload.username,
                    hash_password(payload.password)
                )
            )

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="User already exists"
        )

    return {
        "message": "User registered successfully"
    }


# -----------------------------
# User Login
# -----------------------------

@app.post("/api/login")
def login(payload: Credentials):

    authenticate(
        payload.username,
        payload.password
    )

    return {
        "message": "Login successful",
        "username": payload.username
    }


# -----------------------------
# Create Data
# -----------------------------

@app.post("/api/data", status_code=201)
def create_data(payload: CreateData):

    user_id = authenticate(
        payload.username,
        payload.password
    )

    try:
        with get_db() as conn:

            conn.execute(
                """
                INSERT INTO user_data
                    (user_id, name, content)
                VALUES (?, ?, ?)
                """,
                (user_id, payload.name, payload.data)
            )

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Data with this name already exists"
        )

    return {
        "message": "Data saved successfully",
        "name": payload.name
    }


# -----------------------------
# List User Data
# -----------------------------

@app.post("/api/data/list")
def list_data(payload: Credentials):

    user_id = authenticate(
        payload.username,
        payload.password
    )

    with get_db() as conn:

        rows = conn.execute(
            """
            SELECT name, content AS data
            FROM user_data
            WHERE user_id = ?
            ORDER BY name
            """,
            (user_id,)
        ).fetchall()

    return {
        "items": [dict(row) for row in rows]
    }


# -----------------------------
# Update Existing Data
# -----------------------------

@app.put("/api/data/{name}")
def update_data(name: DataName, payload: UpdateData):

    user_id = authenticate(
        payload.username,
        payload.password
    )

    with get_db() as conn:

        result = conn.execute(
            """
            UPDATE user_data
            SET content = ?
            WHERE user_id = ? AND name = ?
            """,
            (payload.data, user_id, name)
        )

        if result.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="Requested data not found"
            )

    return {
        "message": "Data updated successfully",
        "name": name
    }


# -----------------------------
# Direct Data Access API
# -----------------------------

@app.post("/{name}")
def retrieve_data(name: DataName, payload: Credentials):

    user_id = authenticate(
        payload.username,
        payload.password
    )

    with get_db() as conn:

        record = conn.execute(
            """
            SELECT name, content AS data
            FROM user_data
            WHERE user_id = ? AND name = ?
            """,
            (user_id, name)
        ).fetchone()

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Requested data not found"
        )

    return dict(record)


@app.post("/api/data/{name}", response_class=PlainTextResponse)
def retrieve_raw_data(name: DataName, payload: Credentials):

    result = retrieve_data(name, payload)

    return result["data"]

# -----------------------------
# Serve React Frontend
# -----------------------------

FRONTEND_DIR = (
    Path(__file__).resolve().parent.parent
    / "frontend"
    / "dist"
)

if FRONTEND_DIR.exists():

    app.mount(
        "/assets",
        StaticFiles(directory=FRONTEND_DIR / "assets"),
        name="assets"
    )

    @app.get("/", include_in_schema=False)
    def serve_frontend():

        return FileResponse(
            FRONTEND_DIR / "index.html"
        )