import sqlite3
from pathlib import Path
from contextlib import asynccontextmanager
from typing import Annotated
from fastapi import FastAPI, HTTPException, Path as ApiPath, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, PlainTextResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from backend.database import get_db, init_db, portal_is_open
from backend.auth import hash_password, authenticate
from backend.models import Credentials, RegisterRequest, CreateData, UpdateData, NAME_PATTERN, MAX_SECRETS, valid_token
from backend.audit import audit, log_event
from backend.admin import router as admin_router

DataName = Annotated[str, ApiPath(min_length=1,max_length=100,pattern=NAME_PATTERN)]

@asynccontextmanager
async def lifespan(app):
    init_db()
    yield

app = FastAPI(title='User Data API', version='1.1.0', lifespan=lifespan)
app.include_router(admin_router)

@app.middleware('http')
async def no_cache(request: Request, call_next):
    # Gate candidate API requests, including the legacy /{name} retrieval contract.
    # Requests already in flight may finish when the administrator closes the portal.
    path = request.url.path
    is_admin = ((path in ('/admin', '/admin/') and request.method == 'GET')
                or path in ('/admin/reveal', '/admin/portal'))
    if not is_admin and (path == '/' or path.startswith('/api/') or request.method != 'GET'):
        if not portal_is_open():
            return JSONResponse(status_code=503, content={'detail': 'The candidate portal is closed by the administrator. Please try again later.'}, headers={'Cache-Control': 'no-store', 'Retry-After': '60'})
    response = await call_next(request)
    if request.method != 'GET' or request.url.path.startswith('/admin'):
        response.headers['Cache-Control'] = 'no-store'
    return response

@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # Do not echo invalid inputs, which may contain passwords or token contents.
    route = request.scope.get('route')
    endpoint = getattr(route, 'path', 'unknown')
    log_event(f'validation_failed {request.method} {endpoint}', 422)
    return JSONResponse(status_code=422, content={'detail':'Invalid input. Use a valid name and a single-line token of 1–200 permitted characters (letters, digits, . _ ~ + / = -). Check username and password requirements.'})

@app.post('/api/register', status_code=201)
def register(payload: RegisterRequest):
    with audit('register',payload.username,success=201):
        password_hash = hash_password(payload.password)
        try:
            with get_db() as conn:
                conn.execute('INSERT INTO users (username,password_hash) VALUES (?,?)',(payload.username,password_hash))
        except sqlite3.IntegrityError:
            raise HTTPException(409,'User already exists')
        return {'message':'User registered successfully'}

@app.post('/api/login')
def login(payload: Credentials):
    with audit('login',payload.username):
        authenticate(payload.username,payload.password)
        return {'message':'Login successful','username':payload.username}

@app.post('/api/data', status_code=201)
def create_data(payload: CreateData):
    with audit('create',payload.username,payload.name,201):
        user_id = authenticate(payload.username,payload.password)
        with get_db() as conn:
            # Serialize count+insert to enforce the quota even for concurrent requests.
            conn.execute('BEGIN IMMEDIATE')
            if conn.execute('SELECT 1 FROM user_data WHERE user_id=? AND name=?',(user_id,payload.name)).fetchone():
                raise HTTPException(409,'Data with this name already exists')
            count = conn.execute('SELECT COUNT(*) FROM user_data WHERE user_id=?',(user_id,)).fetchone()[0]
            if count >= MAX_SECRETS:
                raise HTTPException(409,'Maximum of 2 secrets per user. Edit an existing secret.')
            conn.execute('INSERT INTO user_data (user_id,name,content) VALUES (?,?,?)',(user_id,payload.name,payload.data))
        return {'message':'Data saved successfully','name':payload.name}

@app.post('/api/data/list')
def list_data(payload: Credentials):
    with audit('list',payload.username):
        user_id = authenticate(payload.username,payload.password)
        with get_db() as conn:
            rows = conn.execute('SELECT name,content AS data FROM user_data WHERE user_id=? ORDER BY name',(user_id,)).fetchall()
        # Preserve existing React contract. Invalid legacy values are not served to candidates.
        return {'items':[{'name':r['name'],'data':r['data'] if valid_token(r['data']) else ''} for r in rows]}

@app.put('/api/data/{name}')
def update_data(name: DataName,payload: UpdateData):
    with audit('update',payload.username,name):
        user_id = authenticate(payload.username,payload.password)
        with get_db() as conn:
            result=conn.execute('UPDATE user_data SET content=? WHERE user_id=? AND name=?',(payload.data,user_id,name))
            if not result.rowcount:
                raise HTTPException(404,'Requested data not found')
        return {'message':'Data updated successfully','name':name}

def read_data(name,payload,action):
    with audit(action,payload.username,name):
        user_id = authenticate(payload.username,payload.password)
        with get_db() as conn:
            row=conn.execute('SELECT name,content AS data FROM user_data WHERE user_id=? AND name=?',(user_id,name)).fetchone()
        if not row:
            raise HTTPException(404,'Requested data not found')
        if not valid_token(row['data']):
            raise HTTPException(422,'Existing data does not meet the exam token rules. Update the record first.')
        return dict(row)

@app.post('/api/data/{name}',response_class=PlainTextResponse)
def retrieve_raw_data(name: DataName,payload: Credentials):
    return read_data(name,payload,'retrieve_raw')['data']

@app.post('/{name}')
def retrieve_data(name: DataName,payload: Credentials):
    return read_data(name,payload,'retrieve_json')

FRONTEND_DIR=Path(__file__).resolve().parent.parent/'frontend'/'dist'
if (FRONTEND_DIR/'index.html').is_file():
    if (FRONTEND_DIR/'assets').is_dir():
        app.mount('/assets',StaticFiles(directory=FRONTEND_DIR/'assets'),name='assets')
    @app.get('/',include_in_schema=False)
    def serve_frontend():
        return FileResponse(FRONTEND_DIR/'index.html')
