import os
import hmac
from pathlib import Path
from html import escape
from urllib.parse import parse_qs
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from backend.database import get_db
from backend.auth import verify_password
from backend.audit import audit, log_event
from datetime import datetime
from zoneinfo import ZoneInfo

router = APIRouter(prefix='/admin', include_in_schema=False)
basic = HTTPBasic(auto_error=False)

def format_ist(timestamp):

    if not timestamp:
        return ""

    dt = datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )

    return dt.astimezone(
        ZoneInfo("Asia/Kolkata")
    ).strftime("%d-%m-%Y %I:%M:%S %p IST")

def admin_credentials():
    # Optional file outside Git; same config works on PythonAnywhere and Docker.
    username = os.getenv('STORE_ADMIN_USERNAME', 'examadmin')
    stored_hash = os.getenv('STORE_ADMIN_PASSWORD_HASH', '')
    config = os.getenv('STORE_ADMIN_HASH_FILE', str(Path.home() / '.storemysecret-admin-hash'))
    if not stored_hash:
        try:
            stored_hash = Path(config).read_text().strip()
        except OSError:
            pass
    return username, stored_hash

def require_admin(creds: HTTPBasicCredentials | None = Depends(basic)):
    expected_user, stored_hash = admin_credentials()
    if not stored_hash:
        raise HTTPException(503, 'Admin is not configured')
    if creds:
        correct_user = hmac.compare_digest(creds.username.encode(), expected_user.encode())
        correct_password = verify_password(creds.password, stored_hash)
        if correct_user and correct_password:
            return expected_user
    log_event('admin_auth_failed', 401)
    raise HTTPException(401, 'Admin authentication required', headers={'WWW-Authenticate': 'Basic realm="StoreMySecret Admin"'})

CSS = '''body{font:15px system-ui,sans-serif;max-width:1200px;margin:32px auto;padding:0 18px;color:#20352b;background:#f6f8f6}h1,h2{color:#075e38}table{border-collapse:collapse;width:100%;background:white;margin:12px 0 28px}th,td{text-align:left;padding:10px;border-bottom:1px solid #dce5df;overflow-wrap:anywhere}th{background:#e5f1e9}button{background:#075e38;color:white;border:0;border-radius:5px;padding:7px 12px;cursor:pointer}a{color:#075e38}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:white;padding:15px}small{color:#52635a}.scroll{overflow-x:auto}'''

def page(title, body):
    return HTMLResponse(f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{escape(title)}</title><style>{CSS}</style><body>{body}</body></html>', headers={
        'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY',
        'Referrer-Policy':'no-referrer', 'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    })

def cell(x):
    return '<td>'+escape(str(x) if x is not None else '—')+'</td>'

@router.get('', response_class=HTMLResponse)
@router.get('/', response_class=HTMLResponse)
def dashboard(offset: int = 0, administrator: str = Depends(require_admin)):
    if offset < 0:
        raise HTTPException(400, 'Invalid offset')
    with audit('admin_dashboard', administrator):
        with get_db() as conn:
            users = conn.execute('SELECT u.username, COUNT(d.id) AS count FROM users u LEFT JOIN user_data d ON d.user_id=u.id GROUP BY u.id ORDER BY u.username').fetchall()
            records = conn.execute('SELECT d.id,u.username,d.name,length(d.content) AS size FROM user_data d JOIN users u ON u.id=d.user_id ORDER BY u.username,d.name').fetchall()
            logs = conn.execute('SELECT * FROM activity_log ORDER BY id DESC LIMIT 101 OFFSET ?', (offset,)).fetchall()
    user_rows = ''.join('<tr>'+cell(r['username'])+cell(r['count'])+'</tr>' for r in users)
    token_rows = ''.join('<tr>'+cell(r['username'])+cell(r['name'])+cell(r['size'])+'<td><form method="post" action="/admin/reveal"><input type="hidden" name="record_id" value="'+str(r['id'])+'"><button>Reveal</button></form></td></tr>' for r in records)
    log_rows = ''.join(
    '<tr>' + ''.join(
        cell(format_ist(r[k]) if k == 'created_at' else r[k])
        for k in ('created_at', 'username', 'action', 'data_name', 'status')
    ) + '</tr>'
    for r in logs[:100]
    )
    nav = (f'<a href="/admin?offset={max(0, offset-100)}">Newer</a> ' if offset else '') + (f'<a href="/admin?offset={offset+100}">Older</a>' if len(logs)>100 else '')
    return page('Exam administration', f'''<h1>StoreMySecret / Exam administration</h1><p>Registered users: {len(users)} · Stored records: {len(records)}</p><p>Token values are hidden until explicitly revealed. Reveals are audited.</p>
    <h2>Users</h2><div class="scroll"><table><tr><th>Username</th><th>Records</th></tr>{user_rows}</table></div>
    <h2>Stored tokens</h2><div class="scroll"><table><tr><th>Username</th><th>Name</th><th>Characters</th><th>Value</th></tr>{token_rows}</table></div>
    <h2>Activity log (UTC)</h2><p>Username on failed requests is the submitted identifier, not proof of identity.</p><div class="scroll"><table><tr><th>Time</th><th>Username</th><th>Action</th><th>Data name</th><th>HTTP status</th></tr>{log_rows}</table></div>{nav}''')

@router.post('/reveal', response_class=HTMLResponse)
async def reveal(request: Request, administrator: str = Depends(require_admin)):
    # Only accept same-origin browser submissions. No secret is sent by GET.
    origin = request.headers.get('origin')
    host = request.headers.get('host', '')
    if origin not in ('https://' + host, 'http://' + host):
        log_event('admin_reveal_blocked', 403, administrator)
        raise HTTPException(403, 'Same-origin form required')
    body = await request.body()
    try:
        record_id = int(parse_qs(body.decode())['record_id'][0])
        if record_id < 1:
            raise ValueError
    except (KeyError, ValueError, IndexError):
        raise HTTPException(400, 'Invalid record')
    with get_db() as conn:
        record = conn.execute('SELECT u.username,d.name,d.content FROM user_data d JOIN users u ON u.id=d.user_id WHERE d.id=?', (record_id,)).fetchone()
    if not record:
        log_event('admin_reveal', 404, administrator)
        raise HTTPException(404, 'Record not found')
    # The id of the revealed record and owner are included, not its contents.
    log_event(f'admin_reveal_record_{record_id}', 200, administrator, record['name'])
    return page('Token review', f'<h1>Token review</h1><p>Owner: {escape(record["username"])} · Name: {escape(record["name"])}</p><pre>{escape(record["content"])}</pre><p><a href="/admin">Return to dashboard</a></p>')
