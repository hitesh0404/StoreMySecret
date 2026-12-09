import os
import hmac
import hashlib
import secrets
import time
import json
from pathlib import Path
from html import escape
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from backend.database import get_db, portal_is_open
from backend.auth import verify_password
from backend.audit import audit, log_event
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

router = APIRouter(prefix='/admin', include_in_schema=False)
basic = HTTPBasic(auto_error=False)

def format_ist(timestamp):

    if not timestamp:
        return ""

    dt = datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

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

CSRF_TTL = 1800

def csrf_signature(value, administrator):
    _, key = admin_credentials()
    return hmac.new(key.encode(), (administrator + ':' + value).encode(), hashlib.sha256).hexdigest()

def issue_csrf(administrator):
    value = str(int(time.time())) + '.' + secrets.token_hex(16)
    return value + '.' + csrf_signature(value, administrator)

def valid_csrf(token, administrator):
    try:
        timestamp, nonce, signature = token.split('.')
        age = time.time() - int(timestamp)
        return (0 <= age <= CSRF_TTL and len(nonce) == 32
                and hmac.compare_digest(signature, csrf_signature(timestamp + '.' + nonce, administrator)))
    except (ValueError, TypeError):
        return False

ADMIN_SCRIPT = r"""
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const portalButton = document.getElementById('portal-toggle');
portalButton.addEventListener('click', async () => {
  const isOpen = portalButton.dataset.open === 'true';
  const status = document.getElementById('portal-status');
  status.textContent = '';
  portalButton.disabled = true;
  try {
    const response = await fetch('/admin/portal', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf},
      body: JSON.stringify({is_open: !isOpen})
    });
    if (!response.ok) throw new Error('Unable to change portal status. Refresh the page and try again.');
    const result = await response.json();
    portalButton.dataset.open = String(result.is_open);
    portalButton.textContent = result.is_open ? 'Close portal' : 'Reopen portal';
    document.getElementById('portal-state').textContent = result.is_open ? 'Open' : 'Closed';
    status.textContent = result.is_open ? 'Candidate requests are enabled.' : 'New candidate requests are blocked.';
  } catch (error) { status.textContent = error.message; }
  finally { portalButton.disabled = false; }
});
const buttons = document.querySelectorAll('.reveal');
function hide(button) {
  document.getElementById(button.getAttribute('aria-controls')).textContent = '••••••••';
  button.setAttribute('aria-expanded', 'false');
  button.setAttribute('aria-label', 'Show token');
  button.querySelector('.label').textContent = 'Show';
  button.querySelector('.eye-slash').style.display = 'none';
}
buttons.forEach(button => button.addEventListener('click', async () => {
  const value = document.getElementById(button.getAttribute('aria-controls'));
  const status = button.parentElement.querySelector('.status');
  status.textContent = '';
  if (button.getAttribute('aria-expanded') === 'true') { hide(button); return; }
  button.disabled = true;
  const controller = new AbortController();
  button.controller = controller;
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch('/admin/reveal', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf},
      body: JSON.stringify({record_id: Number(button.dataset.recordId)}),
      signal: controller.signal
    });
    if (!response.ok) {
      throw new Error(response.status === 403 ? 'Reveal denied. Refresh this page and try again.' :
        response.status === 401 ? 'Admin authentication required. Refresh this page.' : 'Unable to reveal this token.');
    }
    const result = await response.json();
    if (typeof result.content !== 'string') throw new Error('Invalid reveal response.');
    if (controller.signal.aborted) return;
    value.textContent = result.content;
    button.setAttribute('aria-expanded', 'true');
    button.setAttribute('aria-label', 'Hide token');
    button.querySelector('.label').textContent = 'Hide';
    button.querySelector('.eye-slash').style.display = '';
  } catch (error) {
    hide(button);
    status.textContent = error.name === 'AbortError' ? 'Reveal cancelled or timed out. Try again.' : error.message;
  } finally {
    clearTimeout(timeout);
    button.controller = null;
    button.disabled = false;
  }
}));
window.addEventListener('pagehide', () => buttons.forEach(button => {
  if (button.controller) button.controller.abort();
  hide(button);
}));
"""

def page(title, body, csrf):
    nonce = secrets.token_urlsafe(24)
    return HTMLResponse(f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="csrf-token" content="{escape(csrf)}"><title>{escape(title)}</title><style>{CSS}
    .reveal{{display:inline-flex;align-items:center;gap:6px}}.reveal svg{{width:20px;height:20px}}.reveal:disabled{{opacity:.6;cursor:wait}}.token-value{{display:block;white-space:pre-wrap;margin:8px 0}}.status{{display:block;color:#a12622}}
    </style></head><body>{body}<script nonce="{nonce}">{ADMIN_SCRIPT}</script></body></html>''', headers={
        'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY',
        'Referrer-Policy':'same-origin', 'Content-Security-Policy':f"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    })


def token_cell(record_id):
    return f'''<td><button type="button" class="reveal" data-record-id="{record_id}" aria-controls="token-{record_id}" aria-expanded="false" aria-label="Show token">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/><path class="eye-slash" style="display:none" d="m3 3 18 18"/></svg><span class="label">Show</span></button>
    <code class="token-value" id="token-{record_id}">••••••••</code><small class="status" role="status"></small></td>'''

def cell(x):
    return '<td>'+escape(str(x) if x is not None else '—')+'</td>'

@router.get('', response_class=HTMLResponse)
@router.get('/', response_class=HTMLResponse)
def dashboard(period: str = 'today', administrator: str = Depends(require_admin)):
    if period not in ('today', 'all'):
        raise HTTPException(400, 'Invalid log period')
    with audit('admin_dashboard', administrator):
        with get_db() as conn:
            users = conn.execute('SELECT u.username, COUNT(d.id) AS count FROM users u LEFT JOIN user_data d ON d.user_id=u.id GROUP BY u.id ORDER BY u.username').fetchall()
            records = conn.execute('SELECT d.id,u.username,d.name,length(d.content) AS size FROM user_data d JOIN users u ON u.id=d.user_id ORDER BY u.username,d.name').fetchall()
            if period == 'today':
                start = datetime.now(ZoneInfo('Asia/Kolkata')).replace(hour=0, minute=0, second=0, microsecond=0)
                # Filter stored UTC timestamps by the calendar day in IST.
                bounds = tuple(dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
                               for dt in (start, start + timedelta(days=1)))
                logs = conn.execute('SELECT * FROM activity_log WHERE created_at >= ? AND created_at < ? ORDER BY id DESC', bounds).fetchall()
            else:
                logs = conn.execute('SELECT * FROM activity_log ORDER BY id DESC').fetchall()
    user_rows = ''.join('<tr>'+cell(r['username'])+cell(r['count'])+'</tr>' for r in users)
    token_rows = ''.join('<tr>'+cell(r['username'])+cell(r['name'])+cell(r['size'])+token_cell(r['id'])+'</tr>' for r in records)
    log_rows = ''.join(
    '<tr>' + ''.join(
        cell(format_ist(r[k]) if k == 'created_at' else r[k])
        for k in ('created_at', 'username', 'action', 'data_name', 'status')
    ) + '</tr>'
    for r in logs
    )
    log_filters = ' · '.join(f'<strong>{label}</strong>' if period == key else f'<a href="/admin?period={key}">{label}</a>' for key, label in [('today', 'Today (IST)'), ('all', 'All')])
    is_open = portal_is_open()
    portal_control = f'''<section><h2>Candidate portal</h2><p id="portal-state">{'Open' if is_open else 'Closed'}</p><button type="button" id="portal-toggle" data-open="{'true' if is_open else 'false'}">{'Close portal' if is_open else 'Reopen portal'}</button><p>Closing blocks new candidate requests. Requests already in progress may finish.</p><p id="portal-status" role="status"></p></section>'''
    return page('Exam administration', f'''<h1>StoreMySecret / Exam administration</h1><p>Registered users: {len(users)} · Stored records: {len(records)}</p><p>Token values are hidden until explicitly revealed. Reveals are audited.</p>
    {portal_control}<h2>Users</h2><div class="scroll"><table><tr><th>Username</th><th>Records</th></tr>{user_rows}</table></div>
    <h2>Stored tokens</h2><div class="scroll"><table><tr><th>Username</th><th>Name</th><th>Characters</th><th>Value</th></tr>{token_rows}</table></div>
    <h2>Activity log (IST)</h2><p>{log_filters}</p><p>Username on failed requests is the submitted identifier, not proof of identity.</p><div class="scroll"><table><tr><th>Time</th><th>Username</th><th>Action</th><th>Data name</th><th>HTTP status</th></tr>{log_rows}</table></div>''', issue_csrf(administrator))

def validate_admin_request(request, administrator, action):
    allowed_origin = os.getenv('STORE_ADMIN_ORIGIN', 'https://hitesh0404.pythonanywhere.com')
    origin = request.headers.get('origin')
    # An explicit origin avoids trusting forwarded headers from arbitrary clients.
    if (not allowed_origin or allowed_origin == 'null' or origin != allowed_origin
            or request.headers.get('sec-fetch-site') not in (None, 'same-origin')
            or not valid_csrf(request.headers.get('x-csrf-token', ''), administrator)):
        log_event(action, 403, administrator)
        raise HTTPException(403, 'Same-origin request and valid CSRF token required')

@router.post('/reveal')
async def reveal(request: Request, administrator: str = Depends(require_admin)):
    validate_admin_request(request, administrator, 'admin_reveal_blocked')
    with audit('admin_reveal_request', administrator):
        if request.headers.get('content-type', '').split(';')[0].strip().lower() != 'application/json':
            raise HTTPException(415, 'JSON required')
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 1024:
                raise HTTPException(413, 'Request too large')
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(422, 'Invalid record ID')
        record_id = payload.get('record_id') if isinstance(payload, dict) else None
        if type(record_id) is not int or not 0 < record_id <= 9223372036854775807:
            raise HTTPException(422, 'Invalid record ID')
    with audit(f'admin_reveal_record_{record_id}', administrator):
        with get_db() as conn:
            record = conn.execute('SELECT content FROM user_data WHERE id=?', (record_id,)).fetchone()
        if record is None:
            raise HTTPException(404, 'Record not found')
        return JSONResponse({'content': record['content']}, headers={
            'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'
        })


@router.post('/portal')
async def set_portal(request: Request, administrator: str = Depends(require_admin)):
    validate_admin_request(request, administrator, 'admin_portal_blocked')
    with audit('admin_portal_request', administrator):
        if request.headers.get('content-type', '').split(';')[0].strip().lower() != 'application/json':
            raise HTTPException(415, 'JSON required')
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 1024:
                raise HTTPException(413, 'Request too large')
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(422, 'Invalid portal setting')
        is_open = payload.get('is_open') if isinstance(payload, dict) else None
        if type(is_open) is not bool:
            raise HTTPException(422, 'is_open must be a boolean')
        # Commit the setting and its audit entry together.
        with get_db() as conn:
            conn.execute('UPDATE portal_settings SET is_open=? WHERE id=1', (int(is_open),))
            conn.execute('INSERT INTO activity_log (username, action, status) VALUES (?, ?, 200)',
                         (administrator, 'admin_portal_opened' if is_open else 'admin_portal_closed'))
        return JSONResponse({'is_open': is_open}, headers={'Cache-Control': 'no-store'})
