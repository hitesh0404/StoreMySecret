import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from fastapi.testclient import TestClient
from backend import database
from backend.auth import hash_password
from backend.admin import issue_csrf, format_ist
from backend.main import app

class AdminTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = hash_password('synthetic-admin-password')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = patch.object(database, 'DB_PATH', Path(self.temp.name)/'test.db')
        self.db.start()
        self.addCleanup(self.db.stop)
        self.env = patch.dict(os.environ, STORE_ADMIN_PASSWORD_HASH=self.password_hash,
                              STORE_ADMIN_USERNAME='examadmin', STORE_ADMIN_ORIGIN='https://testserver')
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = TestClient(app, base_url='https://testserver')
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.auth = ('examadmin', 'synthetic-admin-password')
        with database.get_db() as conn:
            conn.execute("INSERT INTO users (username,password_hash) VALUES ('test-user',?)", (hash_password('candidate-password'),))
            conn.execute("INSERT INTO user_data (user_id,name,content) VALUES (1,'token',?)", ('<script>synthetic-only</script>',))
        self.page = self.client.get('/admin', auth=self.auth)
        self.csrf = re.search(r'name="csrf-token" content="([^"]+)"', self.page.text).group(1)
        self.headers = {'Origin': 'https://testserver', 'X-CSRF-Token': self.csrf}

    def post(self, path='/admin/reveal', payload=None, headers=None, auth=True):
        return self.client.post(path, json=payload if payload is not None else {'record_id': 1},
            headers=self.headers if headers is None else headers, auth=self.auth if auth else None)

    def test_reveal_security_and_text(self):
        self.assertNotIn('<script>synthetic-only</script>', self.page.text)
        self.assertNotIn('<form', self.page.text)
        self.assertIn('value.textContent = result.content', self.page.text)
        self.assertNotIn('innerHTML', self.page.text)
        self.assertIn("script-src 'nonce-", self.page.headers['content-security-policy'])
        for headers in ({}, {'Origin': 'null'}, {**self.headers, 'Origin':'https://evil.test'},
                        {**self.headers, 'X-CSRF-Token':'bad'}, {**self.headers, 'Sec-Fetch-Site':'cross-site'}):
            response = self.post(headers=headers)
            self.assertEqual(response.status_code,403)
            self.assertEqual(response.headers['cache-control'],'no-store')
        self.assertEqual(self.post(auth=False).status_code,401)
        self.assertEqual(self.client.get('/admin/reveal', auth=self.auth).status_code,405)
        response = self.post()
        self.assertEqual(response.json(), {'content':'<script>synthetic-only</script>'})
        self.assertEqual(response.headers['cache-control'],'no-store')
        self.assertEqual(self.post(payload={'record_id':999}).status_code,404)
        for value in (True, '1', -1, 2**64, None):
            self.assertEqual(self.post(payload={'record_id':value}).status_code,422)
        with patch('backend.admin.time.time', return_value=1):
            expired = issue_csrf('examadmin')
        self.assertEqual(self.post(headers={**self.headers,'X-CSRF-Token':expired}).status_code,403)
        with database.get_db() as conn:
            logs = str([dict(r) for r in conn.execute('SELECT * FROM activity_log')])
        self.assertIn('admin_reveal_record_1',logs)
        self.assertIn('admin_reveal_blocked',logs)
        self.assertNotIn('synthetic-only',logs)
        self.assertNotIn('synthetic-admin-password',logs)

    def test_portal_close_persist_reopen(self):
        self.assertEqual(self.post('/admin/portal', {'is_open':False}, auth=False).status_code,401)
        self.assertEqual(self.post('/admin/portal', {'is_open':False}, headers={}).status_code,403)
        self.assertEqual(self.post('/admin/portal', {'is_open':'false'}).status_code,422)
        self.assertEqual(self.post('/admin/portal', {'is_open':False}).json(),{'is_open':False})
        database.init_db()  # A restart must not reopen a closed portal.
        for path in ('/api/register','/api/login','/api/data','/api/data/list','/api/data/token','/token','/admin'):
            response = self.client.post(path,json={})
            self.assertEqual(response.status_code,503)
            self.assertEqual(response.headers['cache-control'],'no-store')
        self.assertEqual(self.client.put('/api/data/token',json={}).status_code,503)
        self.assertEqual(self.client.get('/').status_code,503)
        self.assertEqual(self.client.get('/admin',auth=self.auth).status_code,200)
        self.assertEqual(self.post().status_code,200)
        self.assertEqual(self.post('/admin/portal',{'is_open':True}).status_code,200)
        credentials={'username':'test-user','password':'candidate-password'}
        self.assertEqual(self.client.post('/api/login',json=credentials).status_code,200)
        with database.get_db() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM user_data').fetchone()[0],1)
            actions=[r[0] for r in conn.execute('SELECT action FROM activity_log')]
        self.assertIn('admin_portal_closed',actions)
        self.assertIn('admin_portal_opened',actions)

    def test_today_ist_and_all_without_pagination(self):
        start=datetime.now(ZoneInfo('Asia/Kolkata')).replace(hour=0,minute=0,second=0,microsecond=0)
        def stamp(dt):
            return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
        with database.get_db() as conn:
            for dt, action in ((start-timedelta(seconds=1),'yesterday_marker'),(start,'today_marker'),(start+timedelta(days=1),'tomorrow_marker')):
                conn.execute('INSERT INTO activity_log (created_at,action,status) VALUES (?,?,200)',(stamp(dt),action))
            for i in range(110):
                conn.execute('INSERT INTO activity_log (created_at,action,status) VALUES (?,?,200)',(stamp(start),f'bulk_marker_{i}'))
        page=self.client.get('/admin',auth=self.auth).text
        self.assertIn('today_marker',page)
        self.assertNotIn('yesterday_marker',page)
        self.assertNotIn('tomorrow_marker',page)
        self.assertIn('bulk_marker_0',page)
        self.assertIn('bulk_marker_109',page)
        all_page=self.client.get('/admin?period=all',auth=self.auth).text
        self.assertIn('yesterday_marker',all_page)
        self.assertIn('tomorrow_marker',all_page)
        self.assertNotIn('Older</a>',all_page)
        self.assertEqual(self.client.get('/admin?period=bad',auth=self.auth).status_code,400)
        self.assertEqual(format_ist('2026-12-09T18:51:05.311Z'),'10-12-2026 12:21:05 AM IST')
        self.assertEqual(format_ist('2026-12-09T18:51:05'),'10-12-2026 12:21:05 AM IST')
