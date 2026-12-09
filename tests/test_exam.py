import os
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from backend.auth import hash_password
from backend import database
from backend.database import get_db
from backend.main import app

class ExamTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db_patch = patch.object(database, 'DB_PATH', Path(temp.name)/'test.db')
        db_patch.start()
        self.addCleanup(db_patch.stop)
        env_patch = patch.dict(os.environ)
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def test_exam_flow(self):
        os.environ['STORE_ADMIN_ORIGIN']='https://testserver'
        os.environ['STORE_ADMIN_PASSWORD_HASH']=hash_password('test-admin-password-123')
        with TestClient(app, base_url='https://testserver') as client:
            a={'username':'alice','password':'alice-test-123'}
            b={'username':'bob','password':'bob-test-123'}
            admin=('examadmin','test-admin-password-123')
            self.assertEqual(client.post('/api/register',json=a).status_code,201)
            self.assertEqual(client.post('/api/register',json=a).status_code,409)
            self.assertEqual(client.post('/api/register',json=b).status_code,201)
            self.assertEqual(client.post('/api/login',json=a).status_code,200)
            self.assertEqual(client.post('/api/data',json={**a,'name':'token','data':'abc-123.xyz'}).status_code,201)
            self.assertEqual(client.post('/api/data/token',json=a).text,'abc-123.xyz')
            self.assertEqual(client.post('/token',json=a).json()['data'],'abc-123.xyz')
            self.assertEqual(client.post('/api/data/token',json=b).status_code,404)
            self.assertEqual(client.post('/api/data/token',json={**a,'password':'wrong'}).status_code,401)
            for bad in ('x'*201,'import os','print(123)','x\ny','<script>'):
                self.assertEqual(client.post('/api/data',json={**a,'name':'invalid','data':bad}).status_code,422)
                self.assertEqual(client.put('/api/data/token',json={**a,'data':bad}).status_code,422)
            self.assertEqual(client.put('/api/data/token',json={**a,'data':'z'*200}).status_code,200)
            self.assertEqual(client.post('/api/data/token',json=a).text,'z'*200)
            def create(n):
                return client.post('/api/data',json={**a,'name':n,'data':'x123'}).status_code
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(sorted(pool.map(create,['token2','token3'])),[201,409])
            self.assertEqual(len(client.post('/api/data/list',json=a).json()['items']),2)
            self.assertEqual(client.get('/admin').status_code,401)
            self.assertEqual(client.get('/admin',auth=('alice','alice-test-123')).status_code,401)
            dashboard=client.get('/admin',auth=admin)
            self.assertEqual(dashboard.status_code,200)
            self.assertNotIn('z'*200,dashboard.text)
            with get_db() as conn:
                record_id=conn.execute("SELECT id FROM user_data WHERE name='token'").fetchone()[0]
            self.assertEqual(client.post('/admin/reveal',auth=admin,data={'record_id':record_id}).status_code,403)
            csrf=re.search(r'name="csrf-token" content="([^"]+)"',dashboard.text).group(1)
            reveal=client.post('/admin/reveal',auth=admin,json={'record_id':record_id},headers={'Origin':'https://testserver','X-CSRF-Token':csrf})
            self.assertEqual(reveal.status_code,200)
            self.assertIn('z'*200,reveal.text)
            with get_db() as conn:
                logs=[dict(r) for r in conn.execute('SELECT * FROM activity_log')]
            self.assertIn('retrieve_raw',[r['action'] for r in logs])
            self.assertTrue(any(r['action'].startswith('admin_reveal_record_') for r in logs))
            self.assertNotIn('z'*200,str(logs))
            self.assertNotIn(a['password'],str(logs))

if __name__=='__main__':
    unittest.main()
