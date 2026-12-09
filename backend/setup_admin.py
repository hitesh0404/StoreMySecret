from pathlib import Path
from getpass import getpass
import os
from backend.auth import hash_password

path = Path(os.getenv('STORE_ADMIN_HASH_FILE', str(Path.home()/'.storemysecret-admin-hash')))
password = getpass('New admin password (at least 16 characters): ')
if len(password) < 16 or password != getpass('Confirm admin password: '):
    raise SystemExit('Passwords do not match or are too short.')
if path.exists() and input('Replace existing admin password? [y/N] ').lower() != 'y':
    raise SystemExit('No changes made.')
# File is private from creation. Never store this hash file in Git.
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
with os.fdopen(fd,'w') as f:
    os.fchmod(f.fileno(),0o600)
    f.write(hash_password(password)+'\n')
print('Admin password configured. Username: '+os.getenv('STORE_ADMIN_USERNAME','examadmin'))
