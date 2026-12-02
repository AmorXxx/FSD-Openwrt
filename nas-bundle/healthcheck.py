import json
import os
from pathlib import Path
import time
import urllib.request

state=json.loads(Path('/run/fsd/processes.json').read_text())
assert time.time()-state['updated']<10
assert set(state['processes'])=={'receiver','query','analysis'}
assert all(p['running'] for p in state['processes'].values())
for port,path in [(os.getenv('RECEIVER_PORT','18080'),'/healthz'),(os.getenv('QUERY_PORT','18081'),'/api/auth/status')]:
    with urllib.request.urlopen('http://127.0.0.1:'+port+path,timeout=3) as response:
        assert response.status==200
