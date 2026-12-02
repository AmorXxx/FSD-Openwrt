"""Supervise independent NAS processes; restart a failed child with bounded backoff."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

STATE = Path(os.getenv('SUPERVISOR_STATE', '/run/fsd/processes.json'))
STOP = False


def stop(signum, frame):
    global STOP
    STOP = True


def terminate_group(proc, sig):
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass


def run(commands=None):
    global STOP
    STOP = False
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    commands = commands or {
        'receiver': ([sys.executable, '/app/receiver/server.py'], {'LISTEN_PORT': os.getenv('RECEIVER_PORT', '18080'), 'QUERY_PORT': os.getenv('QUERY_PORT', '18081')}),
        'query': ([sys.executable, '/app/query.py'], {'LISTEN_HOST': '127.0.0.1', 'LISTEN_PORT': os.getenv('QUERY_PORT', '18081')}),
        'analysis': ([sys.executable, '/app/worker.py'], {}),
    }
    children = {name: {'proc': None, 'next': 0, 'failures': 0, 'restarts': 0} for name in commands}
    STATE.parent.mkdir(parents=True, exist_ok=True)
    try:
        while not STOP:
            now = time.monotonic()
            for name, item in children.items():
                proc = item['proc']
                if proc is not None and proc.poll() is not None:
                    # Kill descendants (e.g. tshark) before replacing a crashed worker.
                    terminate_group(proc, signal.SIGKILL)
                    item['failures'] = 1 if now-item['started'] >= 60 else item['failures']+1
                    item['next'] = now + min(30, 2 ** min(item['failures']-1, 5))
                    print(f'{name} exited ({proc.returncode}); restarting after backoff', flush=True)
                    item['proc'] = None
                if item['proc'] is None and now >= item['next']:
                    command, extra = commands[name]
                    item['proc'] = subprocess.Popen(command, env={**os.environ, **extra}, start_new_session=True)
                    item['started'] = now
                    item['restarts'] += 1
                    print(f'{name} started', flush=True)
            state = {'updated': time.time(), 'processes': {name: {
                'running': item['proc'] is not None and item['proc'].poll() is None,
                'starts': item['restarts']} for name, item in children.items()}}
            temporary = STATE.with_suffix('.tmp')
            temporary.write_text(json.dumps(state)); temporary.replace(STATE)
            time.sleep(.5)
    finally:
        for item in children.values():
            if item['proc'] is not None: terminate_group(item['proc'], signal.SIGTERM)
        deadline = time.monotonic()+15
        while time.monotonic()<deadline and any(x['proc'] is not None and x['proc'].poll() is None for x in children.values()):
            time.sleep(.1)
        for item in children.values():
            if item['proc'] is not None:
                terminate_group(item['proc'], signal.SIGKILL)
                item['proc'].wait()
        STATE.unlink(missing_ok=True)


if __name__ == '__main__':
    run()
