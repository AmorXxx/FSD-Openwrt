import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]

class SupervisorTests(unittest.TestCase):
    def test_restart_isolated_and_stop(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder)/'state.json'
            code="import supervisor; supervisor.run({'receiver': ([__import__('sys').executable,'-c','import time; time.sleep(120)'], {}), 'analysis': ([__import__('sys').executable,'-c','raise SystemExit(2)'], {})})"
            proc=subprocess.Popen([sys.executable,'-c',code],cwd=ROOT,env={**os.environ,'SUPERVISOR_STATE':str(state)},stdout=subprocess.DEVNULL)
            try:
                deadline=time.monotonic()+8
                while time.monotonic()<deadline:
                    if state.exists():
                        data=json.loads(state.read_text())['processes']
                        if data['analysis']['starts']>=2: break
                    time.sleep(.1)
                else:self.fail('failed child was not restarted')
                self.assertEqual(data['receiver']['starts'],1)
                self.assertTrue(data['receiver']['running'])
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=5),0)
                self.assertFalse(state.exists())
            finally:
                if proc.poll() is None:proc.kill();proc.wait()

if __name__=='__main__':unittest.main()
