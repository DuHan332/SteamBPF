"""Tests for original-DLL IPC; all process interactions are simulated."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
import build_offline
import steambpf_module as app


class FakeWindows:
    def __init__(self,loaded=True):
        self.loaded=loaded; self.injections=0; self.commands=[]
        self.state={'protection':'1','silent':'0','custom_name':'1'}
    def find(self):return 42,0,0
    def inject(self,pid,path):self.injections+=1;self.loaded=True
    def exchange(self,pid,text,**kwargs):
        self.commands.append(text)
        if not self.loaded:
            error=OSError('Missing pipe');error.winerror=2;raise error
        if text.startswith('SET_'):
            key,value=text.split()
            field={'SET_PROTECTION':'protection','SET_SILENT':'silent','SET_CUSTOM_NAME':'custom_name'}[key]
            self.state[field]=value
        return 'OK '+' '.join(f'{key}={value}' for key,value in self.state.items())


class OriginalControllerTests(unittest.TestCase):
    def test_repeated_run_reuses_original_endpoint_without_reinjecting(self):
        win=FakeWindows()
        for silent in (True,False,True):
            state=app.run(silent=silent,win=win,payload='original.dll',persist=False)
            self.assertEqual(state['silent'],str(int(silent)))
        self.assertEqual(win.injections,0)
        self.assertEqual(win.commands[:4],['PING 0','SET_PROTECTION 1','SET_SILENT 1','SET_CUSTOM_NAME 1'])

    def test_absent_endpoint_injects_once_then_uses_original_commands(self):
        win=FakeWindows(False);progress=[]
        state=app.run(protection=False,custom_name=False,win=win,payload='original.dll',persist=False,progress=progress.append)
        self.assertEqual(win.injections,1)
        self.assertEqual(state,{'protection':'0','silent':'0','custom_name':'0'})
        self.assertEqual(progress[-1],100)

    def test_malformed_or_incompatible_responses_are_rejected(self):
        for reply in ('ERR unknown-command','OK silent=1','OK protection=2 silent=0 custom_name=1',
                      'OK protection=1 silent=0 custom_name=1 silent=1'):
            with self.assertRaises(RuntimeError):app.parse_status(reply)

    def test_configuration_failure_does_not_report_success(self):
        win=FakeWindows();win.exchange=lambda *args,**kwargs:'OK protection=1 silent=0 custom_name=1'
        progress=[]
        with self.assertRaisesRegex(RuntimeError,'not acknowledged'):
            app.run(silent=True,win=win,payload='original.dll',persist=False,progress=progress.append)
        self.assertNotIn(100,progress)

    def test_payload_is_exact_original_dll_and_contains_no_original_exe(self):
        with tempfile.TemporaryDirectory() as folder:
            manifest=build_offline.extract_payload(build_offline.SOURCE,folder)
            payload=(Path(folder)/'SteamFamily.dll').read_bytes()
            self.assertEqual(build_offline.digest(payload),app.DLL_SHA256)
            self.assertEqual(set(p.name for p in Path(folder).iterdir()),{'SteamFamily.dll','module.json'})
            self.assertFalse(manifest['original_exe_bundled'])

    def test_cold_start_uses_original_module_without_custom_patch_backend(self):
        win=FakeWindows()
        with patch('steambpf_startup.cold_start',return_value=(42,0,0)) as restart:
            app.run(cold=True,win=win,payload='original.dll',persist=False)
        restart.assert_called_once()


if __name__=='__main__':unittest.main()
