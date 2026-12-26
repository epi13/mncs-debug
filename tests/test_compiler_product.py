"""Direct compiler product/source-map join over the existing live VM model."""
import os
import subprocess
import sys
import json
import tempfile
import unittest
from pathlib import Path

from mncs_debug.live import (
    LiveError,
    close_session,
    continue_session,
    inspect_session,
    start_session,
    step_session,
)
from mncs_debug.targets import TargetError, load_compiler_product

ROOT=Path(__file__).resolve().parents[1];WORKSPACE=ROOT.parent
COMPILER = Path(os.environ.get("MNCS_COMPILER_CHECKOUT", WORKSPACE / "mncs-compiler"))
VM = Path(os.environ.get("MNCS_VM", WORKSPACE / "mncs-vm/target/release/mncs-vm"))

@unittest.skipUnless(VM.is_file() and (COMPILER/'.build/gen9/stage3.elf').is_file(),'selected compiler/VM not built')
class CompilerProductTests(unittest.TestCase):
    def test_direct_source_map_stop_step_and_terminal_evidence(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            request = root / "request.json"
            request.write_text(json.dumps({
                "schema_version": "mncs.compiler-vm-request/2",
                "source": str(VM.parents[2] / "tests/corpus/arith.mncs"),
                "target": "mncs:0.2:function:mncs.vmcorpus.arith.v1::add3",
            }))
            cmd = [sys.executable, COMPILER / "tools/vm_provider.py", "emit",
                   "--request", request, "--cache", root / "cache"]
            product = json.loads(subprocess.check_output(cmd, timeout=180))
            self.assertFalse(product["cache_reused"])
            self.assertTrue(json.loads(subprocess.check_output(cmd, timeout=180))["cache_reused"])
            correspondence=load_compiler_product(Path(product['product']))
            operations=[r for r in correspondence['source_map']['operations'] if r['correspondence'].startswith('selected-ssa') and '::add3' in r['function_identity']]
            self.assertTrue(operations)
            session_root=root/'live'
            try:
                try:
                    started=start_session(root=session_root,vm_path=VM,artifact_path=correspondence['artifact_path'],target={'module':'mncs.vmcorpus.arith.v1','name':'add3'},arguments=[{'integer':{'value':10,'type':{'bits':64,'signed':True}}}],capture='bounded',stops=[{'id':'source-stop','target':{'kind':'operation','instruction':operations[0]['identity']}}])
                except LiveError as error:
                    if 'debug daemon socket is inaccessible' in str(error):
                        self.skipTest(f'live VM debug socket is unavailable in this environment: {error}')
                    raise
                self.assertEqual(started['session']['artifact'],correspondence['artifact_identity'])
                self.assertEqual(started['event']['event'],'stopped')
                point=started['event']['stop']['safe_point'];self.assertEqual(point['instruction'],operations[0]['identity'])
                self.assertEqual(operations[0]['source_span']['line'],32)
                inspection=inspect_session(session_root);self.assertTrue(inspection)
                stepped=step_session(session_root,'in',120);self.assertEqual(stepped['event']['event'],'stopped')
                finished=continue_session(session_root,120);self.assertEqual(finished['event']['event'],'finished')
                self.assertEqual(finished['event']['record']['artifact_id'],correspondence['artifact_identity'])
                self.assertGreater(finished['event']['record']['usage']['steps'],0)
            finally:
                if (session_root/'session.json').is_file():
                    close_session(session_root)
            path=Path(product['product']);changed=json.loads(path.read_text());changed['artifact']['identity']='forged';path.write_text(json.dumps(changed))
            with self.assertRaises(TargetError):load_compiler_product(path)
