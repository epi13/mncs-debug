"""Native compiler, operation stops and bounded trace selection."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from mncs_debug.analysis import trace_slice
from mncs_debug.live import start_session, inspect_session, continue_session, step_session, close_session

WS = Path(__file__).resolve().parents[2]
VM = Path(os.environ.get("MNCS_VM", WS / "mncs-vm/target/release/mncs-vm"))
COMPILER = Path(os.environ.get("MNCS_COMPILER_CHECKOUT", WS / "mncs-compiler"))


@unittest.skipUnless(VM.is_file(), "canonical VM required")
class NativeDebug(unittest.TestCase):
    def test_trace_differential(self):
        events = [{"kind": "call", "sequence": 0, "location": {"runtime": {"operation": "op"}}},
                  {"kind": "call", "sequence": 1, "payload": {"operation_identity": "op"}},
                  {"kind": "exit", "sequence": 2}, None]
        for truncated in [False, True]:
            witness = {"trace": {"events": events, "truncated": truncated,
                                 "completeness": {"status": "complete"}}}
            for filters in [{}, {"operation": "op"}, {"limit": 1}, {"start": 2},
                            {"kind": "exit"}, {"kind": "call", "start": 1, "operation": "op"},
                            {"operation": "absent"}]:
                with self.subTest(filters=filters, truncated=truncated):
                    self.assertEqual(trace_slice(witness, **filters),
                                     trace_slice(witness, gen9=True, **filters))
        self.assertEqual(len(trace_slice({"trace": {"events": [events[0]] * 1024}},
                                         gen9=True, limit=512)["events"]), 512)
        with self.assertRaises(ValueError):
            trace_slice({"trace": {"events": [None] * 1025}}, gen9=True)

    @unittest.skipUnless((COMPILER / ".build/gen9/stage3.elf").is_file(), "build Gen 9 first")
    def test_live_gen9(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "live.mncs"
            source.write_text("mncs 0.18; module debug.live; "
                              "fn inc(x:i64) -> (r:i64) { return x + 1; } "
                              "fn nested(x:i64) -> (r:i64) { return inc(inc(x)); }")
            product = root / "live.json"
            build = json.loads(subprocess.check_output([
                sys.executable, COMPILER / "tools/gen9.py", "--vm", VM, "--output", product,
                "--target", "mncs:0.2:function:debug.live::nested", source]))
            options = dict(vm_path=VM, artifact_path=product, capture="bounded",
                           target={"module": "debug.live", "name": "nested"},
                           arguments=[{"integer": {"value": 10, "type": {"bits": 64, "signed": True}}}])
            probe = start_session(root=root / "probe", **options)
            close_session(root / "probe")
            operation = next(e["operation"] for e in probe["event"]["stream"]["events"]
                             if e.get("operation"))
            session = root / "live"
            try:
                stopped = start_session(root=session, **options, stops=[
                    {"id": "first", "target": {"kind": "operation", "instruction": operation}}])
                self.assertEqual(stopped["event"]["event"], "stopped")
                self.assertTrue(inspect_session(session))
                self.assertEqual(step_session(session, "in")["event"]["event"], "stopped")
                terminal = continue_session(session)["event"]
                self.assertEqual(terminal["event"], "finished")
                self.assertEqual(terminal["record"]["artifact_id"], build["artifact_id"])
                self.assertIn(12, [x.get("Integer", x.get("integer", {})).get("value")
                                   for x in terminal["record"]["returned"]])
            finally:
                if (session / "session.json").exists():
                    close_session(session)

    @unittest.skipUnless((COMPILER / ".build/gen9/stage3.elf").is_file(), "build Gen 9 first")
    def test_cli_source_entry(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "demo.mncs"
            source.write_text("mncs 0.18; module demo; fn value() -> (r:u64) {return 42;}")
            cli = Path(__file__).resolve().parents[1] / "bin/mncs-debug"
            root = Path(folder) / "session"
            cmd = [cli, "live", "start", "--root", root, "--gen9-source", source,
                   "--callable", "demo::value", "--mncs-vm", VM,
                   "--stop-op", "mncs:0.4:ssa:function:demo::value:b0:i0"]
            try:
                doc = json.loads(subprocess.check_output(cmd, timeout=180))
                self.assertEqual(doc["event"]["event"], "stopped")
                saved = json.loads((root / "compiler-correspondence.json").read_text())
                self.assertEqual(saved["source_map"]["artifact_identity"], doc["session"]["artifact"])
                final = continue_session(root, 120)
                self.assertEqual(final["event"]["record"]["returned"][0]["Integer"]["value"], 42)
            finally:
                if (root / "session.json").is_file():
                    close_session(root)
