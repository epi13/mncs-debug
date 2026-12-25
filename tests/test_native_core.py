from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mncs_debug.native_core import (
    _libraries,
    decide,
    diagnostic_loop,
    sufficiency,
)
from mncs_debug.generated.debug import (
    EvidencePresence,
    MinimizationStatus,
    ProvenanceClaimKind,
    ProvenanceClaimStatus,
    ProvenanceObservation,
    ReplayStatus,
    TraceCompleteness,
    TraceObservation,
)


RUNTIME = Path(os.environ.get("MNCS", "/home/epi13/Documents/Projects/mncs-language/target/debug/mncs"))


class NativeCoreLibraryResolutionTests(unittest.TestCase):
    def test_linked_workspace_requires_reciprocal_registration(self):
        from mncs_debug.native_core import default_workspace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            primary = root / "mncs-debug"
            checkout = primary / ".worktrees" / "trial"
            checkout.mkdir(parents=True)
            registration = primary / ".git/worktrees/trial"
            registration.mkdir(parents=True)
            marker = checkout / ".git"
            marker.write_text(f"gitdir: {registration}\n")
            (registration / "commondir").write_text("../..\n")
            with patch("mncs_debug.native_core.__file__", str(checkout / "mncs_debug/native_core.py")):
                self.assertEqual(default_workspace(), checkout.parent)
                (registration / "gitdir").write_text(str(marker) + "\n")
                self.assertEqual(default_workspace(), root)
                (registration / "commondir").write_text("../../other\n")
                self.assertEqual(default_workspace(), checkout.parent)

    def _workspace_core(self, workspace: Path) -> Path:
        core = workspace / "mncs-debug/native/mncs/debug/debug.mncs"
        core.parent.mkdir(parents=True)
        core.touch()
        return core

    def test_extracted_stdlib_avoids_duplicate_legacy_module_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            core = self._workspace_core(workspace)
            extracted = workspace / "mncs-stdlib/library"
            legacy = workspace / "mncs-language/library"
            extracted.mkdir(parents=True)
            legacy.mkdir(parents=True)

            with patch.dict(os.environ, {"MNCS_LIBRARY_PATH": ""}):
                with patch(
                    "mncs_debug.native_core.default_stdlib_library",
                    return_value=extracted,
                ):
                    libraries = _libraries(core)

            self.assertEqual(libraries, [extracted])
            self.assertNotIn(legacy, libraries)

    def test_legacy_tree_is_fallback_without_extracted_stdlib(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            core = self._workspace_core(workspace)
            legacy = workspace / "mncs-language/library"
            legacy.mkdir(parents=True)

            with patch.dict(os.environ, {"MNCS_LIBRARY_PATH": ""}):
                with patch(
                    "mncs_debug.native_core.default_stdlib_library",
                    return_value=None,
                ):
                    libraries = _libraries(core)

            self.assertEqual(libraries, [legacy])


@unittest.skipUnless(RUNTIME.is_file() and os.access(RUNTIME, os.X_OK), "MNCS runtime not available")
class NativeSemanticCoreTests(unittest.TestCase):
    def test_success_is_not_a_stop(self) -> None:
        decision = decide(mncs_path=RUNTIME, runtime_status="Returned")
        self.assertEqual(decision["outcome"], "success")
        self.assertFalse(decision["should_stop"])

    def test_runtime_and_compile_failures_stop(self) -> None:
        runtime = decide(mncs_path=RUNTIME, runtime_status="RuntimeFailure")
        compile_failure = decide(mncs_path=RUNTIME, runtime_status="CompileFailure")
        self.assertEqual(runtime["outcome"], "runtime_failure")
        self.assertEqual(compile_failure["outcome"], "compile_failure")
        self.assertTrue(runtime["should_stop"])
        self.assertTrue(compile_failure["should_stop"])

    def test_sufficiency_stops_or_names_one_next_operation(self) -> None:
        sufficient = sufficiency(
            mncs_path=RUNTIME,
            has_failure_identity=True,
            has_operation_identity=True,
            observation_complete=True,
            provenance_observed=True,
        )
        self.assertEqual(sufficient["status"], "sufficient")
        self.assertIsNone(sufficient["next_operation"])
        ambiguous = sufficiency(
            mncs_path=RUNTIME,
            has_failure_identity=True,
            has_operation_identity=False,
            observation_complete=True,
            provenance_observed=False,
        )
        self.assertEqual(ambiguous["status"], "ambiguous")
        self.assertEqual(ambiguous["next_operation"], "trace")
        self.assertEqual(ambiguous["evidence_gap"], "operation_identity")

        missing_failure_anchor = sufficiency(
            mncs_path=RUNTIME,
            has_failure_identity=False,
            has_operation_identity=False,
            observation_complete=True,
            provenance_observed=False,
        )
        self.assertEqual(missing_failure_anchor["status"], "ambiguous")
        self.assertEqual(missing_failure_anchor["next_operation"], "trace")
        self.assertEqual(missing_failure_anchor["evidence_gap"], "failure_identity")

    def test_native_bounded_loop_escalates_replay_mismatch_to_minimization(self) -> None:
        decision = diagnostic_loop(
            mncs_path=RUNTIME,
            trace_observations=[
                TraceObservation(
                    failure_anchor=EvidencePresence.Present,
                    operation_identity=EvidencePresence.Present,
                    completeness=TraceCompleteness.Complete,
                )
            ],
            provenance_observations=[
                ProvenanceObservation(
                    kind=ProvenanceClaimKind.OperationIdentity,
                    status=ProvenanceClaimStatus.Observed,
                )
            ],
            replay_statuses=[ReplayStatus.Mismatch],
            minimization_statuses=[MinimizationStatus.Unknown],
            step_budget=4,
        )
        self.assertEqual(decision["status"], "ambiguous")
        self.assertEqual(decision["next_operation"], "minimization")
        self.assertEqual(decision["evidence_gap"], "minimization")
        self.assertTrue(decision["replay_mismatch"])


if __name__ == "__main__":
    unittest.main()
