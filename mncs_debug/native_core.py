"""Generated-binding adapters for the MNCS-owned debug policy.

This module owns only process supervision and presentation normalization. The
generated binding owns the typed-call envelope, nominal enum identities, and
record shape. Semantic outcome/status/operation decisions are never decoded
through host integer tables.
"""

from __future__ import annotations

import json
import re
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

_GENERATED_NAMES = frozenset(
    {
        "Binding",
        "BindingError",
        "DiagnosticLoopInput",
        "DebugOutcome",
        "DecisionInput",
        "DiagnosticOperation",
        "EvidenceGap",
        "EvidencePresence",
        "EvidenceFactsInput",
        "EnvironmentEntry",
        "MinimizationStatus",
        "ProcessRequest",
        "ProcessResourceEnvelope",
        "ProcessResult",
        "ProvenanceClaimKind",
        "ProvenanceClaimStatus",
        "ProvenanceObservation",
        "ReplayStatus",
        "RuntimeStatus",
        "SufficiencyInput",
        "TraceCompleteness",
        "TraceObservation",
    }
)


def _require_generated() -> None:
    # Inject the generated binding into module globals on first need.
    # Module __getattr__ alone is not enough: bare-global reads inside
    # function bodies never consult it, so every function below that
    # names a generated type calls this first.
    if "Binding" not in globals():
        from .generated import debug as _generated_debug

        globals().update(
            {name: getattr(_generated_debug, name) for name in _GENERATED_NAMES}
        )


def __getattr__(name: str):
    # The generated binding is ~185 KB and costs ~55 ms to import; most
    # CLI invocations never touch it, so bind it on first use instead of
    # at module import. All uses are function-local (annotations are
    # strings under ``from __future__ import annotations``).
    if name in _GENERATED_NAMES:
        _require_generated()
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class NativeCoreError(RuntimeError):
    pass


def default_core_path() -> Path:
    return Path(__file__).resolve().parents[1] / "native/mncs/debug/debug.mncs"


def _label(value: Any) -> str | None:
    """Render a generated enum as the established JSON spelling.

    This is presentation normalization only. It deliberately accepts enum
    instances, not arbitrary integers or strings supplied as semantic codes.
    """
    _require_generated()

    if not isinstance(value, (DebugOutcome, DiagnosticOperation, EvidenceGap)):
        return None
    name = value.value
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _runtime_status(value: str | RuntimeStatus) -> RuntimeStatus:
    _require_generated()
    if isinstance(value, RuntimeStatus):
        return value
    if not isinstance(value, str) or not value:
        raise NativeCoreError("runtime_status must be a generated RuntimeStatus")
    for candidate in RuntimeStatus:
        if value in {candidate.value, candidate.name}:
            return candidate
        if value == _label_like(candidate.value):
            return candidate
    raise NativeCoreError(f"unknown runtime status: {value}")


def _label_like(value: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", value).lower()


def default_workspace() -> Path:
    """Return the workspace root containing the debugger checkout."""
    checkout = Path(__file__).resolve().parents[1]
    # Recognize only a reciprocal, registered in-repository worktree.
    # A directory named .worktrees alone must never redirect discovery.
    if checkout.parent.name == ".worktrees":
        primary = checkout.parent.parent
        marker = checkout / ".git"
        try:
            prefix, sep, value = marker.read_text().strip().partition(": ")
            gitdir = Path(value)
            if (prefix == "gitdir" and sep and not marker.is_symlink()
                    and gitdir.resolve(strict=True).parent == primary / ".git/worktrees"
                    and (gitdir / "gitdir").read_text().strip() == str(marker)
                    and (gitdir / (gitdir / "commondir").read_text().strip()).resolve() == primary / ".git"):
                return primary.parent
        except (OSError, ValueError, RuntimeError):
            pass
    return checkout.parent


def default_stdlib_library(workspace: Path | None = None) -> Path | None:
    """Resolve the extracted `mncs-stdlib` library root.

    An explicit `MNCS_STDLIB_ROOT` wins: it names the stdlib checkout root
    (a direct `.../library` path is also accepted) and an empty value
    disables derivation for hermetic runs. Otherwise a `mncs-stdlib`
    sibling of the debugger workspace is used. The legacy in-language
    tree remains a caller-side fallback, not a stdlib claim.
    """

    override = os.environ.get("MNCS_STDLIB_ROOT")
    if override is not None:
        if not override:
            return None
        candidate = Path(override)
        library = candidate if candidate.name == "library" else candidate / "library"
        return library if library.is_dir() else None
    anchors = [workspace] if workspace is not None else []
    anchors.append(default_workspace())
    for anchor in anchors:
        if anchor is None:
            continue
        candidate = anchor / "mncs-stdlib" / "library"
        if candidate.is_dir():
            return candidate
    return None


def _libraries(core: Path) -> list[Path]:
    configured = os.environ.get("MNCS_LIBRARY_PATH", "")
    libraries = [Path(item) for item in configured.split(os.pathsep) if item]
    parents = core.resolve().parents
    workspace = (default_workspace() if core.resolve() == default_core_path() or len(parents) <= 4
                 else parents[3].parent)
    stdlib = default_stdlib_library(workspace)
    if stdlib is not None and stdlib not in libraries:
        libraries.append(stdlib)
    # NOTE: only narrow source roots are listed. The native launcher
    # hashes every file under each --library root on every call, so a
    # broad workspace root (mncs-test holds ~340 MB of build outputs)
    # costs tens of seconds per invocation. When the extracted stdlib is
    # available, it is the sole automatic standard-library root: including
    # the legacy in-language mirror adds the same module identities a
    # second time, and can also mix different revisions of those contracts.
    # Keep that legacy tree as a fallback for workspaces without mncs-stdlib.
    candidates = [
        workspace / "MNCS-Commons" / "src" / "mncs_commons" / "mesh" / "mncs",
        workspace / "mncs-test" / "native",
    ]
    if stdlib is None:
        candidates.insert(0, workspace / "mncs-language" / "library")
    # MNCS_LIBRARY_PATH remains an explicit way to add any additional roots.
    for candidate in candidates:
        if candidate.is_dir() and candidate not in libraries:
            libraries.append(candidate)
    return libraries


def _ensure_shared_native_cache() -> None:
    # The native launcher defaults its compiled-artifact cache to a
    # CWD-relative `.mncs/` directory: every working directory keeps a
    # private cold cache and pollutes checkouts. Point it at one shared
    # content-addressed cache unless the operator already chose a root.
    if "MNCS_NATIVE_APPLICATION_CACHE_DIR" not in os.environ:
        cache_home = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        os.environ["MNCS_NATIVE_APPLICATION_CACHE_DIR"] = str(
            Path(cache_home) / "mncs-native-applications"
        )


def _binding(
    *, mncs_path: Path, core_path: Path | None, timeout_seconds: float
) -> Binding:
    _require_generated()
    _ensure_shared_native_cache()
    core = core_path or default_core_path()
    if not core.exists():
        raise NativeCoreError(f"native debug core is missing: {core}")
    return Binding(
        str(mncs_path),
        core,
        libraries=tuple(_libraries(core)),
        # A native application call compiles the current MNCS source before
        # executing it.  Keep the caller's semantic/process deadline intact
        # inside the typed request, but give the compiler boundary enough
        # time for a clean cold invocation on the supported backends.
        timeout=max(timeout_seconds, 120.0),
    )


def run_process(
    *,
    mncs_path: Path,
    program: str,
    argv: list[str],
    cwd: Path | None = None,
    environment: dict[str, str] | None = None,
    stdin: bytes = b"",
    stdout_limit: int = 64,
    stderr_limit: int = 64,
    deadline_ms: int = 30_000,
    core_path: Path | None = None,
    timeout_seconds: float = 60.0,
) -> dict[str, Any]:
    """Request one bounded process effect from the native Debug application."""
    _require_generated()
    _ensure_shared_native_cache()

    core = core_path or default_core_path()
    libraries = _libraries(core)
    request = ProcessRequest(
        program=program.encode("utf-8"),
        argv=tuple(item.encode("utf-8") for item in argv),
        argv_count=len(argv),
        current_dir=(str(cwd).encode("utf-8") if cwd is not None else b""),
        deadline_ms=deadline_ms,
        environment=tuple(
            EnvironmentEntry(key=key.encode("utf-8"), value=value.encode("utf-8"))
            for key, value in sorted((environment or {}).items())
        ),
        environment_count=len(environment or {}),
        # Zero means the caller requested no additional platform resource
        # ceilings. Keep that explicit in the typed process contract.
        resources=ProcessResourceEnvelope(
            memory_high_bytes=0,
            memory_max_bytes=0,
            swap_max_bytes=0,
            has_swap_max=False,
            process_max=0,
        ),
        stdin=stdin,
        stdin_chunks=(),
        stdin_chunk_count=0,
        stderr_limit=stderr_limit,
        stdout_limit=stdout_limit,
    )
    command = [
        str(mncs_path),
        "call",
        str(core),
        "--module",
        "mncs.debug",
        "--function",
        "replay_process",
        "--args-json",
        json.dumps([request.to_host_value()], separators=(",", ":")),
        "--grant-process",
        f"debug_process={program}",
    ]
    for library in libraries:
        command.extend(("--library", str(library.resolve())))
    try:
        completed = subprocess.run(
            command,
            cwd=os.fspath(cwd) if cwd is not None else None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=max(timeout_seconds, 120.0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NativeCoreError(f"native Debug process effect failed to start: {exc}") from exc
    if completed.returncode != 0:
        raise NativeCoreError(
            "native Debug process effect returned no typed result: "
            + (completed.stderr.strip() or completed.stdout.strip() or f"exit {completed.returncode}")
        )
    try:
        document = json.loads(completed.stdout)
        returned = document["call"]["returned"][0]
        result = ProcessResult.from_host_value(returned)
    except (json.JSONDecodeError, KeyError, IndexError, TypeError, ValueError, BindingError) as exc:
        raise NativeCoreError(f"native Debug process effect returned invalid data: {exc}") from exc
    return {
        "exit_code": result.exit_code,
        "has_exit_code": result.has_exit_code,
        "success": result.success,
        "timed_out": result.timed_out,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "stdout_truncated": result.stdout_truncated,
        "stderr_truncated": result.stderr_truncated,
        "duration_ms": result.duration_ms,
        "native_execution": document,
        "subprocess_count": 1,
    }


def decide(
    *,
    mncs_path: Path,
    runtime_status: str | RuntimeStatus,
    assertion_failed: bool = False,
    effect_failed: bool = False,
    core_path: Path | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Ask the native core for one typed semantic decision."""
    _require_generated()

    binding = _binding(
        mncs_path=mncs_path, core_path=core_path, timeout_seconds=timeout_seconds
    )
    try:
        decision = binding.decide(
            DecisionInput(
                runtime_status=_runtime_status(runtime_status),
                assertion_failed=assertion_failed,
                effect_failed=effect_failed,
            )
        )
    except (BindingError, ValueError, TypeError) as exc:
        raise NativeCoreError(f"native debug decision failed: {exc}") from exc
    outcome = _label(decision.outcome)
    if outcome is None:
        raise NativeCoreError("native debug core returned an unknown generated outcome")
    return {
        "outcome": outcome,
        "should_stop": decision.should_stop,
        "native_execution": binding.last_execution,
    }


def sufficiency(
    *,
    mncs_path: Path,
    has_failure_identity: bool,
    has_operation_identity: bool,
    observation_complete: bool,
    provenance_observed: bool,
    replay_required: bool = False,
    minimization_required: bool = False,
    core_path: Path | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Ask the native debugger policy for the next typed evidence operation."""
    _require_generated()

    binding = _binding(
        mncs_path=mncs_path, core_path=core_path, timeout_seconds=timeout_seconds
    )
    try:
        decision = binding.sufficiency(
            SufficiencyInput(
                has_failure_identity=has_failure_identity,
                has_operation_identity=has_operation_identity,
                observation_complete=observation_complete,
                provenance_observed=provenance_observed,
                replay_required=replay_required,
                minimization_required=minimization_required,
            )
        )
    except (BindingError, ValueError, TypeError) as exc:
        raise NativeCoreError(f"native debug sufficiency failed: {exc}") from exc
    status = _label_like(decision.status.value)
    operation = None if decision.next_operation is DiagnosticOperation.NoOperation else _label(decision.next_operation)
    gap = None if decision.evidence_gap is EvidenceGap.NoGap else _label(decision.evidence_gap)
    if status is None or (decision.next_operation is not DiagnosticOperation.NoOperation and operation is None):
        raise NativeCoreError("native debug core returned an unknown generated sufficiency value")
    return {
        "status": status,
        "sufficient": decision.sufficient,
        "next_operation": operation,
        "evidence_gap": gap,
        "native_execution": binding.last_execution,
    }


def reduce_evidence_facts(
    *,
    mncs_path: Path,
    trace_observations: list[TraceObservation],
    provenance_observations: list[ProvenanceObservation],
    replay_statuses: list[ReplayStatus],
    minimization_statuses: list[MinimizationStatus],
    core_path: Path | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Reduce bounded typed artifact observations through native policy."""
    _require_generated()

    def fixed(values: list[Any], capacity: int, default: Any) -> tuple[tuple[Any, ...], int, bool]:
        overflow = len(values) > capacity
        bounded = list(values[:capacity])
        return tuple(bounded), min(len(values), capacity), overflow

    traces, trace_count, trace_overflow = fixed(
        trace_observations,
        16,
        TraceObservation(
            completeness=TraceCompleteness.Unknown,
            failure_anchor=EvidencePresence.Absent,
            operation_identity=EvidencePresence.Absent,
        ),
    )
    provenance, provenance_count, provenance_overflow = fixed(
        provenance_observations,
        64,
        ProvenanceObservation(
            kind=ProvenanceClaimKind.Other,
            status=ProvenanceClaimStatus.Unknown,
        ),
    )
    replay, replay_count, replay_overflow = fixed(
        replay_statuses, 16, ReplayStatus.Unknown
    )
    minimization, minimization_count, minimization_overflow = fixed(
        minimization_statuses, 16, MinimizationStatus.Unknown
    )

    binding = _binding(
        mncs_path=mncs_path, core_path=core_path, timeout_seconds=timeout_seconds
    )
    try:
        facts = binding.evidence_facts(
            EvidenceFactsInput(
                traces=traces,
                trace_count=trace_count,
                trace_overflow=trace_overflow,
                provenance=provenance,
                provenance_count=provenance_count,
                provenance_overflow=provenance_overflow,
                replay=replay,
                replay_count=replay_count,
                replay_overflow=replay_overflow,
                minimization=minimization,
                minimization_count=minimization_count,
                minimization_overflow=minimization_overflow,
            )
        )
    except (BindingError, ValueError, TypeError) as exc:
        raise NativeCoreError(f"native debug evidence reduction failed: {exc}") from exc
    return {
        "failure_anchor_present": facts.failure_anchor_present,
        "operation_identity_present": facts.operation_identity_present,
        "observation_complete": facts.observation_complete,
        "provenance_binding_present": facts.provenance_binding_present,
        "replay_established": facts.replay_established,
        "replay_mismatch": facts.replay_mismatch,
        "minimization_established": facts.minimization_established,
    }


def diagnostic_loop(
    *,
    mncs_path: Path,
    trace_observations: list[TraceObservation],
    provenance_observations: list[ProvenanceObservation],
    replay_statuses: list[ReplayStatus],
    minimization_statuses: list[MinimizationStatus],
    replay_required: bool = False,
    minimization_required: bool = False,
    step_budget: int = 4,
    core_path: Path | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Ask the native bounded diagnostic loop for the next operation.

    The host owns only bounded artifact decoding and effect execution.  The
    reducer decides sufficiency, replay/mismatch escalation, and the next
    diagnostic operation from the typed observations supplied here.
    """
    _require_generated()

    def fixed(values: list[Any], capacity: int, default: Any) -> tuple[tuple[Any, ...], int, bool]:
        overflow = len(values) > capacity
        bounded = list(values[:capacity])
        return tuple(bounded), min(len(values), capacity), overflow

    traces, trace_count, trace_overflow = fixed(
        trace_observations,
        16,
        TraceObservation(
            completeness=TraceCompleteness.Unknown,
            failure_anchor=EvidencePresence.Absent,
            operation_identity=EvidencePresence.Absent,
        ),
    )
    provenance, provenance_count, provenance_overflow = fixed(
        provenance_observations,
        64,
        ProvenanceObservation(
            kind=ProvenanceClaimKind.Other,
            status=ProvenanceClaimStatus.Unknown,
        ),
    )
    replay, replay_count, replay_overflow = fixed(
        replay_statuses, 16, ReplayStatus.Unknown
    )
    minimization, minimization_count, minimization_overflow = fixed(
        minimization_statuses, 16, MinimizationStatus.Unknown
    )
    binding = _binding(
        mncs_path=mncs_path, core_path=core_path, timeout_seconds=timeout_seconds
    )
    try:
        decision = binding.diagnostic_loop(
            DiagnosticLoopInput(
                evidence=EvidenceFactsInput(
                    traces=traces,
                    trace_count=trace_count,
                    trace_overflow=trace_overflow,
                    provenance=provenance,
                    provenance_count=provenance_count,
                    provenance_overflow=provenance_overflow,
                    replay=replay,
                    replay_count=replay_count,
                    replay_overflow=replay_overflow,
                    minimization=minimization,
                    minimization_count=minimization_count,
                    minimization_overflow=minimization_overflow,
                ),
                replay_required=replay_required,
                minimization_required=minimization_required,
                step_budget=max(0, step_budget),
            )
        )
    except (BindingError, ValueError, TypeError) as exc:
        raise NativeCoreError(f"native debug diagnostic loop failed: {exc}") from exc
    operation = (
        None
        if decision.next_operation is DiagnosticOperation.NoOperation
        else _label(decision.next_operation)
    )
    gap = None if decision.evidence_gap is EvidenceGap.NoGap else _label(decision.evidence_gap)
    return {
        "status": _label_like(decision.status.value),
        "sufficient": decision.sufficient,
        "stop": decision.stop,
        "next_operation": operation,
        "evidence_gap": gap,
        "bounded_steps": decision.bounded_steps,
        "failure_anchor_present": decision.failure_anchor_present,
        "operation_identity_present": decision.operation_identity_present,
        "observation_complete": decision.observation_complete,
        "provenance_binding_present": decision.provenance_binding_present,
        "replay_established": decision.replay_established,
        "replay_mismatch": decision.replay_mismatch,
        "minimization_established": decision.minimization_established,
        "native_execution": binding.last_execution,
    }


def actions_failure_lineage(
    *,
    mncs_path: Path,
    provider_result: Path,
    provider_check: Path,
    receipt: Path,
    evidence_manifest: Path,
    selected_proof: Path,
    timeout_seconds: float = 120.0,
) -> dict[str, Any]:
    """Feed canonical Actions artifacts directly to the native Debug app.

    This is a transport adapter only: it resolves a common artifact root,
    passes bounded relative paths, and returns the native JSON result. It does
    not inspect verdicts, identities, or evidence fields.
    """

    artifacts = [provider_result, provider_check, receipt, evidence_manifest, selected_proof]
    if not all(path.is_file() for path in artifacts):
        missing = next(path for path in artifacts if not path.is_file())
        raise NativeCoreError(f"Actions artifact is missing: {missing}")
    common_root = Path(os.path.commonpath([os.fspath(path.parent) for path in artifacts]))
    descriptor = Path(__file__).resolve().parents[1] / "native-applications/debug-actions-failure.json"
    if not descriptor.is_file():
        raise NativeCoreError(f"native Actions failure descriptor is missing: {descriptor}")
    relative = [path.relative_to(common_root).as_posix() for path in artifacts]
    libraries = _libraries(default_core_path())
    with tempfile.TemporaryDirectory(prefix=".mncs-debug-lineage-", dir=common_root) as temporary:
        output = Path(temporary) / "lineage.json"
        output_relative = output.relative_to(common_root).as_posix()
        command = [str(mncs_path), "run-app", str(descriptor)]
        for library in libraries:
            command.extend(("--library", str(library.resolve())))
        command.extend(
            ("--grant-structured", "debug_artifact", "--grant-structured", "debug_digest", "--")
        )
        command.extend(relative)
        command.append(output_relative)
        try:
            completed = subprocess.run(
                command,
                cwd=os.fspath(common_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                timeout=timeout_seconds,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise NativeCoreError(f"native Debug Actions ingress failed to start: {exc}") from exc
        if completed.returncode != 0:
            raise NativeCoreError(
                "native Debug Actions ingress returned no lineage: "
                + (completed.stderr.strip() or completed.stdout.strip() or f"exit {completed.returncode}")
            )
        try:
            return json.loads(output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise NativeCoreError(f"native Debug Actions ingress returned invalid lineage: {exc}") from exc
