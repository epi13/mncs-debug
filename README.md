# mncs-debug

> **Gen-10 Native Convergence**: `mncs-debug` is implemented in pure MNCS (`src/debug/*.mncs`, `tests/native/*.mncs`, and `native/mncs/debug/*.mncs`) with zero maintained host-language source files. See [`docs/native-bootstrap.md`](docs/native-bootstrap.md) and [`evidence/gen10-native-debug-convergence-20261227.json`](evidence/gen10-native-debug-convergence-20261227.json).

Use `bin/mncs-debug live start --gen9-source FILE --callable MODULE::NAME`
to build and debug a pure selected callable. Pass `--dependency FILE` for each
imported source in dependency order. Bootstrap Gen 9 first and select the VM
with `--mncs-vm`. For linked checkouts set `MNCS_COMPILER_CHECKOUT` and
`MNCS_STDLIB_ROOT`. The session retains the compiler product, original
declaration spans and an anchor at the first executable token of each
included root function. Other operations remain addressable by SSA identity.
The command fails if Gen 9 refuses the program.

<!-- MNCS:generated:begin -->
## Project entry

Self-hosted debugging, tracing, replay, and execution introspection for the MNCS ecosystem.

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

Declared capabilities (declarations do not establish execution health):

- `canonical-vm-debug/1` — compiler-correlated-live-debug (experimental)
- `debugger/1` — structured-debugger (experimental)
- `repository-remediation/1` — remediation-tool (experimental)

Semantic sources and ownership: `.mncs/projections.json`.
<!-- MNCS:generated:end -->

Self-hosted debugging, tracing, replay, and execution introspection for the
MNCS ecosystem.

`mncs-debug` is a structured debugger consumer for the current MNCS language
and reference runtime. It consumes the runtime's bounded
`mncs.execution-observation/1` stream and the compiler's
`mncs.execution-source-map/1`, then projects them into versioned debug events,
traces, witnesses, inspection results, and replay reports. MNCS-native code
owns the small semantic decision core; the Python launcher is a narrow process
and artifact boundary.

The machine-readable documents are authoritative. Terminal summaries are only
projections of those documents.

## Current status

The initial implementation can:

- execute a checked MNCS request and preserve a content-derived
  `mncs.debug-witness/1`;
- project native execution/frame/operation/effect/failure observations into
  bounded `mncs.debug-event/1` and `mncs.debug-trace/1` documents;
- retain compiler-owned exact operation spans, runtime frame ancestry, typed
  value captures, effect input/result references, and source/runtime
  identities where the selected runtime emits them;
- inspect an immutable terminal session, return trace slices, and answer
  native value-origin, backtrace, source-operation, and effect-provenance
  questions;
- replay a saved trace without executing it, or re-submit an embedded request
  for bounded reproduction;
- reject deterministic replay claims when scheduler, effect, or environment
  capture is unavailable;
- import a pinned `mncs.test-result/1` document without inventing a parallel
  test-result protocol;
- attempt conservative integer-input minimization while preserving an exact
  bounded failure signature;
- bind witnesses to durable resident sessions with attach/reconnect,
  precomputed indexes, and memoized warm queries;
- resolve function/operation/line targets to selected-capture stop sets, and
  value bindings to observations plus native origin chains;
- retain witnesses verbatim in Store and fetch them back byte-identical;
- repair debugger infrastructure through `mncs.remediation/1` with evidence;
- project compiler-owned study, pass, and resolution facts on demand; and
- expose capability discovery and a newline-delimited Forge-ready API.

The reference runtime still cannot suspend, so `break`, `watch`,
evidence sessions, and trace replay stay targeted-observation operations
over bounded runs, not live-process controls. Live execution is available
through the canonical VM instead: `mncs-debug live ...` holds a resident
session over one `mncs-vm` execution with true suspension at
identity-bound safe points, typed inspection, stepping, and resume or
terminate under continuation tokens. Still unsupported everywhere: live
watch stops, expression evaluation, task ancestry, scheduler control,
reverse execution, and external-effect replay. These are represented as
capability states and pressure records, not hidden behind a fake debugger
interface.

This is intentionally not GDB/LLDB with MNCS text around it. GDB and LLDB can
remain independent investigative witnesses, but the stable model here is
execution identity → semantic event → transition/effect/failure → trace →
witness.

## Quick start

The launcher accepts an explicit reference runtime. The `MNCS` environment
variable is convenient for local work:

```bash
MNCS=/path/to/mncs ./bin/mncs-debug capabilities

MNCS=/path/to/mncs ./bin/mncs-debug record \
  tests/fixtures/checked-add.mncs.json \
  tests/fixtures/checked-add-overflow-request.json \
  --capture failure-only --max-events 512 --max-values 1024 \
  --max-value-bytes 4096 --output /tmp/checked-add.witness.json --format text

./bin/mncs-debug validate /tmp/checked-add.witness.json --format text
./bin/mncs-debug inspect /tmp/checked-add.witness.json --format text
./bin/mncs-debug trace /tmp/checked-add.witness.json --kind failure
./bin/mncs-debug why /tmp/checked-add.witness.json
./bin/mncs-debug replay /tmp/checked-add.witness.json --mode trace
./bin/mncs-debug replay /tmp/checked-add.witness.json --mode reexecute \
  --mncs /path/to/mncs
```

`record` exits zero for a successful execution or imported test failure and
non-zero for a runtime/compile/unsupported/infrastructure outcome. The JSON
written to `--output` remains available regardless of that outcome.

The default resolver checks `--mncs`, `MNCS`, the sibling checkout used for the
campaign, and `PATH`. A witness records the selected executable's digest and
observed checkout revision, so convenience resolution never becomes an
implicit reproducibility claim.

## Gen 9 trace selection

Run `bin/mncs-debug trace witness.json --gen9 --limit 128` with
`MNCS_VM` pointing to the canonical VM. The packaged Gen 9 product
selects event indices, applies the limit and reports completeness in MNCS.
The adapter transports equality facts, verifies the product and projects
the selected records. This path takes at most 1,024 events and emits at
most 512. Out-of-range queries fail explicitly. No compiler runs at query
time. A live program can also be debugged by operation identity without a
Stage-0 source map. Source location claims still require correspondence.

Regenerate from the Debug root after bootstrapping the sibling compiler.

```bash
python3 ../mncs-compiler/tools/gen9.py --vm "$MNCS_VM" \
  --target mncs:0.2:function:mncs.debug.trace_selection::select_events \
  --output /tmp/trace-selection.json native/mncs/debug/trace_selection.mncs
cmp /tmp/trace-selection.json mncs_debug/trace_selection.artifact.json
python3 -m pytest -q tests/test_gen9.py
```

## Semantic protocol

The initial protocol family is versioned by schema name:

| Schema | Purpose |
| --- | --- |
| `mncs.debug-capabilities/1` | explicit supported, partial, unsupported, emulated, and bootstrap-boundary capabilities |
| `mncs.debug-session/1` | immutable inspection session state |
| `mncs.debug-event/1` | one ordered semantic/runtime observation |
| `mncs.debug-trace/1` | bounded event sequence and value observations |
| `mncs.debug-witness/1` | reproducibility and failure artifact |
| `mncs.debug-replay/1` | trace replay or bounded re-execution result |
| `mncs.debug-inspection/1` | structured state/frame/value/effect inspection |
| `mncs.debug-provenance/1` | partial causal/dataflow claims with completeness labels |
| `mncs.debug-api/1` | programmatic operation envelope |
| `mncs.debug-validation/1` | validation result for a protocol artifact |
| `mncs.debug-resident-session/1` | durable session binding one witness with indexes and memo |
| `mncs.debug-stop-set/1` | resolved semantic target plus targeted capture positions |
| `mncs.debug-retention/1` | Store retention/fetch receipt for one witness |
| `mncs.debug-phases/1` | on-demand compiler pipeline projection for a recorded program |
| `mncs.execution-observation/1` | language/runtime bounded typed execution facts consumed by the debugger |
| `mncs.execution-source-map/1` | compiler-owned exact source correspondence joined by operation identity |

JSON schemas are under [`schemas/`](schemas/), while the implementation also
performs dependency-free structural and witness-integrity validation. Identities
use canonical JSON and SHA-256, for example:

```text
mncs:debug:witness:<sha256(canonical witness content)>
mncs:debug:event:<sha256(canonical event content)>
```

Wall-clock time is not used for primary identities. Semantic execution
identity excludes capture policy, while observation identity includes its
policy, completeness, and retained facts. Captures are bounded:
stdout/stderr are capped at 64 KiB, embedded inputs at 256 KiB, traces at 512
events, and static correspondence projections at 2,048 records. Full digests
are retained even when content is clipped.

### Trace and provenance guarantees

Runtime execution, frame, block, operation, return, and failure entries retain
their native identities and order. Nested/repeated calls have execution-scoped
frame identities with parent and call-operation references. Typed values carry
execution-scoped versions and explicit full/truncated/digest-only/unavailable
capture. Effects preserve invocation/result lineage and input/result value
references when the runtime observed them.

The `why`, `value-origin`, `backtrace`, and `effect-provenance` operations join
those native references to exact compiler source correspondence. Completeness
remains partial when capture is truncated or when task/scheduler/external
environment facts are not emitted.

## Replay semantics

There are three deliberately separate operations:

1. **Trace replay** reads the preserved trace and never executes the program.
2. **Bounded re-execution** resubmits the embedded program/request to the
   selected external `mncs` executable and compares status, failure identity,
   test identity, and returned-value digest.
3. **Deterministic replay** is currently rejected. The runtime has no contract
   for scheduler decisions, nondeterministic effects, filesystem/environment
   capture, or process boundaries.

A successful re-execution is therefore evidence of bounded reproduction, not a
universal equivalence proof.

`minimize` mutates only embedded integer request values. A candidate is kept
only if it preserves the exact bounded failure signature. Imported test
failures are not re-run as test assertions by the debugger; they retain the
original `mncs.test-result/1` evidence and report when the underlying provider
is required for semantic rechecking.

## `mncs-test` integration

`import-test` consumes the canonical `mncs.test-result/1` shape and selects a
failed test's structured execution request. It preserves the complete selected
result under `integration.result`, records a `test_result_reference`, and adds
the debugger witness around request-level execution evidence. The test
provider now emits a canonical request, request artifact digest, source span,
and execution/declaration/subject/observation/oracle lineage. It does not
redefine verdict, test selection, or assertion semantics.

The current baseline can supply a request for ordinary native tests. If a
future test provider omits the request or source reference, `mncs-debug` rejects
the import and identifies the missing contract instead of reconstructing a
command from prose. The local mapping is documented in
[`docs/integration.md`](docs/integration.md).

## Ambient environment integration

`mncs-debug` is a bound `mncs-environment` provider. Environment invokes
`mncs.debugger/1` (`import-test`) under the `verify` effect when ambient
verification records a FAIL, and consults the native
`mncs.debug.diagnostic_coherence` policy
(`mncs.debug-diagnostic-coherence/1`) for reuse, depth, and escalation
decisions. Witness capture reuses the exact library roots the test run
saw: obligation-declared roots plus the test provider's
`adapter_library_paths`, all passed explicitly. See
[`docs/ambient-diagnostics.md`](docs/ambient-diagnostics.md).

## Actions, Forge, and LSP boundaries

- [`integration/mncs-actions-provider.json`](integration/mncs-actions-provider.json)
  is the registered provider descriptor. `mncs-actions/actions/mncs-debug`
  projects witnesses, traces, replay reports, and artifact digests into the
  existing receipt/evidence vocabulary without taking debugger semantic
  authority.
- [`integration/forge-api.md`](integration/forge-api.md) defines the
  `mncs.debug-api/1` operations Forge can call without scraping text.
- [`integration/lsp-contract.json`](integration/lsp-contract.json) records the
  source identity, symbol, span, and breakpoint-resolution fields a future LSP
  bridge will need.

Forge now exposes a structured `development.mncs.failure-loop` operation that
orchestrates these facts, preserves PASS/FAIL/UNKNOWN distinctions, and can
stage one bounded exact repair before a canonical test verification run. It
does not invent stop semantics or parse terminal output.

## Bootstrap and self-hosting

This campaign is at the following trust stage:

```text
Stage 0  reference runtime emits structured execution evidence
Stage 1  Python launcher transports bounded process/artifact facts
Stage 2  MNCS owns outcome classification and stop policy
Stage 3  mncs-debug records and inspects its own deterministic fixtures
Stage 4  not reached: debugger cannot yet suspend/debug its own live process
Stage 5  future: host tools retained only as differential/emergency oracles
```

The semantic core at [`native/mncs/debug/debug.mncs`](native/mncs/debug/debug.mncs)
classifies the explicit transport status and test/effect flags. The launcher
does not contain a fallback semantic interpreter: if the core cannot execute,
the witness records that semantic classification is unavailable.

## Self-tests and measurements

Run the dependency-free test suite with:

```bash
MNCS=/path/to/mncs python3 -m unittest discover -s tests -p 'test_*.py'
```

The tests cover protocol identity/integrity, native semantic-core decisions,
successful and failing recordings, nested-call static correspondence, import
of a `mncs-test` result, trace/provenance/replay/API operations, minimization
boundaries, and corrupt-witness rejection. Runtime-dependent tests are skipped
when `MNCS` cannot be resolved.

The bounded overhead probe is:

```bash
MNCS=/path/to/mncs python3 scripts/measure_overhead.py \
  --program tests/fixtures/checked-add.mncs.json \
  --request tests/fixtures/checked-add-success-request.json \
  --iterations 5 --output /tmp/mncs-debug-overhead.json
```

It reports repeated wall-clock medians and p95 values for direct execution,
native observation policies, and debugger recording. It labels process,
protocol, and static/bootstrap components separately from intrinsic native
observation cost. A campaign observation is preserved under `evidence/`.

## Local pressure records

Pressure records live under [`pressures/`](pressures/). Every local record has
now been refreshed against the Profile 0.17/test integration and linked to a
canonical Commons pressure or explicitly marked obsolete/platform-boundary.
The unresolved runtime limitations remain local evidence as well as Commons
records; a registered provider is not treated as proof that those capabilities
are resolved.

## License

Apache-2.0; see [`LICENSE`](LICENSE).
