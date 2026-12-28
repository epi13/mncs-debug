# mncs-debug

<!-- MNCS:generated:begin -->
## Project entry

Native bytecode debugging, authorization, failure classification and evidence selection for MNCS.

```bash
bin/mncs-debug bytecode-debug-tests --step-budget 100000000 --format json
```

```bash
bin/mncs-debug coherence-tests --step-budget 100000000 --format json
```

```bash
bin/mncs-debug diagnostics-auth-tests --step-budget 100000000 --format json
```

```bash
bin/mncs-debug orchestrator-integration-tests --step-budget 100000000 --format json
```

```bash
bin/mncs-debug live --args examples/denied-session.json --step-budget 100000000
```

Declared capabilities (declarations do not establish execution health):

- `canonical-vm-debug/1` — bytecode-diagnostic-session (experimental)
- `debugger/1` — structured-debugger (experimental)

Semantic sources and ownership: `.mncs/projections.json`.
<!-- MNCS:generated:end -->

## Running Debug

Install Gen-10 as `mncs-gen10` on PATH. Place Test, Stdlib, VM and
Environment beside this checkout under their repository names. CI pins
the revisions. On Windows prefix each command with
`mncs-gen10.exe run-launcher`.

The four suites cover breakpoint and slot inspection, matching observed
and unobserved execution, failure classification, authority checks and
selection of stale evidence within a capture budget.

`live` calls `debug_run_diagnostic_session` in the native orchestrator.
The [denial fixture](examples/denied-session.json) shows the typed argument
format. Supply operation class, read and control flags, up to 4096 image
bytes, callable hash, two scalar arguments, breakpoint IP and slot index.
The flags model authorization in the local session. They grant no OS rights.
Inspect the returned authorization and diagnostic fields even on a successful call.

```bash
mkdir -p target
bin/mncs-debug coherence --grant-structured debug_artifact --step-budget 100000000 -- examples/no-failures.json target/empty.json
```

The [coherence policy](docs/ambient-diagnostics.md) selects failures for
capture. The [native bootstrap notes](docs/native-bootstrap.md) describe
the VM boundary. The retired Python CLI, Gen-9 source workflow and repository
remediation adapter are unavailable. The original campaign documents describe
historical behavior.

## License

Apache-2.0; see [`LICENSE`](LICENSE).
