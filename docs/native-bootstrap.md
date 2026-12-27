# Gen-10 Native MNCS Debug Bootstrap and Diagnostics

`mncs-debug` is implemented in pure MNCS (`src/debug/*.mncs`, `tests/native/*.mncs`, `native/mncs/debug/*.mncs`, and `examples/*.mncs`) with zero maintained host-language source files.

## Native Modules

- `src/debug/diagnostics.mncs` (`mncs.debug.diagnostics.v1`) — authoritative failure & resource diagnosis taxonomy (strictly separating construction timeouts from runtime timeouts and confirmed resource exhaustion; routing compiler `f64` literal and 16-field/param pressures to `mncs-compiler`, malformed bytecode to `mncs-vm`, capability denials to `mncs-forge`, and transport disconnects to `mncs-fabric`) plus separated debugging authorization (`ReadOnlyObserve`, `ExecutionControl`, `StateMutation`, `RemoteAttach`).
- `src/debug/bytecode_session.mncs` (`mncs.debug.bytecode_session.v1`) — live `MNCSVM01` bytecode debugger consuming the single authoritative VM engine (`mncs.vm.engine.v1` via `mncs.vm.debug.v1` — zero second interpreter), providing breakpoints, single-instruction stepping, live frame/slot inspection, deterministic `transition_digest`, and semantic equivalence verification against unobserved `mncs.vm.cli.v1::run_bytecode`.
- `src/debug/orchestrator.mncs` (`mncs.debug.orchestrator.v1`) — end-to-end diagnostic session orchestrator integrating `mncs-debug`, `mncs-vm`, `mncs-environment`, and `mncs-stdlib`, plus native CLI command parsing (`attach`, `step`, `continue`, `break`, `inspect`, `trace`, `diagnose`, `capabilities`, `coherence`) and standalone `debug_run_diagnostic_session` entry point.

## Standalone Bootstrap & Measurements

- **VM artifact**: `sha256:7a3c10f627c0aa146c0272f98203bf8abd4e95228e341ca72e3790859bfecd52` (10.511 s MNCS → VM artifact).
- **Transitional standalone ELF** (`mncs.debug.orchestrator.v1::debug_run_diagnostic_session` via Gen-10 → transitional C11 → `gcc -O2 -lm`, 48.269 s):
  - Footprint: **704,880 bytes** (~688.4 KiB)
  - Peak RSS: **4,164 KiB** (~4.1 MiB)
  - Local live `MNCSVM01` debug session latency (under `env -i PATH=/nonexistent`): **1.39 ms/call** (**720.4 calls/s**)
  - Deterministic transition digest: `2526640510994631183`
