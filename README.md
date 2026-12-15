# BINDGUARD: Recovery analysis for QNX 8.0

Run the BINDGUARD host analyzer using Python 3.10+ and its standard library.
This program does not use QNX SDK headers, binaries, target images, or compiler.
It analyzes a deliberately supported subset of QNX 8.0 SLM and policy text,
plus manually declared resource/binding contracts. It is a model checker,
not a QNX emulator. All supplied examples are synthetic configurations.

## Run

```bash
python3 run_demo.py
python3 -m unittest test_host test_combined test_fault_kernel -v
python3 bindguard.py demo/two-clients --output evidence/my-report.json
```

The last command exits **1** because the ORIGINAL model fails strict recovery.
The report also shows a hypothetical client-contract repair. A repair does
not turn the original model into a PASS or modify application/configuration
files. `run_demo.py` treats expected analysis failures as successful demo checks.
Its subprocesses use `-E -S`: Python environment settings and site packages are
disabled. No third-party Python dependencies are required.

Verified on 2026-12-11: 21 tests passed (8 new host integration tests and 13
retained combined/kernel tests). All four end-to-end demo outcomes were checked.
These counts describe this run, not all historical tests in the bundled inputs.

To analyze another supported configuration:

```bash
python3 bindguard.py /path/to/fixture --max-candidates 256 --output report.json
```

The input directory must contain `slm.xml`, `policy.txt`, `contracts.json`.
Use the configurations under `demo/` as examples of the supported syntax.
Full SLM XML, compiled policies, macros, dynamic paths, source-proven guards,
and arbitrary QNX architecture features are not supported. The analyzer
rejects unsupported input rather than treating it as a successful analysis.

## Output

* SHA-256 hashes of exactly the three analyzed input files.
* Separate all-ready and cold-boot reachability roots with bounded faults.
* Identity safety and replayable event-prefix counterexamples.
* Original V11 `AG AF G` without idle/fairness, including cycle/deadlock witnesses.
* Fair first-hit joint recovery, with arbitrary idle, both with original client
  behavior and with hypothetical accepted-FD holds for all clients.
* Pointwise namespace-bridge comparison for the held/fair relation.
* Existing V11 cardinality-minimal hold-contract search in its stated finite
  family; strict recovery rank certificates are independently checked by the
  existing local equation verifier. Guard correctness is assumed, not inferred.

Fair and strict recovery are different properties. Fairness is an explicit
environment/application progress assumption and gives no numeric step/time
bound. A fair positive result must not be substituted for a strict result.
Liveness synthesis is skipped if the original model has an identity violation.
All original reachable states are analyzed even if proposals remove transitions.

Exit codes: **0** original declared strict model passes; **1** a modeled identity
or strict recovery violation; **2** invalid/unsupported/incomplete analysis.
The top-level `native_status` is always `UNKNOWN_UNVALIDATED`. No result grants
deployment approval, a QNX execution claim, or a bound in milliseconds.

## Synthetic demo cases

* `two-clients`: each client can open/close forever; holding accepted FDs for
  both clients suffices for strict modeled recovery. Under the separately
  declared weak fairness assumption the held relation also recovers.
* `connect-denied`: holding cannot repair a missing connect permission.
* `unsafe-a`: an identity violation blocks recovery-only synthesis.
* `capped`: reachability cap produces UNKNOWN.

The `<command>` paths in these model inputs are declarations, not delivered
native executables. The host demo executes no SLM component or QNX binary.
