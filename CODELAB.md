# Check joint recovery in a QNX 8.0 SLM configuration

**Time:** 10 minutes. **You need:** a Linux host, Python 3.10+, and a checkout of this repository. This exercise does not require a QNX SDK or a target VM.

A resource path can be ready while the application still hasn't recovered. This exercise shows how to tell the difference for a pair of clients in a small, synthetic QNX 8.0 configuration.

## 1. Find the SLM readiness check

Open [`demo/two-clients/slm.xml`](demo/two-clients/slm.xml) and find `waitfor` with `wait="pathname"`. In [QNX 8.0 SLM](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slm.html), this condition waits for the specified path to appear. It does not tell you whether two clients have both recovered and kept their accepted connections.

Next, open [`demo/two-clients/contracts.json`](demo/two-clients/contracts.json). This is a BINDGUARD input that declares application behavior; it is not an SLM configuration file. The analyzer also reads the example's [`policy.txt`](demo/two-clients/policy.txt).

## 2. Check the original model

From the repository root, run:

```sh
python3 bindguard.py demo/two-clients --output ./codelab-report.json
```

Expect exit code `1`: the analysis ran and found that recovery is not inevitable under the original model. An expected nonzero exit status is not a program crash. Open `codelab-report.json` and find `analyses.cold_boot.strict_v11`:

| Field | Value | Interpretation |
| --- | ---: | --- |
| `states` | 136 | Cold-boot states in this model. |
| `existential_states` | 136 | At least one continuation from each of these states reaches joint recovery. |
| `universal_states` | 2 | Every modeled continuation from these states reaches joint recovery. |

**Checkpoint:** If your requirement is that both clients must recover, is 136 possible recoveries enough? No. That result leaves room for modeled executions that never reach joint recovery.

## 3. Inspect the candidate contract

Find `proposed_strict_contracts.minimum_hold_contracts` and open the proposed entry's `analyses.cold_boot`. The candidate keeps each client's accepted connection open until the joint recovery condition is met. With this hypothetical application behavior, the report shows **136 of 136** for `universal_states`, **9** for `max_transitions`, and `true` for `certificate_verified`.

Treat the original and proposed verdicts separately. The tool did not edit SLM XML or install a contract. Nine is a bound on modeled transitions, not milliseconds. `native_status` remains `UNKNOWN_UNVALIDATED`: this checks the declared model on the host and does not run QNX or prove the real application enforces the contract.

**Takeaway:** Use SLM readiness to reason about startup ordering. Check the application recovery condition separately, and record the assumptions any proposed contract needs.
