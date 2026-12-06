# governed-autonomy-lab

[![CI](https://github.com/refactories-io/governed-autonomy-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/refactories-io/governed-autonomy-lab/actions/workflows/ci.yml)

A small, dependency-free Rust laboratory that makes the mechanics of **governed
autonomy** observable: bounded authority, deny-by-default policy, expiring
grants, spending limits, prerequisite checkpoints and a tamper-evident audit
ledger.

> **Scope:** this is a synthetic teaching and evidence tool. It is **not** the
> Refactories implementation, it is **not** an identity or authorisation system,
> and it makes **no claim about any deployed system**.

## Why it exists

"Autonomous" systems are only trustworthy when their authority is explicit and
their behaviour is accountable. This lab isolates the governance mechanics so the
boundary between *permitted*, *refused* and *tampered* is inspectable:

1. **Deny by default.** An action succeeds only if a matching grant exists.
2. **Bounded authority.** Grants are scoped to an agent, action and resource, and
   can expire or carry a limit.
3. **Checkpoints, not assumptions.** A high-consequence action can require facts
   that only earlier, separately authorised actions can establish.
4. **Accountability.** Every attempt, allowed or denied, is appended to a
   checksum-chained ledger, and edits are detectable.

## Quickstart

No dependencies beyond a Rust toolchain.

```sh
cargo run -- --scenario all
```

Focused runs:

```sh
cargo run -- --scenario allow
cargo run -- --scenario deny-scope
cargo run -- --scenario expiry
cargo run -- --scenario limit
cargo run -- --scenario prerequisite
cargo run -- --scenario tamper
```

Tests and lints:

```sh
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Scenarios

| Scenario | Demonstrates |
|---|---|
| `allow` | Propose, verify and execute within scoped grants and limits. |
| `deny-scope` | Deny by default when no grant covers the resource. |
| `expiry` | A grant that has ended refuses the action. |
| `limit` | An amount above the grant's limit is refused. |
| `prerequisite` | Execution refused until a separate verification fact exists. |
| `tamper` | An edited ledger entry is detected by the checksum chain. |

## Sample report

Output of `cargo run -- --scenario all`:

```text
Synthetic governance laboratory; not the Refactories implementation.

scenario: allow
  [0] step  1  agent.intake    propose order:1042   amount=-     -> allow  granted
  [1] step  2  agent.verify    verify order:1042   amount=-     -> allow  granted
  [2] step  3  agent.execute   execute order:1042   amount=400   -> allow  granted
  ledger: 3 entries; verify: ok

scenario: deny-scope
  [0] step  3  agent.execute   execute order:9999   amount=10    -> deny   no matching grant (deny by default)
  ledger: 1 entry; verify: ok

scenario: expiry
  [0] step  9  agent.execute   execute order:1042   amount=100   -> deny   grant expired at step 5
  ledger: 1 entry; verify: ok

scenario: limit
  [0] step  3  agent.execute   execute order:1042   amount=900   -> deny   amount 900 exceeds limit 500
  ledger: 1 entry; verify: ok

scenario: prerequisite
  [0] step  1  agent.intake    propose order:1042   amount=-     -> allow  granted
  [1] step  3  agent.execute   execute order:1042   amount=100   -> deny   missing prerequisite verify:order:1042
  ledger: 2 entries; verify: ok

scenario: tamper
  edited an entry: true
  ledger verify: TAMPERED (checksum mismatch at 1)
```

The pattern is the point: every allowed action establishes a fact that other
actions can require, and every refusal states its reason instead of failing
silently.

## Model

The implementation is dependency-free `std` Rust in `src/lib.rs`:

- `Grant` binds an agent, action, resource, half-open validity window and
  optional amount limit.
- `Policy::authorize` is deny-by-default and returns a `Reason` for every
  decision.
- `World::attempt` records every attempt in the `Ledger` and establishes the
  fact `action:resource` only when allowed.
- `Ledger` chains entries with an FNV-1a checksum so a naive edit is detected.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the exact rules and reason codes.

## Honest limits

- Grants and facts are supplied by the scenario; this is not a policy language.
- There is no identity, authentication, delegation, revocation or key management.
- The ledger is in memory and not persisted, replicated or anchored.
- FNV-1a is **not** a cryptographic hash: the chain is tamper-evident, not
  tamper-proof. An adversary who recomputes the whole chain is not detected. A
  real system needs an authenticated log with signatures and external anchoring.
- Decisions are deterministic but are **not** claims about any production
  governance system.

## Tests and CI

- `tests/lab.rs` covers allow, deny-by-default, expiry, not-yet-valid, limits,
  missing prerequisites, fact establishment, recording of denials, ledger
  verification and tamper detection.
- `.github/workflows/ci.yml` runs `fmt --check`, `clippy -D warnings`, the full
  test suite and every scenario on each push.

## Licence

Copyright © 2026 Scott Gemmell. All rights reserved.

This repository is published for inspection and demonstration. It is not open
source: no permission is granted to copy, modify, distribute, sublicense or use
it except with prior written consent. See [`LICENSE`](LICENSE). The licence may
change.
