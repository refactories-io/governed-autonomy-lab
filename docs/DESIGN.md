# Design notes

## Scope

This is a synthetic, deterministic laboratory. It exists to make the mechanics of
bounded authority, checkpoints and audit provenance observable. It is not the
Refactories implementation, it is not an identity or authorisation system, and it
makes no claim about any deployed system.

## Model

- A `Grant` binds an agent, an action, a resource and a half-open validity
  interval `[valid_from, valid_until)`, with an optional `max_amount`.
- `Policy::authorize` is deny-by-default. An attempt is allowed only if at least
  one grant matches the agent, action and resource, is valid at the step, permits
  the amount, and every prerequisite fact is already established.
- An allowed action establishes the fact `action:resource`. A separate `Verify`
  action therefore has to succeed before an `Execute` that lists
  `verify:resource` as a prerequisite can proceed.
- `World::attempt` always records the decision in the ledger, including denials,
  and establishes a fact only when the decision is allowed.

## Reasons

Every decision carries an explicit reason:

| Reason | Meaning |
|---|---|
| `Granted` | A matching grant authorised the attempt. |
| `NotGranted` | No matching grant exists; the default is deny. |
| `NotYetValid` | A matching grant exists but starts later. |
| `Expired` | A matching grant exists but has ended. |
| `ExceedsLimit` | The requested amount is above the grant's limit. |
| `PrerequisiteMissing` | A required fact has not been established. |

## Audit ledger

Each `Entry` records the attempt and chains to the previous entry with an FNV-1a
checksum over the previous digest and the entry fields. `Ledger::verify` checks
contiguous sequence numbers, the `prev` link and each checksum. Editing any field
without recomputing the chain is detected.

FNV-1a is **not** a cryptographic hash and provides no signature or
authentication. It makes accidental or naive edits evident; it does not defend
against an adversary who recomputes the whole chain. A real system would use an
authenticated log with signatures and external anchoring.

## Determinism

There is no randomness. The same scenarios always produce the same decisions,
reasons and checksums, so reported output can be reproduced exactly.

## Honest limits

- Grants and facts are supplied by the scenario; this is not a policy language.
- There is no identity, authentication, delegation, revocation or key management.
- The ledger is in memory and not persisted, replicated or anchored.
- The checksum chain is tamper-evident, not tamper-proof.
- Decisions are deterministic but are **not** claims about any production
  governance system.
