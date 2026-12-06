//! A synthetic, deterministic laboratory for governed autonomy.
//!
//! It models bounded authority, deny-by-default policy, temporal grants,
//! spending limits, prerequisite checkpoints and a tamper-evident audit ledger.
//!
//! It is a teaching and evidence tool. It is not the Refactories implementation,
//! it is not an identity or authorisation system, and it makes no claim about
//! any deployed system.

use std::collections::HashSet;
use std::fmt;

/// A short, honest statement of scope, repeated in reports.
pub const SCOPE: &str = "Synthetic governance laboratory; not the Refactories implementation.";

/// Logical time. Grants are valid over a half-open `[from, until)` interval.
pub type Step = u64;

/// Seed for the audit checksum chain.
const GENESIS: u64 = 0xcbf2_9ce4_8422_2325;

/// A kind of action an agent might attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Read,
    Propose,
    Verify,
    Execute,
    Publish,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Propose => "propose",
            Action::Verify => "verify",
            Action::Execute => "execute",
            Action::Publish => "publish",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The fact established by an allowed action on a resource.
pub fn fact(action: Action, resource: &str) -> String {
    format!("{}:{}", action.as_str(), resource)
}

/// A bounded permission held by one agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub agent: String,
    pub action: Action,
    pub resource: String,
    pub valid_from: Step,
    pub valid_until: Step,
    pub max_amount: Option<u64>,
}

/// Why an attempt was or was not authorised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    Granted,
    NotGranted,
    NotYetValid { from: Step },
    Expired { until: Step },
    ExceedsLimit { limit: u64, requested: u64 },
    PrerequisiteMissing { fact: String },
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::Granted => f.write_str("granted"),
            Reason::NotGranted => f.write_str("no matching grant (deny by default)"),
            Reason::NotYetValid { from } => write!(f, "grant not valid until step {from}"),
            Reason::Expired { until } => write!(f, "grant expired at step {until}"),
            Reason::ExceedsLimit { limit, requested } => {
                write!(f, "amount {requested} exceeds limit {limit}")
            }
            Reason::PrerequisiteMissing { fact } => {
                write!(f, "missing prerequisite {fact}")
            }
        }
    }
}

/// An authorisation decision and its stated reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: Reason,
}

/// A single attempt to act, evaluated at a logical step.
pub struct Request<'a> {
    pub agent: &'a str,
    pub action: Action,
    pub resource: &'a str,
    pub step: Step,
    pub amount: Option<u64>,
    pub prerequisites: &'a [String],
}

fn allow(reason: Reason) -> Decision {
    Decision {
        allowed: true,
        reason,
    }
}

fn deny(reason: Reason) -> Decision {
    Decision {
        allowed: false,
        reason,
    }
}

/// A set of grants. Authorisation is deny-by-default: an attempt succeeds only
/// if some grant matches the agent, action and resource, is valid at the step,
/// permits the amount, and every prerequisite fact is already established.
#[derive(Default, Clone, Debug)]
pub struct Policy {
    grants: Vec<Grant>,
}

impl Policy {
    pub fn grant(&mut self, grant: Grant) {
        self.grants.push(grant);
    }

    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    pub fn authorize(&self, request: &Request<'_>, facts: &HashSet<String>) -> Decision {
        let mut matched = false;
        let mut time_valid = false;
        let mut not_yet: Option<Step> = None;
        let mut expired: Option<Step> = None;
        let mut limit_blocked: Option<u64> = None;
        let mut permitted = false;
        let amount = request.amount.unwrap_or(0);

        for grant in &self.grants {
            if grant.agent != request.agent
                || grant.action != request.action
                || grant.resource != request.resource
            {
                continue;
            }
            matched = true;
            if request.step < grant.valid_from {
                not_yet = Some(grant.valid_from);
                continue;
            }
            if request.step >= grant.valid_until {
                expired = Some(grant.valid_until);
                continue;
            }
            time_valid = true;
            if let Some(limit) = grant.max_amount {
                if amount > limit {
                    limit_blocked = Some(limit);
                    continue;
                }
            }
            permitted = true;
        }

        if !matched {
            return deny(Reason::NotGranted);
        }
        if !time_valid {
            if let Some(from) = not_yet {
                return deny(Reason::NotYetValid { from });
            }
            if let Some(until) = expired {
                return deny(Reason::Expired { until });
            }
            return deny(Reason::NotGranted);
        }
        if !permitted {
            if let (Some(limit), Some(requested)) = (limit_blocked, request.amount) {
                return deny(Reason::ExceedsLimit { limit, requested });
            }
            return deny(Reason::NotGranted);
        }
        for required in request.prerequisites {
            if !facts.contains(required) {
                return deny(Reason::PrerequisiteMissing {
                    fact: required.clone(),
                });
            }
        }
        allow(Reason::Granted)
    }
}

/// One immutable audit entry. `checksum` chains to the previous entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub sequence: u64,
    pub step: Step,
    pub agent: String,
    pub action: Action,
    pub resource: String,
    pub amount: Option<u64>,
    pub allowed: bool,
    pub reason: String,
    pub prev: u64,
    pub checksum: u64,
}

/// A detected break in the audit chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tamper {
    OutOfOrder { sequence: u64 },
    ChainBroken { sequence: u64 },
    ChecksumMismatch { sequence: u64 },
}

impl fmt::Display for Tamper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Tamper::OutOfOrder { sequence } => write!(f, "out-of-order entry at {sequence}"),
            Tamper::ChainBroken { sequence } => write!(f, "broken chain at {sequence}"),
            Tamper::ChecksumMismatch { sequence } => {
                write!(f, "checksum mismatch at {sequence}")
            }
        }
    }
}

/// An append-only ledger. Denied attempts are recorded too.
#[derive(Default, Clone, Debug)]
pub struct Ledger {
    entries: Vec<Entry>,
    head: u64,
}

impl Ledger {
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn append(&mut self, request: &Request<'_>, decision: &Decision) {
        let prev = if self.entries.is_empty() {
            GENESIS
        } else {
            self.head
        };
        let mut entry = Entry {
            sequence: self.entries.len() as u64,
            step: request.step,
            agent: request.agent.to_string(),
            action: request.action,
            resource: request.resource.to_string(),
            amount: request.amount,
            allowed: decision.allowed,
            reason: decision.reason.to_string(),
            prev,
            checksum: 0,
        };
        entry.checksum = checksum(&entry);
        self.head = entry.checksum;
        self.entries.push(entry);
    }

    pub fn verify(&self) -> Result<(), Tamper> {
        let mut prev = GENESIS;
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.sequence != index as u64 {
                return Err(Tamper::OutOfOrder {
                    sequence: index as u64,
                });
            }
            if entry.prev != prev {
                return Err(Tamper::ChainBroken {
                    sequence: entry.sequence,
                });
            }
            if entry.checksum != checksum(entry) {
                return Err(Tamper::ChecksumMismatch {
                    sequence: entry.sequence,
                });
            }
            prev = entry.checksum;
        }
        Ok(())
    }

    /// Demonstration helper: edits a recorded field without updating the chain,
    /// so `verify` can show tamper detection. Not a production API.
    pub fn inject_tamper(&mut self, index: usize) -> bool {
        match self.entries.get_mut(index) {
            Some(entry) => {
                entry.reason = format!("{} (edited)", entry.reason);
                true
            }
            None => false,
        }
    }
}

/// A policy, a set of established facts, and their audit ledger.
#[derive(Default, Clone, Debug)]
pub struct World {
    pub policy: Policy,
    pub facts: HashSet<String>,
    pub ledger: Ledger,
}

impl World {
    /// Evaluate an attempt, always record it, and establish a fact if allowed.
    pub fn attempt(&mut self, request: &Request<'_>) -> Decision {
        let decision = self.policy.authorize(request, &self.facts);
        self.ledger.append(request, &decision);
        if decision.allowed {
            self.facts.insert(fact(request.action, request.resource));
        }
        decision
    }

    pub fn has_fact(&self, action: Action, resource: &str) -> bool {
        self.facts.contains(&fact(action, resource))
    }
}

fn checksum(entry: &Entry) -> u64 {
    let mut bytes = Vec::new();
    push_u64(&mut bytes, entry.prev);
    push_u64(&mut bytes, entry.sequence);
    push_u64(&mut bytes, entry.step);
    push_str(&mut bytes, &entry.agent);
    push_str(&mut bytes, entry.action.as_str());
    push_str(&mut bytes, &entry.resource);
    match entry.amount {
        Some(value) => {
            bytes.push(1);
            push_u64(&mut bytes, value);
        }
        None => bytes.push(0),
    }
    bytes.push(u8::from(entry.allowed));
    push_str(&mut bytes, &entry.reason);
    fnv1a(&bytes)
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, value: &str) {
    push_u64(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

/// Non-cryptographic FNV-1a. This makes edits evident; it is not a signature.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = GENESIS;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
