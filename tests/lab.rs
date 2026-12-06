use governed_autonomy_lab::*;

const RESOURCE: &str = "order:1042";

fn grant(action: Action, from: Step, until: Step, max_amount: Option<u64>) -> Grant {
    Grant {
        agent: "agent.execute".to_string(),
        action,
        resource: RESOURCE.to_string(),
        valid_from: from,
        valid_until: until,
        max_amount,
    }
}

fn request<'a>(
    action: Action,
    step: Step,
    amount: Option<u64>,
    prerequisites: &'a [String],
) -> Request<'a> {
    Request {
        agent: "agent.execute",
        action,
        resource: RESOURCE,
        step,
        amount,
        prerequisites,
    }
}

fn world_with(grant: Grant) -> World {
    let mut world = World::default();
    world.policy.grant(grant);
    world
}

#[test]
fn allowed_within_authority() {
    let mut world = world_with(grant(Action::Execute, 0, 100, Some(500)));
    let none: Vec<String> = Vec::new();
    let decision = world.attempt(&request(Action::Execute, 3, Some(400), &none));
    assert!(decision.allowed);
    assert_eq!(decision.reason, Reason::Granted);
}

#[test]
fn deny_by_default_for_unknown_action() {
    let mut world = world_with(grant(Action::Execute, 0, 100, Some(500)));
    let none: Vec<String> = Vec::new();
    let decision = world.attempt(&request(Action::Publish, 3, None, &none));
    assert!(!decision.allowed);
    assert_eq!(decision.reason, Reason::NotGranted);
}

#[test]
fn expired_grant_is_denied() {
    let mut world = world_with(grant(Action::Execute, 0, 5, Some(500)));
    let none: Vec<String> = Vec::new();
    let decision = world.attempt(&request(Action::Execute, 9, Some(100), &none));
    assert!(!decision.allowed);
    assert_eq!(decision.reason, Reason::Expired { until: 5 });
}

#[test]
fn not_yet_valid_grant_is_denied() {
    let mut world = world_with(grant(Action::Execute, 5, 100, Some(500)));
    let none: Vec<String> = Vec::new();
    let decision = world.attempt(&request(Action::Execute, 3, Some(100), &none));
    assert!(!decision.allowed);
    assert_eq!(decision.reason, Reason::NotYetValid { from: 5 });
}

#[test]
fn exceeds_limit_is_denied() {
    let mut world = world_with(grant(Action::Execute, 0, 100, Some(500)));
    let none: Vec<String> = Vec::new();
    let decision = world.attempt(&request(Action::Execute, 3, Some(900), &none));
    assert!(!decision.allowed);
    assert_eq!(
        decision.reason,
        Reason::ExceedsLimit {
            limit: 500,
            requested: 900
        }
    );
}

#[test]
fn missing_prerequisite_is_denied() {
    let mut world = world_with(grant(Action::Execute, 0, 100, Some(500)));
    let prerequisites = vec![fact(Action::Verify, RESOURCE)];
    let decision = world.attempt(&request(Action::Execute, 3, Some(100), &prerequisites));
    assert!(!decision.allowed);
    assert_eq!(
        decision.reason,
        Reason::PrerequisiteMissing {
            fact: fact(Action::Verify, RESOURCE)
        }
    );
}

#[test]
fn allowed_action_establishes_fact() {
    let mut world = World::default();
    world.policy.grant(Grant {
        agent: "agent.verify".to_string(),
        action: Action::Verify,
        resource: RESOURCE.to_string(),
        valid_from: 0,
        valid_until: 100,
        max_amount: None,
    });
    world
        .policy
        .grant(grant(Action::Execute, 0, 100, Some(500)));

    let none: Vec<String> = Vec::new();
    let verify = Request {
        agent: "agent.verify",
        action: Action::Verify,
        resource: RESOURCE,
        step: 1,
        amount: None,
        prerequisites: &none,
    };
    assert!(world.attempt(&verify).allowed);
    assert!(world.has_fact(Action::Verify, RESOURCE));

    let prerequisites = vec![fact(Action::Verify, RESOURCE)];
    let execute = request(Action::Execute, 2, Some(100), &prerequisites);
    let decision = world.attempt(&execute);
    assert!(decision.allowed, "{}", decision.reason);
}

#[test]
fn denied_attempts_are_recorded() {
    let mut world = world_with(grant(Action::Execute, 0, 100, Some(500)));
    let none: Vec<String> = Vec::new();
    world.attempt(&request(Action::Execute, 3, Some(900), &none));
    let entries = world.ledger.entries();
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].allowed);
    assert!(entries[0].reason.contains("exceeds limit"));
}

#[test]
fn intact_ledger_verifies() {
    let mut world = world_with(grant(Action::Execute, 0, 100, Some(500)));
    let none: Vec<String> = Vec::new();
    world.attempt(&request(Action::Execute, 3, Some(100), &none));
    world.attempt(&request(Action::Execute, 4, Some(100), &none));
    assert_eq!(world.ledger.verify(), Ok(()));
    let sequences: Vec<u64> = world.ledger.entries().iter().map(|e| e.sequence).collect();
    assert_eq!(sequences, [0, 1]);
}

#[test]
fn tampering_is_detected() {
    let mut world = world_with(grant(Action::Execute, 0, 100, Some(500)));
    let none: Vec<String> = Vec::new();
    for step in 0..3 {
        world.attempt(&request(Action::Execute, step, Some(100), &none));
    }
    assert!(world.ledger.inject_tamper(1));
    assert_eq!(
        world.ledger.verify(),
        Err(Tamper::ChecksumMismatch { sequence: 1 })
    );
}
