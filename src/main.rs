use governed_autonomy_lab::*;
use std::env;

const RESOURCE: &str = "order:1042";

fn main() {
    if let Err(message) = run() {
        eprintln!("error: {message}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut scenario = String::from("all");
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--scenario" => scenario = args.next().ok_or("--scenario needs a value")?,
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    println!("{SCOPE}");
    if scenario == "all" {
        for name in [
            "allow",
            "deny-scope",
            "expiry",
            "limit",
            "prerequisite",
            "tamper",
        ] {
            run_case(name)?;
        }
    } else {
        run_case(&scenario)?;
    }
    Ok(())
}

fn run_case(name: &str) -> Result<(), String> {
    println!("\nscenario: {name}");
    match name {
        "allow" => {
            let world = allow_flow(true);
            print_status(&world);
        }
        "deny-scope" => deny_scope(),
        "expiry" => expiry(),
        "limit" => limit(),
        "prerequisite" => prerequisite(),
        "tamper" => tamper(),
        other => return Err(format!("unknown scenario: {other}")),
    }
    Ok(())
}

fn grant(
    agent: &str,
    action: Action,
    resource: &str,
    from: Step,
    until: Step,
    max_amount: Option<u64>,
) -> Grant {
    Grant {
        agent: agent.to_string(),
        action,
        resource: resource.to_string(),
        valid_from: from,
        valid_until: until,
        max_amount,
    }
}

fn baseline() -> World {
    let mut world = World::default();
    world.policy.grant(grant(
        "agent.intake",
        Action::Propose,
        RESOURCE,
        0,
        100,
        None,
    ));
    world.policy.grant(grant(
        "agent.verify",
        Action::Verify,
        RESOURCE,
        0,
        100,
        None,
    ));
    world.policy.grant(grant(
        "agent.execute",
        Action::Execute,
        RESOURCE,
        0,
        100,
        Some(500),
    ));
    world
}

/// Propose, verify, execute. Prints each decision when `verbose`.
fn allow_flow(verbose: bool) -> World {
    let mut world = baseline();
    let none: Vec<String> = Vec::new();
    let propose = vec![fact(Action::Propose, RESOURCE)];
    let execute = vec![
        fact(Action::Propose, RESOURCE),
        fact(Action::Verify, RESOURCE),
    ];
    let steps: [(&str, Action, Option<u64>, &[String]); 3] = [
        ("agent.intake", Action::Propose, None, none.as_slice()),
        ("agent.verify", Action::Verify, None, propose.as_slice()),
        (
            "agent.execute",
            Action::Execute,
            Some(400),
            execute.as_slice(),
        ),
    ];
    for (index, (agent, action, amount, prerequisites)) in steps.iter().enumerate() {
        let request = Request {
            agent,
            action: *action,
            resource: RESOURCE,
            step: index as Step + 1,
            amount: *amount,
            prerequisites,
        };
        let decision = world.attempt(&request);
        if verbose {
            println!("{}", line(index, &request, &decision));
        }
    }
    world
}

fn deny_scope() {
    let mut world = baseline();
    let none: Vec<String> = Vec::new();
    let request = Request {
        agent: "agent.execute",
        action: Action::Execute,
        resource: "order:9999",
        step: 3,
        amount: Some(10),
        prerequisites: &none,
    };
    let decision = world.attempt(&request);
    println!("{}", line(0, &request, &decision));
    print_status(&world);
}

fn expiry() {
    let mut world = World::default();
    world.policy.grant(grant(
        "agent.execute",
        Action::Execute,
        RESOURCE,
        0,
        5,
        Some(500),
    ));
    let none: Vec<String> = Vec::new();
    let request = Request {
        agent: "agent.execute",
        action: Action::Execute,
        resource: RESOURCE,
        step: 9,
        amount: Some(100),
        prerequisites: &none,
    };
    let decision = world.attempt(&request);
    println!("{}", line(0, &request, &decision));
    print_status(&world);
}

fn limit() {
    let mut world = World::default();
    world.policy.grant(grant(
        "agent.execute",
        Action::Execute,
        RESOURCE,
        0,
        100,
        Some(500),
    ));
    let none: Vec<String> = Vec::new();
    let request = Request {
        agent: "agent.execute",
        action: Action::Execute,
        resource: RESOURCE,
        step: 3,
        amount: Some(900),
        prerequisites: &none,
    };
    let decision = world.attempt(&request);
    println!("{}", line(0, &request, &decision));
    print_status(&world);
}

fn prerequisite() {
    let mut world = World::default();
    world.policy.grant(grant(
        "agent.intake",
        Action::Propose,
        RESOURCE,
        0,
        100,
        None,
    ));
    world.policy.grant(grant(
        "agent.execute",
        Action::Execute,
        RESOURCE,
        0,
        100,
        Some(500),
    ));
    let none: Vec<String> = Vec::new();
    let propose = Request {
        agent: "agent.intake",
        action: Action::Propose,
        resource: RESOURCE,
        step: 1,
        amount: None,
        prerequisites: &none,
    };
    let proposed = world.attempt(&propose);
    println!("{}", line(0, &propose, &proposed));

    let execute = vec![
        fact(Action::Propose, RESOURCE),
        fact(Action::Verify, RESOURCE),
    ];
    let request = Request {
        agent: "agent.execute",
        action: Action::Execute,
        resource: RESOURCE,
        step: 3,
        amount: Some(100),
        prerequisites: &execute,
    };
    let decision = world.attempt(&request);
    println!("{}", line(1, &request, &decision));
    print_status(&world);
}

fn tamper() {
    let mut world = allow_flow(false);
    let edited = world.ledger.inject_tamper(1);
    let verdict = match world.ledger.verify() {
        Ok(()) => "ok".to_string(),
        Err(error) => format!("TAMPERED ({error})"),
    };
    println!("  edited an entry: {edited}");
    println!("  ledger verify: {verdict}");
}

fn line(index: usize, request: &Request<'_>, decision: &Decision) -> String {
    let verdict = if decision.allowed { "allow" } else { "deny " };
    let amount = request
        .amount
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_string());
    format!(
        "  [{index}] step {:>2}  {:<15} {:<8} {:<12} amount={amount:<5} -> {verdict}  {}",
        request.step, request.agent, request.action, request.resource, decision.reason
    )
}

fn print_status(world: &World) {
    let verdict = match world.ledger.verify() {
        Ok(()) => "ok".to_string(),
        Err(error) => format!("TAMPERED ({error})"),
    };
    let count = world.ledger.entries().len();
    let noun = if count == 1 { "entry" } else { "entries" };
    println!("  ledger: {count} {noun}; verify: {verdict}");
}

fn print_help() {
    println!("governed-autonomy-lab [--scenario NAME]");
    println!("scenarios: allow, deny-scope, expiry, limit, prerequisite, tamper, all");
}
