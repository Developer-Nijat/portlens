//! Integration tests against the real Windows Defender Firewall. They only read, or ask
//! for operations that are refused before anything is changed.
#![cfg(windows)]

use portlens_core::firewall::{FwProfile, HelperOp, HelperOutcome};

#[test]
fn reads_profiles_and_rules_as_a_standard_user() {
    let fw = portlens_platform::firewall_provider();
    let raw = fw.read().expect("firewall read");
    assert_eq!(raw.profiles.len(), 3);
    for p in FwProfile::ALL {
        assert!(raw.profiles.iter().any(|s| s.profile == p));
    }
    assert!(
        raw.profiles.iter().any(|p| p.active),
        "some profile is in use"
    );
    // Every Windows installation ships hundreds of rules.
    assert!(raw.rules.len() > 50, "only {} rules", raw.rules.len());
    assert!(raw.rules.iter().all(|r| !r.name.is_empty()));
    assert!(raw.rules.iter().all(|r| !r.profiles.is_empty()));
}

#[test]
fn looks_up_a_rule_by_name() {
    let fw = portlens_platform::firewall_provider();
    let raw = fw.read().expect("firewall read");
    // Store-app rules carry indirect names ("@{...}") that INetFwRules::Item cannot
    // resolve; PortLens rules always have plain names.
    let first = raw
        .rules
        .iter()
        .find(|r| !r.name.starts_with('@'))
        .expect("a plain-named rule");
    let found = fw.rule(&first.name).expect("lookup").expect("exists");
    assert_eq!(found.name, first.name);
    assert!(
        fw.rule("PortLens - this rule does not exist [0]")
            .expect("lookup")
            .is_none()
    );
}

#[test]
fn helper_logic_refuses_foreign_and_unknown_rules() {
    // A name outside the PortLens prefix never passes validation.
    let foreign = HelperOp::Remove {
        name: "Core Networking - DNS (UDP-Out)".into(),
    };
    assert_eq!(
        portlens_platform::firewall_apply(&foreign),
        HelperOutcome::Invalid
    );
    // A PortLens name that does not exist is reported, not created.
    let missing = HelperOp::SetEnabled {
        name: "PortLens - this rule does not exist [0]".into(),
        enabled: false,
    };
    assert_eq!(
        portlens_platform::firewall_apply(&missing),
        HelperOutcome::NotFound
    );
}
