//! Firewall engine: reads the firewall state and runs confirmed changes on PortLens rules.
//!
//! A new rule is created in two steps. [`FirewallEngine::preview`] builds the exact rule and
//! keeps it for a short time; [`FirewallEngine::create`] runs only a rule that was
//! previewed, by name, so what Windows receives is exactly what the user confirmed. Every
//! change is verified by reading the rule back; a change Windows reports as done but that
//! does not read back as requested is returned as unverified, never as success.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::firewall::{
    FirewallChangeResult, FirewallOperation, FirewallRule, FirewallSnapshot, FwDirection,
    FwProfile, HelperOp, HelperOutcome, ResolvedTarget, RulePreview, RuleSpec, matches_spec,
    preview,
};
use portlens_core::ports::FirewallProvider;
use portlens_core::privacy::Availability;

/// How long a preview can be confirmed.
pub const PREVIEW_TTL_MS: i64 = 5 * 60_000;

pub struct FirewallEngine {
    provider: Arc<dyn FirewallProvider>,
    latest: RwLock<Option<Arc<FirewallSnapshot>>>,
    pending: Mutex<HashMap<String, (RuleSpec, i64)>>,
}

fn outcome_error(outcome: HelperOutcome) -> Option<AppError> {
    let (code, msg) = match outcome {
        HelperOutcome::Done => return None,
        HelperOutcome::AccessDenied => (
            ErrorCode::FirewallAccessDenied,
            "Windows denied the firewall change",
        ),
        HelperOutcome::NotOwned => (
            ErrorCode::FirewallAccessDenied,
            "PortLens only changes rules it created",
        ),
        HelperOutcome::NotFound => (
            ErrorCode::FirewallRuleCreationFailed,
            "The rule no longer exists",
        ),
        HelperOutcome::AlreadyExists => (
            ErrorCode::FirewallRuleCreationFailed,
            "A rule with this name already exists",
        ),
        HelperOutcome::Invalid => (
            ErrorCode::FirewallRuleCreationFailed,
            "The firewall helper rejected the request",
        ),
        HelperOutcome::Failed => (
            ErrorCode::FirewallRuleCreationFailed,
            "Windows Firewall reported an error",
        ),
    };
    Some(AppError::new(code, msg))
}

impl FirewallEngine {
    pub fn new(provider: Arc<dyn FirewallProvider>) -> Self {
        Self {
            provider,
            latest: RwLock::new(None),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn latest(&self) -> Option<Arc<FirewallSnapshot>> {
        self.latest.read().clone()
    }

    /// Reads profiles and rules. A failure is reported in the snapshot, with no rules.
    pub fn refresh(&self, now_ms: i64) -> Arc<FirewallSnapshot> {
        let snap = match self.provider.read() {
            Ok(raw) => FirewallSnapshot {
                availability: Availability::Available,
                detail: None,
                profiles: raw.profiles,
                rules: raw.rules,
                unreadable_rules: raw.unreadable_rules,
                collected_at_ms: now_ms,
            },
            Err(e) => FirewallSnapshot {
                availability: if e.code == ErrorCode::FirewallAccessDenied {
                    Availability::AccessDenied
                } else {
                    Availability::Failed
                },
                detail: Some(match &e.detail {
                    Some(d) => format!("{} ({d})", e.message),
                    None => e.message.clone(),
                }),
                profiles: Vec::new(),
                rules: Vec::new(),
                unreadable_rules: 0,
                collected_at_ms: now_ms,
            },
        };
        let snap = Arc::new(snap);
        *self.latest.write() = Some(snap.clone());
        snap
    }

    /// Builds the rule for `target` and keeps it until confirmed or expired.
    pub fn preview(
        &self,
        target: &ResolvedTarget,
        direction: FwDirection,
        profiles: &[FwProfile],
        now_ms: i64,
    ) -> AppResult<RulePreview> {
        let spec = RuleSpec::block(target, direction, profiles, now_ms);
        spec.validate().map_err(AppError::invalid_input)?;
        let expires = now_ms + PREVIEW_TTL_MS;
        let mut pending = self.pending.lock();
        pending.retain(|_, (_, exp)| *exp > now_ms);
        pending.insert(spec.name.clone(), (spec.clone(), expires));
        Ok(preview(spec, target, expires))
    }

    /// One rule as Windows reports it now.
    pub fn provider_rule(&self, name: &str) -> AppResult<Option<FirewallRule>> {
        self.provider.rule(name)
    }

    /// False when the elevated helper is not installed next to the app.
    pub fn helper_available(&self) -> bool {
        self.provider.helper_available()
    }

    /// The rule a preview is waiting to create, if it has not expired.
    pub fn pending_spec(&self, name: &str, now_ms: i64) -> Option<RuleSpec> {
        self.pending
            .lock()
            .get(name)
            .filter(|(_, exp)| *exp > now_ms)
            .map(|(s, _)| s.clone())
    }

    /// Creates a previewed rule (by its name) and verifies it.
    pub fn create(&self, name: &str, now_ms: i64) -> AppResult<FirewallChangeResult> {
        let spec = match self.pending.lock().remove(name) {
            Some((spec, exp)) if exp > now_ms => spec,
            _ => {
                return Err(AppError::invalid_input(
                    "This confirmation has expired or was already used; review the rule again",
                ));
            }
        };
        let outcome = self
            .provider
            .apply_elevated(&HelperOp::Create { spec: spec.clone() })?;
        if let Some(e) = outcome_error(outcome) {
            return Err(e);
        }
        let rule = self.provider.rule(&spec.name)?;
        let verified = rule.as_ref().is_some_and(|r| matches_spec(r, &spec));
        Ok(FirewallChangeResult {
            operation: FirewallOperation::Create,
            rule_name: spec.name,
            message: if verified {
                "The rule was created and Windows reports it as requested.".into()
            } else if rule.is_none() {
                "Windows reported success, but the rule could not be read back.".into()
            } else {
                "The rule was created, but Windows reports it differently than requested.".into()
            },
            verified,
            rule,
        })
    }

    fn owned_rule(&self, name: &str) -> AppResult<FirewallRule> {
        match self.provider.rule(name)? {
            Some(r) if r.owned => Ok(r),
            Some(_) => Err(AppError::new(
                ErrorCode::FirewallAccessDenied,
                "PortLens only changes rules it created",
            )),
            None => Err(AppError::new(
                ErrorCode::FirewallRuleCreationFailed,
                "The rule no longer exists",
            )),
        }
    }

    /// Enables or disables a PortLens rule and verifies it.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> AppResult<FirewallChangeResult> {
        self.owned_rule(name)?;
        let outcome = self.provider.apply_elevated(&HelperOp::SetEnabled {
            name: name.to_string(),
            enabled,
        })?;
        if let Some(e) = outcome_error(outcome) {
            return Err(e);
        }
        let rule = self.provider.rule(name)?;
        let verified = rule.as_ref().is_some_and(|r| r.enabled == enabled);
        Ok(FirewallChangeResult {
            operation: if enabled {
                FirewallOperation::Enable
            } else {
                FirewallOperation::Disable
            },
            rule_name: name.to_string(),
            message: if verified {
                format!(
                    "The rule is now {}.",
                    if enabled { "enabled" } else { "disabled" }
                )
            } else {
                "Windows reported success, but the rule does not read back as requested.".into()
            },
            verified,
            rule,
        })
    }

    /// Removes a PortLens rule and verifies it is gone.
    pub fn remove(&self, name: &str) -> AppResult<FirewallChangeResult> {
        self.owned_rule(name)?;
        let outcome = self.provider.apply_elevated(&HelperOp::Remove {
            name: name.to_string(),
        })?;
        if let Some(e) = outcome_error(outcome) {
            return Err(e);
        }
        let rule = self.provider.rule(name)?;
        let verified = rule.is_none();
        Ok(FirewallChangeResult {
            operation: FirewallOperation::Remove,
            rule_name: name.to_string(),
            message: if verified {
                "The rule was removed.".into()
            } else {
                "Windows reported success, but the rule is still present.".into()
            },
            verified,
            rule,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use portlens_core::firewall::{
        FwAction, PORTLENS_GROUP, PortProtocol, RawFirewall, is_portlens_rule,
    };

    /// Applies helper operations to an in-memory rule list, like the real helper would.
    #[derive(Default)]
    struct FakeFirewall {
        rules: Mutex<Vec<FirewallRule>>,
        /// Report success without changing anything (to test verification).
        lie: Mutex<bool>,
        declined: Mutex<bool>,
        applied: Mutex<Vec<HelperOp>>,
    }

    fn to_rule(spec: &RuleSpec) -> FirewallRule {
        FirewallRule {
            name: spec.name.clone(),
            description: Some(spec.description.clone()),
            application: spec.application.clone(),
            service: None,
            protocol: spec
                .protocol
                .map_or("Any".to_string(), |p| p.label().to_string()),
            local_ports: spec.local_port.map(|p| p.to_string()),
            remote_ports: None,
            local_addresses: None,
            remote_addresses: spec.remote_address.clone(),
            direction: spec.direction,
            action: FwAction::Block,
            enabled: true,
            profiles: spec.profiles.clone(),
            grouping: Some(PORTLENS_GROUP.into()),
            owned: true,
        }
    }

    impl FirewallProvider for FakeFirewall {
        fn read(&self) -> AppResult<RawFirewall> {
            Ok(RawFirewall {
                profiles: Vec::new(),
                rules: self.rules.lock().clone(),
                unreadable_rules: 0,
            })
        }
        fn rule(&self, name: &str) -> AppResult<Option<FirewallRule>> {
            Ok(self.rules.lock().iter().find(|r| r.name == name).cloned())
        }
        fn helper_available(&self) -> bool {
            true
        }
        fn apply_elevated(&self, op: &HelperOp) -> AppResult<HelperOutcome> {
            if *self.declined.lock() {
                return Err(AppError::new(
                    ErrorCode::FirewallAccessDenied,
                    "Administrator approval was declined; nothing was changed",
                ));
            }
            self.applied.lock().push(op.clone());
            if *self.lie.lock() {
                return Ok(HelperOutcome::Done);
            }
            let mut rules = self.rules.lock();
            let pos = rules.iter().position(|r| r.name == op.rule_name());
            Ok(match op {
                HelperOp::Create { spec } => {
                    if pos.is_some() {
                        HelperOutcome::AlreadyExists
                    } else {
                        rules.push(to_rule(spec));
                        HelperOutcome::Done
                    }
                }
                HelperOp::SetEnabled { enabled, .. } => match pos {
                    Some(i) if is_portlens_rule(&rules[i].name, rules[i].grouping.as_deref()) => {
                        rules[i].enabled = *enabled;
                        HelperOutcome::Done
                    }
                    Some(_) => HelperOutcome::NotOwned,
                    None => HelperOutcome::NotFound,
                },
                HelperOp::Remove { .. } => match pos {
                    Some(i) if is_portlens_rule(&rules[i].name, rules[i].grouping.as_deref()) => {
                        rules.remove(i);
                        HelperOutcome::Done
                    }
                    Some(_) => HelperOutcome::NotOwned,
                    None => HelperOutcome::NotFound,
                },
            })
        }
    }

    fn engine() -> (Arc<FakeFirewall>, FirewallEngine) {
        let fake = Arc::new(FakeFirewall::default());
        (fake.clone(), FirewallEngine::new(fake))
    }

    fn port(p: u16) -> ResolvedTarget {
        ResolvedTarget::LocalPort {
            protocol: PortProtocol::Tcp,
            port: p,
        }
    }

    #[test]
    fn only_a_previewed_rule_can_be_created_and_only_once() {
        let (fake, e) = engine();
        assert!(e.create("PortLens - Block x [1]", 0).is_err());
        let p = e
            .preview(&port(8080), FwDirection::Inbound, &[], 1_000)
            .unwrap();
        let r = e.create(&p.spec.name, 2_000).unwrap();
        assert!(r.verified, "{}", r.message);
        assert_eq!(fake.applied.lock().len(), 1);
        assert!(e.create(&p.spec.name, 3_000).is_err(), "second use");
    }

    #[test]
    fn an_expired_preview_is_refused_without_touching_the_firewall() {
        let (fake, e) = engine();
        let p = e
            .preview(&port(8080), FwDirection::Inbound, &[], 0)
            .unwrap();
        assert!(e.create(&p.spec.name, PREVIEW_TTL_MS + 1).is_err());
        assert!(fake.applied.lock().is_empty());
    }

    #[test]
    fn invalid_targets_are_rejected_at_preview() {
        let (_, e) = engine();
        let outbound_port = e.preview(&port(80), FwDirection::Outbound, &[], 0);
        assert!(outbound_port.is_err());
        let relative = ResolvedTarget::Application {
            path: "tool.exe".into(),
        };
        assert!(e.preview(&relative, FwDirection::Outbound, &[], 0).is_err());
    }

    #[test]
    fn success_without_the_rule_reading_back_is_unverified() {
        let (fake, e) = engine();
        *fake.lie.lock() = true;
        let p = e
            .preview(&port(9000), FwDirection::Inbound, &[], 0)
            .unwrap();
        let r = e.create(&p.spec.name, 1).unwrap();
        assert!(!r.verified);
        assert!(r.message.contains("could not be read back"));
    }

    #[test]
    fn declined_elevation_is_an_error_and_changes_nothing() {
        let (fake, e) = engine();
        *fake.declined.lock() = true;
        let p = e
            .preview(&port(9000), FwDirection::Inbound, &[], 0)
            .unwrap();
        let err = e.create(&p.spec.name, 1).unwrap_err();
        assert_eq!(err.code, ErrorCode::FirewallAccessDenied);
        assert!(fake.rules.lock().is_empty());
    }

    #[test]
    fn enable_disable_and_remove_are_verified_and_limited_to_owned_rules() {
        let (fake, e) = engine();
        let p = e
            .preview(&port(7000), FwDirection::Inbound, &[], 0)
            .unwrap();
        let name = e.create(&p.spec.name, 1).unwrap().rule_name;

        let r = e.set_enabled(&name, false).unwrap();
        assert!(r.verified && r.operation == FirewallOperation::Disable);
        assert!(!fake.rules.lock()[0].enabled);

        let r = e.remove(&name).unwrap();
        assert!(r.verified && r.rule.is_none());

        // A Windows rule is never touched, not even sent to the helper.
        let mut foreign = to_rule(&p.spec);
        foreign.name = "Core Networking - DNS (UDP-Out)".into();
        foreign.grouping = Some("@FirewallAPI.dll,-25000".into());
        foreign.owned = false;
        fake.rules.lock().push(foreign);
        let before = fake.applied.lock().len();
        let err = e.remove("Core Networking - DNS (UDP-Out)").unwrap_err();
        assert_eq!(err.code, ErrorCode::FirewallAccessDenied);
        assert!(
            e.set_enabled("Core Networking - DNS (UDP-Out)", false)
                .is_err()
        );
        assert_eq!(fake.applied.lock().len(), before);
        assert!(e.remove("PortLens - gone [x]").is_err());
    }

    #[test]
    fn read_failures_are_reported_in_the_snapshot() {
        struct Broken;
        impl FirewallProvider for Broken {
            fn read(&self) -> AppResult<RawFirewall> {
                Err(AppError::new(ErrorCode::FirewallAccessDenied, "denied"))
            }
            fn rule(&self, _: &str) -> AppResult<Option<FirewallRule>> {
                Ok(None)
            }
            fn helper_available(&self) -> bool {
                false
            }
            fn apply_elevated(&self, _: &HelperOp) -> AppResult<HelperOutcome> {
                Ok(HelperOutcome::Failed)
            }
        }
        let e = FirewallEngine::new(Arc::new(Broken));
        let s = e.refresh(5);
        assert_eq!(s.availability, Availability::AccessDenied);
        assert!(s.rules.is_empty());
        assert_eq!(e.latest().unwrap().collected_at_ms, 5);
    }
}
