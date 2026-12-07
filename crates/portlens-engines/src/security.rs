//! Rule engine (SEC-001 to SEC-006).
//!
//! The scheduler pushes observations (new connections, new listeners, startup changes)
//! with the owning process already resolved. `evaluate` turns them into findings:
//! - Observations whose executable has no signature result yet wait up to
//!   [`SIGNATURE_WAIT_MS`] so an unsigned program is not missed just because hashing was
//!   still queued; after that they are judged without signature facts.
//! - The same rule and subject is raised at most once per [`RAISE_INTERVAL_MS`]; storage adds
//!   further occurrences to the active alert.
//! - Subjects the user trusted are never raised again.

use std::collections::{HashMap, HashSet, VecDeque};

use parking_lot::Mutex;
use portlens_core::network::{Direction, Protocol};
use portlens_core::privacy::{StartupChange, StartupChangeKind};
use portlens_core::security::{
    Evidence, Finding, RiskSignal, RuleId, Severity, risk_score, weights, writable_location,
};
use portlens_core::signature::{SignatureInfo, SignatureStatus};

pub const SIGNATURE_WAIT_MS: i64 = 5 * 60_000;
pub const RAISE_INTERVAL_MS: i64 = 10 * 60_000;
/// SEC-004: new connections by one program within the window.
pub const BURST_THRESHOLD: usize = 30;
pub const BURST_WINDOW_MS: i64 = 60_000;
/// SEC-006: a program's listening profile counts as established after this long.
pub const PROFILE_MIN_AGE_MS: i64 = 24 * 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnKind {
    Connect,
    Listen,
}

/// A new connection or listener, with its owner resolved by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnObservation {
    pub kind: ConnKind,
    pub fingerprint: String,
    pub protocol: Protocol,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub direction: Direction,
    pub pid: u32,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub process_created_at_ms: Option<i64>,
    pub observed_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    Connection(ConnObservation),
    Startup(StartupChange),
}

impl Observation {
    fn observed_at(&self) -> i64 {
        match self {
            Self::Connection(c) => c.observed_at_ms,
            Self::Startup(s) => s.detected_at_ms,
        }
    }
    fn executable(&self) -> Option<&str> {
        match self {
            Self::Connection(c) => c.executable_path.as_deref(),
            Self::Startup(s) => s.executable_path.as_deref(),
        }
    }
}

/// Listening history of one executable (SEC-006).
#[derive(Debug, Clone, Default)]
pub struct ListenProfile {
    pub first_seen_ms: i64,
    pub ports: HashSet<(Protocol, u16)>,
}

#[derive(Default)]
struct State {
    pending: VecDeque<Observation>,
    bursts: HashMap<String, VecDeque<i64>>,
    profiles: HashMap<String, ListenProfile>,
    trusted: HashSet<(RuleId, String)>,
    last_raised: HashMap<(RuleId, String), i64>,
}

pub struct SecurityEngine {
    /// Processes created at or after this time count as "new" (SEC-002).
    started_at_ms: i64,
    state: Mutex<State>,
}

/// Result of one evaluation pass.
#[derive(Debug, Default)]
pub struct Evaluation {
    pub findings: Vec<Finding>,
    /// Executables whose signature is awaited; the caller should check them first.
    pub awaiting_signature: Vec<String>,
}

fn key(path: &str) -> String {
    path.to_lowercase()
}

fn is_loopback(addr: &str) -> bool {
    addr.starts_with("127.") || addr == "::1"
}

fn display_name(o: &ConnObservation) -> String {
    o.process_name
        .clone()
        .or_else(|| o.executable_path.clone())
        .unwrap_or_else(|| format!("PID {}", o.pid))
}

fn endpoint(addr: &str, port: u16) -> String {
    if addr.contains(':') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

/// Signature facts as signals. `None` = not checked (no signal either way).
pub(crate) fn signature_signals(sig: Option<&SignatureInfo>, out: &mut Vec<RiskSignal>) {
    let Some(sig) = sig else { return };
    match sig.status {
        SignatureStatus::Unsigned => out.push(RiskSignal::new(
            "Executable is not signed",
            weights::UNSIGNED,
        )),
        SignatureStatus::Invalid => out.push(RiskSignal::new(
            "Signature is broken: the file changed after signing",
            weights::INVALID_SIGNATURE,
        )),
        SignatureStatus::Untrusted | SignatureStatus::Revoked => out.push(RiskSignal::new(
            "Signing certificate is not trusted on this PC",
            weights::UNTRUSTED_SIGNATURE,
        )),
        SignatureStatus::Valid => {
            if let Some(p) = &sig.publisher {
                out.push(RiskSignal::new(
                    format!("Verified publisher: {p}"),
                    weights::VERIFIED_PUBLISHER,
                ));
            }
        }
        _ => {}
    }
}

fn signature_evidence(sig: Option<&SignatureInfo>, ev: &mut Vec<Evidence>) {
    match sig {
        Some(s) => {
            ev.push(Evidence::new("Signature", s.status.as_str()));
            if let Some(p) = &s.publisher {
                ev.push(Evidence::new("Publisher", p.clone()));
            }
        }
        None => ev.push(Evidence::new("Signature", "not checked yet")),
    }
}

pub(crate) fn location_signal(path: Option<&str>, out: &mut Vec<RiskSignal>) {
    if let Some(where_) = path.and_then(writable_location) {
        out.push(RiskSignal::new(
            format!("Runs from {where_}"),
            weights::WRITABLE_LOCATION,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn finding(
    rule: RuleId,
    subject: String,
    title: String,
    explanation: String,
    suggested_action: &str,
    signals: Vec<RiskSignal>,
    evidence: Vec<Evidence>,
    pid: Option<u32>,
    created: Option<i64>,
    at: i64,
) -> Finding {
    let score = risk_score(rule, &signals);
    Finding {
        rule,
        subject,
        title,
        explanation,
        suggested_action: suggested_action.to_string(),
        signals,
        score,
        severity: Severity::from_score(score),
        evidence,
        pid,
        process_created_at_ms: created,
        occurred_at_ms: at,
    }
}

fn conn_evidence(o: &ConnObservation) -> Vec<Evidence> {
    let mut ev = vec![
        Evidence::new("Process", format!("{} (PID {})", display_name(o), o.pid)),
        Evidence::new(
            "Executable",
            o.executable_path
                .clone()
                .unwrap_or_else(|| "not available".into()),
        ),
        Evidence::new("Protocol", o.protocol.as_str()),
        Evidence::new("Local", endpoint(&o.local_address, o.local_port)),
    ];
    if let Some(r) = &o.remote_address {
        ev.push(Evidence::new(
            "Remote",
            endpoint(r, o.remote_port.unwrap_or(0)),
        ));
    }
    ev
}

const ACTION_CHECK_PROGRAM: &str = "Check that you recognise this program and expected it to use the network. If not, look up its publisher and file location, and consider a firewall block rule for it.";
const ACTION_CHECK_LISTENER: &str = "Check whether you started a program that serves other devices (development server, game, sharing). If not, find out what installed it; a firewall rule can block inbound traffic to the port.";
const ACTION_CHECK_STARTUP: &str = "Check that you installed or enabled this program recently. If not, disable it in Settings > Apps > Startup or Task Scheduler and look up its publisher.";

impl SecurityEngine {
    pub fn new(started_at_ms: i64) -> Self {
        Self {
            started_at_ms,
            state: Mutex::new(State::default()),
        }
    }

    pub fn observe(&self, obs: impl IntoIterator<Item = Observation>) {
        self.state.lock().pending.extend(obs);
    }

    pub fn pending(&self) -> usize {
        self.state.lock().pending.len()
    }

    /// Loads the listening history per executable path (SEC-006).
    pub fn seed_profiles(&self, profiles: impl IntoIterator<Item = (String, ListenProfile)>) {
        let mut st = self.state.lock();
        for (path, p) in profiles {
            st.profiles.insert(key(&path), p);
        }
    }

    pub fn set_trusted(&self, trusted: impl IntoIterator<Item = (RuleId, String)>) {
        self.state.lock().trusted = trusted.into_iter().collect();
    }

    pub fn trust(&self, rule: RuleId, subject: String) {
        self.state.lock().trusted.insert((rule, subject));
    }

    pub fn untrust(&self, rule: RuleId, subject: &str) {
        self.state
            .lock()
            .trusted
            .remove(&(rule, subject.to_string()));
    }

    /// Evaluates queued observations. `signature` returns the cached result for a path.
    pub fn evaluate(
        &self,
        now_ms: i64,
        signature: &dyn Fn(&str) -> Option<SignatureInfo>,
    ) -> Evaluation {
        let mut st = self.state.lock();
        let mut out = Evaluation::default();
        let queue: Vec<Observation> = st.pending.drain(..).collect();
        for obs in queue {
            let sig = obs.executable().and_then(signature);
            if sig.is_none()
                && let Some(path) = obs.executable()
                && now_ms - obs.observed_at() < SIGNATURE_WAIT_MS
            {
                out.awaiting_signature.push(path.to_string());
                st.pending.push_back(obs);
                continue;
            }
            let mut found = Vec::new();
            match &obs {
                Observation::Connection(c) => {
                    self.connection_rules(&mut st, c, sig.as_ref(), &mut found)
                }
                Observation::Startup(s) => startup_rule(s, sig.as_ref(), &mut found),
            }
            for f in found {
                let k = (f.rule, f.subject.clone());
                if st.trusted.contains(&k) {
                    continue;
                }
                if st
                    .last_raised
                    .get(&k)
                    .is_some_and(|&t| f.occurred_at_ms - t < RAISE_INTERVAL_MS)
                {
                    continue;
                }
                st.last_raised.insert(k, f.occurred_at_ms);
                out.findings.push(f);
            }
        }
        // Burst windows and raise times are bounded by time.
        st.bursts.retain(|_, q| {
            while q.front().is_some_and(|&t| now_ms - t > BURST_WINDOW_MS) {
                q.pop_front();
            }
            !q.is_empty()
        });
        st.last_raised
            .retain(|_, t| now_ms - *t < RAISE_INTERVAL_MS);
        out.awaiting_signature.sort();
        out.awaiting_signature.dedup();
        out
    }

    fn connection_rules(
        &self,
        st: &mut State,
        c: &ConnObservation,
        sig: Option<&SignatureInfo>,
        found: &mut Vec<Finding>,
    ) {
        let path = c.executable_path.as_deref();
        let subject_path = path.map_or_else(|| format!("pid:{}", c.pid), key);
        let name = display_name(c);
        let at = c.observed_at_ms;

        // SEC-005: program in a writable location using the network.
        if let Some(where_) = path.and_then(writable_location) {
            let mut signals = Vec::new();
            location_signal(path, &mut signals);
            signature_signals(sig, &mut signals);
            let mut ev = conn_evidence(c);
            signature_evidence(sig, &mut ev);
            found.push(finding(
                RuleId::UnusualLocation,
                subject_path.clone(),
                format!("{name} runs from {where_} and uses the network"),
                format!(
                    "{name} was started from {where_}. Installed programs normally live in Program Files or a per-user Programs folder; downloaded or unpacked tools often run from places like this. It is not proof of anything malicious."
                ),
                ACTION_CHECK_PROGRAM,
                signals,
                ev,
                Some(c.pid),
                c.process_created_at_ms,
                at,
            ));
        }

        match c.kind {
            ConnKind::Connect => {
                // SEC-001: unsigned (or broken signature) program opens a connection.
                if let Some(s) = sig
                    && matches!(
                        s.status,
                        SignatureStatus::Unsigned
                            | SignatureStatus::Invalid
                            | SignatureStatus::Untrusted
                            | SignatureStatus::Revoked
                    )
                {
                    let mut signals = Vec::new();
                    signature_signals(sig, &mut signals);
                    location_signal(path, &mut signals);
                    let mut ev = conn_evidence(c);
                    signature_evidence(sig, &mut ev);
                    let remote = c.remote_address.as_deref().map_or_else(
                        || "-".to_string(),
                        |r| endpoint(r, c.remote_port.unwrap_or(0)),
                    );
                    found.push(finding(
                        RuleId::UnsignedConnects,
                        subject_path.clone(),
                        format!("Unsigned program {name} connected to {remote}"),
                        format!(
                            "{name} has no valid digital signature, so its publisher cannot be confirmed, and it opened a new connection to {remote}. Many legitimate tools are unsigned; this alert asks you to confirm you know the program."
                        ),
                        ACTION_CHECK_PROGRAM,
                        signals,
                        ev,
                        Some(c.pid),
                        c.process_created_at_ms,
                        at,
                    ));
                }

                // SEC-004: many new connections in a short window.
                let q = st.bursts.entry(subject_path.clone()).or_default();
                q.push_back(at);
                while q.front().is_some_and(|&t| at - t > BURST_WINDOW_MS) {
                    q.pop_front();
                }
                if q.len() >= BURST_THRESHOLD {
                    let n = q.len();
                    let mut signals = vec![RiskSignal::new(
                        format!("{n} new connections within a minute"),
                        weights::UNUSUAL_REMOTE_PATTERN,
                    )];
                    signature_signals(sig, &mut signals);
                    let mut ev = conn_evidence(c);
                    ev.push(Evidence::new("New connections in 60 s", n.to_string()));
                    signature_evidence(sig, &mut ev);
                    found.push(finding(
                        RuleId::ConnectionBurst,
                        subject_path,
                        format!("{name} opened {n} connections within a minute"),
                        format!(
                            "PortLens saw {n} new TCP connections from {name} within 60 seconds. Browsers, updaters and download tools do this routinely; scanners and some malware do too. Snapshots miss very short connections, so the real number can be higher."
                        ),
                        ACTION_CHECK_PROGRAM,
                        signals,
                        ev,
                        Some(c.pid),
                        c.process_created_at_ms,
                        at,
                    ));
                }
            }
            ConnKind::Listen => {
                let port_key = (c.protocol, c.local_port);
                let subject = format!("{subject_path}|{}|{}", c.protocol.as_str(), c.local_port);
                let loopback = is_loopback(&c.local_address);
                let new_process = c
                    .process_created_at_ms
                    .is_some_and(|t| t >= self.started_at_ms);
                let profile = path.map(|p| {
                    st.profiles
                        .entry(key(p))
                        .or_insert_with(|| ListenProfile {
                            first_seen_ms: at,
                            ports: HashSet::new(),
                        })
                        .clone()
                });
                let mut base_signals = vec![RiskSignal::new(
                    format!(
                        "New listening port {} {}",
                        c.protocol.as_str().to_uppercase(),
                        c.local_port
                    ),
                    weights::NEW_LISTENING_PORT,
                )];
                if loopback {
                    base_signals.push(RiskSignal::new(
                        "Reachable only from this PC (loopback address)",
                        weights::LOOPBACK_ONLY,
                    ));
                }
                signature_signals(sig, &mut base_signals);
                location_signal(path, &mut base_signals);
                let mut ev = conn_evidence(c);
                signature_evidence(sig, &mut ev);
                let reach = if loopback {
                    "Only programs on this PC can connect to it."
                } else {
                    "Other devices on the network may be able to connect, subject to the firewall."
                };

                if new_process {
                    found.push(finding(
                        RuleId::NewProcessListens,
                        subject,
                        format!("{name} started listening on port {}", c.local_port),
                        format!(
                            "{name} started after PortLens and opened {} port {} for incoming connections. {reach}",
                            c.protocol.as_str().to_uppercase(),
                            c.local_port
                        ),
                        ACTION_CHECK_LISTENER,
                        base_signals,
                        ev,
                        Some(c.pid),
                        c.process_created_at_ms,
                        at,
                    ));
                } else if let Some(p) = &profile
                    && at - p.first_seen_ms >= PROFILE_MIN_AGE_MS
                    && !p.ports.contains(&port_key)
                {
                    ev.push(Evidence::new(
                        "Ports this program listened on before",
                        if p.ports.is_empty() {
                            "none".to_string()
                        } else {
                            let mut v: Vec<String> = p
                                .ports
                                .iter()
                                .map(|(pr, po)| format!("{} {po}", pr.as_str()))
                                .collect();
                            v.sort();
                            v.join(", ")
                        },
                    ));
                    found.push(finding(
                        RuleId::ProfileDeviation,
                        subject,
                        format!("{name} listens on new port {}", c.local_port),
                        format!(
                            "PortLens has history for {name} and has never seen it listen on {} port {} before. Updates and configuration changes can explain this. {reach}",
                            c.protocol.as_str().to_uppercase(),
                            c.local_port
                        ),
                        ACTION_CHECK_LISTENER,
                        base_signals,
                        ev,
                        Some(c.pid),
                        c.process_created_at_ms,
                        at,
                    ));
                }
                if let Some(p) = path {
                    st.profiles
                        .entry(key(p))
                        .or_default()
                        .ports
                        .insert(port_key);
                }
            }
        }
    }
}

/// SEC-003: startup item added or its command changed.
fn startup_rule(s: &StartupChange, sig: Option<&SignatureInfo>, found: &mut Vec<Finding>) {
    if s.kind == StartupChangeKind::Removed {
        return;
    }
    let mut signals = vec![RiskSignal::new(
        if s.kind == StartupChangeKind::Added {
            "Program added to start automatically"
        } else {
            "Startup command changed"
        },
        weights::UNEXPECTED_STARTUP,
    )];
    signature_signals(sig, &mut signals);
    location_signal(s.executable_path.as_deref(), &mut signals);
    let mut ev = vec![
        Evidence::new("Name", s.name.clone()),
        Evidence::new("Location", s.location.clone()),
        Evidence::new("Command", s.command.clone().unwrap_or_else(|| "-".into())),
    ];
    if let Some(p) = &s.previous_command {
        ev.push(Evidence::new("Previous command", p.clone()));
    }
    signature_evidence(sig, &mut ev);
    let verb = if s.kind == StartupChangeKind::Added {
        "was added to"
    } else {
        "changed in"
    };
    found.push(finding(
        RuleId::NewStartupItem,
        s.fingerprint.clone(),
        format!("Startup item \"{}\" {verb} {}", s.name, s.location),
        format!(
            "\"{}\" {verb} a location Windows runs automatically at logon or startup. Installers add items like this routinely; programs that persist without asking do too.",
            s.name
        ),
        ACTION_CHECK_STARTUP,
        signals,
        ev,
        None,
        None,
        s.detected_at_ms,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use portlens_core::privacy::{ItemScope, StartupSource};
    use portlens_core::signature::SignatureKind;

    const START: i64 = 1_000_000;

    fn sig(status: SignatureStatus, publisher: Option<&str>) -> SignatureInfo {
        SignatureInfo {
            status,
            kind: SignatureKind::Embedded,
            publisher: publisher.map(String::from),
            detail: None,
        }
    }

    fn conn(kind: ConnKind, path: &str, port: u16, created: i64, at: i64) -> Observation {
        Observation::Connection(ConnObservation {
            kind,
            fingerprint: format!("fp{port}{at}"),
            protocol: Protocol::Tcp,
            local_address: if kind == ConnKind::Listen {
                "0.0.0.0".into()
            } else {
                "10.0.0.2".into()
            },
            local_port: port,
            remote_address: (kind == ConnKind::Connect).then(|| "1.2.3.4".into()),
            remote_port: (kind == ConnKind::Connect).then_some(443),
            direction: if kind == ConnKind::Listen {
                Direction::Listening
            } else {
                Direction::Outbound
            },
            pid: 7,
            process_name: Some("tool.exe".into()),
            executable_path: Some(path.into()),
            process_created_at_ms: Some(created),
            observed_at_ms: at,
        })
    }

    fn sigs(map: Vec<(&'static str, SignatureInfo)>) -> impl Fn(&str) -> Option<SignatureInfo> {
        move |p: &str| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(p))
                .map(|(_, s)| s.clone())
        }
    }

    #[test]
    fn sec001_unsigned_program_connecting_is_medium() {
        let e = SecurityEngine::new(START);
        e.observe([conn(
            ConnKind::Connect,
            r"C:\Tools\tool.exe",
            50000,
            1,
            START + 10,
        )]);
        let r = e.evaluate(
            START + 10,
            &sigs(vec![(
                r"C:\Tools\tool.exe",
                sig(SignatureStatus::Unsigned, None),
            )]),
        );
        assert_eq!(r.findings.len(), 1);
        let f = &r.findings[0];
        assert_eq!(f.rule, RuleId::UnsignedConnects);
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.score, 40);
        assert!(
            f.evidence
                .iter()
                .any(|e| e.label == "Remote" && e.value == "1.2.3.4:443")
        );
        // Signed programs do not trigger SEC-001.
        let e = SecurityEngine::new(START);
        e.observe([conn(ConnKind::Connect, r"C:\a.exe", 1, 1, START)]);
        let r = e.evaluate(
            START,
            &sigs(vec![(
                r"C:\a.exe",
                sig(SignatureStatus::Valid, Some("Contoso")),
            )]),
        );
        assert!(r.findings.is_empty());
    }

    #[test]
    fn waits_for_the_signature_then_judges_without_it() {
        let e = SecurityEngine::new(START);
        e.observe([conn(ConnKind::Connect, r"C:\Tools\x.exe", 1, 1, START)]);
        let none = |_: &str| None;
        let r = e.evaluate(START + 1000, &none);
        assert!(r.findings.is_empty());
        assert_eq!(r.awaiting_signature, vec![r"C:\Tools\x.exe".to_string()]);
        assert_eq!(e.pending(), 1);
        // Signature arrives: evaluated.
        let r = e.evaluate(
            START + 2000,
            &sigs(vec![(
                r"C:\Tools\x.exe",
                sig(SignatureStatus::Unsigned, None),
            )]),
        );
        assert_eq!(r.findings.len(), 1);
        // Never arrives: dropped from the queue after the wait, no SEC-001.
        e.observe([conn(ConnKind::Connect, r"C:\Tools\y.exe", 1, 1, START)]);
        let r = e.evaluate(START + SIGNATURE_WAIT_MS + 1, &none);
        assert!(r.findings.is_empty());
        assert_eq!(e.pending(), 0);
    }

    #[test]
    fn sec002_new_process_listener_and_loopback_reduction() {
        let e = SecurityEngine::new(START);
        let valid = sigs(vec![(
            r"C:\srv.exe",
            sig(SignatureStatus::Valid, Some("Contoso")),
        )]);
        e.observe([conn(
            ConnKind::Listen,
            r"C:\srv.exe",
            8080,
            START + 5,
            START + 10,
        )]);
        let r = e.evaluate(START + 10, &valid);
        assert_eq!(r.findings.len(), 1);
        let f = &r.findings[0];
        assert_eq!(f.rule, RuleId::NewProcessListens);
        // 25 base + 15 new port - 10 verified publisher.
        assert_eq!(f.score, 30);
        assert!(f.subject.ends_with("|tcp|8080"));
        // A process that was running before PortLens started is not "new".
        let e = SecurityEngine::new(START);
        e.observe([conn(
            ConnKind::Listen,
            r"C:\srv.exe",
            8080,
            START - 5,
            START + 10,
        )]);
        assert!(e.evaluate(START + 10, &valid).findings.is_empty());
    }

    #[test]
    fn sec006_established_program_on_a_new_port() {
        let e = SecurityEngine::new(START);
        let mut ports = HashSet::new();
        ports.insert((Protocol::Tcp, 80));
        e.seed_profiles([(
            r"C:\web.exe".to_string(),
            ListenProfile {
                first_seen_ms: START - PROFILE_MIN_AGE_MS - 1,
                ports,
            },
        )]);
        let unsigned = sigs(vec![(r"C:\web.exe", sig(SignatureStatus::Unsigned, None))]);
        e.observe([
            conn(ConnKind::Listen, r"C:\web.exe", 80, 1, START),
            conn(ConnKind::Listen, r"C:\web.exe", 4444, 1, START + 1),
        ]);
        let r = e.evaluate(START + 1, &unsigned);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].rule, RuleId::ProfileDeviation);
        assert_eq!(r.findings[0].score, 55);
        // The port is now part of the profile.
        e.observe([conn(
            ConnKind::Listen,
            r"C:\web.exe",
            4444,
            1,
            START + RAISE_INTERVAL_MS * 2,
        )]);
        assert!(
            e.evaluate(START + RAISE_INTERVAL_MS * 2, &unsigned)
                .findings
                .is_empty()
        );
    }

    #[test]
    fn sec004_burst_and_sec005_location() {
        let e = SecurityEngine::new(START);
        let path = r"C:\Users\a\Downloads\fetch.exe";
        let valid = sigs(vec![(
            r"C:\Users\a\Downloads\fetch.exe",
            sig(SignatureStatus::Valid, Some("Contoso")),
        )]);
        e.observe(
            (0..BURST_THRESHOLD as i64)
                .map(|i| conn(ConnKind::Connect, path, 1, 1, START + i * 100)),
        );
        let r = e.evaluate(START + 5000, &valid);
        let rules: Vec<RuleId> = r.findings.iter().map(|f| f.rule).collect();
        assert!(rules.contains(&RuleId::ConnectionBurst));
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == RuleId::UnusualLocation)
                .count(),
            1,
            "raised once per interval"
        );
        let loc = r
            .findings
            .iter()
            .find(|f| f.rule == RuleId::UnusualLocation)
            .unwrap();
        // 20 base + 20 location - 10 publisher.
        assert_eq!(loc.score, 30);
    }

    #[test]
    fn sec003_startup_additions_and_trust() {
        let e = SecurityEngine::new(START);
        let change = |kind, name: &str| {
            Observation::Startup(StartupChange {
                kind,
                fingerprint: format!("registry_run|hkcu|{name}"),
                source: StartupSource::RegistryRun,
                scope: ItemScope::User,
                name: name.into(),
                location: "HKCU Run".into(),
                executable_path: None,
                previous_command: None,
                command: Some("x.exe".into()),
                detected_at_ms: START,
            })
        };
        e.observe([
            change(StartupChangeKind::Added, "a"),
            change(StartupChangeKind::Removed, "b"),
        ]);
        let r = e.evaluate(START, &|_| None);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].rule, RuleId::NewStartupItem);
        assert_eq!(r.findings[0].severity, Severity::Medium);
        e.trust(RuleId::NewStartupItem, "registry_run|hkcu|c".into());
        e.observe([change(StartupChangeKind::Added, "c")]);
        assert!(e.evaluate(START, &|_| None).findings.is_empty());
    }
}
