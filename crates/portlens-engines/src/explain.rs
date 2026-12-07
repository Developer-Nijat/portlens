//! "Explain this connection": plain-language facts about one open socket, built only from
//! what PortLens observed locally. No DNS, WHOIS or geolocation lookups are made, so the
//! owner of a remote address is never claimed.

use portlens_core::network::{AddressScope, ConnectionInfo, ConnectionState, Direction};
use portlens_core::security::{ConnectionExplanation, RiskSignal, SecurityAlert, weights};
use portlens_core::signature::{SignatureInfo, SignatureStatus};

use crate::security::{location_signal, signature_signals};

/// What else the explanation needs besides the socket itself.
pub struct ExplainContext<'a> {
    /// Cached signature of the owning executable, if it was checked.
    pub signature: Option<&'a SignatureInfo>,
    /// Other sockets of the same process in the same snapshot.
    pub same_process: &'a [ConnectionInfo],
    /// Active alerts about the owning executable.
    pub alerts: Vec<SecurityAlert>,
    /// Network polling interval, for the visibility limit.
    pub poll_secs: u32,
}

fn endpoint(addr: &str, port: u16) -> String {
    if addr.contains(':') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

fn scope_phrase(scope: AddressScope) -> &'static str {
    match scope {
        AddressScope::Loopback => "this PC (loopback)",
        AddressScope::Private => "your local network",
        AddressScope::LinkLocal => "this network segment (link-local)",
        AddressScope::Multicast => "a multicast group",
        AddressScope::Public => "the internet (public address)",
        AddressScope::Unspecified => "no specific address",
    }
}

/// Common uses of well-known ports. The port alone never proves the protocol.
pub fn well_known_port(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "FTP",
        22 => "SSH",
        25 | 587 => "SMTP (mail sending)",
        53 => "DNS",
        80 | 8080 => "HTTP",
        110 | 995 => "POP3 (mail)",
        135 => "Windows RPC endpoint mapper",
        137..=139 => "NetBIOS (Windows file sharing)",
        143 | 993 => "IMAP (mail)",
        443 | 8443 => "HTTPS",
        445 => "SMB (Windows file sharing)",
        1900 => "SSDP (device discovery)",
        3306 => "MySQL",
        3389 => "Remote Desktop",
        5353 => "mDNS (local name discovery)",
        5355 => "LLMNR (local name resolution)",
        5432 => "PostgreSQL",
        7680 => "Windows Delivery Optimization",
        _ => return None,
    })
}

fn state_phrase(s: ConnectionState) -> &'static str {
    match s {
        ConnectionState::Established => "established: data can flow both ways",
        ConnectionState::Listen => "listening: waiting for incoming connections",
        ConnectionState::SynSent => "connecting: waiting for the other side to answer",
        ConnectionState::SynReceived => "being accepted",
        ConnectionState::TimeWait => "closed recently (TIME_WAIT); Windows keeps it briefly",
        ConnectionState::CloseWait
        | ConnectionState::FinWait1
        | ConnectionState::FinWait2
        | ConnectionState::Closing
        | ConnectionState::LastAck => "closing",
        ConnectionState::Closed | ConnectionState::DeleteTcb => "closed",
        ConnectionState::Endpoint => "a bound UDP endpoint (UDP has no connections)",
        ConnectionState::Unknown => "in a state this build does not recognise",
    }
}

pub fn explain_connection(c: &ConnectionInfo, ctx: ExplainContext<'_>) -> ConnectionExplanation {
    let name = c.process_name.clone().unwrap_or_else(|| match c.pid {
        0 => "No owning process".to_string(),
        pid => format!("PID {pid}"),
    });
    let proto = c.protocol.as_str().to_uppercase();
    let local = endpoint(&c.local_address, c.local_port);
    let remote = c
        .remote_address
        .as_deref()
        .map(|r| endpoint(r, c.remote_port.unwrap_or(0)));
    let remote_scope = c.remote_scope.map(scope_phrase);

    let headline = match (c.direction, &remote) {
        (Direction::Listening, _) => format!(
            "{name} is waiting for incoming {proto} connections on {local} ({})",
            if c.local_scope == AddressScope::Unspecified {
                "all network interfaces"
            } else {
                scope_phrase(c.local_scope)
            }
        ),
        (Direction::Outbound, Some(r)) => format!(
            "{name} connected out to {r} on {}",
            remote_scope.unwrap_or("an unknown network")
        ),
        (Direction::Inbound, Some(r)) => format!(
            "{r} on {} connected in to {name}",
            remote_scope.unwrap_or("an unknown network")
        ),
        (_, Some(r)) => format!("{name} has a {proto} socket to {r}"),
        (_, None) => format!("{name} has a {proto} endpoint on {local}"),
    };

    let mut facts = Vec::new();
    facts.push(format!("State: {}.", state_phrase(c.state)));
    match c.direction {
        Direction::Outbound => facts.push(format!(
            "Direction: outbound. The local port {} is not one this process listens on, so this PC most likely opened the connection.",
            c.local_port
        )),
        Direction::Inbound => facts.push(format!(
            "Direction: inbound. The local port {} is one this process listens on, so the other side most likely opened the connection.",
            c.local_port
        )),
        Direction::Listening => {}
        Direction::Unknown => facts.push(
            "Direction: not determinable (UDP endpoint or no known owner).".to_string(),
        ),
    }
    let service_port = match c.direction {
        Direction::Outbound => c.remote_port,
        _ => Some(c.local_port),
    };
    if let Some(p) = service_port
        && let Some(svc) = well_known_port(p)
    {
        facts.push(format!(
            "Port {p} is commonly used for {svc}. The port number alone does not prove what is sent."
        ));
    }
    match c.remote_scope {
        Some(AddressScope::Public) => facts.push(
            "The remote address is on the public internet. PortLens does not look up who owns it."
                .to_string(),
        ),
        Some(AddressScope::Private) => {
            facts.push("The remote address is on your local network (private range).".to_string())
        }
        Some(AddressScope::Loopback) => facts
            .push("Both ends are on this PC: another local program is talking to it.".to_string()),
        _ => {}
    }
    match (c.pid, &c.executable_path) {
        (0, _) => facts.push("Windows reports no owning process for this socket.".to_string()),
        (pid, Some(p)) => facts.push(format!("Owned by {name} (PID {pid}), running {p}.")),
        (pid, None) => facts.push(format!(
            "Owned by {name} (PID {pid}). Its executable path is not readable without administrator rights."
        )),
    }
    match ctx.signature {
        Some(s) if s.status == SignatureStatus::Valid => facts.push(match &s.publisher {
            Some(p) => format!("The executable is signed by {p} and the signature verifies."),
            None => "The executable's signature verifies.".to_string(),
        }),
        Some(s) => facts.push(format!("Signature check: {}.", s.status.as_str())),
        None if c.executable_path.is_some() => {
            facts.push("The executable's signature has not been checked yet.".to_string())
        }
        None => {}
    }
    let listeners: Vec<String> = ctx
        .same_process
        .iter()
        .filter(|o| o.uid != c.uid && o.direction == Direction::Listening)
        .map(|o| format!("{} {}", o.protocol.as_str().to_uppercase(), o.local_port))
        .collect();
    if !listeners.is_empty() {
        facts.push(format!(
            "The same process also listens on: {}.",
            listeners.join(", ")
        ));
    }
    let others = ctx
        .same_process
        .iter()
        .filter(|o| o.uid != c.uid && o.direction != Direction::Listening)
        .count();
    if others > 0 {
        facts.push(format!(
            "The same process has {others} other open socket(s)."
        ));
    }

    let mut signals: Vec<RiskSignal> = Vec::new();
    signature_signals(ctx.signature, &mut signals);
    location_signal(c.executable_path.as_deref(), &mut signals);
    if c.direction == Direction::Listening && c.local_scope == AddressScope::Loopback {
        signals.push(RiskSignal::new(
            "Reachable only from this PC (loopback address)",
            weights::LOOPBACK_ONLY,
        ));
    }

    let mut limits = vec![
        format!(
            "Connections are read every {} s; very short connections can be missed entirely.",
            ctx.poll_secs
        ),
        "Packet contents are never inspected, so PortLens cannot tell what data is exchanged."
            .to_string(),
        "No DNS, WHOIS or geolocation lookups are made: the remote owner is not identified."
            .to_string(),
    ];
    if matches!(c.direction, Direction::Inbound | Direction::Outbound) {
        limits.push("Direction is inferred from listening ports, not observed.".to_string());
    }

    ConnectionExplanation {
        uid: c.uid.clone(),
        headline,
        facts,
        signals,
        related_alerts: ctx.alerts,
        limits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use portlens_core::network::Protocol;
    use portlens_core::signature::SignatureKind;

    fn info(dir: Direction, state: ConnectionState, local_port: u16) -> ConnectionInfo {
        let listening = dir == Direction::Listening;
        ConnectionInfo {
            uid: format!("u{local_port}"),
            protocol: Protocol::Tcp,
            local_address: if listening {
                "127.0.0.1"
            } else {
                "192.168.1.5"
            }
            .into(),
            local_port,
            local_scope: if listening {
                AddressScope::Loopback
            } else {
                AddressScope::Private
            },
            remote_address: (!listening).then(|| "140.82.112.3".into()),
            remote_port: (!listening).then_some(443),
            remote_scope: (!listening).then_some(AddressScope::Public),
            state,
            direction: dir,
            pid: 42,
            process_name: Some("app.exe".into()),
            process_uid: None,
            executable_path: Some("C:/Users/x/Downloads/app.exe".into()),
            first_seen_ms: 0,
        }
    }

    fn ctx<'a>(sig: Option<&'a SignatureInfo>, same: &'a [ConnectionInfo]) -> ExplainContext<'a> {
        ExplainContext {
            signature: sig,
            same_process: same,
            alerts: Vec::new(),
            poll_secs: 3,
        }
    }

    #[test]
    fn outbound_to_public_https_is_described_without_claiming_the_owner() {
        let c = info(Direction::Outbound, ConnectionState::Established, 50_000);
        let e = explain_connection(&c, ctx(None, &[]));
        assert!(e.headline.contains("connected out to 140.82.112.3:443"));
        assert!(e.headline.contains("internet"));
        let all = e.facts.join(" ");
        assert!(all.contains("HTTPS"));
        assert!(all.contains("does not look up who owns it"));
        assert!(all.contains("not been checked yet"));
        assert!(e.limits.iter().any(|l| l.contains("inferred")));
        assert!(e.limits.iter().any(|l| l.contains("every 3 s")));
    }

    #[test]
    fn signals_reflect_signature_location_and_loopback() {
        let unsigned = SignatureInfo {
            status: SignatureStatus::Unsigned,
            kind: SignatureKind::None,
            publisher: None,
            detail: None,
        };
        let c = info(Direction::Listening, ConnectionState::Listen, 8080);
        let e = explain_connection(&c, ctx(Some(&unsigned), &[]));
        let w: Vec<i32> = e.signals.iter().map(|s| s.weight).collect();
        assert!(w.contains(&weights::UNSIGNED));
        assert!(w.contains(&weights::WRITABLE_LOCATION));
        assert!(w.contains(&weights::LOOPBACK_ONLY));
        assert!(e.headline.contains("this PC (loopback)"));
        assert!(!e.limits.iter().any(|l| l.contains("inferred")));
    }

    #[test]
    fn same_process_listeners_and_sockets_are_listed() {
        let c = info(Direction::Outbound, ConnectionState::Established, 50_000);
        let others = vec![
            c.clone(),
            info(Direction::Listening, ConnectionState::Listen, 8080),
            info(Direction::Outbound, ConnectionState::TimeWait, 50_001),
        ];
        let e = explain_connection(&c, ctx(None, &others));
        let all = e.facts.join(" ");
        assert!(all.contains("also listens on: TCP 8080"));
        assert!(all.contains("1 other open socket"));
    }

    #[test]
    fn ownerless_socket_says_so() {
        let mut c = info(Direction::Unknown, ConnectionState::TimeWait, 50_000);
        c.pid = 0;
        c.process_name = None;
        c.executable_path = None;
        let e = explain_connection(&c, ctx(None, &[]));
        assert!(e.headline.starts_with("No owning process"));
        assert!(e.facts.iter().any(|f| f.contains("no owning process")));
        assert!(!e.facts.iter().any(|f| f.contains("signature")));
    }
}
