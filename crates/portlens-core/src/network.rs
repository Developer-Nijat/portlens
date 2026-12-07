//! Network model: TCP connections and UDP endpoints (IPv4 and IPv6), their owning
//! process, direction and the stable identity used to track them across snapshots.
//!
//! UDP is connectionless: a UDP row is a bound local endpoint with no remote peer and no
//! state, and is never given a TCP state.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tcp6 => "tcp6",
            Self::Udp => "udp",
            Self::Udp6 => "udp6",
        }
    }
    pub fn is_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Tcp6)
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tcp" => Some(Self::Tcp),
            "tcp6" => Some(Self::Tcp6),
            "udp" => Some(Self::Udp),
            "udp6" => Some(Self::Udp6),
            _ => None,
        }
    }
}

/// TCP states as reported by `MIB_TCP_STATE`, plus `Endpoint` for UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ConnectionState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    /// A state number this build does not know.
    Unknown,
    /// UDP: a bound endpoint. Not a TCP state.
    Endpoint,
}

impl ConnectionState {
    /// Maps the numeric `MIB_TCP_STATE` value.
    pub fn from_mib(v: u32) -> Self {
        match v {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            _ => Self::Unknown,
        }
    }

    /// Stored in `connections.state`: the documented upper-case TCP name, or `endpoint`.
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::Listen => "LISTENING",
            Self::SynSent => "SYN_SENT",
            Self::SynReceived => "SYN_RECEIVED",
            Self::Established => "ESTABLISHED",
            Self::FinWait1 => "FIN_WAIT_1",
            Self::FinWait2 => "FIN_WAIT_2",
            Self::CloseWait => "CLOSE_WAIT",
            Self::Closing => "CLOSING",
            Self::LastAck => "LAST_ACK",
            Self::TimeWait => "TIME_WAIT",
            Self::DeleteTcb => "DELETE_TCB",
            Self::Unknown => "UNKNOWN",
            Self::Endpoint => "endpoint",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "CLOSED" => Self::Closed,
            "LISTENING" => Self::Listen,
            "SYN_SENT" => Self::SynSent,
            "SYN_RECEIVED" => Self::SynReceived,
            "ESTABLISHED" => Self::Established,
            "FIN_WAIT_1" => Self::FinWait1,
            "FIN_WAIT_2" => Self::FinWait2,
            "CLOSE_WAIT" => Self::CloseWait,
            "CLOSING" => Self::Closing,
            "LAST_ACK" => Self::LastAck,
            "TIME_WAIT" => Self::TimeWait,
            "DELETE_TCB" => Self::DeleteTcb,
            "endpoint" => Self::Endpoint,
            _ => Self::Unknown,
        }
    }

    /// Bound sockets that accept traffic: TCP listeners and UDP endpoints (Port Manager).
    pub fn is_port_binding(self) -> bool {
        matches!(self, Self::Listen | Self::Endpoint)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Inbound,
    Outbound,
    Listening,
    /// UDP endpoints, connections without a known owner, or not determinable.
    Unknown,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::Listening => "listening",
            Self::Unknown => "unknown",
        }
    }
}

/// Where an address points. Derived from the address alone; no lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum AddressScope {
    /// `0.0.0.0` / `::`: all interfaces (bind address) or no peer.
    Unspecified,
    Loopback,
    /// RFC 1918, RFC 6598 (CGNAT) and IPv6 unique-local addresses.
    Private,
    LinkLocal,
    Multicast,
    Public,
}

pub fn address_scope(ip: &IpAddr) -> AddressScope {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified() {
                AddressScope::Unspecified
            } else if v4.is_loopback() {
                AddressScope::Loopback
            } else if v4.is_link_local() {
                AddressScope::LinkLocal
            } else if v4.is_multicast() || v4.is_broadcast() {
                AddressScope::Multicast
            } else if v4.is_private() || (o[0] == 100 && (64..128).contains(&o[1])) {
                AddressScope::Private
            } else {
                AddressScope::Public
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return address_scope(&IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            if v6.is_unspecified() {
                AddressScope::Unspecified
            } else if v6.is_loopback() {
                AddressScope::Loopback
            } else if first & 0xffc0 == 0xfe80 {
                AddressScope::LinkLocal
            } else if v6.is_multicast() {
                AddressScope::Multicast
            } else if first & 0xfe00 == 0xfc00 {
                AddressScope::Private
            } else {
                AddressScope::Public
            }
        }
    }
}

/// One row of the TCP or UDP table, as Windows reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSocket {
    pub protocol: Protocol,
    pub local_address: IpAddr,
    /// IPv6 scope (zone) id; 0 when not applicable.
    pub local_scope_id: u32,
    pub local_port: u16,
    /// `None` for UDP.
    pub remote_address: Option<IpAddr>,
    pub remote_scope_id: u32,
    pub remote_port: Option<u16>,
    pub state: ConnectionState,
    /// 0 when Windows reports no owner (e.g. TIME_WAIT after the process closed it).
    pub pid: u32,
}

/// Formats an address with its IPv6 zone when present (`fe80::1%12`).
pub fn format_address(ip: &IpAddr, scope_id: u32) -> String {
    match ip {
        IpAddr::V6(_) if scope_id != 0 => format!("{ip}%{scope_id}"),
        _ => ip.to_string(),
    }
}

/// Identity of one socket across snapshots: protocol, both endpoints and the owning PID.
/// A PID cannot be reused while its sockets are open (they close when the process exits),
/// so this identifies one connection instance; the same tuple later is a new instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SocketKey {
    pub protocol: &'static str,
    pub local: String,
    pub local_port: u16,
    pub remote: Option<String>,
    pub remote_port: Option<u16>,
    pub pid: u32,
}

impl SocketKey {
    pub fn of(s: &RawSocket) -> Self {
        Self {
            protocol: s.protocol.as_str(),
            local: format_address(&s.local_address, s.local_scope_id),
            local_port: s.local_port,
            remote: s
                .remote_address
                .as_ref()
                .map(|r| format_address(r, s.remote_scope_id)),
            remote_port: s.remote_port,
            pid: s.pid,
        }
    }

    /// Same endpoints, ignoring the owner (used to follow a connection into TIME_WAIT,
    /// where Windows reports PID 0).
    pub fn with_pid(&self, pid: u32) -> Self {
        Self {
            pid,
            ..self.clone()
        }
    }

    /// Stored in `connections.fingerprint` (unique among open rows).
    pub fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.protocol,
            self.local,
            self.local_port,
            self.remote.as_deref().unwrap_or("-"),
            self.remote_port
                .map_or_else(|| "-".to_string(), |p| p.to_string()),
            self.pid
        )
    }
}

/// Local (address, port) pairs that a process listens on, per address family. Used to tell
/// inbound from outbound connections.
#[derive(Debug, Default)]
pub struct ListenIndex {
    entries: HashSet<(u32, bool, u16, Option<IpAddr>)>,
}

impl ListenIndex {
    pub fn build(sockets: &[RawSocket]) -> Self {
        let mut entries = HashSet::new();
        for s in sockets {
            if s.state == ConnectionState::Listen {
                let v6 = s.protocol == Protocol::Tcp6;
                let addr = (!s.local_address.is_unspecified()).then_some(s.local_address);
                entries.insert((s.pid, v6, s.local_port, addr));
            }
        }
        Self { entries }
    }

    fn listens(&self, pid: u32, v6: bool, port: u16, addr: IpAddr) -> bool {
        self.entries.contains(&(pid, v6, port, None))
            || self.entries.contains(&(pid, v6, port, Some(addr)))
    }
}

/// Direction when it can be determined:
/// - TCP LISTEN: listening.
/// - TCP with a remote peer: inbound when the same process listens on the local port (on that
///   address or all addresses), otherwise outbound. Connections without an owner (PID 0)
///   and UDP are unknown.
pub fn direction_of(s: &RawSocket, listens: &ListenIndex) -> Direction {
    match s.state {
        ConnectionState::Listen => Direction::Listening,
        ConnectionState::Endpoint => Direction::Unknown,
        _ if s.pid == 0 => Direction::Unknown,
        _ => {
            let v6 = s.protocol == Protocol::Tcp6;
            if listens.listens(s.pid, v6, s.local_port, s.local_address) {
                Direction::Inbound
            } else {
                Direction::Outbound
            }
        }
    }
}

/// One connection or endpoint as shown in the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionInfo {
    /// Stable id of this instance (the fingerprint).
    pub uid: String,
    pub protocol: Protocol,
    pub local_address: String,
    pub local_port: u16,
    pub local_scope: AddressScope,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub remote_scope: Option<AddressScope>,
    pub state: ConnectionState,
    pub direction: Direction,
    /// Owner PID; 0 when Windows reports none.
    pub pid: u32,
    /// From the latest process snapshot; `None` when not (yet) known.
    pub process_name: Option<String>,
    pub process_uid: Option<String>,
    pub executable_path: Option<String>,
    #[ts(type = "number")]
    pub first_seen_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ConnectionEventKind {
    Opened,
    Closed,
}

/// A connection or endpoint that appeared or disappeared between two snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEvent {
    pub kind: ConnectionEventKind,
    pub connection: ConnectionInfo,
    /// Detection time (snapshot polling cannot see the exact moment).
    #[ts(type = "number")]
    pub occurred_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSummary {
    #[ts(type = "number")]
    pub collected_at_ms: i64,
    /// TCP connections with a peer (every state except LISTEN), IPv4 + IPv6.
    pub tcp_connections: u32,
    pub tcp_established: u32,
    /// TCP sockets in LISTEN.
    pub listening_ports: u32,
    pub udp_endpoints: u32,
    /// Distinct owner PIDs (excluding 0) with any TCP connection or endpoint.
    pub network_processes: u32,
    pub opened_since_launch: u32,
    pub closed_since_launch: u32,
    /// TCP tables that could not be read (e.g. IPv6 disabled); listed, not hidden.
    pub unavailable: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshot {
    pub summary: NetworkSummary,
    pub connections: Vec<ConnectionInfo>,
    /// Newest first, bounded.
    pub recent_events: Vec<ConnectionEvent>,
}

/// What the platform returns: rows plus the tables that failed (with reasons).
#[derive(Debug, Clone, Default)]
pub struct RawNetworkTables {
    pub sockets: Vec<RawSocket>,
    pub unavailable: Vec<String>,
}

/// One stored row of a port's history (Port Manager).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct PortHistoryEntry {
    pub protocol: Protocol,
    pub local_address: String,
    pub local_port: u16,
    pub state: ConnectionState,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    #[ts(type = "number")]
    pub first_seen_ms: i64,
    /// `None` while still open.
    #[ts(type = "number | null")]
    pub closed_at_ms: Option<i64>,
}

/// What is stored for one connection instance (`connections` row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRecord {
    pub fingerprint: String,
    pub protocol: Protocol,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub state: ConnectionState,
    pub direction: Direction,
    pub pid: u32,
    /// Owner creation time when known; links the row to `processes`.
    pub process_created_at_ms: Option<i64>,
    pub process_name: Option<String>,
    pub first_seen_ms: i64,
}

impl ConnectionRecord {
    pub fn is_tcp_listener(&self) -> bool {
        self.state == ConnectionState::Listen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn tcp(local: &str, lp: u16, remote: &str, rp: u16, state: u32, pid: u32) -> RawSocket {
        let l = v4(local);
        RawSocket {
            protocol: if l.is_ipv6() {
                Protocol::Tcp6
            } else {
                Protocol::Tcp
            },
            local_address: l,
            local_scope_id: 0,
            local_port: lp,
            remote_address: Some(v4(remote)),
            remote_scope_id: 0,
            remote_port: Some(rp),
            state: ConnectionState::from_mib(state),
            pid,
        }
    }

    #[test]
    fn scopes() {
        assert_eq!(address_scope(&v4("0.0.0.0")), AddressScope::Unspecified);
        assert_eq!(address_scope(&v4("127.0.0.1")), AddressScope::Loopback);
        assert_eq!(address_scope(&v4("192.168.1.5")), AddressScope::Private);
        assert_eq!(address_scope(&v4("100.64.0.1")), AddressScope::Private);
        assert_eq!(address_scope(&v4("169.254.1.1")), AddressScope::LinkLocal);
        assert_eq!(address_scope(&v4("224.0.0.251")), AddressScope::Multicast);
        assert_eq!(address_scope(&v4("8.8.8.8")), AddressScope::Public);
        assert_eq!(address_scope(&v4("::1")), AddressScope::Loopback);
        assert_eq!(address_scope(&v4("fe80::1")), AddressScope::LinkLocal);
        assert_eq!(address_scope(&v4("fd00::1")), AddressScope::Private);
        assert_eq!(address_scope(&v4("2606:4700::1111")), AddressScope::Public);
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        assert_eq!(address_scope(&mapped), AddressScope::Private);
        assert_eq!(
            address_scope(&IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            AddressScope::Unspecified
        );
    }

    #[test]
    fn states_map_and_round_trip() {
        assert_eq!(ConnectionState::from_mib(2), ConnectionState::Listen);
        assert_eq!(ConnectionState::from_mib(5), ConnectionState::Established);
        assert_eq!(ConnectionState::from_mib(99), ConnectionState::Unknown);
        for v in 1..=12 {
            let s = ConnectionState::from_mib(v);
            assert_eq!(ConnectionState::from_db_str(s.as_db_str()), s);
        }
        assert_eq!(
            ConnectionState::from_db_str("endpoint"),
            ConnectionState::Endpoint
        );
    }

    #[test]
    fn direction_uses_the_owners_listeners() {
        let sockets = vec![
            tcp("0.0.0.0", 3000, "0.0.0.0", 0, 2, 10),
            tcp("192.168.1.2", 3000, "192.168.1.9", 50000, 5, 10),
            tcp("192.168.1.2", 50001, "1.1.1.1", 443, 5, 11),
            // Same local port number but another process: not inbound for it.
            tcp("192.168.1.2", 3000, "1.1.1.1", 443, 5, 12),
            tcp("192.168.1.2", 50002, "1.1.1.1", 443, 11, 0),
        ];
        let idx = ListenIndex::build(&sockets);
        let dirs: Vec<_> = sockets.iter().map(|s| direction_of(s, &idx)).collect();
        assert_eq!(
            dirs,
            vec![
                Direction::Listening,
                Direction::Inbound,
                Direction::Outbound,
                Direction::Outbound,
                Direction::Unknown
            ]
        );
    }

    #[test]
    fn listener_on_a_specific_address_only_matches_that_address() {
        let sockets = vec![
            tcp("127.0.0.1", 8080, "0.0.0.0", 0, 2, 7),
            tcp("127.0.0.1", 8080, "127.0.0.1", 50000, 5, 7),
            tcp("192.168.1.2", 8080, "1.1.1.1", 443, 5, 7),
        ];
        let idx = ListenIndex::build(&sockets);
        assert_eq!(direction_of(&sockets[1], &idx), Direction::Inbound);
        assert_eq!(direction_of(&sockets[2], &idx), Direction::Outbound);
    }

    #[test]
    fn fingerprint_distinguishes_owner_and_formats_zones() {
        let a = tcp("10.0.0.1", 1, "10.0.0.2", 2, 5, 1);
        let key = SocketKey::of(&a);
        assert_eq!(key.fingerprint(), "tcp|10.0.0.1|1|10.0.0.2|2|1");
        assert_ne!(key, key.with_pid(0));
        let mut b = tcp("fe80::1", 1, "fe80::2", 2, 5, 1);
        b.local_scope_id = 12;
        assert_eq!(SocketKey::of(&b).local, "fe80::1%12");
        let udp = RawSocket {
            protocol: Protocol::Udp,
            local_address: v4("0.0.0.0"),
            local_scope_id: 0,
            local_port: 5353,
            remote_address: None,
            remote_scope_id: 0,
            remote_port: None,
            state: ConnectionState::Endpoint,
            pid: 9,
        };
        assert_eq!(SocketKey::of(&udp).fingerprint(), "udp|0.0.0.0|5353|-|-|9");
    }
}
