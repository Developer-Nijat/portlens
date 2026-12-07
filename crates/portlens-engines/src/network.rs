//! Network engine: turns TCP/UDP table snapshots into the connection list and opened/closed
//! events by comparing consecutive snapshots (PRD 6.1, connection tracker).
//!
//! - The first snapshot is the baseline: connections already open are not reported as new.
//! - A connection is identified by protocol, both endpoints and the owning PID
//!   ([`SocketKey`]); Windows can list the same tuple several times (e.g. several UDP
//!   sockets bound with SO_REUSEADDR), so duplicates get an ordinal.
//! - When a TCP connection's owner closes it, Windows keeps the tuple in TIME_WAIT with PID 0.
//!   That is the same connection, not a new one: it keeps its identity and original owner.
//! - Owner names come from the process engine's latest snapshot (no extra process queries).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;
use portlens_core::error::AppResult;
use portlens_core::network::{
    ConnectionEvent, ConnectionEventKind, ConnectionInfo, ConnectionRecord, ConnectionState,
    ListenIndex, NetworkSnapshot, NetworkSummary, RawSocket, SocketKey, address_scope,
    direction_of,
};
use portlens_core::ports::NetworkProvider;

use crate::process::ProcessEngine;

pub const RECENT_EVENTS_LIMIT: usize = 200;

/// Owning process as known to the process engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub name: String,
    pub uid: String,
    pub executable_path: Option<String>,
    pub created_at_ms: Option<i64>,
}

/// Source of PID -> owner information.
pub trait OwnerSource: Send + Sync {
    fn owners(&self) -> HashMap<u32, Owner>;
}

impl OwnerSource for ProcessEngine {
    fn owners(&self) -> HashMap<u32, Owner> {
        let Some(snap) = self.latest() else {
            return HashMap::new();
        };
        snap.processes
            .iter()
            // PID 0 is the idle pseudo-process; it never owns sockets.
            .filter(|p| p.pid != 0)
            .map(|p| {
                (
                    p.pid,
                    Owner {
                        name: p.name.clone(),
                        uid: p.uid.clone(),
                        executable_path: p.executable_path.clone(),
                        created_at_ms: p.created_at_ms,
                    },
                )
            })
            .collect()
    }
}

/// Result of one refresh, for persistence by the application layer.
#[derive(Debug, Clone)]
pub struct NetworkRefresh {
    pub snapshot: Arc<NetworkSnapshot>,
    pub is_baseline: bool,
    pub opened: Vec<ConnectionRecord>,
    /// Records of closed connections with their last known state.
    pub closed: Vec<ConnectionRecord>,
    /// Open connections whose state changed (e.g. ESTABLISHED -> TIME_WAIT).
    pub state_changed: Vec<ConnectionRecord>,
    /// Every open connection (the baseline is reconciled from this).
    pub current: Vec<ConnectionRecord>,
}

/// Tracking identity: endpoints + owner PID + ordinal among identical tuples.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrackKey {
    socket: SocketKey,
    ordinal: u16,
}

struct Tracked {
    record: ConnectionRecord,
}

#[derive(Default)]
struct State {
    baseline_done: bool,
    tracked: HashMap<TrackKey, Tracked>,
    recent: VecDeque<ConnectionEvent>,
    opened_total: u32,
    closed_total: u32,
    latest: Option<Arc<NetworkSnapshot>>,
}

pub struct NetworkEngine {
    provider: Arc<dyn NetworkProvider>,
    owners: Arc<dyn OwnerSource>,
    state: Mutex<State>,
}

fn fingerprint(key: &TrackKey) -> String {
    let base = key.socket.fingerprint();
    if key.ordinal == 0 {
        base
    } else {
        format!("{base}#{}", key.ordinal)
    }
}

/// Assigns ordinals to identical tuples in the order Windows listed them.
fn keyed(sockets: &[RawSocket]) -> Vec<(TrackKey, &RawSocket)> {
    let mut seen: HashMap<SocketKey, u16> = HashMap::new();
    sockets
        .iter()
        .map(|s| {
            let socket = SocketKey::of(s);
            let n = seen.entry(socket.clone()).or_insert(0);
            let key = TrackKey {
                socket,
                ordinal: *n,
            };
            *n = n.saturating_add(1);
            (key, s)
        })
        .collect()
}

fn new_record(
    key: &TrackKey,
    s: &RawSocket,
    listens: &ListenIndex,
    owners: &HashMap<u32, Owner>,
    now_ms: i64,
) -> ConnectionRecord {
    let owner = owners.get(&s.pid).filter(|_| s.pid != 0);
    ConnectionRecord {
        fingerprint: fingerprint(key),
        protocol: s.protocol,
        local_address: key.socket.local.clone(),
        local_port: s.local_port,
        remote_address: key.socket.remote.clone(),
        remote_port: s.remote_port,
        state: s.state,
        direction: direction_of(s, listens),
        pid: s.pid,
        process_created_at_ms: owner.and_then(|o| o.created_at_ms),
        process_name: owner.map(|o| o.name.clone()),
        first_seen_ms: now_ms,
    }
}

fn info(
    r: &ConnectionRecord,
    s: Option<&RawSocket>,
    owners: &HashMap<u32, Owner>,
) -> ConnectionInfo {
    // Prefer the live owner (same PID and, when known, same creation time); fall back to
    // what was recorded when the connection was first seen.
    let owner = owners.get(&r.pid).filter(|o| {
        r.pid != 0
            && (r.process_created_at_ms.is_none() || o.created_at_ms == r.process_created_at_ms)
    });
    ConnectionInfo {
        uid: r.fingerprint.clone(),
        protocol: r.protocol,
        local_address: r.local_address.clone(),
        local_port: r.local_port,
        local_scope: s.map_or_else(
            || {
                r.local_address
                    .split('%')
                    .next()
                    .and_then(|a| a.parse().ok())
                    .map_or(portlens_core::network::AddressScope::Unspecified, |ip| {
                        address_scope(&ip)
                    })
            },
            |s| address_scope(&s.local_address),
        ),
        remote_address: r.remote_address.clone(),
        remote_port: r.remote_port,
        remote_scope: s
            .and_then(|s| s.remote_address.as_ref())
            .map(address_scope)
            .or_else(|| {
                r.remote_address
                    .as_deref()
                    .and_then(|a| a.split('%').next()?.parse().ok())
                    .map(|ip| address_scope(&ip))
            }),
        state: r.state,
        direction: r.direction,
        pid: r.pid,
        process_name: owner
            .map(|o| o.name.clone())
            .or_else(|| r.process_name.clone()),
        process_uid: owner.map(|o| o.uid.clone()),
        executable_path: owner.and_then(|o| o.executable_path.clone()),
        first_seen_ms: r.first_seen_ms,
    }
}

impl NetworkEngine {
    pub fn new(provider: Arc<dyn NetworkProvider>, owners: Arc<dyn OwnerSource>) -> Self {
        Self {
            provider,
            owners,
            state: Mutex::new(State::default()),
        }
    }

    pub fn latest(&self) -> Option<Arc<NetworkSnapshot>> {
        self.state.lock().latest.clone()
    }

    pub fn refresh(&self, now_ms: i64) -> AppResult<NetworkRefresh> {
        let tables = self.provider.sockets()?;
        let owners = self.owners.owners();
        let listens = ListenIndex::build(&tables.sockets);
        let current = keyed(&tables.sockets);

        let mut st = self.state.lock();
        let is_baseline = !st.baseline_done;

        // Open connections that lost their owner (TIME_WAIT, PID 0) are looked up by
        // endpoints so they continue instead of being reported as closed + opened.
        let orphan_index: HashMap<TrackKey, TrackKey> = st
            .tracked
            .keys()
            .filter(|k| k.socket.pid != 0)
            .map(|k| {
                (
                    TrackKey {
                        socket: k.socket.with_pid(0),
                        ordinal: k.ordinal,
                    },
                    k.clone(),
                )
            })
            .collect();

        let mut next: HashMap<TrackKey, Tracked> = HashMap::with_capacity(current.len());
        let mut live: HashMap<TrackKey, &RawSocket> = HashMap::with_capacity(current.len());
        let mut opened = Vec::new();
        let mut state_changed = Vec::new();
        let mut consumed: HashSet<TrackKey> = HashSet::new();

        for (key, s) in &current {
            let previous = if let Some(t) = st.tracked.remove(key) {
                consumed.insert(key.clone());
                Some(t)
            } else if s.pid == 0 {
                orphan_index
                    .get(key)
                    .filter(|orig| !consumed.contains(*orig))
                    .and_then(|orig| {
                        consumed.insert(orig.clone());
                        st.tracked.remove(orig)
                    })
            } else {
                None
            };
            match previous {
                Some(mut t) => {
                    if t.record.state != s.state {
                        t.record.state = s.state;
                        state_changed.push(t.record.clone());
                    }
                    live.insert(key.clone(), s);
                    next.insert(key.clone(), t);
                }
                None => {
                    let record = new_record(key, s, &listens, &owners, now_ms);
                    if !is_baseline {
                        opened.push(record.clone());
                    }
                    live.insert(key.clone(), s);
                    next.insert(key.clone(), Tracked { record });
                }
            }
        }

        // Whatever is left was not seen in this snapshot: closed.
        let mut closed: Vec<ConnectionRecord> = st.tracked.drain().map(|(_, t)| t.record).collect();
        closed.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        opened.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));

        if !is_baseline {
            st.opened_total = st
                .opened_total
                .saturating_add(u32::try_from(opened.len()).unwrap_or(u32::MAX));
            st.closed_total = st
                .closed_total
                .saturating_add(u32::try_from(closed.len()).unwrap_or(u32::MAX));
            let events = closed
                .iter()
                .map(|r| (ConnectionEventKind::Closed, r))
                .chain(opened.iter().map(|r| (ConnectionEventKind::Opened, r)));
            for (kind, r) in events {
                st.recent.push_front(ConnectionEvent {
                    kind,
                    connection: info(r, None, &owners),
                    occurred_at_ms: now_ms,
                });
            }
            st.recent.truncate(RECENT_EVENTS_LIMIT);
        }

        st.tracked = next;
        st.baseline_done = true;

        let mut connections: Vec<ConnectionInfo> = st
            .tracked
            .iter()
            .map(|(k, t)| info(&t.record, live.get(k).copied(), &owners))
            .collect();
        connections.sort_by(|a, b| {
            (a.protocol.as_str(), a.local_port, &a.uid).cmp(&(
                b.protocol.as_str(),
                b.local_port,
                &b.uid,
            ))
        });

        let count = |f: &dyn Fn(&ConnectionInfo) -> bool| {
            u32::try_from(connections.iter().filter(|c| f(c)).count()).unwrap_or(u32::MAX)
        };
        let pids: HashSet<u32> = connections
            .iter()
            .map(|c| c.pid)
            .filter(|p| *p != 0)
            .collect();
        let summary = NetworkSummary {
            collected_at_ms: now_ms,
            tcp_connections: count(&|c| c.protocol.is_tcp() && c.state != ConnectionState::Listen),
            tcp_established: count(&|c| c.state == ConnectionState::Established),
            listening_ports: count(&|c| c.state == ConnectionState::Listen),
            udp_endpoints: count(&|c| c.state == ConnectionState::Endpoint),
            network_processes: u32::try_from(pids.len()).unwrap_or(u32::MAX),
            opened_since_launch: st.opened_total,
            closed_since_launch: st.closed_total,
            unavailable: tables.unavailable,
        };
        let current_records: Vec<ConnectionRecord> =
            st.tracked.values().map(|t| t.record.clone()).collect();
        let snapshot = Arc::new(NetworkSnapshot {
            summary,
            connections,
            recent_events: st.recent.iter().cloned().collect(),
        });
        st.latest = Some(snapshot.clone());

        Ok(NetworkRefresh {
            snapshot,
            is_baseline,
            opened,
            closed,
            state_changed,
            current: current_records,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeNetwork, FakeOwners, tcp, udp};
    use portlens_core::network::{Direction, Protocol};

    fn engine() -> (Arc<FakeNetwork>, Arc<FakeOwners>, NetworkEngine) {
        let net = Arc::new(FakeNetwork::default());
        let owners = Arc::new(FakeOwners::default());
        let e = NetworkEngine::new(net.clone(), owners.clone());
        (net, owners, e)
    }

    #[test]
    fn baseline_is_silent_then_changes_are_reported() {
        let (net, _, e) = engine();
        net.set(vec![
            tcp("0.0.0.0", 80, None, 2, 10),
            udp("0.0.0.0", 53, 11),
        ]);
        let r = e.refresh(1).unwrap();
        assert!(r.is_baseline);
        assert!(r.opened.is_empty() && r.closed.is_empty());
        assert_eq!(r.current.len(), 2);

        net.set(vec![
            tcp("0.0.0.0", 80, None, 2, 10),
            tcp("10.0.0.2", 50000, Some(("1.1.1.1", 443)), 5, 12),
        ]);
        let r = e.refresh(2).unwrap();
        assert_eq!(r.opened.len(), 1);
        assert_eq!(r.opened[0].direction, Direction::Outbound);
        assert_eq!(r.closed.len(), 1);
        assert_eq!(r.closed[0].protocol, Protocol::Udp);
        let s = &r.snapshot.summary;
        assert_eq!(
            (
                s.tcp_connections,
                s.listening_ports,
                s.udp_endpoints,
                s.network_processes
            ),
            (1, 1, 0, 2)
        );
        assert_eq!((s.opened_since_launch, s.closed_since_launch), (1, 1));
        assert_eq!(r.snapshot.recent_events.len(), 2);
    }

    #[test]
    fn time_wait_with_pid_zero_continues_the_same_connection() {
        let (net, owners, e) = engine();
        owners.add(12, "curl.exe", Some(100));
        net.set(vec![tcp("10.0.0.2", 50000, Some(("1.1.1.1", 443)), 5, 12)]);
        e.refresh(1).unwrap();
        net.set(vec![tcp("10.0.0.2", 50000, Some(("1.1.1.1", 443)), 11, 0)]);
        let r = e.refresh(2).unwrap();
        assert!(r.opened.is_empty() && r.closed.is_empty());
        assert_eq!(r.state_changed.len(), 1);
        let c = &r.snapshot.connections[0];
        assert_eq!(c.state, ConnectionState::TimeWait);
        assert_eq!(c.pid, 12, "original owner is kept");
        assert_eq!(c.process_name.as_deref(), Some("curl.exe"));
        net.set(vec![]);
        let r = e.refresh(3).unwrap();
        assert_eq!(r.closed.len(), 1);
        assert_eq!(r.closed[0].state, ConnectionState::TimeWait);
    }

    #[test]
    fn duplicate_tuples_are_tracked_separately() {
        let (net, _, e) = engine();
        net.set(vec![udp("0.0.0.0", 5353, 7), udp("0.0.0.0", 5353, 7)]);
        let r = e.refresh(1).unwrap();
        assert_eq!(r.snapshot.connections.len(), 2);
        let mut fps: Vec<_> = r.current.iter().map(|c| c.fingerprint.clone()).collect();
        fps.sort();
        assert_eq!(
            fps,
            vec!["udp|0.0.0.0|5353|-|-|7", "udp|0.0.0.0|5353|-|-|7#1"]
        );
        net.set(vec![udp("0.0.0.0", 5353, 7)]);
        let r = e.refresh(2).unwrap();
        assert_eq!(r.closed.len(), 1);
        assert!(r.opened.is_empty());
    }

    #[test]
    fn inbound_is_detected_from_the_owners_listener_and_owner_is_resolved() {
        let (net, owners, e) = engine();
        owners.add(10, "server.exe", Some(5));
        net.set(vec![
            tcp("0.0.0.0", 3000, None, 2, 10),
            tcp("192.168.1.2", 3000, Some(("192.168.1.9", 51000)), 5, 10),
        ]);
        let r = e.refresh(1).unwrap();
        let c = r
            .snapshot
            .connections
            .iter()
            .find(|c| c.state == ConnectionState::Established)
            .unwrap();
        assert_eq!(c.direction, Direction::Inbound);
        assert_eq!(c.process_name.as_deref(), Some("server.exe"));
        assert_eq!(c.process_uid.as_deref(), Some("10-5"));
        assert_eq!(
            c.remote_scope,
            Some(portlens_core::network::AddressScope::Private)
        );
        assert_eq!(r.current[0].process_created_at_ms, Some(5));
    }

    #[test]
    fn same_pid_with_a_different_owner_instance_is_not_named_after_it() {
        let (net, owners, e) = engine();
        owners.add(10, "old.exe", Some(5));
        net.set(vec![tcp("0.0.0.0", 80, None, 2, 10)]);
        e.refresh(1).unwrap();
        owners.add(10, "new.exe", Some(9));
        let r = e.refresh(2).unwrap();
        let c = &r.snapshot.connections[0];
        assert_eq!(c.process_name.as_deref(), Some("old.exe"));
        assert_eq!(c.process_uid, None);
    }

    #[test]
    fn errors_propagate_and_keep_the_last_snapshot() {
        let (net, _, e) = engine();
        net.set(vec![udp("0.0.0.0", 53, 1)]);
        e.refresh(1).unwrap();
        net.fail();
        assert!(e.refresh(2).is_err());
        assert_eq!(e.latest().unwrap().connections.len(), 1);
    }

    #[test]
    fn recent_events_are_bounded_and_newest_first() {
        let (net, _, e) = engine();
        net.set(vec![]);
        e.refresh(0).unwrap();
        for i in 0..150u16 {
            net.set(vec![udp("0.0.0.0", 10_000 + i, 1)]);
            e.refresh(i64::from(i) + 1).unwrap();
        }
        let snap = e.latest().unwrap();
        assert_eq!(snap.recent_events.len(), RECENT_EVENTS_LIMIT);
        assert_eq!(snap.recent_events[0].occurred_at_ms, 150);
    }
}
