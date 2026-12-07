//! Real IP Helper calls against sockets this test opens on loopback.
#![cfg(windows)]

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::Instant;

use portlens_core::network::{ConnectionState, Protocol, RawSocket};

fn sockets() -> Vec<RawSocket> {
    let t = portlens_platform::network_provider()
        .sockets()
        .expect("tables");
    assert!(
        t.unavailable.is_empty(),
        "unavailable tables: {:?}",
        t.unavailable
    );
    t.sockets
}

#[test]
fn own_tcp_listener_and_connection_are_mapped_to_this_process() {
    let me = std::process::id();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (_server_side, _) = listener.accept().unwrap();
    let client_port = client.local_addr().unwrap().port();

    let all = sockets();
    let listen = all
        .iter()
        .find(|s| {
            s.protocol == Protocol::Tcp
                && s.local_port == port
                && s.state == ConnectionState::Listen
        })
        .expect("listener present");
    assert_eq!(listen.pid, me);
    assert_eq!(listen.remote_address, None);

    let out = all
        .iter()
        .find(|s| s.local_port == client_port && s.remote_port == Some(port))
        .expect("client side present");
    assert_eq!(out.pid, me);
    assert_eq!(out.state, ConnectionState::Established);
    assert_eq!(out.remote_address.unwrap().to_string(), "127.0.0.1");

    let inbound = all
        .iter()
        .find(|s| s.local_port == port && s.remote_port == Some(client_port))
        .expect("server side present");
    assert_eq!(inbound.pid, me);
}

#[test]
fn udp_endpoints_have_no_peer_or_tcp_state() {
    let me = std::process::id();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let row = sockets()
        .into_iter()
        .find(|s| s.protocol == Protocol::Udp && s.local_port == port)
        .expect("udp endpoint present");
    assert_eq!(row.pid, me);
    assert_eq!(row.state, ConnectionState::Endpoint);
    assert_eq!(row.remote_address, None);
    assert_eq!(row.remote_port, None);
}

#[test]
fn ipv6_loopback_is_reported_when_available() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        eprintln!("IPv6 loopback unavailable on this machine; skipped");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let row = sockets()
        .into_iter()
        .find(|s| s.protocol == Protocol::Tcp6 && s.local_port == port)
        .expect("tcp6 listener present");
    assert_eq!(row.local_address.to_string(), "::1");
    assert_eq!(row.pid, std::process::id());
}

#[test]
fn closed_sockets_disappear_and_reads_are_fast() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let start = Instant::now();
    let all = sockets();
    assert!(
        start.elapsed().as_millis() < 500,
        "took {:?}",
        start.elapsed()
    );
    assert!(
        !all.iter()
            .any(|s| s.local_port == port && s.state == ConnectionState::Listen),
        "closed listener still reported"
    );
}
