//! TCP and UDP tables via the IP Helper API (`GetExtendedTcpTable` / `GetExtendedUdpTable`),
//! IPv4 and IPv6, with the owning PID. No administrator rights are needed.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::network::{ConnectionState, Protocol, RawNetworkTables, RawSocket};
use portlens_core::ports::NetworkProvider;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};

use super::error::win32_status;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
/// The table can grow between the size query and the read; retry a few times.
const MAX_ATTEMPTS: usize = 6;

pub struct WindowsNetwork;

impl WindowsNetwork {
    pub fn new() -> Self {
        Self
    }
}

/// Calls a `GetExtended*Table` function with a growing buffer. The buffer is `u64`-backed so
/// the table structs (4-byte aligned) are always properly aligned.
fn read_table(
    api: &'static str,
    call: impl Fn(Option<*mut c_void>, &mut u32) -> u32,
) -> AppResult<Vec<u64>> {
    let mut size: u32 = 0;
    // First call only reports the required size.
    let status = call(None, &mut size);
    if status != ERROR_INSUFFICIENT_BUFFER.0 && status != NO_ERROR.0 {
        return Err(win32_status(
            ErrorCode::NetworkTableUnavailable,
            api,
            WIN32_ERROR(status),
        ));
    }
    for _ in 0..MAX_ATTEMPTS {
        // Headroom for rows added between calls.
        let bytes = size as usize + 4096;
        let mut buf = vec![0u64; bytes.div_ceil(8)];
        let mut len = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
        let status = call(Some(buf.as_mut_ptr().cast()), &mut len);
        if status == NO_ERROR.0 {
            buf.truncate((len as usize).div_ceil(8));
            return Ok(buf);
        }
        if status != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(win32_status(
                ErrorCode::NetworkTableUnavailable,
                api,
                WIN32_ERROR(status),
            ));
        }
        size = len;
    }
    Err(
        AppError::new(ErrorCode::NetworkTableUnavailable, format!("{api} failed")).with_detail(
            format!("{api}: table kept growing after {MAX_ATTEMPTS} attempts"),
        ),
    )
}

/// Copies the rows out of a `{ dwNumEntries, table[] }` buffer, checking the count against
/// the buffer length.
fn rows<Row: Copy>(buf: &[u64], table_offset: usize) -> Vec<Row> {
    let total = buf.len() * 8;
    if total < 4 {
        return Vec::new();
    }
    // SAFETY: the buffer holds at least 4 bytes and is 8-byte aligned; the first field of
    // every MIB_*TABLE_OWNER_PID struct is the u32 entry count.
    let count = unsafe { buf.as_ptr().cast::<u32>().read() } as usize;
    let fits = total.saturating_sub(table_offset) / size_of::<Row>();
    let count = count.min(fits);
    let base = buf.as_ptr().cast::<u8>();
    (0..count)
        .map(|i| {
            // SAFETY: `table_offset + (i + 1) * size_of::<Row>() <= total` by the `fits`
            // bound; `Row` is a plain C struct of integers (any bit pattern is valid), read
            // unaligned so no alignment assumption is made.
            unsafe {
                base.add(table_offset + i * size_of::<Row>())
                    .cast::<Row>()
                    .read_unaligned()
            }
        })
        .collect()
}

/// Ports are stored in network byte order in the low 16 bits.
fn port(dw: u32) -> u16 {
    u16::from_be((dw & 0xffff) as u16)
}

/// IPv4 addresses are stored in network byte order.
fn ipv4(dw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(dw.to_ne_bytes()))
}

fn tcp_state(dw: u32) -> ConnectionState {
    ConnectionState::from_mib(dw)
}

fn tcp4() -> AppResult<Vec<RawSocket>> {
    let buf = read_table("GetExtendedTcpTable(AF_INET)", |p, len| {
        // SAFETY: `p` is either None (size query) or points to a writable buffer of `*len`
        // bytes; `len` is a valid pointer for the duration of the call.
        unsafe { GetExtendedTcpTable(p, len, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) }
    })?;
    Ok(
        rows::<MIB_TCPROW_OWNER_PID>(&buf, offset_of!(MIB_TCPTABLE_OWNER_PID, table))
            .into_iter()
            .map(|r| {
                let state = tcp_state(r.dwState);
                let listen = state == ConnectionState::Listen;
                RawSocket {
                    protocol: Protocol::Tcp,
                    local_address: ipv4(r.dwLocalAddr),
                    local_scope_id: 0,
                    local_port: port(r.dwLocalPort),
                    remote_address: (!listen).then(|| ipv4(r.dwRemoteAddr)),
                    remote_scope_id: 0,
                    remote_port: (!listen).then(|| port(r.dwRemotePort)),
                    state,
                    pid: r.dwOwningPid,
                }
            })
            .collect(),
    )
}

fn tcp6() -> AppResult<Vec<RawSocket>> {
    let buf = read_table("GetExtendedTcpTable(AF_INET6)", |p, len| {
        // SAFETY: as in `tcp4`.
        unsafe { GetExtendedTcpTable(p, len, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) }
    })?;
    Ok(
        rows::<MIB_TCP6ROW_OWNER_PID>(&buf, offset_of!(MIB_TCP6TABLE_OWNER_PID, table))
            .into_iter()
            .map(|r| {
                let state = tcp_state(r.dwState);
                let listen = state == ConnectionState::Listen;
                RawSocket {
                    protocol: Protocol::Tcp6,
                    local_address: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                    local_scope_id: r.dwLocalScopeId,
                    local_port: port(r.dwLocalPort),
                    remote_address: (!listen).then(|| IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr))),
                    remote_scope_id: if listen { 0 } else { r.dwRemoteScopeId },
                    remote_port: (!listen).then(|| port(r.dwRemotePort)),
                    state,
                    pid: r.dwOwningPid,
                }
            })
            .collect(),
    )
}

fn udp4() -> AppResult<Vec<RawSocket>> {
    let buf = read_table("GetExtendedUdpTable(AF_INET)", |p, len| {
        // SAFETY: as in `tcp4`.
        unsafe { GetExtendedUdpTable(p, len, false, AF_INET, UDP_TABLE_OWNER_PID, 0) }
    })?;
    Ok(
        rows::<MIB_UDPROW_OWNER_PID>(&buf, offset_of!(MIB_UDPTABLE_OWNER_PID, table))
            .into_iter()
            .map(|r| RawSocket {
                protocol: Protocol::Udp,
                local_address: ipv4(r.dwLocalAddr),
                local_scope_id: 0,
                local_port: port(r.dwLocalPort),
                remote_address: None,
                remote_scope_id: 0,
                remote_port: None,
                state: ConnectionState::Endpoint,
                pid: r.dwOwningPid,
            })
            .collect(),
    )
}

fn udp6() -> AppResult<Vec<RawSocket>> {
    let buf = read_table("GetExtendedUdpTable(AF_INET6)", |p, len| {
        // SAFETY: as in `tcp4`.
        unsafe { GetExtendedUdpTable(p, len, false, AF_INET6, UDP_TABLE_OWNER_PID, 0) }
    })?;
    Ok(
        rows::<MIB_UDP6ROW_OWNER_PID>(&buf, offset_of!(MIB_UDP6TABLE_OWNER_PID, table))
            .into_iter()
            .map(|r| RawSocket {
                protocol: Protocol::Udp6,
                local_address: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                local_scope_id: r.dwLocalScopeId,
                local_port: port(r.dwLocalPort),
                remote_address: None,
                remote_scope_id: 0,
                remote_port: None,
                state: ConnectionState::Endpoint,
                pid: r.dwOwningPid,
            })
            .collect(),
    )
}

impl NetworkProvider for WindowsNetwork {
    fn sockets(&self) -> AppResult<RawNetworkTables> {
        let mut out = RawNetworkTables::default();
        let mut last_error = None;
        for table in [tcp4, tcp6, udp4, udp6] {
            match table() {
                Ok(mut rows) => out.sockets.append(&mut rows),
                Err(e) => {
                    out.unavailable
                        .push(e.detail.clone().unwrap_or_else(|| e.message.clone()));
                    last_error = Some(e);
                }
            }
        }
        match last_error {
            Some(e) if out.unavailable.len() == 4 => Err(e),
            _ => Ok(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_order_conversions() {
        // 127.0.0.1 in network order as read into a little-endian u32.
        let dw = u32::from_ne_bytes([127, 0, 0, 1]);
        assert_eq!(ipv4(dw), "127.0.0.1".parse::<IpAddr>().unwrap());
        // Port 443 = 0x01BB stored as bytes [0x01, 0xBB] in the low word.
        let p = u32::from(u16::from_ne_bytes([0x01, 0xBB]));
        assert_eq!(port(p), 443);
    }

    #[test]
    fn row_count_is_clamped_to_the_buffer() {
        // Claims 1000 rows but holds 2 UDP rows (12 bytes each) after the 4-byte count.
        let mut buf = vec![0u64; 4];
        let bytes: &mut [u8] =
            // SAFETY: reinterpreting an owned u64 buffer as bytes of the same length.
            unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), 32) };
        bytes[..4].copy_from_slice(&1000u32.to_ne_bytes());
        let off = offset_of!(MIB_UDPTABLE_OWNER_PID, table);
        let parsed = rows::<MIB_UDPROW_OWNER_PID>(&buf, off);
        assert_eq!(parsed.len(), (32 - off) / size_of::<MIB_UDPROW_OWNER_PID>());
    }
}
