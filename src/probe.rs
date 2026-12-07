use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, StreamOwned};
use rustls_pki_types::ServerName;

#[must_use]
pub fn is_direct_google_ip(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    matches!(
        (a, b, c),
        (172, 217, _)
            | (142, 250 | 251, _)
            | (173, 194, _)
            | (74, 125, _)
            | (216, 239, 32..=63)
            | (64, 233, 160..=191)
            | (108, 177, 0..=127)
            | (209, 85, 128..=255)
    )
}

pub fn pick_fastest_ip(
    domain: &str,
    candidates: &[Ipv4Addr],
    tls_config: &Arc<ClientConfig>,
    timeout: Duration,
    allow_direct: bool,
) -> Option<(Ipv4Addr, Duration)> {
    let filtered: Vec<Ipv4Addr> = candidates
        .iter()
        .copied()
        .filter(|ip| allow_direct || !is_direct_google_ip(*ip))
        .collect();

    if filtered.is_empty() {
        return None;
    }

    thread::scope(|s| {
        let handles: Vec<_> = filtered
            .into_iter()
            .map(|ip| s.spawn(move || probe_single(domain, ip, tls_config, timeout)))
            .collect();

        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .min_by_key(|&(_, rtt)| rtt)
    })
}

fn probe_single(
    domain: &str,
    ip: Ipv4Addr,
    tls_config: &Arc<ClientConfig>,
    timeout: Duration,
) -> Option<(Ipv4Addr, Duration)> {
    let start = Instant::now();
    let addr = SocketAddr::from((ip, 443));
    let tcp = TcpStream::connect_timeout(&addr, timeout).ok()?;
    tcp.set_read_timeout(Some(timeout)).ok()?;
    tcp.set_write_timeout(Some(timeout)).ok()?;

    let server_name = ServerName::try_from(domain.to_owned()).ok()?;
    let conn = ClientConnection::new(Arc::clone(tls_config), server_name).ok()?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format!("HEAD / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).ok()?;
    tls.flush().ok()?;

    let mut byte = [0u8; 16];
    let n = tls.read(&mut byte).ok()?;
    if n == 0 || !byte[..n].starts_with(b"HTTP/") {
        return None;
    }

    Some((ip, start.elapsed()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_direct_google_ranges() {
        assert!(is_direct_google_ip(Ipv4Addr::new(172, 217, 115, 4)));
        assert!(is_direct_google_ip(Ipv4Addr::new(142, 250, 74, 14)));
        assert!(is_direct_google_ip(Ipv4Addr::new(216, 239, 38, 120)));
        assert!(!is_direct_google_ip(Ipv4Addr::new(161, 104, 89, 59)));
        assert!(!is_direct_google_ip(Ipv4Addr::new(147, 45, 157, 50)));
    }
}
