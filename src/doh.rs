use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, StreamOwned};
use rustls_pki_types::ServerName;

use crate::dns::{decode_a_records, encode_a_query};
use crate::error::Error;

struct DohEndpoint<'a> {
    host: &'a str,
    port: u16,
    path: &'a str,
}

fn parse_https_url(url: &str) -> Result<DohEndpoint<'_>, Error> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| Error::Config(format!("DoH URL must start with https://: {url}")))?;

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/dns-query"),
    };

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => {
            let port = p
                .parse::<u16>()
                .map_err(|_| Error::Config(format!("invalid port in DoH URL: {url}")))?;
            (h, port)
        }
        _ => (authority, 443),
    };

    if host.is_empty() {
        return Err(Error::Config(format!("empty host in DoH URL: {url}")));
    }

    Ok(DohEndpoint { host, port, path })
}

fn connect_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, Error> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(Error::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses resolved")
    })))
}

pub fn resolve_a(
    doh_url: &str,
    domain: &str,
    tx_id: u16,
    tls_config: &Arc<ClientConfig>,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, Error> {
    let endpoint = parse_https_url(doh_url)?;
    let query = encode_a_query(domain, tx_id)?;

    let tcp = connect_with_timeout(endpoint.host, endpoint.port, timeout)?;
    let server_name = ServerName::try_from(endpoint.host.to_owned())
        .map_err(|e| Error::Tls(format!("invalid server name {}: {e}", endpoint.host)))?;
    let conn = ClientConnection::new(Arc::clone(tls_config), server_name)
        .map_err(|e| Error::Tls(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        endpoint.path,
        endpoint.host,
        query.len()
    );
    tls.write_all(req.as_bytes())?;
    tls.write_all(&query)?;
    tls.flush()?;

    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(e) => return Err(Error::Io(e)),
        }
    }

    let body = extract_http_body(&raw)?;
    decode_a_records(body, tx_id)
}

fn extract_http_body(raw: &[u8]) -> Result<&[u8], Error> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Http("malformed http response".to_owned()))?;

    let head = core::str::from_utf8(&raw[..header_end])
        .map_err(|_| Error::Http("non-utf8 http headers".to_owned()))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| Error::Http("empty http response".to_owned()))?;

    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::Http(format!("invalid status line: {status_line}")))?;

    if status_code != 200 {
        return Err(Error::Http(format!("unexpected status {status_code}")));
    }

    let body = &raw[header_end + 4..];
    for line in head.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
            && let Ok(len) = val.trim().parse::<usize>()
            && body.len() >= len
        {
            return Ok(&body[..len]);
        }
    }

    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_doh_urls() {
        let ep = parse_https_url("https://cf.dns-ai.ru/dns-query").unwrap();
        assert_eq!(ep.host, "cf.dns-ai.ru");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/dns-query");

        let custom = parse_https_url("https://dns.example:8443").unwrap();
        assert_eq!(custom.host, "dns.example");
        assert_eq!(custom.port, 8443);
        assert_eq!(custom.path, "/dns-query");
    }
}
