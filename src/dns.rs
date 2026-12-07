use std::net::Ipv4Addr;

use crate::error::Error;

const HEADER_LEN: usize = 12;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

pub fn encode_a_query(domain: &str, tx_id: u16) -> Result<Vec<u8>, Error> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 {
        return Err(Error::Dns("invalid domain length"));
    }

    let mut buf = Vec::with_capacity(HEADER_LEN + domain.len() + 6);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&[0; 6]);

    for label in domain.split('.') {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err(Error::Dns("invalid domain label"));
        }
        buf.push(u8::try_from(len).map_err(|_| Error::Dns("label too long"))?);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&TYPE_A.to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());

    Ok(buf)
}

pub fn decode_a_records(packet: &[u8], expected_tx_id: u16) -> Result<Vec<Ipv4Addr>, Error> {
    if packet.len() < HEADER_LEN {
        return Err(Error::Dns("truncated header"));
    }

    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return Err(Error::Dns("transaction id mismatch"));
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(Error::Dns("not a response"));
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(Error::Dns("non-zero rcode"));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut pos = HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_name(packet, pos)?;
        pos = pos.checked_add(4).ok_or(Error::Dns("question overflow"))?;
        if pos > packet.len() {
            return Err(Error::Dns("truncated question"));
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return Err(Error::Dns("truncated answer header"));
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let rdlength = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
        pos += 10;

        if pos + rdlength > packet.len() {
            return Err(Error::Dns("truncated rdata"));
        }
        if rtype == TYPE_A && rclass == CLASS_IN && rdlength == 4 {
            let ip = Ipv4Addr::new(
                packet[pos],
                packet[pos + 1],
                packet[pos + 2],
                packet[pos + 3],
            );
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        pos += rdlength;
    }

    Ok(ips)
}

fn skip_name(packet: &[u8], mut pos: usize) -> Result<usize, Error> {
    let mut jumped = false;
    let mut steps = 0usize;

    loop {
        if pos >= packet.len() {
            return Err(Error::Dns("name out of bounds"));
        }
        let len = packet[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(Error::Dns("truncated compression pointer"));
            }
            return Ok(pos + 2);
        }
        if len & 0xC0 != 0 {
            return Err(Error::Dns("invalid label tag"));
        }
        if jumped || steps > 128 {
            return Err(Error::Dns("name loop"));
        }
        jumped = false;
        steps += 1;
        pos += 1 + usize::from(len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_query_encoding() {
        let pkt = encode_a_query("cloudcode-pa.googleapis.com", 0x1234).unwrap();
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(&pkt[12..25], b"\x0ccloudcode-pa");
    }

    #[test]
    fn decodes_compressed_a_record() {
        let mut pkt = encode_a_query("a.co", 0xABCD).unwrap();
        pkt[2] = 0x81;
        pkt[3] = 0x80;
        pkt[7] = 1;
        pkt.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 161, 104, 89,
            59,
        ]);

        let ips = decode_a_records(&pkt, 0xABCD).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(161, 104, 89, 59)]);
    }
}
