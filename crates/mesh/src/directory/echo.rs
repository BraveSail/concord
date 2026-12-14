use super::identity::invalid;
use std::io;

pub(super) fn probe(request: &[u8], v6: bool) -> io::Result<[u8; 24]> {
    let [kind, 0, _, _, id0, id1, ..] = *request else {
        return Err(invalid("incomplete ICMP echo"));
    };
    if request.len() < 8 || kind != if v6 { 128 } else { 8 } {
        return Err(invalid("invalid ICMP echo"));
    }
    let mut wire = rand::random::<[u8; 24]>();
    wire[..4].copy_from_slice(&[kind, 0, 0, 0]);
    if wire[4..6] == [id0, id1] {
        wire[4] ^= 0x80;
    }
    if !v6 {
        let sum = checksum(&wire);
        wire[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    Ok(wire)
}
fn checksum(body: &[u8; 24]) -> u16 {
    let mut sum: u32 = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u32::from(u16::from_be_bytes(*b)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_request_has_its_own_identifier_and_random_payload() {
        for v6 in [false, true] {
            let mut request = [0x55; 64];
            request[..8].copy_from_slice(&[if v6 { 128 } else { 8 }, 0, 0, 0, 5, 71, 0, 1]);
            let wire = probe(&request, v6).unwrap();
            assert_ne!(wire[4..6], request[4..6]);
            assert_eq!(wire.len(), 24);
            assert_ne!(wire[8..], probe(&request, v6).unwrap()[8..]);
            if !v6 {
                assert_eq!(checksum(&wire), 0);
            }
            assert!(probe(&request, !v6).is_err());
            assert!(probe(&request[..7], v6).is_err());
        }
    }
}
