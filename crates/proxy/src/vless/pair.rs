use super::{CMD_TCP, CMD_UDP, encryption, request_header};
#[cfg(feature = "server")]
use crate::addr_codec::VMESS;
use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use concord_common::{Address, BoxStream, PacketBuf, PacketSession, Tasks};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The fixed destination is IPv4 loopback, with a 20-byte IP and an 8-byte UDP header.
pub const MAX_UDP_PAYLOAD: usize = u16::MAX as usize - 20 - 8;

#[derive(Clone, Copy)]
pub enum Service {
    Tcp(u16),
    Udp(u16),
}

impl Service {
    pub fn port(&self) -> u16 {
        match *self {
            Self::Tcp(p) | Self::Udp(p) => p,
        }
    }
}

fn key(value: &str, kind: &str) -> io::Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let raw = value
        .strip_prefix("mlkem768x25519plus.native.")
        .and_then(|v| v.strip_prefix(kind));
    if raw.is_some_and(|raw| {
        raw.len() == 43
            && URL_SAFE_NO_PAD
                .decode(raw)
                .is_ok_and(|k| k.len() == 32 && k.iter().any(|b| *b != 0))
    }) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid VLESS device key",
        ))
    }
}

pub struct Connector(Arc<encryption::Client>);
impl Connector {
    pub fn new(public: &str) -> io::Result<Self> {
        key(public, "0rtt.")?;
        let client = encryption::Client::parse(public)
            .map_err(|_| io::Error::other("invalid peer key"))?
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self(client))
    }
    pub fn can_resume(&self) -> bool {
        self.0.can_resume()
    }
    pub async fn open(
        &self,
        stream: BoxStream,
        user: &[u8; 16],
        service: Service,
    ) -> io::Result<BoxStream> {
        let port = service.port();
        if port == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut stream = self.0.handshake(stream).await?;
        let cmd = if matches!(service, Service::Udp(_)) {
            CMD_UDP
        } else {
            CMD_TCP
        };
        let dst = Address::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        stream
            .write_all(&request_header(user, None, cmd, &dst)?)
            .await?;
        stream.flush().await?;
        if stream.read_u16().await? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Box::new(stream))
    }
}

#[cfg(feature = "server")]
pub struct Acceptor(Arc<encryption::Server>);

#[cfg(feature = "server")]
impl Acceptor {
    pub fn new(private: &str) -> io::Result<Self> {
        key(private, "600s.")?;
        let inner = encryption::Server::parse(private)
            .map_err(|_| io::Error::other("invalid local transport identity"))?
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self(inner))
    }

    pub async fn accept(&self, stream: BoxStream) -> io::Result<([u8; 16], Service, BoxStream)> {
        let mut encrypted = self.0.handshake(stream).await?;
        let mut head = [0u8; 19];
        encrypted.read_exact(&mut head).await?;
        if head[0] != 0 || head[17] != 0 || !matches!(head[18], CMD_TCP | CMD_UDP) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let Address::Socket(dst) = VMESS.read(&mut encrypted).await? else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        if !dst.ip().is_loopback() || dst.port() == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut proof = [0; 16];
        proof.copy_from_slice(&head[1..17]);
        let service = if head[18] == CMD_TCP {
            Service::Tcp(dst.port())
        } else {
            Service::Udp(dst.port())
        };
        Ok((proof, service, Box::new(encrypted)))
    }
}

struct Fixed(Address);
impl Encoder for Fixed {
    fn headroom(&self) -> usize {
        2
    }
    fn encode(&self, packet: &mut PacketBuf, dest: &Address) -> io::Result<()> {
        if dest != &self.0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if packet.len() > MAX_UDP_PAYLOAD {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let n = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        packet.prepend(2).copy_from_slice(&n.to_be_bytes());
        Ok(())
    }
}
struct Frames;
impl Decoder for Frames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let [a, b, ..] = input else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([*a, *b]));
        if len > MAX_UDP_PAYLOAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let end = len + 2;
        if input.len() < end {
            return Ok(Decoded::NeedMore);
        }
        Ok(Decoded::Packet {
            addr: None,
            payload: 2..end,
            consumed: end,
        })
    }
}

pub fn datagrams(io: BoxStream, fixed: Address, tasks: &Tasks) -> Arc<dyn PacketSession> {
    Arc::new(StreamSession::new(
        io,
        Fixed(fixed.clone()),
        Frames,
        fixed,
        tasks,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_additional_keys_and_non_native_variants() {
        let material = "a".repeat(42) + "A";
        let raw = format!("mlkem768x25519plus.native.0rtt.{material}");
        assert!(key(&raw, "0rtt.").is_ok());
        for other in [
            format!("{raw}.{material}"),
            raw.replace("native", "xor"),
            raw.replace("0rtt", "1rtt"),
            "none".to_owned(),
        ] {
            assert!(key(&other, "0rtt.").is_err());
        }
    }
    #[test]
    fn fixed_frames_reject_impossible_ipv4_payloads_before_reading_the_body() {
        let addr = Address::new("127.0.0.1", 5000);
        let codec = Fixed(addr.clone());
        for n in [0u16, 65_507, 65_508, 65_535] {
            let mut buf = PacketBuf::from_slice(&vec![42; usize::from(n)]);
            let valid = usize::from(n) <= MAX_UDP_PAYLOAD;
            assert_eq!(codec.encode(&mut buf, &addr).is_ok(), valid);
            assert_eq!(Frames.decode(&mut n.to_be_bytes()).is_ok(), valid);
            if valid {
                assert!(
                    matches!(Frames.decode(buf.as_mut_slice()),Ok(Decoded::Packet{consumed,..}) if consumed==usize::from(n)+2)
                );
            }
        }
    }

    #[test]
    fn fixed_frames_survive_fragmentation_and_coalescing() {
        let mut input = [0, 3, 1, 2, 3, 0, 1, 4];
        for n in 0..5 {
            assert!(matches!(
                Frames.decode(&mut input[..n]).unwrap(),
                Decoded::NeedMore
            ));
        }
        assert!(matches!(
            Frames.decode(&mut input).unwrap(),
            Decoded::Packet {
                addr: None,
                consumed: 5,
                ..
            }
        ));
        assert!(matches!(
            Frames.decode(&mut input[5..]).unwrap(),
            Decoded::Packet {
                addr: None,
                consumed: 3,
                ..
            }
        ));
    }
}
