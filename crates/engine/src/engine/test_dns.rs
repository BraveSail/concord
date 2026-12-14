use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
};

/// A server that closes whatever reaches it, and how many connections did.
pub(super) async fn closing() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, reached)
}

/// A nameserver for which every name is this device.
pub(super) async fn nameserver() -> u16 {
    let open = Arc::new(Semaphore::new(Semaphore::MAX_PERMITS));
    held_nameserver(open).await.0
}

/// As [`nameserver`], answering a question once `open` has a permit for it, and how many
/// questions reached it.
#[expect(clippy::disallowed_methods, reason = "a server outside the core")]
pub(super) async fn held_nameserver(open: Arc<Semaphore>) -> (u16, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::SeqCst);
            open.acquire().await.unwrap().forget();
            let name_end = buf[12..len].iter().position(|byte| *byte == 0);
            let end = 12 + name_end.unwrap_or(0) + 5;
            let is_a = buf.get(end - 4..end - 2) == Some(&[0, 1]);
            let mut answer = buf[..end].to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..12].copy_from_slice(&[0, u8::from(is_a), 0, 0, 0, 0]);
            if is_a {
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                answer.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            }
            let _ = socket.send_to(&answer, from).await;
        }
    });
    (port, asked)
}

pub(super) async fn until(what: &str, met: impl Fn() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        while !met() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    assert!(waited.await.is_ok(), "{what}");
}

pub(super) fn parse_qname(query: &[u8]) -> (String, usize) {
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < query.len() {
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(&query[pos..pos + len]).to_ascii_lowercase());
        pos += len;
    }
    (labels.join("."), pos + 4)
}

pub(super) fn dns_a_reply(query: &[u8], answer: Option<Ipv4Addr>) -> Vec<u8> {
    let (_, qend) = parse_qname(query);
    let mut out = Vec::with_capacity(qend + 16);
    out.extend_from_slice(&query[..2]);
    let flags: u16 = if answer.is_some() { 0x8180 } else { 0x8183 };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let ancount: u16 = u16::from(answer.is_some());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..qend]);
    if let Some(ip) = answer {
        out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out
}

#[expect(clippy::disallowed_methods, reason = "a server outside the core")]
pub(super) async fn udp_dns_stub(
    ip: Ipv4Addr,
) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::SeqCst);
            let reply = dns_a_reply(&buf[..n], Some(ip));
            let _ = sock.send_to(&reply, from).await;
        }
    });
    (port, asked, task)
}
