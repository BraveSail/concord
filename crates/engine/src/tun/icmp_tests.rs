use super::*;
use crate::engine::tests::running;

const CONFIG: &str = r"ipv6: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 7.0.0.0/8
  fake-ip-range6: fdfe:dcba:9876::1/64
  nameserver: [127.0.0.1:1]
hosts:
  demo.test: [192.0.2.8, '2001:db8::8']
  recursive.test: [7.0.0.43, 'fdfe:dcba:9876::88']
  dev.test: 198.18.0.2
  unspecified.test: [0.0.0.0, '::']
rules:
  - MATCH,DIRECT
";

fn flows(engine: &Engine) -> TunFlows {
    TunFlows {
        tunnel: engine.shared.tunnel.clone(),
        tasks: engine.shared.proxy_tasks.tasks(),
        sockets: engine.shared.sockets.clone(),
        device: device_set([Prefix::parse("198.18.0.1/30").unwrap()]).into(),
    }
}
#[tokio::test]
async fn a_fake_destination_cannot_fall_through_to_a_local_echo() {
    let (engine, _, _home) = running(CONFIG).await;
    let handler = flows(&engine);
    let rt = handler.tunnel.runtime().unwrap();
    for (_, pool) in rt.dns.fake_ip_pools() {
        let ip = pool.lookup("recursive.test").unwrap();
        let packet = [if ip.is_ipv4() { 8 } else { 128 }, 0, 0, 0, 1, 2, 0, 1];
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(handler.handle_icmp(
            ip,
            &packet,
            Box::new(move || {
                let _ = tx.send(());
            })
        ));
        assert!(handler.protected_icmp(ip));
        assert!(
            tokio::time::timeout(PING_WAIT + Duration::from_secs(1), rx)
                .await
                .unwrap()
                .is_err()
        );
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn a_flushed_address_must_not_report_success() {
    let (engine, _, _home) = running(CONFIG).await;
    let handler = flows(&engine);
    let rt = handler.tunnel.runtime().unwrap();
    let (_, pool) = rt.dns.fake_ip_pools().next().unwrap();
    let ip = pool.lookup("demo.test").unwrap();
    rt.dns.flush_fake_ip();
    assert!(rt.dns.fake_ip_reverse(ip).is_none());
    assert!(handler.handle_icmp(
        ip,
        &[8, 0, 0, 0, 1, 2, 0, 1],
        Box::new(|| panic!("unmapped address answered"))
    ));
    assert!(handler.protected_icmp(ip));
    engine.shutdown().await;
}

fn mapped(handler: &TunFlows, host: &str, v6: bool) -> MappedEcho {
    let rt = handler.tunnel.runtime().unwrap();
    let ip = rt
        .dns
        .fake_ip_pools()
        .map(|(_, pool)| pool.lookup(host).unwrap())
        .find(|ip| ip.is_ipv6() == v6)
        .unwrap();
    MappedEcho {
        host: host.into(),
        address: ip,
        dns: rt.dns.clone(),
        tunnel: handler.tunnel.clone(),
        device: handler.device.clone(),
    }
}

#[tokio::test]
async fn ordinary_echo_uses_the_real_address_of_the_requested_family() {
    let (engine, _, _home) = running(CONFIG).await;
    let handler = flows(&engine);
    for (v6, real) in [(false, "192.0.2.8"), (true, "2001:db8::8")] {
        let echo = mapped(&handler, "demo.test", v6);
        let actual = echo.resolve().await.unwrap();
        assert_eq!(actual, real.parse::<IpAddr>().unwrap());
        assert_ne!(actual, echo.address);
        assert!(!echo.dns.is_fake_ip(actual));
    }
    engine.shutdown().await;
}
#[tokio::test]
async fn answers_are_discarded_after_reassignment() {
    let (engine, _, _home) = running(CONFIG).await;
    let handler = flows(&engine);
    let echo = mapped(&handler, "demo.test", false);
    let real = echo.resolve().await.unwrap();
    echo.dns.flush_fake_ip();
    let other = mapped(&handler, "other.test", false);
    assert_eq!(echo.address, other.address);
    assert!(echo.ensure_current(real).is_err());
    assert!(echo.resolve().await.is_err());
    engine.shutdown().await;
}
#[tokio::test]
async fn a_fake_or_device_result_cannot_loop_back_through_tun() {
    let (engine, _, _home) = running(CONFIG).await;
    let handler = flows(&engine);
    for label in ["recursive.test", "dev.test", "unspecified.test"] {
        assert!(mapped(&handler, label, false).resolve().await.is_err());
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn a_reserved_fake_address_cannot_echo_but_the_local_gateway_can() {
    let (engine, _, _home) = running(CONFIG).await;
    let mut handler = flows(&engine);
    handler.device = Arc::new(device_set([Prefix::parse("7.0.0.1/30").unwrap()]));
    let request = [8, 0, 0, 0, 2, 4, 0, 1];
    let callback = || -> IcmpAnswer { Box::new(|| panic!("unexpected remote callback")) };
    assert!(handler.handle_icmp("7.0.0.2".parse().unwrap(), &request, callback()));
    assert!(!handler.handle_icmp("7.0.0.1".parse().unwrap(), &request, callback()));
    engine.shutdown().await;
}

#[test]
fn physical_echo_keeps_sequence_and_payload_but_never_the_original_id() {
    fn checksum(bytes: &[u8]) -> u16 {
        let sum = bytes.chunks(2).fold(0u32, |sum, part| {
            let pair = u16::from_be_bytes([part[0], part.get(1).copied().unwrap_or(0)]);
            let next = sum + u32::from(pair);
            (next & 0xffff) + (next >> 16)
        });
        !u16::try_from(sum).unwrap()
    }
    for id in [0u16, 1, 0x7fff, 0xffff] {
        for size in [8, 9, 64, 1379] {
            let mut request = vec![0xa5; size];
            request[..4].copy_from_slice(&[8, 0, 0, 0]);
            request[4..6].copy_from_slice(&id.to_be_bytes());
            let check = checksum(&request);
            request[2..4].copy_from_slice(&check.to_be_bytes());
            let wire = physical_echo(&request).unwrap();
            assert_eq!(checksum(&wire), 0);
            assert_ne!(request[4..6], wire[4..6]);
            assert_eq!(request[6..], wire[6..]);
            request[0] = 128;
            let v6 = physical_echo(&request).unwrap();
            assert_eq!(v6[..4], [128, 0, 0, 0]);
            assert_ne!(request[4..6], v6[4..6]);
            assert_eq!(request[6..], v6[6..]);
        }
    }
    assert!(physical_echo(&[8, 0]).is_none());
    assert!(physical_echo(&[0; 8]).is_none());
}
