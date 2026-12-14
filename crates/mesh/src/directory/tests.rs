#![allow(
    clippy::disallowed_methods,
    reason = "the harness owns loopback-only sockets"
)]
mod control;
mod interop;
mod transactions;
use super::identity::Identity;
use super::*;
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, FlowKey, HostResolver, Initiator, IpVersion, LookupIps,
    NodeDialer, NullSink, PacketBuf, PacketSession, ProcessInfo, RawSocket,
};
use concord_config::directory::{Device, Document};
use concord_platform::{InterfaceInfo, Platform};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};
use tokio_util::task::TaskTracker;

#[derive(Default)]
struct Link {
    reject: AtomicBool,
    attempts: AtomicU64,
}

#[async_trait]
impl Platform for Link {
    fn protect(&self, _: RawSocket) -> bool {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        !self.reject.load(Ordering::Acquire)
    }
    fn default_interface(&self) -> Option<InterfaceInfo> {
        None
    }
    async fn find_owner(&self, _: &FlowKey) -> Option<ProcessInfo> {
        None
    }
    fn system_dns(&self) -> Vec<SocketAddr> {
        vec![]
    }
}
struct Trap;
#[async_trait]
impl HostResolver for Trap {
    async fn lookup(&self, _: &str, _: IpVersion, _: Initiator) -> io::Result<LookupIps> {
        panic!("ordinary DNS reached")
    }
}
#[async_trait]
impl NodeDialer for Trap {
    async fn dial_via(&self, _: &str, _: &DialCx<'_>, _: &Address) -> io::Result<BoxStream> {
        panic!("ordinary TCP path reached")
    }
    async fn associate_via(
        &self,
        _: &str,
        _: &DialCx<'_>,
        _: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        panic!("ordinary UDP path reached")
    }
}
fn env(d: &Arc<Directory>) -> DialEnv {
    DialEnv {
        sockets: d.inner.sockets.clone(),
        resolver: Arc::new(Trap),
        nodes: Arc::new(Trap),
        events: Arc::new(NullSink),
        sock_opts: SockOpts::default(),
        tcp_concurrent: false,
        ipv6: true,
        mesh: Some(d.clone()),
    }
}
fn setup(id: &str) -> (tempfile::TempDir, Arc<Directory>, Arc<Identity>, Arc<Link>) {
    let tmp = tempfile::tempdir().unwrap();
    let local = HomeDir::new(tmp.path());
    let owner = identity::Local::load(&local, false, Some(id)).unwrap();
    let identity = owner.key.clone();
    let link = Arc::new(Link::default());
    let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
    let directory = Directory::new(Arc::new(Sockets::new(link.clone())), tasks, true);
    directory.inner.home.store(Some(Arc::new(local)));
    *lock(&directory.inner.identity) = Some(owner);
    (tmp, directory, identity, link)
}
fn row(id: &Identity, port: u16) -> Device {
    Device {
        id: id.id.clone(),
        domain: format!("{}.test", id.id),
        uuid: id.uuid.clone(),
        encryption: id.encryption.clone(),
        port,
        grant_id: identity::hash(id.id.as_bytes())[..32].to_string(),
        ..Device::default()
    }
}
fn doc(a: &Identity, b: &Identity, pa: u16, pb: u16) -> Document {
    let mut d = Document {
        directory_url: "https://control.test".to_string(),
        peer_auth: "pair-v1".to_string(),
        valid_until: now() + 3600,
        devices: vec![row(a, pa), row(b, pb)],
        directory_resolved: true,
        ..Document::default()
    };
    d.listener
        .insert("listen".into(), serde_json::json!("127.0.0.1"));
    d
}
fn view(doc: &Document, local: Arc<Identity>) -> View {
    let mut v = View::prepare(
        doc,
        local,
        1,
        0,
        BTreeSet::new(),
        (Arc::from("control.test"), 443),
        &Memory::default(),
    )
    .unwrap();
    for peer in v.members.values_mut() {
        let p = Arc::make_mut(peer);
        p.endpoint = Some((Ipv4Addr::LOCALHOST, p.port).into())
    }
    for inbound in v.users.values_mut() {
        *inbound = v.members.get(&inbound.id).unwrap().clone();
    }
    v
}
async fn free() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
async fn change(d: &Arc<Directory>, v: View) -> io::Result<()> {
    let state = d.inner.state.clone().lock_owned().await;
    let next = inbound::Prepared::bind(state.listener.as_ref(), &v, d.inner.is_running()).await?;
    let plan = Change {
        directory: (**d).clone(),
        state,
        next,
        pending: None,
        view: Arc::new(v),
    };
    plan.persist_names()?;
    plan.publish().await;
    Ok(())
}
async fn tcp_echo() -> u16 {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = server.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"SSH-2.0\r\n").await;
                let (mut rd, mut wr) = stream.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    port
}
async fn udp_echo() -> u16 {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut data = [0; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut data).await {
            let _ = socket.send_to(&data[..n], from).await;
        }
    });
    port
}
async fn exchange(d: &Arc<Directory>, name: &str, tcp: u16, udp: u16) -> BoxStream {
    let environment = env(d);
    let cx = DialCx::new(&environment, Initiator::Other, None);
    let route = d.service(name, tcp, Network::Tcp).unwrap();
    let mut connection = route.connect(&cx, &Address::new(name, tcp)).await.unwrap();
    let mut buf = [0; 9];
    connection.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"SSH-2.0\r\n");
    let route = d.service(name, udp, Network::Udp).unwrap();
    assert!(!route.multi_destination_udp());
    let hint = Address::Socket((Ipv4Addr::LOCALHOST, udp).into());
    let packets = route.associate(&cx, &hint).await.unwrap();
    for bytes in [b"a".as_slice(), b"two", b""] {
        let mut data = PacketBuf::from_slice(bytes);
        packets.send(&mut data, &hint).await.unwrap();
        let mut reply = PacketBuf::take();
        let source = futures_util::future::poll_fn(|cx| packets.poll_recv(cx, &mut reply))
            .await
            .unwrap();
        assert_eq!(source, hint);
        assert_eq!(reply.as_slice(), bytes);
    }
    assert!(
        packets
            .send(&mut PacketBuf::from_slice(b"bad"), &hint.with_port(tcp))
            .await
            .is_err()
    );
    packets.close();
    connection
}
#[tokio::test]
async fn directory_two_nodes_use_only_direct_authenticated_services() {
    let (_left, a, ia, link) = setup("a");
    let (_right, b, ib, _) = setup("b");
    let mut profile = doc(&ia, &ib, free().await, free().await);
    change(&a, view(&profile, ia.clone())).await.unwrap();
    change(&b, view(&profile, ib.clone())).await.unwrap();
    a.start().await;
    b.start().await;
    assert_eq!(a.fault(), None);
    assert_eq!(b.fault(), None);
    let tcp = tcp_echo().await;
    let udp = udp_echo().await;
    let (mut ab, mut ba) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            exchange(&a, "b.test", tcp, udp),
            exchange(&b, "a.test", tcp, udp)
        )
    })
    .await
    .unwrap();
    let attempts = link.attempts.load(Ordering::Acquire);
    assert!(attempts >= 4);
    let before = a.service("b.test", tcp, Network::Tcp).unwrap();
    let environment = env(&a);
    let cx = DialCx::new(&environment, Initiator::Other, None);
    let addr = Address::new("b.test", tcp);
    assert!(environment.reject_directory(&addr).is_err());
    let mut renewal = view(&profile, ia.clone());
    renewal.revision += 1;
    change(&a, renewal).await.unwrap();
    assert!(before.connect(&cx, &addr).await.is_err());
    ab.write_all(b"RDP").await.unwrap();
    ab.flush().await.unwrap();
    let mut buf = [0; 3];
    ab.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"RDP");
    link.reject.store(true, Ordering::Release);
    let failure = a
        .service("b.test", tcp, Network::Tcp)
        .unwrap()
        .connect(&cx, &addr)
        .await
        .err()
        .unwrap();
    assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
    assert!(link.attempts.load(Ordering::Acquire) > attempts);
    profile.devices[1].grant_id = "f".repeat(32);
    change(&a, view(&profile, ia.clone())).await.unwrap();
    assert!(ab.write_all(b"denied").await.is_err());
    assert!(matches!(
        timeout(Duration::from_secs(2), ba.read(&mut buf))
            .await
            .unwrap(),
        Err(_) | Ok(0)
    ));
    a.stop().await;
    b.stop().await;
    assert_eq!(lock(&a.inner.active).count("b"), 0);
}
#[tokio::test]
async fn directory_stale_mapping_never_becomes_an_ordinary_address() {
    let (_p, d, a, _) = setup("a");
    let (_q, _, b, _) = setup("b");
    let mut p = doc(&a, &b, 1234, 4321);
    change(&d, view(&p, a.clone())).await.unwrap();
    let ip = IpAddr::from([198, 18, 0, 9]);
    let owner = d.owner("B.TEST.").unwrap().unwrap();
    d.bind(ip, "b.test", &owner).unwrap();
    assert_eq!(d.reverse(ip).unwrap().unwrap().as_ref(), "b.test");
    p.devices[1].domain = "new.test".into();
    change(&d, view(&p, a.clone())).await.unwrap();
    assert!(d.owner("b.test").unwrap().is_err());
    assert!(d.reverse(ip).unwrap().is_err());
    p.devices[1].grant_id = "3".repeat(32);
    change(&d, view(&p, a)).await.unwrap();
    assert!(
        d.bind(ip, "new.test", &d.owner("new.test").unwrap().unwrap())
            .is_err()
    );
    assert!(d.owner("public.test").is_none());
}
#[tokio::test]
async fn directory_failed_bind_keeps_old_listener() {
    let (_p, d, a, _) = setup("a");
    let (_q, _, b, _) = setup("b");
    let port = free().await;
    let mut p = doc(&a, &b, port, 4321);
    change(&d, view(&p, a.clone())).await.unwrap();
    d.start().await;
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    p.devices[0].port = occupied.local_addr().unwrap().port();
    assert!(change(&d, view(&p, a.clone())).await.is_err());
    assert_eq!(d.inner.view.load().bind.unwrap().port(), port);
    d.stop().await;
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires the loopback compatibility harness and a disposable peer"]
async fn directory_live_legacy_peer() {
    let value = |name: &str| std::env::var(name).unwrap();
    let parse = |name: &str| value(name).parse::<u16>().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let home = HomeDir::new(tmp.path());
    home.write_private("mesh-key.json", value("PAIR_FIXTURE").as_bytes())
        .unwrap();
    let owner = identity::Local::load(&home, true, Some("a")).unwrap();
    let a = owner.key.clone();
    let link = Arc::new(Link::default());
    let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
    let local = Directory::new(Arc::new(Sockets::new(link)), tasks, true);
    local.inner.home.store(Some(Arc::new(home)));
    let port = parse("TEST_PEER_PORT");
    let mode = value("PAIR_MODE");
    let mut d = Document {
        directory_url: "https://control.test".into(),
        peer_auth: "pair-v1".into(),
        valid_until: now() + 3600,
        devices: vec![
            row(&a, free().await),
            Device {
                id: mode.clone(),
                domain: "peer.test".into(),
                port,
                encryption: value("TEST_B_PUB"),
                uuid: value("TEST_B_UUID"),
                grant_id: "a".repeat(32),
                ..Device::default()
            },
        ],
        directory_resolved: true,
        ..Document::default()
    };
    d.listener
        .insert("listen".into(), serde_json::json!("127.0.0.1"));
    change(&local, view(&d, a)).await.unwrap();
    local.start().await;
    let target = parse("TEST_TCP");
    if mode == "b" {
        let mut c = exchange(&local, "peer.test", target, parse("TEST_UDP")).await;
        c.write_all(b"ping").await.unwrap();
        c.flush().await.unwrap();
        let mut data = [0; 4];
        c.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ping");
        if std::env::var("TEST_UDP_FRAMES").as_deref() == Ok("1") {
            interop::datagram_boundaries(&local, parse("TEST_UDP"))
                .await
                .unwrap();
        }
        if let Ok(port) = std::env::var("TEST_HALF_TCP") {
            timeout(
                Duration::from_secs(10),
                interop::verify(&local, port.parse().unwrap()),
            )
            .await
            .unwrap()
            .unwrap()
        }
    } else {
        let env = env(&local);
        let cx = DialCx::new(&env, Initiator::Other, None);
        let route = local.service("peer.test", target, Network::Tcp).unwrap();
        let mut c = route
            .connect(&cx, &Address::new("peer.test", target))
            .await
            .unwrap();
        c.write_all(b"GET /healthz HTTP/1.0\r\nHost: dashboard.test\r\n\r\n")
            .await
            .unwrap();
        c.flush().await.unwrap();
        let mut response = [0; 12];
        c.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[9..], b"200");
    }
    local.stop().await;
}

async fn reply(server: &TcpListener, body: &str) {
    let (mut socket, _) = server.accept().await.unwrap();
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(socket.read_u8().await.unwrap());
        assert!(headers.len() < 8192);
    }
    let text = String::from_utf8(headers).unwrap().to_ascii_lowercase();
    assert!(text.starts_with("get /lookup?id=b "));
    assert!(text.contains("x-mesh-signature:"));
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    socket.shutdown().await.unwrap();
}

fn lookup_channel(d: &Directory, identity: Arc<Identity>, port: u16) {
    let cfg = Bootstrap {
        url: format!("http://127.0.0.1:{port}"),
        ..Bootstrap::default()
    };
    let ch = client::Channel::new(cfg, identity).unwrap();
    d.inner.channel.store(Some(Arc::new(ch)));
}

fn without_address(doc: &Document, id: Arc<Identity>) -> View {
    View::prepare(
        doc,
        id,
        2,
        0,
        BTreeSet::new(),
        (Arc::from("control.test"), 443),
        &Memory::default(),
    )
    .unwrap()
}

fn response(peer: &Peer, ip: &str) -> String {
    serde_json::json!({"nodes":{"b":{"id":"b","uuid":peer.uuid.as_ref(),"encryption":peer.encryption.as_ref(),
        "port":peer.port,"grantId":peer.approval.as_ref(),"updatedAt":now()*1000,"addr":ip}}}).to_string()
}

#[tokio::test]
async fn lookup_is_serialized_and_persisted_for_the_exact_peer_approval() {
    let (temp, d, a, _) = setup("a");
    let (_other, _, b, _) = setup("b");
    let mut document = doc(&a, &b, 12412, 12319);
    let hub = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = hub.local_addr().unwrap().port();
    lookup_channel(&d, a.clone(), port);
    change(&d, without_address(&document, a.clone()))
        .await
        .unwrap();
    let v = d.inner.view.load_full();
    let peer = v.lookup("b.test").unwrap();
    let addr: SocketAddr = "192.0.2.181:12319".parse().unwrap();
    let body = response(&peer, "192.0.2.181");
    let first = d.inner.endpoint(&v, &peer);
    let second = d.inner.endpoint(&v, &peer);
    let (x, y, ()) = tokio::join!(first, second, reply(&hub, &body));
    assert_eq!(x.unwrap(), addr);
    assert_eq!(y.unwrap(), addr);
    assert!(
        timeout(Duration::from_millis(60), hub.accept())
            .await
            .is_err()
    );
    drop(hub);
    let (_unused, restored, _, _) = setup("z");
    restored
        .initialize(Arc::new(HomeDir::new(temp.path())))
        .await
        .unwrap();
    lookup_channel(&restored, a.clone(), port);
    change(&restored, without_address(&document, a.clone()))
        .await
        .unwrap();
    let v = restored.inner.view.load_full();
    let peer = v.lookup("b.test").unwrap();
    assert_eq!(restored.inner.endpoint(&v, &peer).await.unwrap(), addr);
    let saved = read(&restored.inner.memory).endpoints[peer.fingerprint.as_ref()].clone();
    document.devices[1].port += 1;
    assert!(
        !saved.applies(
            &v,
            &without_address(&document, a.clone())
                .lookup("b.test")
                .unwrap()
        )
    );
    document.devices[1].port -= 1;
    document.devices[1].grant_id = "e".repeat(32);
    assert!(
        !saved.applies(
            &v,
            &without_address(&document, a.clone())
                .lookup("b.test")
                .unwrap()
        )
    );
    let mut expired = saved;
    expired.until = now();
    assert!(!expired.applies(&v, &peer));
    let mut stale = (*v).clone();
    stale.revision += 1;
    assert!(restored.inner.cached(&stale, &peer).is_none());
}

#[tokio::test]
async fn authoritative_empty_and_stale_lookup_cannot_resurrect_a_cached_address() {
    let (_temp, d, a, _) = setup("a");
    let (_other, _, b, _) = setup("b");
    let doc = doc(&a, &b, 12412, 12319);
    let hub = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    lookup_channel(&d, a.clone(), hub.local_addr().unwrap().port());
    change(&d, without_address(&doc, a)).await.unwrap();
    let v = d.inner.view.load_full();
    let peer = v.lookup("b.test").unwrap();
    let body = response(&peer, "192.0.2.182");
    let (first, ()) = tokio::join!(d.inner.endpoint(&v, &peer), reply(&hub, &body));
    assert!(first.is_ok());
    d.notify_network(Vec::new(), true);
    let empty = response(&peer, "");
    let (absent, ()) = tokio::join!(d.inner.endpoint(&v, &peer), reply(&hub, &empty));
    assert!(absent.is_err());
    assert!(d.inner.cached(&v, &peer).is_none());
    let late = async {
        reply(&hub, &body).await;
        d.notify_network(Vec::new(), true);
    };
    let (stale, ()) = tokio::join!(d.inner.endpoint(&v, &peer), late);
    assert!(stale.is_err());
    assert!(d.inner.cached(&v, &peer).is_none());
}

#[tokio::test]
async fn endpoint_change_cancels_pending_dials_and_udp_but_preserves_established_tcp() {
    let (_temp, d, a, _) = setup("a");
    let (_other, _, b, _) = setup("b");
    let mut doc = doc(&a, &b, free().await, free().await);
    change(&d, view(&doc, a.clone())).await.unwrap();
    d.start().await;
    let v = d.inner.view.load_full();
    let p = v.lookup("b.test").unwrap();
    let pending = Permit::begin(&d.inner, &v, &p, None, false).unwrap();
    let tcp = Permit::begin(&d.inner, &v, &p, None, false).unwrap();
    tcp.established().unwrap();
    let udp = Permit::begin(&d.inner, &v, &p, None, true).unwrap();
    doc.devices[1].port = free().await;
    change(&d, view(&doc, a.clone())).await.unwrap();
    assert!(pending.established().is_err());
    assert!(pending.check().is_err());
    assert!(udp.check().is_err());
    tcp.check().unwrap();
    doc.devices[1].grant_id = "7".repeat(32);
    change(&d, view(&doc, a)).await.unwrap();
    assert!(tcp.check().is_err());
    d.shutdown().await;
}

#[test]
fn standalone_bootstrap_validates_all_inputs_before_creating_an_identity() {
    use serde_json::json;
    let approved=Bootstrap::standalone(json!({"url":"https://hub.invalid","token":"","keep":{
         "mesh.directory-id":"a","mesh.device-name":"laptop","mesh.device-os":"linux","mixed-port":9001
    }})).unwrap();
    assert_eq!(approved.id, "a");
    assert_eq!(approved.device_name, "laptop");
    assert_eq!(approved.device_os, "linux");
    for bad in [
        json!({"token":"legacy"}),
        json!({"file":"../b.yaml"}),
        json!({"file":"config.yaml"}),
        json!({"proxy":"http://[::ffff:127.0.0.1]:7890"}),
        json!({"proxy":"http://hub.invalid:81"}),
        json!({"id":"x","keep":{"mesh.directory-id":"y"}}),
        json!({"keep":{"mesh.dialer-proxy":"a"}}),
        json!({"keep":{"hub.token":"legacy"}}),
        json!({"inactive":true}),
        json!({"profile-id":2}),
    ] {
        let mut value = bad;
        value["url"] = json!("https://hub.invalid");
        assert!(Bootstrap::standalone(value).is_err());
    }
}

async fn managed_fixture() -> (tempfile::TempDir, Arc<Directory>, Bootstrap, Document) {
    let (temp, d, a, _) = setup("a");
    let (_tmp, _, b, _) = setup("b");
    let cfg = Bootstrap {
        url: format!("http://127.0.0.1:{}", free().await),
        profile_id: 55,
        id: "a".into(),
        ..Default::default()
    };
    let mut profile = doc(&a, &b, free().await, free().await);
    profile.directory_url = cfg.url.clone();
    d.bind_source(cfg.clone()).await.unwrap();
    submit_doc(&d, &profile, 4, "rule").await;
    let pending = d.pending().unwrap();
    let mut commit = d
        .stage_profile(BTreeSet::new(), Some(&pending.id))
        .await
        .unwrap();
    commit
        .commit_files(Some(pending.content.as_bytes()))
        .unwrap();
    commit.publish().await;
    assert_eq!(d.inner.view.load().authorization(), "approved");
    (temp, d, cfg, profile)
}
async fn submit_doc(d: &Directory, profile: &Document, revision: u64, mode: &str) {
    let ch = d.inner.channel.load_full().unwrap();
    let text = serde_json::json!({"mesh":profile,"mode":mode}).to_string();
    let rec = storage::Saved::from_wire(&ch, revision, format!("v{revision}"), &text).unwrap();
    let seq = lock(&d.inner.delivery).sequence;
    d.submit(&ch, rec, seq, 0).await.unwrap();
}

#[tokio::test]
async fn inactive_denial_survives_reopening_an_old_cache_and_cancels_the_draft() {
    let (tmp, d, cfg, doc) = managed_fixture().await;
    d.bind_source(Bootstrap {
        inactive: true,
        ..cfg.clone()
    })
    .await
    .unwrap();
    assert!(!d.active());
    submit_doc(&d, &doc, 5, "global").await;
    let ch = d.inner.channel.load_full().unwrap();
    let seq = lock(&d.inner.delivery).sequence;
    d.withdraw(&ch, seq).await.unwrap();
    assert!(d.pending().is_none());
    let bytes = std::fs::read(tmp.path().join("profiles/providers/55/hub.json")).unwrap();
    let old: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(old["directory"]["valid-until"], 1);
    assert_eq!(old["etag"], "");
    drop(ch);
    d.shutdown().await;
    d.initialize(Arc::new(HomeDir::new(tmp.path())))
        .await
        .unwrap();
    d.bind_source(cfg).await.unwrap();
    assert!(d.pending().is_none());
    assert_eq!(d.inner.view.load().authorization(), "revoked");
    assert!(d.owner("b.test").unwrap().is_err());
    d.shutdown().await;
}

#[tokio::test]
async fn committed_revision_rejects_a_replaced_snapshot_on_offline_boot() {
    let (tmp, d, cfg, mut doc) = managed_fixture().await;
    let scope = d.inner.channel.load().as_ref().unwrap().scope();
    let path = tmp
        .path()
        .join(format!("mesh-directory/{scope}/current.json"));
    let first = std::fs::read(&path).unwrap();
    doc.devices[1].grant_id = "f".repeat(32);
    submit_doc(&d, &doc, 5, "rule").await;
    assert_eq!(d.inner.view.load().revision, 5);
    d.shutdown().await;
    std::fs::write(path, first).unwrap();
    d.initialize(Arc::new(HomeDir::new(tmp.path())))
        .await
        .unwrap();
    d.bind_source(cfg).await.unwrap();
    assert_eq!(d.inner.view.load().authorization(), "revoked");
    assert!(d.owner("b.test").unwrap().is_err());
    d.shutdown().await;
}

#[tokio::test]
async fn sessions_are_reused_only_on_one_authorized_endpoint() {
    let (_t, d, a, _) = setup("a");
    let (_tmp, b, other, _) = setup("b");
    let mut doc = doc(&a, &other, free().await, free().await);
    change(&d, view(&doc, a.clone())).await.unwrap();
    change(&b, view(&doc, other.clone())).await.unwrap();
    d.start().await;
    b.start().await;
    let tcp = tcp_echo().await;
    let udp = udp_echo().await;
    let flow = exchange(&d, "b.test", tcp, udp).await;
    let first = d.inner.view.load_full();
    let peer = first.lookup("b.test").unwrap();
    let endpoint = peer.endpoint.unwrap();
    let ticket = peer.connector(endpoint, 0).unwrap();
    assert!(ticket.can_resume());
    let old_accept = b.inner.accept.load_full().unwrap();
    let mut next = view(&doc, a.clone());
    next.reuse(&first);
    change(&d, next).await.unwrap();
    change(&b, view(&doc, other.clone())).await.unwrap();
    let renewed = d.inner.view.load_full();
    let same = renewed
        .lookup("b.test")
        .unwrap()
        .connector(endpoint, 0)
        .unwrap();
    assert!(Arc::ptr_eq(&same, &ticket));
    assert!(Arc::ptr_eq(
        &old_accept,
        &b.inner.accept.load_full().unwrap()
    ));
    drop(flow);
    b.stop().await;
    b.start().await;
    assert!(!Arc::ptr_eq(
        &old_accept,
        &b.inner.accept.load_full().unwrap()
    ));
    let resumed = timeout(Duration::from_secs(12), exchange(&d, "b.test", tcp, udp))
        .await
        .unwrap();
    drop(resumed);
    d.notify_network(Vec::new(), true);
    let fresh = peer.connector(endpoint, 1).unwrap();
    assert!(!fresh.can_resume());
    assert!(!Arc::ptr_eq(&fresh, &ticket));
    doc.devices[1].port = free().await;
    let mut moved = view(&doc, a.clone());
    moved.reuse(&renewed);
    assert!(!Arc::ptr_eq(
        &peer.transport,
        &moved.lookup("b.test").unwrap().transport
    ));
    doc.devices[1].port = endpoint.port();
    doc.devices[1].grant_id = "8".repeat(32);
    let mut revoked = view(&doc, a);
    revoked.reuse(&renewed);
    assert!(!Arc::ptr_eq(
        &peer.transport,
        &revoked.lookup("b.test").unwrap().transport
    ));
    d.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn revocation_ends_pending_authentication_and_releases_its_slot() {
    let (_t, d, a, _) = setup("a");
    let (_tmp, _, b, _) = setup("b");
    let mut doc = doc(&a, &b, free().await, free().await);
    change(&d, view(&doc, a.clone())).await.unwrap();
    d.start().await;
    let address = d.inner.view.load().bind.unwrap();
    let capacity = d.inner.slots.available_permits();
    let mut waiting = tokio::net::TcpStream::connect(address).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while d.inner.slots.available_permits() == capacity {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    doc.devices.pop();
    change(&d, view(&doc, a)).await.unwrap();
    let mut result = [0u8; 1];
    assert!(matches!(
        timeout(Duration::from_secs(2), waiting.read(&mut result))
            .await
            .unwrap(),
        Err(_) | Ok(0)
    ));
    assert_eq!(d.inner.slots.available_permits(), capacity);
    d.shutdown().await;
}
