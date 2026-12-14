mod delivery;
mod echo;
mod identity;
mod status;
mod storage;
mod sync;
pub use delivery::Pending;
mod client;
pub use client::Bootstrap;
mod inbound;
mod lookup;
mod permit;
mod route;
mod underlay;
mod view;

use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use concord_common::{
    Network, Outbound, SockOpts, Tasks,
    mesh::{
        DirectoryRoutes, MeshClaims, MeshControl, MeshPeer, MeshPing, MeshState, MeshStatus,
        NameClaim, name_key,
    },
    sync::{lock, read, write},
};
use concord_net::Sockets;
use concord_platform::HomeDir;
use concord_proxy::pair::Acceptor;
use identity::invalid;
use inbound::Listener;
use permit::{Permit, Registry};
use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, watch};
use tokio_util::sync::CancellationToken;
use view::{Mapping, Memory, Peer, View, denied, now};

struct Inner {
    sockets: Arc<Sockets>,
    tasks: Tasks,
    view: ArcSwap<View>,
    accept: ArcSwapOption<Acceptor>,
    active: Arc<Mutex<Registry>>,
    run: Mutex<CancellationToken>,
    handshakes: Mutex<CancellationToken>,
    slots: Arc<tokio::sync::Semaphore>,
    running: AtomicBool,
    state: Arc<AsyncMutex<Service>>,
    memory: RwLock<Memory>,
    home: ArcSwapOption<HomeDir>,
    events: watch::Sender<u64>,
    network: AtomicU64,
    fault: Mutex<Option<String>>,
    delivery: Mutex<delivery::Delivery>,
    wake: watch::Sender<u64>,
    poll: tokio::sync::Notify,
    identity: Mutex<Option<identity::Local>>,
    channel: ArcSwapOption<client::Channel>,
    addresses: RwLock<Vec<IpAddr>>,
    dns: RwLock<Vec<std::net::SocketAddr>>,
}
#[derive(Default)]
struct Service {
    listener: Option<Listener>,
    expiry: Option<CancellationToken>,
}

#[derive(Clone)]
pub struct Directory {
    inner: Arc<Inner>,
}

pub struct Change {
    directory: Directory,
    state: OwnedMutexGuard<Service>,
    view: Arc<View>,
    next: inbound::Prepared,
    pending: Option<Pending>,
}

impl Inner {
    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
    fn run_token(&self) -> CancellationToken {
        lock(&self.run).clone()
    }
    fn cancel_handshakes(&self) {
        let mut pending = lock(&self.handshakes);
        pending.cancel();
        *pending = self.tasks.child_token();
    }
    fn is_fake(&self, ip: IpAddr) -> bool {
        read(&self.memory).mapped.contains_key(&ip)
    }
    fn changed(&self) {
        self.events.send_modify(|s| *s = s.wrapping_add(1))
    }
    fn store_memory(&self, m: &Memory) -> io::Result<()> {
        if let Some(home) = self.home.load_full() {
            home.write_private("mesh-directory-memory.json", &serde_json::to_vec(m)?)?;
        }
        Ok(())
    }
    fn update_view(&self, v: Arc<View>, network: bool) {
        let old = self.view.load_full();
        if v.bind != old.bind || !v.same_access(&old) {
            self.cancel_handshakes();
        }
        let mut active = lock(&self.active);
        active.reconcile(&v, self.is_running(), network);
        self.view.store(v);
        drop(active);
        self.changed();
    }
    fn owner(&self, host: &str) -> Option<io::Result<Arc<str>>> {
        let view = self.view.load();
        let name = name_key(host);
        if view
            .control
            .as_ref()
            .is_some_and(|(h, _)| h.as_ref() == name.as_ref())
        {
            return Some(Ok(Arc::from("control")));
        }
        if view.names.contains_key(name.as_ref()) {
            return Some(view.lookup(&name).map(|p| p.fingerprint.clone()));
        }
        read(&self.memory)
            .names
            .contains(name.as_ref())
            .then(|| Err(denied("mesh name withdrawn")))
    }
}

impl Change {
    pub async fn publish(self) {
        let Self {
            directory,
            mut state,
            view,
            next,
            ..
        } = self;
        let inner = &directory.inner;
        if let Some(old) = state.expiry.take() {
            old.cancel()
        }
        if next.accept.is_none()
            || inner.accept.load().is_none()
            || !view.same_access(&inner.view.load())
        {
            inner.accept.store(next.accept.clone());
        }
        inner.update_view(view.clone(), false);
        next.install(&mut state.listener, inner).await;
        *lock(&inner.fault) = None;
        if let Some(end) = view.deadline
            && view.valid().is_ok()
        {
            let cancel = inner.tasks.child_token();
            state.expiry = Some(cancel.clone());
            let weak = Arc::downgrade(inner);
            inner.tasks.spawn(async move{
                tokio::select!{biased;()=cancel.cancelled()=>return,()=tokio::time::sleep_until(end.into())=>{}}
                let Some(inner)=weak.upgrade()else{return};
                let mut state=inner.state.lock().await;
                if !cancel.is_cancelled() && inner.view.load().deadline==view.deadline{
                    lock(&inner.active).reconcile(&view,false,false);
                    inner.accept.store(None);
                    inner.cancel_handshakes();
                    view.clear_sessions();
                    {
                        let mut memory=write(&inner.memory);
                        memory.minimum_time=memory.minimum_time.max(view.until);
                        view.with_memory(&mut memory);
                        if let Err(err)=inner.store_memory(&memory) {
                            *lock(&inner.fault)=Some(format!("authorization expiry persistence: {}",err.kind()));
                        }
                    }
                    if let Some(listener)=state.listener.take(){listener.close().await}
                    inner.changed();
                }
            });
        }
    }
    pub fn persist_names(&self) -> io::Result<()> {
        let inner = &self.directory.inner;
        let mut memory = write(&inner.memory);
        let mut next = memory.clone();
        self.view.with_memory(&mut next);
        next.initialized |= self.view.identity.is_some();
        next.minimum_time = next.minimum_time.max(now());
        inner.store_memory(&next)?;
        if memory.names != next.names
            && let Some(home) = inner.home.load_full()
        {
            let names = next
                .names
                .iter()
                .map(|n| (n, true))
                .collect::<std::collections::BTreeMap<_, _>>();
            home.write_private("mesh-names.json", &serde_json::to_vec(&names)?)?;
        }
        *memory = next;
        Ok(())
    }
}

impl Directory {
    pub fn new(sockets: Arc<Sockets>, tasks: Tasks, android: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(Inner {
                sockets: Arc::new(Sockets::underlay(sockets.platform().clone(), android)),
                run: Mutex::new(tasks.child_token()),
                handshakes: Mutex::new(tasks.child_token()),
                slots: Arc::new(tokio::sync::Semaphore::new(128)),
                tasks,
                view: ArcSwap::from_pointee(View::default()),
                active: Arc::default(),
                running: AtomicBool::new(false),
                state: Arc::default(),
                accept: ArcSwapOption::empty(),
                home: ArcSwapOption::empty(),
                memory: RwLock::default(),
                events: watch::channel(0).0,
                network: AtomicU64::new(0),
                fault: Mutex::default(),
                wake: watch::channel(0).0,
                poll: tokio::sync::Notify::new(),
                delivery: Mutex::default(),
                identity: Mutex::default(),
                channel: ArcSwapOption::empty(),
                addresses: RwLock::default(),
                dns: RwLock::default(),
            }),
        })
    }
    pub fn fault(&self) -> Option<String> {
        lock(&self.inner.fault).clone()
    }
    pub fn active(&self) -> bool {
        self.inner.view.load().identity.is_some()
    }
    pub fn addresses(&self, ips: Vec<IpAddr>) {
        if *read(&self.inner.addresses) != ips {
            *write(&self.inner.addresses) = ips;
            self.refresh();
        }
    }
    pub fn notify_network(&self, dns: Vec<std::net::SocketAddr>, link: bool) {
        *write(&self.inner.dns) = dns;
        self.refresh();
        if link {
            self.inner.network.fetch_add(1, Ordering::AcqRel);
            self.inner.cancel_handshakes();
            self.inner.view.load().clear_sessions();
            let mut active = lock(&self.inner.active);
            active.reconcile(&self.inner.view.load(), self.inner.is_running(), true);
        }
        self.inner.changed();
    }
    pub async fn initialize(&self, home: Arc<HomeDir>) -> io::Result<()> {
        if self
            .inner
            .home
            .load()
            .as_ref()
            .is_some_and(|h| h.root() == home.root() && h.same_access(&home))
        {
            return Ok(());
        }
        let mut memory = match home.read_bounded("mesh-directory-memory.json", 4 * 1024 * 1024) {
            Ok(bytes) => serde_json::from_slice::<Memory>(&bytes)
                .map_err(|_| invalid("invalid directory memory"))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Memory::default(),
            Err(e) => return Err(e),
        };
        match home.read_bounded("mesh-names.json", 4 * 1024 * 1024) {
            Ok(data) => {
                let names: std::collections::BTreeMap<String, bool> =
                    serde_json::from_slice(&data).map_err(|_| invalid("invalid name memory"))?;
                memory.names.extend(
                    names
                        .into_iter()
                        .filter(|(_, owned)| *owned)
                        .map(|(n, _)| name_key(&n).into_owned()),
                );
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        self.stop().await;
        let mut service = self.inner.state.lock().await;
        self.unbind_locked(&mut service).await;
        self.inner.home.store(Some(home));
        *lock(&self.inner.identity) = None;
        *write(&self.inner.memory) = memory;
        self.inner.update_view(Arc::new(View::default()), false);
        Ok(())
    }
    pub async fn ports(&self, mut ports: BTreeSet<u16>) -> io::Result<Change> {
        let state = self.inner.state.clone().lock_owned().await;
        let mut v = (**self.inner.view.load()).clone();
        if let Some(bind) = v.bind
            && !ports.insert(bind.port())
        {
            return Err(invalid("mesh listener port conflict"));
        }
        v.blocked = ports;
        let next =
            inbound::Prepared::bind(state.listener.as_ref(), &v, self.inner.is_running()).await?;
        Ok(Change {
            directory: self.clone(),
            state,
            view: Arc::new(v),
            next,
            pending: None,
        })
    }
    pub async fn start(&self) {
        let state = self.inner.state.clone().lock_owned().await;
        if self.inner.is_running() {
            return;
        }
        let view = self.inner.view.load_full();
        match inbound::Prepared::bind(state.listener.as_ref(), &view, true).await {
            Ok(next) => {
                *lock(&self.inner.run) = self.inner.tasks.child_token();
                self.inner.running.store(true, Ordering::Release);
                Change {
                    directory: self.clone(),
                    state,
                    view,
                    next,
                    pending: None,
                }
                .publish()
                .await;
            }
            Err(e) => {
                *lock(&self.inner.fault) = Some(format!("mesh listener: {e}"));
                self.inner.changed()
            }
        }
    }
    pub async fn shutdown(&self) {
        self.stop().await;
        let mut service = self.inner.state.lock().await;
        self.unbind_locked(&mut service).await;
        *lock(&self.inner.identity) = None;
        self.inner.home.store(None);
        *write(&self.inner.memory) = Memory::default();
    }

    pub async fn stop(&self) {
        let mut state = self.inner.state.lock().await;
        self.inner.running.store(false, Ordering::Release);
        lock(&self.inner.run).cancel();
        self.inner.cancel_handshakes();
        self.inner.view.load().clear_sessions();
        if let Some(expiry) = state.expiry.take() {
            expiry.cancel()
        }
        self.inner.accept.store(None);
        lock(&self.inner.active).reconcile(&self.inner.view.load(), false, false);
        if let Some(listener) = state.listener.take() {
            listener.close().await
        }
        self.inner.changed();
    }
}

#[async_trait]
impl DirectoryRoutes for Directory {
    fn owner(&self, name: &str) -> Option<io::Result<Arc<str>>> {
        self.inner.owner(name)
    }
    fn reverse(&self, ip: IpAddr) -> Option<io::Result<Arc<str>>> {
        let mapped = read(&self.inner.memory).mapped.get(&ip).cloned()?;
        match self.owner(&mapped.name) {
            Some(Ok(current)) if current.as_ref() == mapped.owner => {
                Some(Ok(Arc::from(mapped.name)))
            }
            _ => Some(Err(denied("expired mesh address mapping"))),
        }
    }
    fn bind(&self, ip: IpAddr, name: &str, owner: &str) -> io::Result<()> {
        if !matches!(self.owner(name),Some(Ok(current))if current.as_ref()==owner) {
            return Err(denied("mesh mapping changed"));
        }
        let mut memory = write(&self.inner.memory);
        let mapped = Mapping {
            name: name_key(name).into_owned(),
            owner: owner.to_owned(),
        };
        if let Some(old) = memory.mapped.get(&ip) {
            return if old == &mapped {
                Ok(())
            } else {
                Err(denied("reserved mesh address"))
            };
        }
        let mut next = memory.clone();
        next.mapped.insert(ip, mapped);
        self.inner.store_memory(&next)?;
        *memory = next;
        Ok(())
    }
    fn service(&self, name: &str, port: u16, network: Network) -> io::Result<Arc<dyn Outbound>> {
        route::Route::for_service(
            self.inner.clone(),
            self.inner.view.load_full(),
            &name_key(name),
            port,
            network,
        )
    }
    async fn echo(
        &self,
        host: &str,
        address: IpAddr,
        packet: &[u8],
        wait: Duration,
    ) -> io::Result<()> {
        let view = self.inner.view.load_full();
        let peer = view.lookup(host)?;
        let permit = Permit::begin(&self.inner, &view, &peer, None, true)?;
        let probe = echo::probe(packet, address.is_ipv6())?;
        if peer.id == view.own {
            return permit.check();
        }
        let ip = tokio::select! {
            biased;
            ()=permit.token.cancelled()=>return Err(denied("ICMP authorization withdrawn")),
            address=self.inner.endpoint(&view,&peer)=>address?.ip(),
        };
        permit.check()?;
        if ip.is_ipv4() != address.is_ipv4() {
            return Err(io::Error::other("mesh ICMP address family mismatch"));
        }
        let opts = SockOpts::default();
        tokio::select! {biased;
            ()=permit.token.cancelled()=>Err(denied("ICMP authorization withdrawn")),
            result=self.inner.sockets.ping(ip,&probe,&opts,wait)=>{result?;permit.check()}
        }
    }
}

#[async_trait]
impl MeshClaims for Directory {
    fn directory(&self) -> Option<&dyn DirectoryRoutes> {
        Some(self)
    }
    fn name(&self, host: &str) -> NameClaim {
        match self.owner(host) {
            Some(Ok(_)) => NameClaim::Yes,
            Some(Err(_)) => NameClaim::Guarded,
            None => NameClaim::No,
        }
    }
    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.reverse(ip)?.ok()
    }
    fn subnet(&self, _: IpAddr) -> Option<Arc<str>> {
        None
    }
    fn has_subnets(&self) -> bool {
        false
    }
    async fn answer(&self, _: &str, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(denied("managed DNS must use the local synthetic pool"))
    }
    async fn settled(&self) {}
}

#[async_trait]
impl MeshControl for Directory {
    fn network_id(&self) -> &'static str {
        "directory"
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.inner.events.subscribe()
    }
    async fn status(&self) -> MeshStatus {
        let view = self.inner.view.load();
        let state = if !self.inner.is_running() {
            MeshState::Stopped
        } else {
            match view.authorization() {
                "approved" => MeshState::Running,
                "pending" => MeshState::NeedsApproval,
                "disabled" => MeshState::Stopped,
                _ => MeshState::Failed,
            }
        };
        let member = |p: &Arc<Peer>| MeshPeer {
            id: p.id.to_string(),
            name: p.id.to_string(),
            dns_name: p.domain.to_string(),
            addrs: p.endpoint.map(|addr| vec![addr.ip()]).unwrap_or_default(),
            ..MeshPeer::default()
        };
        MeshStatus {
            state,
            network: "directory".to_owned(),
            error: self.fault().unwrap_or_default(),
            own: view.members.get(&view.own).map(member),
            peers: view
                .members
                .values()
                .filter(|p| p.id != view.own)
                .map(member)
                .collect(),
            ..MeshStatus::default()
        }
    }
    async fn set_exit_node(&self, _: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    async fn logout(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    async fn ping(&self, addr: IpAddr, deadline: tokio::time::Instant) -> io::Result<MeshPing> {
        let host = self
            .reverse(addr)
            .ok_or_else(|| invalid("unknown mesh address"))??;
        let now = tokio::time::Instant::now();
        let packet = if addr.is_ipv4() {
            [8, 0, 247, 255, 0, 0, 0, 0]
        } else {
            [128, 0, 0, 0, 0, 0, 0, 0]
        };
        self.echo(
            &host,
            addr,
            &packet,
            deadline.saturating_duration_since(now),
        )
        .await?;
        Ok(MeshPing {
            latency: now.elapsed(),
            path: concord_common::mesh::MeshPath::Direct(host.to_string()),
        })
    }
}

#[cfg(test)]
mod tests;
