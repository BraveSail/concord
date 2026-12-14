use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, IpVersion, Network, Outbound, OutboundInfo, OutboundKind,
    PacketBuf, PacketSession, SockOpts, SocketFactory,
};
use concord_proxy::pair::{self, Service};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{io::ReadBuf, net::UdpSocket, time::timeout};

use super::{
    Inner,
    permit::Permit,
    view::{Peer, View, denied},
};

pub(super) struct Session {
    address: SocketAddr,
    network: u64,
    client: Arc<pair::Connector>,
}

impl Peer {
    pub fn connector(&self, address: SocketAddr, network: u64) -> io::Result<Arc<pair::Connector>> {
        let mut saved = concord_common::sync::lock(&self.transport);
        if let Some(entry) = saved.as_ref()
            && entry.address == address
            && entry.network == network
        {
            return Ok(entry.client.clone());
        }
        let client = Arc::new(pair::Connector::new(&self.encryption)?);
        *saved = Some(Session {
            address,
            network,
            client: client.clone(),
        });
        Ok(client)
    }
}

pub(super) struct Route {
    inner: Arc<Inner>,
    view: Arc<View>,
    peer: Option<Arc<Peer>>,
    address: Address,
    info: OutboundInfo,
    udp: bool,
}

impl Route {
    pub fn for_service(
        inner: Arc<Inner>,
        view: Arc<View>,
        host: &str,
        port: u16,
        network: Network,
    ) -> io::Result<Arc<dyn Outbound>> {
        if port == 0 {
            return Err(denied("invalid mesh port"));
        }
        let udp = network == Network::Udp;
        let control = view
            .control
            .as_ref()
            .is_some_and(|(name, _)| name.as_ref() == host);
        let (peer, name) = if control {
            if udp || !view.control.as_ref().is_some_and(|(_, p)| *p == port) {
                return Err(denied("control origin is TCP only"));
            }
            (None, Arc::from("mesh-control"))
        } else {
            let peer = view.lookup(host)?;
            let name = Arc::from(format!("mesh/{}", peer.id));
            (Some(peer), name)
        };
        let info = OutboundInfo {
            name,
            kind: if control {
                OutboundKind::Direct
            } else {
                OutboundKind::Vless
            },
            addr: Arc::from(""),
            udp: !control,
            provider: None,
            ip_version: IpVersion::Dual,
        };
        Ok(Arc::new(Self {
            inner,
            view,
            peer,
            address: Address::new(host, port),
            info,
            udp,
        }))
    }

    fn permit(&self, peer: &Arc<Peer>) -> io::Result<Arc<Permit>> {
        let local = (self.view.own == peer.id).then_some(self.address.port());
        Permit::begin(&self.inner, &self.view, peer, local, self.udp)
    }

    async fn peer_stream(&self, peer: &Arc<Peer>, permit: &Permit) -> io::Result<BoxStream> {
        let port = self.address.port();
        let opts = SockOpts::default();
        if self.view.own == peer.id {
            let first = self
                .inner
                .sockets
                .connect_stream((Ipv4Addr::LOCALHOST, port).into(), &opts)
                .await;
            if first.is_ok() {
                return first;
            }
            return self
                .inner
                .sockets
                .connect_stream((Ipv6Addr::LOCALHOST, port).into(), &opts)
                .await;
        }
        let network = self
            .inner
            .network
            .load(std::sync::atomic::Ordering::Acquire);
        let endpoint = self.inner.endpoint(&self.view, peer).await?;
        let service = if self.udp {
            Service::Udp(port)
        } else {
            Service::Tcp(port)
        };
        let client = peer.connector(endpoint, network)?;
        let mut retry = client.can_resume();
        loop {
            permit.check()?;
            if self
                .inner
                .network
                .load(std::sync::atomic::Ordering::Acquire)
                != network
            {
                return Err(denied("network changed before direct connection"));
            }
            let wire = self
                .inner
                .sockets
                .connect_stream(endpoint, &opts)
                .await
                .map_err(|e| {
                    io::Error::new(e.kind(), format!("mesh direct connection failed: {e}"))
                })?;
            permit.check()?;
            match client.open(wire, &peer.outbound, service).await {
                Err(_) if retry && !client.can_resume() => retry = false,
                result => {
                    permit.check()?;
                    return result;
                }
            }
        }
    }
    async fn open(&self, peer: &Arc<Peer>, permit: &Permit) -> io::Result<BoxStream> {
        let result = tokio::select! {biased;
            ()=permit.token.cancelled()=>Err(denied("authorization withdrawn during dial")),
            answer=timeout(Duration::from_secs(10),self.peer_stream(peer,permit))=>answer.unwrap_or_else(|_|Err(io::Error::new(io::ErrorKind::TimedOut,"mesh peer unreachable")))
        };
        self.inner.dial_event(peer, result.as_ref().err());
        result
    }
}

#[async_trait]
impl Outbound for Route {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    fn multi_destination_udp(&self) -> bool {
        false
    }
    async fn connect(&self, _: &DialCx<'_>, dest: &Address) -> io::Result<BoxStream> {
        if self.udp
            || !matches!(dest, Address::Domain(n,p) if concord_common::mesh::same_name(n,self.address.domain().unwrap_or_default()) && *p==self.address.port())
        {
            return Err(denied("mesh TCP target mismatch"));
        }
        let Some(peer) = self.peer.as_ref() else {
            if !Arc::ptr_eq(&self.inner.view.load_full(), &self.view) {
                return Err(denied("stale control route"));
            }
            return self.inner.control_stream(&self.view).await;
        };
        let permit = self.permit(peer)?;
        let stream = self.open(peer, &permit).await?;
        permit.check()?;
        permit.established()?;
        Ok(permit.stream(stream))
    }
    async fn resolve_udp(&self, _: &DialCx<'_>, _: &str) -> Option<io::Result<IpAddr>> {
        Some(Ok(Ipv4Addr::LOCALHOST.into()))
    }
    async fn associate(
        &self,
        _: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.udp || hint.port() != self.address.port() {
            return Err(denied("mesh UDP target mismatch"));
        }
        let peer = self
            .peer
            .as_ref()
            .ok_or_else(|| denied("no UDP control route"))?;
        let permit = self.permit(peer)?;
        let session: Arc<dyn PacketSession> = if self.view.own == peer.id {
            let ip: IpAddr = Ipv4Addr::LOCALHOST.into();
            let socket = self.inner.sockets.bind_udp(ip, &SockOpts::default())?;
            socket.connect(SocketAddr::new(ip, hint.port())).await?;
            Arc::new(LocalUdp {
                socket,
                source: hint.clone(),
            })
        } else {
            let io = permit.clone().stream(self.open(peer, &permit).await?);
            pair::datagrams(io, hint.clone(), &self.inner.tasks)
        };
        permit.check()?;
        Ok(permit.packets(session, hint.clone()))
    }
}

struct LocalUdp {
    socket: UdpSocket,
    source: Address,
}
impl PacketSession for LocalUdp {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        _: &Address,
    ) -> Poll<io::Result<()>> {
        self.socket.poll_send(cx, pkt.as_slice()).map_ok(|_| ())
    }
    fn poll_recv(&self, cx: &mut Context<'_>, pkt: &mut PacketBuf) -> Poll<io::Result<Address>> {
        pkt.clear();
        let mut buf = ReadBuf::new(pkt.spare_mut());
        std::task::ready!(self.socket.poll_recv(cx, &mut buf))?;
        let n = buf.filled().len();
        pkt.advance(n);
        Poll::Ready(Ok(self.source.clone()))
    }
}

impl Inner {
    pub(super) async fn endpoint(
        self: &Arc<Self>,
        view: &Arc<View>,
        peer: &Peer,
    ) -> io::Result<SocketAddr> {
        let ep = match peer.endpoint.filter(|_| peer.address_until > view.clock()) {
            Some(ep) => ep,
            None => self.lookup(view, peer).await?,
        };
        if !Arc::ptr_eq(view, &self.view.load_full())
            || self.sockets.platform().is_local_ip(ep.ip())
            || self.is_fake(ep.ip())
        {
            return Err(denied("invalid or stale physical endpoint"));
        }
        Ok(ep)
    }
}
