use super::{
    Inner,
    permit::Permit,
    view::{View, denied},
};
use concord_common::{BoxStream, SockOpts, SocketFactory, Tasks};
use concord_proxy::pair::{Acceptor, MAX_UDP_PAYLOAD, Service};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

pub(super) struct Listener {
    pub address: SocketAddr,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl Listener {
    pub async fn close(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

pub(super) struct Prepared {
    replacement: Option<TcpListener>,
    bind: Option<SocketAddr>,
    pub accept: Option<Arc<Acceptor>>,
}

impl Prepared {
    pub async fn bind(current: Option<&Listener>, view: &View, running: bool) -> io::Result<Self> {
        let bind = view.bind.filter(|_| running && view.valid().is_ok());
        let accept = if bind.is_some() {
            let id = view
                .identity
                .as_ref()
                .ok_or_else(|| denied("no local identity"))?;
            Some(Arc::new(Acceptor::new(&id.decryption)?))
        } else {
            None
        };
        let replacement = match bind {
            Some(addr) if Some(addr) != current.map(|l| l.address) => {
                Some(TcpListener::bind(addr).await?)
            }
            _ => None,
        };
        Ok(Self {
            replacement,
            bind,
            accept,
        })
    }

    pub async fn install(self, current: &mut Option<Listener>, inner: &Arc<Inner>) {
        if current.as_ref().map(|l| l.address) != self.bind
            && let Some(previous) = current.take()
        {
            previous.stop.cancel();
            let _ = previous.task.await;
        }
        if let (Some(server), Some(address)) = (self.replacement, self.bind) {
            let stop = inner.tasks.child_token();
            let run = stop.clone();
            let weak = Arc::downgrade(inner);
            let tasks = inner.tasks.clone();
            let task = inner.tasks.spawn(async move {
                tokio::select! {biased;()=run.cancelled()=>{},()=listen(server,weak,tasks)=>{}}
            });
            *current = Some(Listener {
                address,
                task,
                stop,
            });
        }
    }
}

async fn listen(server: TcpListener, weak: Weak<Inner>, tasks: Tasks) {
    loop {
        let (stream, _) = match server.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("mesh accept: {e}");
                return;
            }
        };
        let Some(inner) = weak.upgrade() else { return };
        let Ok(slot) = inner.slots.clone().try_acquire_owned() else {
            continue;
        };
        let pending = concord_common::sync::lock(&inner.handshakes).clone();
        let view = inner.view.load_full();
        if !inner.is_running() || view.valid().is_err() || view.bind != server.local_addr().ok() {
            continue;
        }
        let Some(decoder) = inner.accept.load_full() else {
            continue;
        };
        let closing = inner.run_token();
        tasks.spawn(async move {
            tokio::select! {biased;
                ()=closing.cancelled()=>{},
                result=serve(stream,inner,view,decoder,pending,slot)=>if let Err(err)=result{
                    tracing::debug!("mesh inbound ended: {}",err.kind());
                }
            }
        });
    }
}

fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

async fn serve(
    stream: TcpStream,
    inner: Arc<Inner>,
    view: Arc<View>,
    decoder: Arc<Acceptor>,
    pending: CancellationToken,
    slot: tokio::sync::OwnedSemaphorePermit,
) -> io::Result<()> {
    let (proof, service, wire) = tokio::select! {
        biased;
        ()=pending.cancelled()=>return Err(denied("pending mesh authentication superseded")),
        result=timeout(Duration::from_secs(10),decoder.accept(Box::new(stream)))=>result??,
    };
    let _slot = slot;
    let peer = view
        .users
        .get(&proof)
        .ok_or_else(|| denied("unapproved VLESS peer"))?;
    let permit = Permit::begin(
        &inner,
        &view,
        peer,
        Some(service.port()),
        matches!(service, Service::Udp(_)),
    )?;
    drop(view);
    let mut wire = permit.clone().stream(wire);
    tokio::select! {biased;
        ()=permit.token.cancelled()=>Err(denied("peer approval withdrawn")),
        result=async{
            let destination=local(service.port());
            match service{
                Service::Tcp(_)=>{
                    let mut local=timeout(Duration::from_secs(5),inner.sockets.connect_tcp(destination,&SockOpts::default())).await??;
                    permit.check()?;
                    wire.write_all(&[0,0]).await?;
                    wire.flush().await?;
                    tokio::io::copy_bidirectional(&mut wire,&mut local).await?;
                    Ok(())
                }
                Service::Udp(_)=>{
                    let udp=inner.sockets.bind_udp(destination.ip(),&SockOpts::default())?;
                    udp.connect(destination).await?;
                    permit.check()?;
                    wire.write_all(&[0,0]).await?;
                    wire.flush().await?;
                    relay_udp(wire,udp).await
                }
            }
        }=>result
    }
}

async fn relay_udp(wire: BoxStream, udp: UdpSocket) -> io::Result<()> {
    let (mut input, mut output) = wire.into_split();
    let receive = async {
        let mut payload = vec![0u8; MAX_UDP_PAYLOAD];
        loop {
            let n = usize::from(input.read_u16().await?);
            if n > MAX_UDP_PAYLOAD {
                return Err(io::ErrorKind::InvalidData.into());
            }
            input.read_exact(&mut payload[..n]).await?;
            udp.send(&payload[..n]).await?;
        }
    };
    let send = async {
        let mut buffer = vec![0u8; MAX_UDP_PAYLOAD + 2];
        loop {
            let n = timeout(Duration::from_secs(120), udp.recv(&mut buffer[2..])).await??;
            buffer[..2].copy_from_slice(
                &u16::try_from(n)
                    .map_err(|_| io::ErrorKind::InvalidData)?
                    .to_be_bytes(),
            );
            output.write_all(&buffer[..2 + n]).await?;
            output.flush().await?;
        }
    };
    tokio::select! {result=receive=>result,result=send=>result}
}
