use concord_common::{Address, BoxStream, PacketBuf, PacketSession, Stream, sync::lock};
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::view::{Peer, View, denied};

#[derive(Default)]
pub(super) struct Registry {
    next: u64,
    live: HashMap<u64, Active>,
}
struct Active {
    peer: Arc<Peer>,
    local_port: Option<u16>,
    udp: bool,
    dialing: bool,
    stop: CancellationToken,
}
impl Active {
    fn allowed(&self, view: &View) -> bool {
        view.valid().is_ok()
            && self.local_port.is_none_or(|p| !view.blocked.contains(&p))
            && view.members.get(&self.peer.id).is_some_and(|new| {
                new.fingerprint == self.peer.fingerprint
                    && (!(self.udp || self.dialing)
                        || (self.peer.endpoint == new.endpoint && self.peer.port == new.port))
            })
    }
}

impl Registry {
    pub fn reconcile(&mut self, view: &View, running: bool, link_changed: bool) {
        self.live.retain(|_, flow| {
            if running && (!link_changed || !(flow.udp || flow.dialing)) && flow.allowed(view) {
                true
            } else {
                flow.stop.cancel();
                false
            }
        });
    }
    pub fn count(&self, id: &str) -> usize {
        self.live
            .values()
            .filter(|f| f.peer.id.as_ref() == id)
            .count()
    }
}
pub(super) struct Permit {
    registry: Weak<Mutex<Registry>>,
    owner: Weak<super::Inner>,
    seq: u64,
    pub token: CancellationToken,
}

impl Permit {
    pub fn begin(
        inner: &Arc<super::Inner>,
        view: &Arc<View>,
        peer: &Arc<Peer>,
        port: Option<u16>,
        udp: bool,
    ) -> io::Result<Arc<Self>> {
        let mut table = lock(&inner.active);
        let active = Active {
            peer: peer.clone(),
            local_port: port,
            udp,
            dialing: port.is_none() && !udp,
            stop: CancellationToken::new(),
        };
        if !inner.is_running()
            || !Arc::ptr_eq(view, &inner.view.load_full())
            || !active.allowed(view)
        {
            return Err(denied("stale or unauthorized Mesh service"));
        }
        let seq = table.next;
        table.next = seq.wrapping_add(1);
        let token = active.stop.clone();
        table.live.insert(seq, active);
        Ok(Arc::new(Self {
            registry: Arc::downgrade(&inner.active),
            owner: Arc::downgrade(inner),
            seq,
            token,
        }))
    }
    pub fn established(&self) -> io::Result<()> {
        let active = self
            .registry
            .upgrade()
            .ok_or_else(|| denied("mesh service stopped"))?;
        let mut table = lock(&active);
        let flow = table
            .live
            .get_mut(&self.seq)
            .ok_or_else(|| denied("stale endpoint during dial"))?;
        flow.dialing = false;
        Ok(())
    }
    pub fn check(&self) -> io::Result<()> {
        if self.token.is_cancelled() {
            return Err(denied("mesh permission withdrawn"));
        }
        let owner = self
            .owner
            .upgrade()
            .ok_or_else(|| denied("mesh service stopped"))?;
        owner.view.load().valid()
    }
    pub fn stream(self: Arc<Self>, io: BoxStream) -> BoxStream {
        let read = Box::pin(self.token.clone().cancelled_owned());
        let write = Box::pin(self.token.clone().cancelled_owned());
        Box::new(Guarded {
            io,
            permit: self,
            read,
            write,
        })
    }
    pub fn packets(
        self: Arc<Self>,
        io: Arc<dyn PacketSession>,
        fixed: Address,
    ) -> Arc<dyn PacketSession> {
        let read = Mutex::new(Box::pin(self.token.clone().cancelled_owned()));
        let write = Mutex::new(Box::pin(self.token.clone().cancelled_owned()));
        Arc::new(GuardedPackets {
            io,
            permit: self,
            read,
            write,
            fixed,
        })
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(table) = self.registry.upgrade() {
            lock(&table).live.remove(&self.seq);
        }
        self.token.cancel();
    }
}

type Wake = Pin<Box<WaitForCancellationFutureOwned>>;
fn live(wake: &mut Wake, cx: &mut Context<'_>) -> io::Result<()> {
    if wake.as_mut().poll(cx).is_ready() {
        Err(denied("mesh permission withdrawn"))
    } else {
        Ok(())
    }
}

struct Guarded {
    io: BoxStream,
    permit: Arc<Permit>,
    read: Wake,
    write: Wake,
}
impl AsyncRead for Guarded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.permit.check()?;
        live(&mut self.read, cx)?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for Guarded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.permit.check()?;
        live(&mut self.write, cx)?;
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.permit.check()?;
        live(&mut self.write, cx)?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.permit.check()?;
        live(&mut self.write, cx)?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
impl Stream for Guarded {
    concord_common::stream_policy!(default: read_requirements,write_requirements,poll_read_buffer,poll_write_buffer,
        tcp,peer_addr,needs_handshake,direct,into_tcp,into_split);
}

struct GuardedPackets {
    io: Arc<dyn PacketSession>,
    permit: Arc<Permit>,
    fixed: Address,
    read: Mutex<Wake>,
    write: Mutex<Wake>,
}
impl PacketSession for GuardedPackets {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.permit.check()?;
        live(&mut lock(&self.write), cx)?;
        if dst != &self.fixed {
            return Poll::Ready(Err(denied("mesh UDP target changed")));
        }
        self.io.poll_send(cx, pkt, dst)
    }
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        self.permit.check()?;
        live(&mut lock(&self.read), cx)?;
        self.io.poll_recv(cx, buf)
    }
    fn headroom(&self) -> usize {
        self.io.headroom()
    }
    fn close(&self) {
        self.permit.token.cancel();
        self.io.close();
    }
}
