use super::{
    Directory, Inner,
    client::Channel,
    identity::invalid,
    view::{Peer, View, denied, endpoint_allowed},
};
use concord_common::sync::{lock, read, write};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::time::timeout;

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Cached {
    pub scope: String,
    pub peer: String,
    pub until: u64,
    revision: u64,
    endpoint: SocketAddr,
    approval: String,
}

impl Cached {
    pub fn applies(&self, view: &View, peer: &Peer) -> bool {
        self.scope == view.scope.as_ref()
            && self.revision == view.revision
            && self.peer == peer.id.as_ref()
            && self.approval == peer.fingerprint.as_ref()
            && self.endpoint.port() == peer.port
            && self.until <= view.until
            && self.until > view.clock()
            && endpoint_allowed(self.endpoint.ip())
    }

    fn parse(body: &[u8], view: &View, peer: &Peer) -> io::Result<Self> {
        let value: serde_json::Value =
            serde_json::from_slice(body).map_err(|_| invalid("invalid lookup"))?;
        let node = &value["nodes"][peer.id.as_ref()];
        if node["id"] != peer.id.as_ref()
            || node["uuid"] != peer.uuid.as_ref()
            || node["encryption"] != peer.encryption.as_ref()
            || node["port"].as_u64() != Some(u64::from(peer.port))
            || node["grantId"].as_str().unwrap_or_default() != peer.approval.as_ref()
        {
            return Err(denied("peer approval or endpoint changed"));
        }
        let ip = node["addr"]
            .as_str()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .filter(|ip| endpoint_allowed(*ip))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no verified peer address")
            })?;
        let stamp = node["updatedAt"].as_u64().unwrap_or(0) / 1000;
        let until = (stamp / 3600 * 3600 + 86400).min(view.until);
        if stamp > view.clock().saturating_add(300) || view.clock() >= until {
            return Err(denied("expired lookup"));
        }
        Ok(Self {
            scope: view.scope.to_string(),
            peer: peer.id.to_string(),
            until,
            revision: view.revision,
            endpoint: SocketAddr::new(ip.to_canonical(), peer.port),
            approval: peer.fingerprint.to_string(),
        })
    }
}

impl Inner {
    fn check_lookup(&self, view: &Arc<View>, channel: &Arc<Channel>, epoch: u64) -> io::Result<()> {
        if !self.current(channel)
            || !Arc::ptr_eq(view, &self.view.load_full())
            || epoch != self.network.load(Ordering::Acquire)
        {
            return Err(denied("stale peer lookup"));
        }
        view.valid()
    }

    pub(super) fn cached(&self, view: &View, peer: &Peer) -> Option<SocketAddr> {
        read(&self.memory)
            .endpoints
            .get(peer.fingerprint.as_ref())
            .filter(|entry| entry.applies(view, peer))
            .map(|entry| entry.endpoint)
    }

    pub(super) async fn lookup(
        self: &Arc<Self>,
        view: &Arc<View>,
        peer: &Peer,
    ) -> io::Result<SocketAddr> {
        let channel = self.channel.load_full().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "no control link or cached peer address",
            )
        })?;
        let epoch = self.network.load(Ordering::Acquire);
        let mut last = peer.resolving.lock().await;
        self.check_lookup(view, &channel, epoch)?;
        let cached = self.cached(view, peer);
        if let Some(addr) = cached
            && last.is_some_and(|(at, net)| net == epoch && at.elapsed() < Duration::from_secs(15))
        {
            return Ok(addr);
        }
        let stamp = lock(&self.delivery).sequence;
        let wait = Duration::from_secs(if cached.is_some() { 2 } else { 6 });
        let result = timeout(
            wait,
            channel.request(self, "/lookup", Some(&peer.id), None, ""),
        )
        .await;
        self.check_lookup(view, &channel, epoch)?;
        let response = match result {
            Ok(Ok(response)) if !response.status.is_server_error() => response,
            _ => {
                *last = Some((Instant::now(), epoch));
                return self.cached(view, peer).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "peer has no current direct address and Hub is unavailable",
                    )
                });
            }
        };
        if matches!(
            response.status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            Directory {
                inner: self.clone(),
            }
            .withdraw(&channel, stamp)
            .await?;
            return Err(denied("Hub rejected lookup authorization"));
        }
        let _service = self.state.lock().await;
        self.check_lookup(view, &channel, epoch)?;
        let next = if response.status == StatusCode::OK {
            Cached::parse(&response.body, view, peer)
        } else {
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "Hub has no verified peer address",
            ))
        };
        let mut memory = write(&self.memory);
        memory.endpoints.remove(peer.fingerprint.as_ref());
        let outcome = match next {
            Ok(item)
                if !memory.mapped.contains_key(&item.endpoint.ip())
                    && !self.sockets.platform().is_local_ip(item.endpoint.ip()) =>
            {
                let addr = item.endpoint;
                memory.endpoints.insert(peer.fingerprint.to_string(), item);
                *last = Some((Instant::now(), epoch));
                Ok(addr)
            }
            Ok(_) => Err(denied("unsafe lookup address")),
            Err(err) => Err(err),
        };
        memory.minimum_time = memory.minimum_time.max(view.clock());
        self.store_memory(&memory)?;
        outcome
    }
}
