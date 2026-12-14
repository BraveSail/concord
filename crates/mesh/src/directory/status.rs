use super::{
    Directory, Inner,
    view::{Peer, now},
};
use concord_common::sync::lock;
use serde_json::{Value, json};
use std::{collections::HashMap, io, net::IpAddr, sync::Arc};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Default)]
pub(super) struct Metrics {
    pub since: u64,
    pub last_apply: u64,
    pub applies: u64,
    pub attempts: u64,
    pub failures: u64,
    pub last_ok: u64,
    pub advertised: Option<IpAddr>,
    pub peers: HashMap<Arc<str>, (u64, String)>,
}

fn stamp(seconds: u64) -> String {
    if seconds == 0 {
        return String::new();
    }
    i64::try_from(seconds)
        .ok()
        .and_then(|v| OffsetDateTime::from_unix_timestamp(v).ok())
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

impl Inner {
    pub(super) fn dial_event(&self, peer: &Peer, error: Option<&io::Error>) {
        if self
            .view
            .load()
            .members
            .get(&peer.id)
            .is_some_and(|p| p.fingerprint == peer.fingerprint)
        {
            lock(&self.delivery).stats.peers.insert(
                peer.id.clone(),
                (
                    now(),
                    error.map_or_else(String::new, |e| format!("direct: {}", e.kind())),
                ),
            );
        }
    }
}

impl Directory {
    pub fn status_json(&self) -> Value {
        let v = self.inner.view.load();
        let registry = lock(&self.inner.active);
        let channel = self.inner.channel.load();
        let delivery = lock(&self.inner.delivery);
        let stats = &delivery.stats;
        let route = if channel.as_ref().is_some_and(|c| c.proxy.is_some()) {
            "proxy"
        } else {
            "direct"
        };
        let mut total = 0usize;
        let peers:serde_json::Map<_,_>=v.members.iter().map(|(id,p)|{
            let active=registry.count(id);
            total+=active;
            let last=stats.peers.get(id);
            let snapshot=p.endpoint.filter(|_|p.address_until>v.clock());
            let address=snapshot.or_else(|| self.inner.cached(&v,p));
            (id.to_string(),json!({
                "address":address.map(|a|a.ip().to_string()).unwrap_or_default(),"port":p.port,
                "active":active,"self":p.id==v.own,"source":if snapshot.is_some() {"snapshot"} else if address.is_some() {"lookup"} else {"none"},
                "lastResolved":stamp(last.map_or(0,|item|item.0)),
                "error":last.map_or("",|item|item.1.as_str()),
            }))
        }).collect();
        let address = stats.advertised.map(|a| a.to_string()).unwrap_or_default();
        json!({
            "enabled":v.identity.is_some(),"running":self.inner.is_running(),"id":v.own.as_ref(),
            "address":address,"port":v.bind.map(|a|a.port()),"since":stamp(stats.since),
            "authorization":v.authorization(),"authorizationUntil":stamp(v.until),"revision":v.revision,
            "networkEpoch":v.network,"connections":{"open":total},
            "directory":{"url":channel.as_ref().map_or("",|c|c.url.as_str()),"route":route,"address":address,
                "reported":stamp(delivery.reported),"error":self.fault().unwrap_or_default(),"peers":peers,
                "routes":[{"name":route,"lastOk":stamp(stats.last_ok),"error":delivery.error,
                    "attempts":stats.attempts,"failures":stats.failures}]},
            "channel":{"route":route,"etag":delivery.saved.as_ref().map_or("",|s|s.etag.as_str()),
                "lastApply":stamp(stats.last_apply),"applies":stats.applies,"error":delivery.error}
        })
    }
}
