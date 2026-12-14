use super::identity::{Identity, hash, invalid};
use concord_common::mesh::name_key;
use concord_config::directory::Document;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}

pub(crate) fn denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct Mapping {
    pub name: String,
    pub owner: String,
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Floor {
    pub revision: u64,
    pub committed: u64,
    pub digest: String,
    pub denied: bool,
    pub removed: std::collections::HashSet<String>,
}
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Memory {
    pub initialized: bool,
    pub floors: BTreeMap<String, Floor>,
    pub names: BTreeSet<String>,
    pub mapped: BTreeMap<IpAddr, Mapping>,
    pub grants: BTreeSet<String>,
    pub endpoints: BTreeMap<String, super::lookup::Cached>,
    pub minimum_time: u64,
}

#[derive(Clone)]
pub(super) struct Peer {
    pub id: Arc<str>,
    pub domain: Arc<str>,
    pub fingerprint: Arc<str>,
    pub port: u16,
    pub endpoint: Option<SocketAddr>,
    pub address_until: u64,
    pub encryption: Arc<str>,
    pub uuid: Arc<str>,
    pub approval: Arc<str>,
    pub outbound: [u8; 16],
    pub transport: Arc<std::sync::Mutex<Option<super::route::Session>>>,
    pub resolving: Arc<tokio::sync::Mutex<Option<(Instant, u64)>>>,
}

#[derive(Default, Clone)]
pub(super) struct View {
    pub members: HashMap<Arc<str>, Arc<Peer>>,
    pub names: HashMap<Arc<str>, Arc<str>>,
    pub users: HashMap<[u8; 16], Arc<Peer>>,
    pub blocked: BTreeSet<u16>,
    pub own: Arc<str>,
    pub scope: Arc<str>,
    pub bind: Option<SocketAddr>,
    pub until: u64,
    pub deadline: Option<Instant>,
    pub revoked: bool,
    pub control: Option<(Arc<str>, u16)>,
    pub identity: Option<Arc<Identity>>,
    pub revision: u64,
    pub network: u64,
}

pub(super) fn endpoint_allowed(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    concord_platform::is_global_unicast(ip)
        && !matches!(ip,IpAddr::V4(a) if matches!(a.octets(),[198,18|19,..]))
}

fn lease_deadline(until: u64, seen: u64) -> Option<Instant> {
    let base = Instant::now();
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let remaining =
        Duration::from_secs(until).saturating_sub(elapsed.max(Duration::from_secs(seen)));
    base.checked_add(remaining)
}

fn parse_address(
    row: &concord_config::directory::Device,
    memory: &Memory,
) -> io::Result<Option<SocketAddr>> {
    if row.addr.is_empty() {
        return Ok(None);
    }
    let ip = row
        .addr
        .parse::<IpAddr>()
        .map_err(|_| invalid("invalid peer address"))?
        .to_canonical();
    if !endpoint_allowed(ip) || memory.mapped.contains_key(&ip) {
        return Err(invalid("unsafe peer address"));
    }
    Ok(Some(SocketAddr::new(ip, row.port)))
}

fn listener_address(doc: &Document) -> io::Result<IpAddr> {
    let bind = doc
        .listener
        .get("listen")
        .and_then(|v| v.as_str())
        .unwrap_or("::")
        .parse::<IpAddr>()
        .map_err(|_| invalid("invalid mesh listen address"))?;
    if bind.is_multicast() {
        return Err(invalid("invalid mesh listen address"));
    }
    Ok(bind)
}

impl View {
    pub fn clock(&self) -> u64 {
        let Some(end) = self.deadline else {
            return now();
        };
        let remaining = end.saturating_duration_since(Instant::now());
        let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0);
        now().max(self.until.saturating_sub(seconds))
    }
    pub fn valid(&self) -> io::Result<()> {
        if self.revoked {
            return Err(denied("mesh authorization revoked"));
        }
        if self.until == 0 || !self.members.contains_key(&self.own) {
            return Err(denied("mesh approval pending"));
        }
        if now() >= self.until || self.deadline.is_none_or(|d| Instant::now() >= d) {
            return Err(denied("mesh authorization expired"));
        }
        Ok(())
    }
    pub fn authorization(&self) -> &'static str {
        if self.revoked {
            "revoked"
        } else if self.identity.is_none() {
            "disabled"
        } else if self.until == 0 || !self.members.contains_key(&self.own) {
            "pending"
        } else if self.valid().is_err() {
            "expired"
        } else {
            "approved"
        }
    }
    pub fn lookup(&self, host: &str) -> io::Result<Arc<Peer>> {
        let id = self
            .names
            .get(name_key(host).as_ref())
            .ok_or_else(|| denied("mesh name withdrawn"))?;
        self.valid()?;
        self.members
            .get(id)
            .cloned()
            .ok_or_else(|| denied("mesh peer removed"))
    }

    pub fn clear_sessions(&self) {
        for peer in self.members.values() {
            *concord_common::sync::lock(&peer.transport) = None;
        }
    }
    pub fn same_access(&self, previous: &Self) -> bool {
        self.valid().is_ok()
            && previous.valid().is_ok()
            && self.scope == previous.scope
            && self.members.len() == previous.members.len()
            && self.members.iter().all(|(id, p)| {
                previous
                    .members
                    .get(id)
                    .is_some_and(|old| old.fingerprint == p.fingerprint)
            })
    }

    pub fn reuse(&mut self, previous: &Self) {
        if self.valid().is_err() || previous.valid().is_err() || previous.scope != self.scope {
            return;
        }
        for (id, p) in &mut self.members {
            if let Some(old) = previous.members.get(id)
                && p.fingerprint == old.fingerprint
                && p.port == old.port
                && p.endpoint == old.endpoint
            {
                Arc::make_mut(p).transport = old.transport.clone();
            }
        }
    }

    pub fn with_memory(&self, mem: &mut Memory) {
        let clock = self.clock();
        mem.endpoints.retain(|_, entry| {
            entry.until > clock
                && (entry.scope != self.scope.as_ref()
                    || (self.valid().is_ok()
                        && self
                            .members
                            .get(entry.peer.as_str())
                            .is_some_and(|peer| entry.applies(self, peer))))
        });
        for name in self.names.keys() {
            mem.names.insert(name.to_string());
        }
        if let Some(peer) = self.members.get(&self.own)
            && !peer.approval.is_empty()
        {
            mem.grants.insert(self.scope.to_string());
        }
    }
    pub fn prepare(
        doc: &Document,
        identity: Arc<Identity>,
        revision: u64,
        network: u64,
        mut blocked: BTreeSet<u16>,
        control: (Arc<str>, u16),
        memory: &Memory,
    ) -> io::Result<Self> {
        doc.check().map_err(|_| invalid("invalid managed roster"))?;
        let clock = now();
        if doc.valid_until > clock.saturating_add(25 * 3600) {
            return Err(invalid("invalid mesh lease"));
        }
        if !doc.directory_id.is_empty() && doc.directory_id != identity.id {
            return Err(denied("directory identity mismatch"));
        }
        let own = Arc::<str>::from(identity.id.as_str());
        let scope = hash(
            format!(
                "{}\0{}\0{}",
                doc.directory_url.trim_end_matches('/'),
                own,
                identity.encryption
            )
            .as_bytes(),
        );
        let me = doc.devices.iter().find(|d| d.id == identity.id);
        let port = me.map_or(23333, |d| d.port);
        if port == 0 || !blocked.insert(port) {
            return Err(invalid("mesh listener conflicts with a local listener"));
        }
        let bind = listener_address(doc)?;
        let leased = doc.peer_auth == "pair-v1";
        if leased && me.is_some_and(|m| m.grant_id.is_empty()) && memory.grants.contains(&scope) {
            return Err(denied("approval identifiers cannot be downgraded"));
        }
        if memory.names.contains(control.0.as_ref()) {
            return Err(invalid("control origin is a protected name"));
        }
        let until = if leased { doc.valid_until } else { 0 };
        let mut v = Self {
            own: own.clone(),
            scope: Arc::from(scope.clone()),
            blocked,
            identity: Some(identity.clone()),
            bind: Some(SocketAddr::new(bind, port)),
            control: Some(control.clone()),
            until,
            deadline: lease_deadline(until, memory.minimum_time),
            revoked: until == 1,
            revision,
            network,
            ..Self::default()
        };
        let own_grant = me.map_or("", |m| m.grant_id.as_str());
        for row in &doc.devices {
            let id: Arc<str> = Arc::from(row.id.as_str());
            let domain = Arc::<str>::from(name_key(&row.domain).as_ref());
            if !domain.is_empty() {
                if domain == control.0 {
                    return Err(invalid("control and mesh domain coincide"));
                }
                v.names.insert(domain.clone(), id.clone());
            }
            if !leased {
                continue;
            }
            let outbound = if own == id {
                if row.uuid != identity.uuid || row.encryption != identity.encryption {
                    return Err(denied("local transport identity mismatch"));
                }
                [0; 16]
            } else {
                identity.pair(&row.encryption, &own, &id)?
            };
            let endpoint = parse_address(row, memory)?;
            let fingerprint = hash(
                format!(
                    "{scope}\0{own_grant}\0{id}\0{}\0{}\0{}",
                    row.uuid, row.encryption, row.grant_id
                )
                .as_bytes(),
            );
            let peer = Arc::new(Peer {
                id: id.clone(),
                domain,
                port: row.port,
                fingerprint: Arc::from(fingerprint),
                encryption: Arc::from(row.encryption.as_str()),
                uuid: Arc::from(row.uuid.as_str()),
                approval: Arc::from(row.grant_id.as_str()),
                endpoint,
                outbound,
                transport: Arc::default(),
                resolving: Arc::default(),
                address_until: if row.addr_until == 0 {
                    until
                } else {
                    until.min(row.addr_until)
                },
            });
            if id != own {
                let proof = identity.pair(&row.encryption, &id, &own)?;
                if v.users.insert(proof, peer.clone()).is_some() {
                    return Err(invalid("duplicate VLESS credential"));
                }
            }
            v.members.insert(id, peer);
        }
        Ok(v)
    }
}
