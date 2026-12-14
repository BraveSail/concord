use super::{
    Bootstrap, Change, Directory, Inner,
    client::Channel,
    identity::{Identity, invalid},
    inbound::Prepared,
    storage::{Saved, optional},
    view::{View, denied, now},
};
use concord_common::sync::{lock, read, write};
use concord_config::directory::Document;
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashSet},
    io,
    sync::{Arc, atomic::Ordering},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone)]
pub struct Pending {
    pub id: String,
    pub path: String,
    pub profile_id: u64,
    pub content: Arc<str>,
    pub(super) record: Arc<Saved>,
}

#[derive(Default)]
pub(super) struct Delivery {
    pub stats: super::status::Metrics,
    pub saved: Option<Arc<Saved>>,
    pub candidate: Option<Pending>,
    pub stop: CancellationToken,
    worker: Option<tokio::task::JoinHandle<()>>,
    pub sequence: u64,
    pub reported: u64,
    pub synced: u64,
    pub error: String,
    pub denied: bool,
}

impl Inner {
    pub(super) fn current(&self, c: &Arc<Channel>) -> bool {
        self.channel
            .load()
            .as_ref()
            .is_some_and(|v| Arc::ptr_eq(c, v))
    }
    pub(super) fn channel_error(&self, c: &Arc<Channel>, description: &str) {
        let mut d = lock(&self.delivery);
        if self.current(c) && d.error != description {
            d.error = description.to_string();
            drop(d);
            self.changed()
        }
    }
    fn view_for(&self, c: &Channel, r: &Saved, ports: BTreeSet<u16>) -> io::Result<View> {
        let mut view = View::prepare(
            &r.directory,
            c.identity.clone(),
            r.revision,
            self.network.load(Ordering::Acquire),
            ports,
            c.route()?,
            &read(&self.memory),
        )?;
        view.reuse(&self.view.load());
        Ok(view)
    }
    fn identity(
        &self,
        home: &concord_platform::HomeDir,
        cfg: &Bootstrap,
    ) -> io::Result<Arc<Identity>> {
        let mut slot = lock(&self.identity);
        if let Some(local) = slot.as_ref() {
            if !cfg.id.is_empty() && local.key.id != cfg.id {
                return Err(denied("cannot change local identity in one home"));
            }
            return Ok(local.key.clone());
        }
        let known = read(&self.memory).initialized
            || optional(home, "mesh-names.json", 4 * 1024 * 1024)?.is_some()
            || optional(
                home,
                format!("profiles/providers/{}/hub.json", cfg.profile_id),
                8 * 1024 * 1024,
            )?
            .is_some();
        let local = super::identity::Local::load(
            home,
            known,
            (!cfg.id.is_empty()).then_some(cfg.id.as_str()),
        )?;
        let key = local.key.clone();
        *slot = Some(local);
        Ok(key)
    }
    fn ports(&self) -> BTreeSet<u16> {
        let old = self.view.load();
        let mut ports = old.blocked.clone();
        if let Some(addr) = old.bind {
            ports.remove(&addr.port());
        }
        ports
    }
    fn remember_security(
        &self,
        c: &Channel,
        view: &View,
        revision: u64,
        denied_ids: HashSet<String>,
        withdraw: bool,
    ) -> io::Result<()> {
        let mut memory = write(&self.memory);
        view.with_memory(&mut memory);
        let floor = memory.floors.entry(c.scope()).or_default();
        floor.revision = floor.revision.max(revision);
        floor.denied |= withdraw;
        floor.removed.extend(denied_ids.iter().cloned());
        let saved = self.store_memory(&memory);
        let legacy = if let Some(home) = self.home.load_full() {
            let names = memory
                .names
                .iter()
                .map(|n| (n, true))
                .collect::<std::collections::BTreeMap<_, _>>();
            home.write_private("mesh-names.json", &serde_json::to_vec(&names)?)
        } else {
            Ok(())
        };
        let rollback = if (withdraw || !denied_ids.is_empty())
            && let Some(home) = self.home.load_full()
        {
            c.protect_rollback(&home)
        } else {
            Ok(())
        };
        saved.and(rollback).and(legacy)
    }
    fn restrict_before_commit(
        &self,
        c: &Channel,
        saved: Option<&Saved>,
        view: &View,
    ) -> io::Result<()> {
        let old = self.view.load_full();
        let mut restricted = if c.config.inactive
            && let Some(saved) = saved
        {
            self.view_for(c, saved, BTreeSet::new())?
        } else {
            (*old).clone()
        };
        let mut lost = HashSet::new();
        restricted.members.retain(|id, peer| {
            if view
                .members
                .get(id)
                .is_some_and(|new| new.fingerprint == peer.fingerprint)
                && view.valid().is_ok()
            {
                true
            } else {
                lost.insert(peer.fingerprint.to_string());
                false
            }
        });
        restricted
            .users
            .retain(|_, p| restricted.members.contains_key(&p.id));
        let saved_memory = self.remember_security(c, view, view.revision, lost.clone(), false);
        if !c.config.inactive && !lost.is_empty() {
            if !restricted.members.contains_key(&old.own) {
                restricted.revoked = true;
                self.accept.store(None);
            }
            if restricted.valid().is_ok() && self.is_running() {
                let fresh = restricted
                    .identity
                    .as_ref()
                    .and_then(|key| concord_proxy::pair::Acceptor::new(&key.decryption).ok());
                self.accept.store(fresh.map(Arc::new));
            }
            self.update_view(Arc::new(restricted), false);
        }
        saved_memory
    }

    fn restore_allowed(&self, c: &Channel, saved: Option<&Saved>, v: &mut View) {
        let memory = read(&self.memory);
        if let Some(floor) = memory.floors.get(&c.scope()) {
            if floor.denied
                || v.revision < floor.committed
                || (v.revision == floor.committed
                    && !floor.digest.is_empty()
                    && saved.is_none_or(|r| r.digest() != floor.digest))
            {
                v.revoked = true;
            }
            v.members
                .retain(|_, peer| !floor.removed.contains(peer.fingerprint.as_ref()));
            v.users.retain(|_, peer| v.members.contains_key(&peer.id));
        }
    }
}

impl Directory {
    pub fn pending(&self) -> Option<Pending> {
        lock(&self.inner.delivery).candidate.clone()
    }
    pub fn profile_id(&self) -> Option<u64> {
        self.inner
            .channel
            .load()
            .as_ref()
            .map(|c| c.config.profile_id)
    }
    pub fn visible(&self) -> Option<String> {
        lock(&self.inner.delivery)
            .saved
            .as_ref()
            .map(|s| s.plain.clone())
    }
    pub fn refresh(&self) {
        self.inner.wake.send_modify(|n| *n = n.wrapping_add(1))
    }
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.events.subscribe()
    }
    pub fn status(&self) -> Value {
        let mut status = self.status_json();
        let d = lock(&self.inner.delivery);
        status["channel"] = json!({"error":d.error,"reported":d.reported,"synced":d.synced});
        status["profileId"] = json!(self.profile_id());
        if let Some(obj) = status.as_object_mut() {
            obj.remove("directory");
            obj.remove("address");
        }

        if let Some(candidate) = &d.candidate {
            status["pending"] = json!({"id":candidate.id,"path":candidate.path,"revision":candidate.record.revision})
        }
        status
    }

    pub async fn bind_source(&self, config: Bootstrap) -> io::Result<()> {
        let inner = &self.inner;
        let state = inner.state.clone().lock_owned().await;
        let home = inner
            .home
            .load_full()
            .ok_or_else(|| invalid("core home not initialized"))?;
        if inner
            .channel
            .load()
            .as_ref()
            .is_some_and(|old| old.config == config)
        {
            return Ok(());
        }
        config.validate()?;
        let identity = inner.identity(&home, &config)?;
        let c = Arc::new(Channel::new(config, identity)?);
        let loaded = c.restore(&home)?.map(Arc::new);
        if c.config.profile_id != 0
            && loaded.is_none()
            && optional(&home, c.profile_path(), 4 * 1024 * 1024)?.is_none()
        {
            home.write_private(c.profile_path(), b"mode: rule\nrules: []\n")?;
        }
        let fallback = Saved {
            revision: 0,
            etag: String::new(),
            scope: c.scope(),
            source_hash: String::new(),
            plain: String::new(),
            plain_hash: String::new(),
            directory: Document {
                directory_url: c.config.url.clone(),
                directory_id: c.identity.id.clone(),
                ..Document::default()
            },
        };
        let mut v = inner.view_for(&c, loaded.as_deref().unwrap_or(&fallback), inner.ports())?;
        inner.restore_allowed(&c, loaded.as_deref(), &mut v);
        let denied = v.revoked;
        let candidate = if !denied && !c.config.inactive {
            c.restore_draft(&home, loaded.as_deref(), &read(&inner.memory))?
        } else {
            None
        };
        if c.config.inactive {
            v = View {
                blocked: inner.ports(),
                ..View::default()
            };
        }
        let next = Prepared::bind(state.listener.as_ref(), &v, inner.is_running()).await?;
        let change = Change {
            directory: self.clone(),
            view: Arc::new(v),
            state,
            next,
            pending: None,
        };
        change.persist_names()?;
        let stop = inner.tasks.child_token();
        self.halt_delivery().await;
        {
            let mut d = lock(&inner.delivery);
            *d = Delivery {
                stats: super::status::Metrics {
                    since: now(),
                    ..Default::default()
                },
                saved: loaded,
                candidate,
                denied,
                stop: stop.clone(),
                ..Delivery::default()
            };
            inner.channel.store(Some(c.clone()));
        }
        change.publish().await;
        let mut d = lock(&inner.delivery);
        if inner.current(&c) && !stop.is_cancelled() {
            d.worker = Some(self.launch_sync(c, stop));
        }
        Ok(())
    }
    async fn halt_delivery(&self) {
        let worker = {
            let mut d = lock(&self.inner.delivery);
            d.stop.cancel();
            d.worker.take()
        };
        if let Some(worker) = worker {
            let _ = worker.await;
        }
    }
    pub async fn unbind(&self) {
        let mut state = self.inner.state.lock().await;
        self.unbind_locked(&mut state).await;
    }
    pub(super) async fn unbind_locked(&self, state: &mut super::Service) {
        let inner = &self.inner;
        self.halt_delivery().await;
        {
            let mut d = lock(&inner.delivery);
            *d = Delivery::default();
            inner.channel.store(None);
        }
        if let Some(expiry) = state.expiry.take() {
            expiry.cancel()
        }
        inner.accept.store(None);
        if let Some(listener) = state.listener.take() {
            listener.close().await
        }
        inner.update_view(
            Arc::new(View {
                blocked: inner.ports(),
                ..View::default()
            }),
            false,
        );
    }

    pub async fn stage_profile(
        &self,
        ports: BTreeSet<u16>,
        ticket: Option<&str>,
    ) -> io::Result<Change> {
        let Some(id) = ticket else {
            return self.ports(ports).await;
        };
        let inner = &self.inner;
        let state = inner.state.clone().lock_owned().await;
        let c = inner
            .channel
            .load_full()
            .ok_or_else(|| denied("directory not bound"))?;
        if c.config.inactive {
            return Err(denied("inactive profile cannot take over routing"));
        }
        let pending = self
            .pending()
            .filter(|p| p.id == id)
            .ok_or_else(|| denied("stale directory candidate"))?;
        if read(&inner.memory)
            .floors
            .get(&pending.record.scope)
            .is_some_and(|f| f.revision > pending.record.revision)
        {
            return Err(denied("superseded approval snapshot"));
        }
        let view = Arc::new(inner.view_for(&c, &pending.record, ports)?);
        let next = Prepared::bind(state.listener.as_ref(), &view, inner.is_running()).await?;
        Ok(Change {
            directory: self.clone(),
            state,
            view,
            next,
            pending: Some(pending),
        })
    }

    pub(super) async fn withdraw(&self, c: &Arc<Channel>, sequence: u64) -> io::Result<()> {
        let inner = &self.inner;
        let mut state = inner.state.lock().await;
        if !inner.current(c) {
            return Ok(());
        }
        let (known, latest) = {
            let mut d = lock(&inner.delivery);
            if d.sequence != sequence {
                return Ok(());
            }
            let known = d.saved.is_some() || d.candidate.is_some();
            let latest = d
                .saved
                .iter()
                .chain(d.candidate.iter().map(|p| &p.record))
                .map(|r| r.revision)
                .max()
                .unwrap_or_default();
            d.sequence = d.sequence.wrapping_add(1);
            d.candidate = None;
            d.denied = true;
            d.error = "authentication rejected".to_owned();
            (known, latest)
        };
        let mut v = (**inner.view.load()).clone();
        v.revoked |= known || v.revision != 0 || !v.members.is_empty();
        v.until = 0;
        let written =
            inner.remember_security(c, &v, v.revision.max(latest), HashSet::new(), v.revoked);
        inner.update_view(Arc::new(v), false);
        inner.accept.store(None);
        if let Some(listener) = state.listener.take() {
            listener.close().await
        }
        written
    }

    pub(super) async fn submit(
        &self,
        c: &Arc<Channel>,
        record: Saved,
        start: u64,
        network: u64,
    ) -> io::Result<()> {
        let inner = &self.inner;
        let state = inner.state.clone().lock_owned().await;
        if !inner.current(c) || network != inner.network.load(Ordering::Acquire) {
            return Err(denied("stale control response"));
        }
        let home = inner
            .home
            .load_full()
            .ok_or_else(|| invalid("no directory home"))?;
        let (saved, pending, stamp, was_denied) = {
            let d = lock(&inner.delivery);
            (d.saved.clone(), d.candidate.clone(), d.sequence, d.denied)
        };
        if start != stamp && (record.revision == 0 || was_denied) {
            return Err(denied("obsolete profile response"));
        }
        let floor = read(&inner.memory)
            .floors
            .get(&record.scope)
            .map_or(0, |f| f.revision);
        if record.revision < floor {
            return Err(denied("obsolete approval version"));
        }
        for previous in saved.iter().chain(pending.iter().map(|p| &p.record)) {
            if record.revision < previous.revision {
                return Err(denied("stale profile revision"));
            }
            if record.revision == previous.revision && record.revision != 0 {
                if (!previous.source_hash.is_empty() && previous.source_hash != record.source_hash)
                    || (!previous.etag.is_empty() && previous.etag != record.etag)
                {
                    return Err(invalid("conflicting profile revision"));
                }
                if !was_denied && !previous.source_hash.is_empty() {
                    if pending.is_some() {
                        inner.changed()
                    }
                    return Ok(());
                }
            }
        }
        let view = Arc::new(inner.view_for(c, &record, inner.ports())?);
        inner.restrict_before_commit(c, saved.as_deref(), &view)?;
        let record = Arc::new(record);
        let path = c.staged_path();
        let candidate = Pending {
            id: Uuid::new_v4().to_string(),
            path,
            profile_id: c.config.profile_id,
            content: Arc::from(record.plain.as_str()),
            record: record.clone(),
        };
        if !c.config.inactive
            && saved
                .as_ref()
                .is_some_and(|old| old.plain_hash == record.plain_hash)
        {
            let next = Prepared::bind(state.listener.as_ref(), &view, inner.is_running()).await?;
            let mut commit = Change {
                directory: self.clone(),
                state,
                view,
                next,
                pending: Some(candidate),
            };
            commit.commit_files(None)?;
            commit.publish().await;
        } else {
            home.write_private(&candidate.path, candidate.content.as_bytes())?;
            if c.config.inactive {
                home.write_private(c.draft_path(), &serde_json::to_vec(record.as_ref())?)?;
            }
            let mut d = lock(&inner.delivery);
            d.candidate = Some(candidate);
            d.sequence = d.sequence.wrapping_add(1);
            drop(d);
            inner.changed()
        }
        Ok(())
    }
}

impl Change {
    pub fn managed(&self) -> bool {
        self.pending.is_some()
    }
    pub fn commit_files(&mut self, working: Option<&[u8]>) -> io::Result<()> {
        let Some(pending) = self.pending.as_ref() else {
            return Ok(());
        };
        let inner = &self.directory.inner;
        let c = inner
            .channel
            .load_full()
            .ok_or_else(|| denied("directory unbound"))?;
        let home = inner.home.load_full().ok_or_else(|| invalid("no home"))?;
        if c.scope() != pending.record.scope {
            return Err(denied("control origin changed"));
        }
        self.persist_names()?;
        c.install(&home, &pending.record, working)?;
        let _ = home.remove_file(c.draft_path());
        {
            let mut memory = write(&inner.memory);
            let record = &pending.record;
            let floor = memory.floors.entry(record.scope.clone()).or_default();
            floor.committed = record.revision;
            floor.digest = record.digest();
            floor.denied = false;
            floor.removed.clear();
            if let Err(e) = inner.store_memory(&memory) {
                tracing::warn!(
                    "directory recovery still requires authorization: {}",
                    e.kind()
                );
            }
        }
        let mut d = lock(&inner.delivery);
        d.saved = Some(pending.record.clone());
        d.denied = false;
        d.error.clear();
        d.synced = now();
        d.stats.last_apply = d.synced;
        d.stats.applies = d.stats.applies.saturating_add(1);
        d.stats
            .peers
            .retain(|id, _| self.view.members.contains_key(id));
        d.sequence = d.sequence.wrapping_add(1);
        d.candidate = None;
        Ok(())
    }
}
