use super::{Directory, client::Channel, identity::invalid, storage::Saved, view::now};
use concord_common::sync::lock;
use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use std::{
    io,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

impl Directory {
    pub(super) fn launch_sync(
        &self,
        c: Arc<Channel>,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let work = self.clone();
        self.inner.tasks.spawn(async move {
            tokio::select! {biased;
                ()=stop.cancelled()=>{},
                ()=work.pull_loop(&c)=>{},
                ()=work.watch_loop(&c)=>{},
            }
        })
    }

    fn cursor(&self) -> (u64, String, u64) {
        let d = lock(&self.inner.delivery);
        let etag = if d.denied {
            String::new()
        } else {
            d.saved.as_ref().map(|r| r.etag.clone()).unwrap_or_default()
        };
        (d.sequence, etag, self.inner.network.load(Ordering::Acquire))
    }
    async fn receive(
        &self,
        c: &Arc<Channel>,
        tag: String,
        revision: u64,
        raw: String,
        seq: u64,
        network: u64,
    ) -> io::Result<()> {
        let channel = c.clone();
        let record = self
            .inner
            .tasks
            .spawn_blocking(move || Saved::from_wire(&channel, revision, tag, &raw))
            .await
            .map_err(|_| invalid("profile processing stopped"))??;
        self.submit(c, record, seq, network).await
    }

    async fn pull(
        &self,
        c: &Arc<Channel>,
        register: bool,
        report: bool,
        poll_requested: bool,
    ) -> io::Result<()> {
        let inner = &self.inner;
        let (seq, etag, network) = self.cursor();
        if register {
            let status = c.register(inner).await?;
            if !status.is_success() {
                if matches!(
                    status,
                    StatusCode::CONFLICT | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                ) {
                    self.withdraw(c, seq).await?;
                }
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "device registration refused",
                ));
            }
        }
        if poll_requested {
            let response = c.profile(inner, &etag).await?;
            let revision = response
                .headers
                .get("x-mesh-revision")
                .map(|v| {
                    v.to_str()
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or_else(|| invalid("bad Hub revision"))
                })
                .transpose()?
                .unwrap_or(0);
            match response.status {
                StatusCode::NOT_MODIFIED if !etag.is_empty() => {
                    let mut d = lock(&inner.delivery);
                    if inner.current(c) && d.sequence == seq && !d.denied {
                        d.synced = now()
                    }
                }
                StatusCode::OK => {
                    let etag = response
                        .headers
                        .get("etag")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let text = String::from_utf8(response.body.to_vec())
                        .map_err(|_| invalid("invalid Hub text"))?;
                    self.receive(c, etag, revision, text, seq, network).await?;
                }
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    self.withdraw(c, seq).await?;
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                StatusCode::NOT_FOUND if report => {}
                StatusCode::NOT_FOUND => return Err(io::ErrorKind::NotFound.into()),
                _ => return Err(invalid("Hub profile unavailable")),
            }
        }
        if report && !c.config.inactive {
            let port = {
                let d = lock(&inner.delivery);
                d.candidate
                    .as_ref()
                    .map(|p| &p.record)
                    .or(d.saved.as_ref())
                    .and_then(|r| {
                        r.directory.devices.iter().find(|p| {
                            p.id == c.identity.id && p.encryption == c.identity.encryption
                        })
                    })
                    .map_or_else(
                        || inner.view.load().bind.map_or(23333, |addr| addr.port()),
                        |peer| peer.port,
                    )
            };
            let (seq, _, _) = self.cursor();
            let status = c.report(inner, port).await?;
            if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                self.withdraw(c, seq).await?;
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if !status.is_success() && status != StatusCode::NOT_MODIFIED {
                return Err(invalid("endpoint report rejected"));
            }
            if inner.current(c) {
                let advertised = inner.advertised();
                let mut d = lock(&inner.delivery);
                d.reported = now();
                d.stats.advertised = advertised;
            }
        }
        Ok(())
    }

    async fn pull_loop(&self, c: &Arc<Channel>) {
        let mut events = self.inner.wake.subscribe();
        let mut registered = false;
        let mut next_report = 0;
        let mut next_pull = 0;
        let mut retry = 1;
        loop {
            let at = now();
            let report = next_report <= at;
            let poll = next_pull <= at;
            let result = self.pull(c, !registered, report, poll).await;
            let after = now();
            {
                let mut d = lock(&self.inner.delivery);
                if !self.inner.current(c) {
                    return;
                }
                d.stats.attempts = d.stats.attempts.saturating_add(1);
                if result.is_ok() {
                    d.stats.last_ok = after
                } else {
                    d.stats.failures = d.stats.failures.saturating_add(1)
                }
            }
            let wait = match result {
                Ok(()) => {
                    registered = true;
                    retry = 1;
                    self.inner.channel_error(c, "");
                    let heartbeat = lock(&self.inner.delivery)
                        .saved
                        .as_ref()
                        .map_or(0, |s| s.directory.heartbeat);
                    if report {
                        next_report = after.saturating_add(if heartbeat == 0 {
                            120
                        } else {
                            heartbeat.max(30)
                        })
                    }
                    if poll {
                        next_pull = after.saturating_add(if c.config.poll_seconds == 0 {
                            300
                        } else {
                            c.config.poll_seconds
                        })
                    }
                    next_pull.min(next_report).saturating_sub(after)
                }
                Err(e) => {
                    let reason = match e.kind() {
                        io::ErrorKind::NotFound => "profile not assigned",
                        io::ErrorKind::PermissionDenied => {
                            registered = false;
                            "authentication rejected or awaiting approval"
                        }
                        io::ErrorKind::InvalidData => "profile or response rejected",
                        _ => "control plane offline",
                    };
                    self.inner.channel_error(c, reason);
                    retry = (retry * 2).min(60);
                    retry
                }
            };
            tokio::select! {
                ()=sleep(Duration::from_secs(wait.clamp(1,300)))=>{},
                ()=self.inner.poll.notified()=>{next_pull=0;},
                event=events.changed()=>{
                    if event.is_err(){return}
                    next_report=0;next_pull=0;
                }
            }
        }
    }
    async fn watch_loop(&self, c: &Arc<Channel>) {
        let inner = &self.inner;
        let mut wake = inner.wake.subscribe();
        let mut delay = 1;
        loop {
            let (_, etag, network) = self.cursor();
            if let Ok(mut stream) = c.watch(inner, &etag).await {
                self.refresh_after_reconnect();
                loop {
                    let incoming = tokio::select! {
                        event=wake.changed()=>{if event.is_err(){return} break},
                        message=timeout(Duration::from_secs(120),stream.next())=>message,
                    };
                    let Ok(Some(Ok(message))) = incoming else {
                        break;
                    };
                    match message {
                        Message::Text(text) => {
                            let Ok(event) = serde_json::from_str::<serde_json::Value>(&text) else {
                                break;
                            };
                            if event["type"] == "heartbeat" {
                                delay = 1;
                                continue;
                            }
                            if event["type"] != "profile" {
                                continue;
                            }
                            if lock(&inner.delivery).denied {
                                self.refresh_after_reconnect();
                                break;
                            }
                            let Some(yaml) = event["yaml"].as_str() else {
                                break;
                            };
                            let tag = event["etag"].as_str().unwrap_or_default().to_owned();
                            let rev = event["revision"].as_u64().unwrap_or_default();
                            let (seq, _, _) = self.cursor();
                            if self
                                .receive(c, tag, rev, yaml.to_owned(), seq, network)
                                .await
                                .is_err()
                            {
                                break;
                            }
                            delay = 1;
                        }
                        Message::Ping(data) => {
                            if stream.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
            tokio::select! {
                ()=sleep(Duration::from_secs(delay))=>delay=(delay*2).min(60),
                event=wake.changed()=>if event.is_err(){return}
            }
        }
    }

    fn refresh_after_reconnect(&self) {
        self.inner.poll.notify_one();
    }
}
