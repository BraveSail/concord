use super::{
    Inner,
    identity::{Identity, invalid},
    underlay::{Connection, host_port, origin},
    view::{denied, now},
};
use bytes::Bytes;
use concord_common::sync::read;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{io, sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_tungstenite::{WebSocketStream, tungstenite::client::IntoClientRequest};
use url::Url;

#[derive(Default, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Bootstrap {
    pub inactive: bool,
    pub url: String,
    pub id: String,
    pub proxy: String,
    pub file: String,
    pub keep: serde_json::Map<String, Value>,
    pub poll_seconds: u64,
    pub profile_id: u64,
    pub device_name: String,
    pub device_os: String,
}

impl Bootstrap {
    pub fn standalone(mut value: Value) -> io::Result<Self> {
        if value.get("token").and_then(Value::as_str) == Some("") {
            value.as_object_mut().map(|o| o.remove("token"));
        }
        let mut cfg: Self =
            serde_json::from_value(value).map_err(|_| invalid("invalid hub bootstrap"))?;
        if cfg.profile_id != 0 || cfg.inactive {
            return Err(invalid("unexpected embedded directory settings"));
        }
        for (k, v) in &cfg.keep {
            match k.as_str() {
                "mesh.directory-id" | "mesh.device-name" | "mesh.device-os" => {
                    let Some(s) = v.as_str() else {
                        return Err(invalid("invalid device metadata"));
                    };
                    let dest = match k.as_str() {
                        "mesh.directory-id" => &mut cfg.id,
                        "mesh.device-name" => &mut cfg.device_name,
                        _ => &mut cfg.device_os,
                    };
                    if dest.is_empty() {
                        s.clone_into(dest);
                    }
                    if k == "mesh.directory-id" && dest != s {
                        return Err(denied("conflicting local directory identity"));
                    }
                }
                _ if k.split('.').any(str::is_empty)
                    || matches!(k.split('.').next(), Some("mesh" | "hub")) =>
                {
                    return Err(invalid("untrusted keep key"));
                }
                _ => {}
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> io::Result<()> {
        if !self.id.is_empty() && !super::identity::valid_id(&self.id) {
            return Err(invalid("invalid directory ID"));
        }
        if !self.file.is_empty() {
            let file = std::path::Path::new(&self.file);
            if self.profile_id != 0
                || file
                    .components()
                    .any(|p| p == std::path::Component::ParentDir)
                || file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_none_or(|s| !s.ends_with(".yaml") || s.eq_ignore_ascii_case("config.yaml"))
            {
                return Err(invalid("unsafe standalone profile file"));
            }
        }
        let url = origin(&self.url, false)?;
        if !self.proxy.is_empty() {
            let proxy = origin(&self.proxy, true)?;
            if host_port(&proxy)?.0 == host_port(&url)?.0 {
                return Err(denied("recursive control proxy"));
            }
        }
        Ok(())
    }
}

pub(super) struct Channel {
    pub url: Url,
    pub proxy: Option<Url>,
    pub identity: Arc<Identity>,
    pub config: Bootstrap,
}
pub(super) struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Channel {
    pub fn new(config: Bootstrap, identity: Arc<Identity>) -> io::Result<Self> {
        config.validate()?;
        let url = origin(&config.url, false)?;
        let proxy = (!config.proxy.is_empty())
            .then(|| origin(&config.proxy, true))
            .transpose()?;
        Ok(Self {
            url,
            proxy,
            identity,
            config,
        })
    }
    pub fn route(&self) -> io::Result<(Arc<str>, u16)> {
        host_port(&self.url)
    }
    fn target(&self, path: &str, query: Option<&str>) -> Url {
        let mut dest = self.url.clone();
        dest.set_path(&format!("{}{path}", dest.path().trim_end_matches('/')));
        if let Some(id) = query {
            dest.query_pairs_mut().append_pair("id", id);
        }
        dest
    }
    fn sign(
        &self,
        headers: &mut HeaderMap,
        method: &str,
        path: &str,
        body: &[u8],
        etag: &str,
    ) -> io::Result<()> {
        let at = now();
        let signature = self.identity.sign(method, path, at, body);
        for (name, val) in [
            ("x-mesh-id", self.identity.id.as_str()),
            ("x-mesh-timestamp", &at.to_string()),
            ("x-mesh-signature", &signature),
            ("if-none-match", etag),
        ] {
            if !val.is_empty() {
                headers.insert(
                    name,
                    val.parse().map_err(|_| invalid("invalid request header"))?,
                );
            }
        }
        Ok(())
    }

    pub(super) async fn request(
        &self,
        inner: &Inner,
        path: &str,
        query: Option<&str>,
        data: Option<Value>,
        etag: &str,
    ) -> io::Result<Response> {
        timeout(Duration::from_secs(20), async {
            let endpoint = self.target(path, query);
            let stream = inner
                .connect_control(&endpoint, self.proxy.as_ref())
                .await?;
            let (mut tx, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            inner.tasks.spawn(async move {
                let _ = connection.await;
            });
            let method = if data.is_some() {
                Method::POST
            } else {
                Method::GET
            };
            let body = data
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()?
                .unwrap_or_default();
            let mut request = Request::builder()
                .method(method.clone())
                .uri(&endpoint[url::Position::BeforePath..])
                .header(
                    "host",
                    &endpoint[url::Position::BeforeHost..url::Position::AfterPort],
                )
                .header("connection", "close")
                .header("content-type", "application/json");
            if path != "/register" {
                self.sign(
                    request
                        .headers_mut()
                        .ok_or_else(|| invalid("invalid request"))?,
                    method.as_str(),
                    endpoint.path(),
                    &body,
                    etag,
                )?;
            }
            let req = request
                .body(Full::new(Bytes::from(body)))
                .map_err(io::Error::other)?;
            let resp = tx.send_request(req).await.map_err(io::Error::other)?;
            let (head, body) = resp.into_parts();
            let bytes = Limited::new(body, 4 * 1024 * 1024)
                .collect()
                .await
                .map_err(|_| invalid("invalid or oversized Hub response"))?
                .to_bytes();
            Ok(Response {
                status: head.status,
                headers: head.headers,
                body: bytes,
            })
        })
        .await?
    }

    pub async fn register(&self, inner: &Inner) -> io::Result<StatusCode> {
        let cfg = &self.config;
        let r = self
            .request(
                inner,
                "/register",
                None,
                Some(
                    json!({"id":self.identity.id,"publicKey":self.identity.signing_public,
            "name":cfg.device_name,"os":cfg.device_os}),
                ),
                "",
            )
            .await?;
        Ok(r.status)
    }

    pub async fn report(&self, inner: &Inner, port: u16) -> io::Result<StatusCode> {
        let id = &self.identity;
        let mut msg = json!({"id":id.id,"uuid":id.uuid,"encryption":id.encryption,"port":port,
            "hostname":self.config.device_name,"platform":std::env::consts::OS,"os":self.config.device_os});
        if let Some(ip) = inner.advertised() {
            msg["addr"] = Value::String(ip.to_string());
        }
        Ok(self
            .request(inner, "/report", None, Some(msg), "")
            .await?
            .status)
    }

    pub async fn profile(&self, inner: &Inner, etag: &str) -> io::Result<Response> {
        self.request(inner, "/profile", Some(&self.identity.id), None, etag)
            .await
    }

    pub async fn watch(
        &self,
        inner: &Inner,
        etag: &str,
    ) -> io::Result<WebSocketStream<Connection>> {
        timeout(Duration::from_secs(20), async {
            let mut endpoint = self.target("/profile/watch", Some(&self.identity.id));
            if !etag.is_empty() {
                endpoint.query_pairs_mut().append_pair("etag", etag);
            }
            let io = inner
                .connect_control(&endpoint, self.proxy.as_ref())
                .await?;
            let scheme = if endpoint.scheme() == "https" {
                "wss"
            } else {
                "ws"
            };
            endpoint
                .set_scheme(scheme)
                .map_err(|_| invalid("invalid profile watch URL"))?;
            let mut request = endpoint
                .as_str()
                .into_client_request()
                .map_err(io::Error::other)?;
            self.sign(request.headers_mut(), "GET", endpoint.path(), b"", etag)?;
            let cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(8 * 1024 * 1024))
                .max_frame_size(Some(8 * 1024 * 1024));
            let (ws, _) = tokio_tungstenite::client_async_with_config(request, io, Some(cfg))
                .await
                .map_err(io::Error::other)?;
            Ok(ws)
        })
        .await?
    }
}

impl Inner {
    pub(super) fn advertised(&self) -> Option<std::net::IpAddr> {
        let platform = self.sockets.platform();
        let selected = platform
            .default_interface()
            .filter(concord_platform::physical_link);
        let supplied = read(&self.addresses);
        let list = selected
            .as_ref()
            .map_or(supplied.as_slice(), |i| i.addrs.as_slice());
        list.iter()
            .copied()
            .filter(|ip| {
                if !super::view::endpoint_allowed(*ip) || self.is_fake(*ip) {
                    return false;
                }
                match ip.to_canonical() {
                    std::net::IpAddr::V4(a) => {
                        !a.is_private() && !matches!(a.octets(), [100, 64..=127, ..] | [0, ..])
                    }
                    std::net::IpAddr::V6(a) => !a.is_unique_local(),
                }
            })
            .max_by_key(std::net::IpAddr::is_ipv6)
    }
}
