use super::{
    Inner,
    identity::invalid,
    view::{View, denied, endpoint_allowed},
};
use concord_common::{BoxStream, SockOpts, SocketFactory, sync::read};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{
        Name, RData, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use url::{Host, Url};

pub(super) trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Transport for S {}
pub(super) type Connection = Box<dyn Transport>;

pub(super) fn host_port(url: &Url) -> io::Result<(Arc<str>, u16)> {
    let name = match url.host() {
        None => return Err(invalid("control URL has no host")),
        Some(Host::Domain(name)) => name.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => ip.to_canonical().to_string(),
    };
    let port = url
        .port_or_known_default()
        .filter(|v| *v != 0)
        .ok_or_else(|| invalid("invalid control port"))?;
    Ok((Arc::from(name), port))
}

pub(super) fn origin(s: &str, proxy: bool) -> io::Result<Url> {
    let url = Url::parse(s).map_err(|_| invalid("invalid control URL"))?;
    let (host, _) = host_port(&url)?;
    let ip = host.parse::<IpAddr>().ok();
    let local = ip.is_some_and(|ip| ip.is_loopback());
    if host.as_ref() == "localhost"
        || host.ends_with(".localhost")
        || host.is_empty()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.scheme(), "http" | "https")
        || (!proxy
            && (url.username() != ""
                || url.password().is_some()
                || (url.scheme() != "https" && !local)))
        || (proxy && (url.path() != "/" || local || ip.is_some_and(|addr| !endpoint_allowed(addr))))
    {
        return Err(invalid("unsafe control URL"));
    }
    Ok(url)
}

impl Inner {
    pub(super) async fn ask(
        &self,
        server: SocketAddr,
        name: &str,
        kind: RecordType,
    ) -> io::Result<Vec<IpAddr>> {
        let mut message = Message::query();
        message.metadata.recursion_desired = true;
        message.metadata.id = rand::random();
        let mut qname = Name::from_ascii(name).map_err(|_| invalid("invalid control name"))?;
        qname.set_fqdn(true);
        message.add_query(Query::query(qname, kind));
        let body = message.to_vec().map_err(|_| invalid("invalid DNS query"))?;
        let socket = self.sockets.bind_udp(server.ip(), &SockOpts::default())?;
        socket.connect(server).await?;
        socket.send(&body).await?;
        let mut response = vec![0; 4096];
        let len = socket.recv(&mut response).await?;
        response.truncate(len);
        let reply = Message::from_vec(&response).map_err(|_| invalid("invalid DNS response"))?;
        if reply.metadata.message_type != MessageType::Response
            || reply.metadata.id != message.metadata.id
            || reply.queries != message.queries
            || reply.metadata.response_code != ResponseCode::NoError
            || reply.metadata.truncation
        {
            return Err(invalid("control DNS reply mismatch"));
        }
        self.control_answers(&reply, kind)
    }

    fn control_answers(&self, reply: &Message, kind: RecordType) -> io::Result<Vec<IpAddr>> {
        let mut target = &reply
            .queries
            .first()
            .ok_or_else(|| invalid("no DNS question"))?
            .name;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..=8 {
            if !seen.insert(target) {
                return Err(denied("recursive control DNS alias"));
            }
            let mut next = None;
            let mut ips = Vec::new();
            for record in reply.answers.iter().filter(|r| &r.name == target) {
                match &record.data {
                    RData::CNAME(alias) => {
                        if self.owner(&alias.0.to_ascii()).is_some()
                            || next.is_some_and(|old| old != &alias.0)
                        {
                            return Err(denied("unsafe control DNS alias"));
                        }
                        next = Some(&alias.0);
                    }
                    RData::A(A(ip)) if kind == RecordType::A => ips.push(IpAddr::V4(*ip)),
                    RData::AAAA(AAAA(ip)) if kind == RecordType::AAAA => {
                        ips.push(IpAddr::V6(*ip).to_canonical())
                    }
                    _ => {}
                }
            }
            match next {
                None => return Ok(ips),
                Some(name) if ips.is_empty() => target = name,
                Some(_) => return Err(denied("ambiguous control DNS answer")),
            }
        }
        Err(denied("control DNS alias limit reached"))
    }

    fn safe_remote(&self, ip: IpAddr) -> bool {
        endpoint_allowed(ip) && !self.is_fake(ip) && !self.sockets.platform().is_local_ip(ip)
    }

    async fn addresses(&self, name: &str, port: u16, proxy: bool) -> io::Result<Vec<SocketAddr>> {
        let key = concord_common::mesh::name_key(name);
        if read(&self.memory).names.contains(key.as_ref())
            || self.view.load().names.contains_key(key.as_ref())
        {
            return Err(denied("control path belongs to Mesh"));
        }
        if let Ok(ip) = name.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            if self.safe_remote(ip)
                || (!proxy && ip.is_loopback() && !self.view.load().blocked.contains(&port))
            {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            return Err(denied("refusing local or synthetic control route"));
        }
        let mut dns = read(&self.dns).clone();
        if dns.is_empty() {
            dns = self.sockets.platform().system_dns()
        }
        dns.retain(|s| self.safe_remote(s.ip()) && s.port() != 0);
        if dns.is_empty() {
            dns.extend(
                ["223.5.5.5:53", "119.29.29.29:53"]
                    .into_iter()
                    .filter_map(|s| s.parse::<SocketAddr>().ok())
                    .filter(|s| self.safe_remote(s.ip())),
            )
        }
        for server in dns {
            let query = |kind| timeout(Duration::from_secs(3), self.ask(server, name, kind));
            let (v6, v4) = tokio::join!(query(RecordType::AAAA), query(RecordType::A));
            if [&v4, &v6].iter().any(
                |result| matches!(result,Ok(Err(e)) if e.kind()==io::ErrorKind::PermissionDenied),
            ) {
                return Err(denied("unsafe control DNS response"));
            }
            let mut found = Vec::new();
            for ip in [v4, v6]
                .into_iter()
                .filter_map(Result::ok)
                .filter_map(Result::ok)
                .flatten()
            {
                if !self.safe_remote(ip) {
                    return Err(denied("refusing control DNS result"));
                }
                found.push(SocketAddr::new(ip, port));
            }
            if !found.is_empty() {
                return Ok(found);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no physical DNS route to control plane",
        ))
    }

    async fn direct(&self, name: &str, port: u16, proxy: bool) -> io::Result<BoxStream> {
        let epoch = self.network.load(std::sync::atomic::Ordering::Acquire);
        let mut last = io::Error::other("no control link");
        for target in self.addresses(name, port, proxy).await? {
            if self.network.load(std::sync::atomic::Ordering::Acquire) != epoch {
                return Err(denied("network changed"));
            }
            match timeout(
                Duration::from_secs(5),
                self.sockets.connect_stream(target, &SockOpts::default()),
            )
            .await
            {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => last = err,
                Err(_) => last = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(last)
    }

    pub(super) async fn control_stream(&self, view: &View) -> io::Result<BoxStream> {
        let (host, port) = view
            .control
            .as_ref()
            .ok_or_else(|| denied("control unavailable"))?;
        self.direct(host, *port, false).await
    }

    pub(super) async fn connect_control(
        &self,
        url: &Url,
        proxy: Option<&Url>,
    ) -> io::Result<Connection> {
        let (name, port) = host_port(url)?;
        let io: Connection = if let Some(proxy) = proxy {
            let (via, p) = host_port(proxy)?;
            if via == name
                || self.owner(&via).is_some()
                || read(&self.memory).names.contains(name.as_ref())
            {
                return Err(denied("recursive control proxy"));
            }
            let wire = self.direct(&via, p, true).await?;
            let mut stream = tls(proxy, &via, Box::new(wire)).await?;
            let target = if name.contains(':') {
                format!("[{name}]:{port}")
            } else {
                format!("{name}:{port}")
            };
            let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
            if !proxy.username().is_empty() {
                use base64::{Engine, engine::general_purpose::STANDARD};
                let creds = STANDARD.encode(format!(
                    "{}:{}",
                    proxy.username(),
                    proxy.password().unwrap_or_default()
                ));
                request.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
            }
            request.push_str("\r\n");
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                if head.len() >= 8192 {
                    return Err(invalid("oversize proxy header"));
                }
                head.push(stream.read_u8().await?);
            }
            if !head.starts_with(b"HTTP/1.0 200 ") && !head.starts_with(b"HTTP/1.1 200 ") {
                return Err(denied("control CONNECT refused"));
            }
            stream
        } else {
            Box::new(self.direct(&name, port, false).await?)
        };
        tls(url, &name, io).await
    }
}

async fn tls(url: &Url, name: &str, io: Connection) -> io::Result<Connection> {
    if url.scheme() == "http" {
        return Ok(io);
    }
    use std::sync::OnceLock;
    use tokio_rustls::{
        TlsConnector,
        rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
    };
    static TRUST: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let config = TRUST.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(concord_tls::parse_certificates(include_str!(
            "../../../../assets/ca-certificates.crt"
        )));
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("TLS defaults")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    });
    let server = ServerName::try_from(name.to_owned())
        .map_err(|_| invalid("invalid control certificate name"))?;
    Ok(Box::new(
        TlsConnector::from(config.clone())
            .connect(server, io)
            .await?,
    ))
}
