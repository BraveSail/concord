use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use crate::error::{ConfigError, Result};

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Device {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub addr: String,
    pub addr_until: u64,
    pub port: u16,
    pub uuid: String,
    pub encryption: String,
    pub grant_id: String,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Document {
    pub directory_url: String,
    pub directory_id: String,
    pub directory_resolved: bool,
    pub device_name: String,
    pub device_os: String,
    pub directory_proxy: String,
    pub heartbeat: u64,
    pub peer_auth: String,
    pub valid_until: u64,
    pub devices: Vec<Device>,
    pub listener: BTreeMap<String, Value>,
    pub proxy: BTreeMap<String, Value>,
}

pub fn valid_name(value: &str) -> bool {
    let name = value.trim_end_matches('.');
    name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn invalid(msg: &str) -> ConfigError {
    ConfigError::new(format!("mesh: {msg}"))
}

impl Document {
    pub fn parse(value: Value) -> Result<Self> {
        let doc: Self = serde_json::from_value(value)
            .map_err(|_| invalid("invalid or unsupported directory field"))?;
        doc.check()?;
        Ok(doc)
    }

    pub fn check(&self) -> Result<()> {
        if !self.peer_auth.is_empty() && self.peer_auth != "pair-v1" {
            return Err(invalid("unsupported peer authentication"));
        }
        if self.peer_auth == "pair-v1" && self.valid_until == 0 {
            return Err(invalid("missing authorization deadline"));
        }
        for (k, v) in &self.proxy {
            if !((k == "type" && v == "vless") || (k == "udp" && v == true)) {
                return Err(invalid("only direct VLESS and fixed UDP are supported"));
            }
        }
        for (k, v) in &self.listener {
            let permitted = match k.as_str() {
                "name" => v == "mesh-in",
                "type" => v == "vless",
                "listen" => v
                    .as_str()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .is_some_and(|a| !a.is_multicast()),
                _ => false,
            };
            if !permitted {
                return Err(invalid("unsupported listener option"));
            }
        }
        let mut ids = HashSet::new();
        let mut public = HashSet::new();
        let mut names = HashSet::new();
        let mut grants = HashSet::new();
        for d in &self.devices {
            if d.id.is_empty()
                || d.id.len() > 63
                || !d
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
                || !ids.insert(&d.id)
            {
                return Err(invalid("invalid or duplicate peer ID"));
            }
            if !d.domain.is_empty()
                && (!valid_name(&d.domain)
                    || !names.insert(concord_common::mesh::name_key(&d.domain)))
            {
                return Err(invalid("invalid or duplicate domain"));
            }
            if self.peer_auth == "pair-v1"
                && (d.port == 0
                    || d.uuid.is_empty()
                    || d.encryption.is_empty()
                    || !public.insert(&d.encryption))
            {
                return Err(invalid("incomplete or duplicate peer identity"));
            }
            if !d.grant_id.is_empty()
                && (d.grant_id.len() != 32
                    || !d
                        .grant_id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                    || !grants.insert(&d.grant_id))
            {
                return Err(invalid("invalid or duplicate approval identifier"));
            }
            if !d.addr.is_empty() && d.addr.parse::<IpAddr>().is_err() {
                return Err(invalid("non-numeric peer endpoint"));
            }
        }
        if !grants.is_empty() && (grants.len() != ids.len() || self.peer_auth != "pair-v1") {
            return Err(invalid("incomplete approval identifiers"));
        }
        Ok(())
    }
}

pub fn split(text: &str) -> Result<(Map<String, Value>, Option<Document>)> {
    let mut raw = crate::yaml::parse_document_plain(text)?;
    if raw.anchored.iter().any(|keys| {
        keys.first()
            .is_some_and(|key| key == "mesh" || key == "hub")
    }) {
        return Err(invalid(
            "an alias cannot cross the private directory boundary",
        ));
    }
    let doc = raw.root.remove("mesh").map(Document::parse).transpose()?;
    raw.root.remove("hub");
    Ok((raw.root, doc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn no_proxy_or_relay_options() {
        for k in [
            "relay",
            "derp",
            "dialer-proxy",
            "directory-via-proxy",
            "tailscale",
            "directory-token",
            "proxy-chain",
        ] {
            assert!(Document::parse(json!({k:true})).is_err(), "{k}");
        }
        for v in [
            json!({"proxy":{"type":"vless","dialer-proxy":"group"}}),
            json!({"proxy":{"type":"socks5"}}),
            json!({"listener":{"port":9}}),
        ] {
            assert!(Document::parse(v).is_err());
        }
    }
    #[test]
    fn private_only() {
        let (ordinary, doc) =
            split("rules: [MATCH]\nmesh:\n  directory-url: https://api.test\n  devices: []\n")
                .unwrap();
        assert!(!ordinary.contains_key("mesh"));
        assert!(ordinary.contains_key("rules"));
        assert_eq!(doc.unwrap().directory_url, "https://api.test");
        assert!(split("mesh: &private {devices: []}\nsample: *private").is_err());
    }
}
