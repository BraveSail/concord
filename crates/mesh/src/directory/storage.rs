use super::{
    client::Channel,
    identity::{hash, invalid},
    view::denied,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use concord_config::directory::{Document, split};
use concord_platform::HomeDir;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Saved {
    pub revision: u64,
    pub etag: String,
    pub scope: String,
    pub source_hash: String,
    pub plain: String,
    pub plain_hash: String,
    pub directory: Document,
}

impl Saved {
    pub(super) fn digest(&self) -> String {
        hash(
            &serde_json::to_vec(&(&self.plain_hash, &self.directory))
                .expect("serializable directory"),
        )
    }

    pub fn from_wire(channel: &Channel, revision: u64, etag: String, s: &str) -> io::Result<Self> {
        if s.is_empty() || s.len() > 4 * 1024 * 1024 {
            return Err(invalid("invalid managed profile size"));
        }
        let (mut plain, document) =
            split(s).map_err(|_| invalid("invalid managed profile or Mesh fields"))?;
        let mut directory = document.ok_or_else(|| invalid("managed directory missing"))?;
        if directory.peer_auth != "pair-v1" || !directory.directory_resolved {
            return Err(denied("unverified roster"));
        }
        channel.validate(&directory)?;
        for (k, v) in &channel.config.keep {
            if k == "hub" || k.starts_with("hub.") || k == "mesh" || k.starts_with("mesh.") {
                continue;
            }
            if k.is_empty() {
                return Err(invalid("empty keep key"));
            }
            let mut object = &mut plain;
            let mut parts = k.split('.').peekable();
            while let Some(part) = parts.next() {
                if part.is_empty() {
                    return Err(invalid("invalid keep key"));
                }
                if parts.peek().is_some() {
                    let child = object.entry(part).or_insert_with(|| json!({}));
                    object = child
                        .as_object_mut()
                        .ok_or_else(|| invalid("keep path is not an object"))?;
                } else if let (Some(src), Some(Value::Object(dst))) =
                    (v.as_object(), object.get_mut(part))
                {
                    dst.extend(src.clone());
                } else {
                    object.insert(part.to_owned(), v.clone());
                }
            }
        }
        let mut visible = String::new();
        concord_config::yaml::write_map(&mut visible, &plain);
        directory.directory_id = channel.identity.id.clone();
        directory.directory_url = channel.config.url.clone();
        Ok(Self {
            revision,
            etag,
            scope: channel.scope(),
            source_hash: hash(s.as_bytes()),
            plain_hash: hash(visible.as_bytes()),
            plain: visible,
            directory,
        })
    }
}

impl Channel {
    pub fn scope(&self) -> String {
        hash(
            format!(
                "{}\0{}\0{}\0{}",
                self.url, self.identity.id, self.identity.encryption, self.config.profile_id
            )
            .as_bytes(),
        )
    }
    pub fn validate(&self, doc: &Document) -> io::Result<()> {
        if !doc.directory_id.is_empty() && doc.directory_id != self.identity.id {
            return Err(denied("wrong directory identity"));
        }
        if doc.directory_url.trim_end_matches('/') != self.config.url.trim_end_matches('/') {
            return Err(denied("wrong directory source"));
        }
        if !doc.directory_proxy.is_empty() && doc.directory_proxy != self.config.proxy {
            return Err(denied("untrusted control proxy"));
        }
        if let Some(proxy) = &self.proxy {
            let name = super::underlay::host_port(proxy)?.0;
            if doc
                .devices
                .iter()
                .any(|d| !d.domain.is_empty() && concord_common::mesh::same_name(&name, &d.domain))
            {
                return Err(denied("control proxy is a peer"));
            }
        }
        doc.check().map_err(|_| invalid("invalid cached directory"))
    }

    pub fn profile_path(&self) -> String {
        format!("profiles/{}.yaml", self.config.profile_id)
    }
    pub fn staged_path(&self) -> String {
        format!("mesh-directory/{}/candidate.yaml", self.scope())
    }
    pub fn draft_path(&self) -> String {
        format!("mesh-directory/{}/inactive.json", self.scope())
    }
    pub fn restore_draft(
        &self,
        home: &HomeDir,
        previous: Option<&Saved>,
        mem: &super::view::Memory,
    ) -> io::Result<Option<super::Pending>> {
        let Some(data) = optional(home, self.draft_path(), 16 * 1024 * 1024)? else {
            return Ok(None);
        };
        let Ok(record) = serde_json::from_slice::<Saved>(&data) else {
            return Ok(None);
        };
        if record.scope != self.scope()
            || hash(record.plain.as_bytes()) != record.plain_hash
            || previous.is_some_and(|old| old.revision >= record.revision)
            || mem
                .floors
                .get(&self.scope())
                .is_some_and(|f| f.denied || f.revision > record.revision)
            || record.directory.valid_until <= super::view::now()
            || self.validate(&record.directory).is_err()
        {
            return Ok(None);
        }
        let path = self.staged_path();
        home.write_private(&path, record.plain.as_bytes())?;
        Ok(Some(super::Pending {
            id: uuid::Uuid::new_v4().to_string(),
            path,
            profile_id: self.config.profile_id,
            content: std::sync::Arc::from(record.plain.as_str()),
            record: std::sync::Arc::new(record),
        }))
    }
    fn cache_path(&self) -> String {
        format!("profiles/providers/{}/hub.json", self.config.profile_id)
    }
    fn record_path(&self) -> String {
        format!("mesh-directory/{}/current.json", self.scope())
    }
    fn journal(&self) -> String {
        format!("mesh-directory/{}/rollback.json", self.scope())
    }
    fn legacy(&self, home: &HomeDir) -> io::Result<PathBuf> {
        let file = if self.config.file.is_empty() {
            format!("profile-{}.yaml", self.identity.id)
        } else {
            self.config.file.clone()
        };
        let path = home.confine(&file)?;
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_none_or(|n| !n.ends_with(".yaml") || n.eq_ignore_ascii_case("config.yaml"))
        {
            return Err(invalid("unsupported standalone profile file"));
        }
        Ok(path)
    }

    pub fn restore(&self, home: &HomeDir) -> io::Result<Option<Saved>> {
        home.create_dir_all(format!("mesh-directory/{}", self.scope()))?;
        if let Some(bytes) = optional(home, self.journal(), 64 * 1024 * 1024)? {
            let undo: Rollback =
                serde_json::from_slice(&bytes).map_err(|_| invalid("damaged directory journal"))?;
            self.revert(home, &undo)?;
        }
        if let Some(bytes) = optional(home, self.record_path(), 16 * 1024 * 1024)? {
            let saved: Saved = serde_json::from_slice(&bytes)
                .map_err(|_| invalid("unreadable directory snapshot"))?;
            if saved.scope != self.scope() || hash(saved.plain.as_bytes()) != saved.plain_hash {
                return Err(invalid("mismatched directory snapshot"));
            }
            self.validate(&saved.directory)?;
            if self.config.profile_id != 0 {
                let current = optional(home, self.profile_path(), 4 * 1024 * 1024)?;
                if current.as_deref() != Some(saved.plain.as_bytes()) {
                    return Err(invalid("visible profile does not match the directory"));
                }
            }
            return Ok(Some(saved));
        }
        if self.config.profile_id == 0 {
            self.read_standalone(home)
        } else {
            self.read_embedded(home)
        }
    }

    fn read_embedded(&self, home: &HomeDir) -> io::Result<Option<Saved>> {
        let marker = format!("{}.pending", self.cache_path());
        if let Some(data) = optional(home, &marker, 16 * 1024 * 1024)? {
            let old: Value = serde_json::from_slice(&data)?;
            for (name, path) in [
                ("directory", self.cache_path()),
                ("profile", self.profile_path()),
            ] {
                let raw = old
                    .get(name)
                    .ok_or_else(|| invalid("incomplete Go journal"))?;
                restore_bytes(home, path, raw.as_str())?;
            }
            home.remove_file(marker)?;
        }
        let Some(bytes) = optional(home, self.cache_path(), 8 * 1024 * 1024)? else {
            return Ok(None);
        };
        let mut value: Value = serde_json::from_slice(&bytes)?;
        let visible = home.read_bounded(self.profile_path(), 4 * 1024 * 1024)?;
        if value["profileHash"] != byte_hash(&visible) {
            return Err(invalid("Go profile hash mismatch"));
        }
        let mut raw = value["directory"].take();
        if raw.is_null() {
            return Ok(None);
        }
        if raw["devices"].is_null() {
            raw["devices"] = json!([])
        }
        let directory = Document::parse(raw).map_err(|_| invalid("unsupported Go directory"))?;
        self.validate(&directory)?;
        let plain = String::from_utf8(visible).map_err(|_| invalid("invalid profile text"))?;
        Ok(Some(Saved {
            scope: self.scope(),
            etag: value["etag"].as_str().unwrap_or_default().to_owned(),
            revision: value["revision"].as_u64().unwrap_or_default(),
            source_hash: String::new(),
            plain_hash: hash(plain.as_bytes()),
            plain,
            directory,
        }))
    }

    fn read_standalone(&self, home: &HomeDir) -> io::Result<Option<Saved>> {
        let path = self.legacy(home)?;
        let side = |ext: &str| PathBuf::from(format!("{}.{ext}", path.display()));
        if let Some(data) = optional(home, side("pending"), 16 * 1024 * 1024)? {
            let old: Value = serde_json::from_slice(&data)?;
            for (name, file) in [("YAML", path.clone()), ("Info", side("version"))] {
                let raw = old
                    .get(name)
                    .ok_or_else(|| invalid("incomplete standalone journal"))?;
                restore_bytes(home, file, raw.as_str())?;
            }
            home.remove_file(side("pending"))?;
        }
        let Some(meta) = optional(home, side("version"), 16384)? else {
            return Ok(None);
        };
        let bytes = home.read_bounded(&path, 4 * 1024 * 1024)?;
        let version: Value = serde_json::from_slice(&meta)?;
        let source = format!("{}\0{}", self.identity.id, self.config.url);
        if version["Source"] != byte_hash(source.as_bytes())
            || version["Merged"] != byte_hash(&bytes)
        {
            return Err(invalid("invalid Go snapshot revision"));
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| invalid("invalid Go session snapshot"))?;
        let mut saved = Saved::from_wire(
            self,
            version["Revision"].as_u64().unwrap_or_default(),
            version["ETag"].as_str().unwrap_or_default().to_owned(),
            text,
        )?;
        saved.source_hash.clear();
        if optional(home, side("revoked"), 1024)?.is_some() {
            saved.directory.valid_until = 1;
            saved.etag.clear();
        }
        Ok(Some(saved))
    }

    pub fn protect_rollback(&self, home: &HomeDir) -> io::Result<()> {
        if self.config.profile_id == 0 {
            let file = self.legacy(home)?;
            return home.write_private(suffix(&file, "revoked"), b"revoked");
        }
        let path = self.cache_path();
        if let Some(raw) = optional(home, &path, 8 * 1024 * 1024)? {
            let mut state: Value = serde_json::from_slice(&raw)?;
            if let Some(doc) = state.get_mut("directory").and_then(Value::as_object_mut) {
                doc.insert("valid-until".to_owned(), Value::from(1));
                state["etag"] = Value::String(String::new());
                home.write_private(&path, &serde_json::to_vec(&state)?)?;
            }
        }
        Ok(())
    }

    fn project_standalone(&self, home: &HomeDir, saved: &Saved) -> io::Result<()> {
        let mut raw = concord_config::yaml::parse_document_plain(&saved.plain)
            .map_err(|_| invalid("invalid projection"))?
            .root;
        raw.insert("mesh".into(), serde_json::to_value(&saved.directory)?);
        let mut yaml = String::new();
        concord_config::yaml::write_map(&mut yaml, &raw);
        let file = self.legacy(home)?;
        let source = format!("{}\0{}", self.identity.id, self.config.url);
        let digest = hex_digest(&saved.source_hash)?;
        let meta = json!({"ETag":saved.etag,"Revision":saved.revision,
            "Source":byte_hash(source.as_bytes()),"Raw":digest,"Merged":byte_hash(yaml.as_bytes())});
        if yaml.len() > 4 * 1024 * 1024 {
            return Err(invalid("standalone snapshot too large"));
        }
        home.write_private(&file, yaml.as_bytes())?;
        home.write_private(suffix(&file, "version"), &serde_json::to_vec(&meta)?)?;
        restore_bytes(home, suffix(&file, "revoked"), None)
    }

    fn revert(&self, home: &HomeDir, undo: &Rollback) -> io::Result<()> {
        if self.config.profile_id != 0 {
            restore_bytes(home, self.profile_path(), undo.visible.as_deref())?;
            restore_bytes(home, self.cache_path(), undo.legacy.as_deref())?;
        } else {
            let path = self.legacy(home)?;
            restore_bytes(home, &path, undo.visible.as_deref())?;
            restore_bytes(home, suffix(&path, "version"), undo.legacy.as_deref())?;
            restore_bytes(home, suffix(&path, "revoked"), undo.revoked.as_deref())?;
        }
        restore_bytes(home, "config.yaml", undo.working.as_deref())?;
        restore_bytes(home, self.record_path(), undo.current.as_deref())?;
        home.remove_file(self.journal())
    }

    pub fn install(&self, home: &HomeDir, saved: &Saved, working: Option<&[u8]>) -> io::Result<()> {
        if optional(home, self.journal(), 64 * 1024 * 1024)?.is_some() {
            return Err(invalid("pending rollback requires recovery"));
        }
        let embedded = self.config.profile_id != 0;
        let backup = |path: String| {
            optional(home, path, 16 * 1024 * 1024).map(|s| s.map(|raw| STANDARD.encode(raw)))
        };
        let mut undo = Rollback {
            working: backup("config.yaml".into())?,
            current: backup(self.record_path())?,
            visible: None,
            legacy: None,
            revoked: None,
        };
        if embedded {
            undo.visible = backup(self.profile_path())?;
            undo.legacy = backup(self.cache_path())?;
        } else {
            let file = self.legacy(home)?;
            undo.visible = backup(file.display().to_string())?;
            undo.legacy = backup(suffix(&file, "version").display().to_string())?;
            undo.revoked = backup(suffix(&file, "revoked").display().to_string())?;
        }
        let journal = serde_json::to_vec(&undo)?;
        if journal.len() > 64 * 1024 * 1024 {
            return Err(invalid("directory recovery journal too large"));
        }
        let serialized = serde_json::to_vec(saved)?;
        if serialized.len() > 16 * 1024 * 1024 {
            return Err(invalid("directory snapshot too large"));
        }
        home.write_private(self.journal(), &journal)?;
        let apply = || -> io::Result<()> {
            if let Some(bytes) = working {
                home.write_private("config.yaml", bytes)?
            }
            if embedded {
                let path = self.profile_path();
                if undo.visible.as_deref() != Some(&STANDARD.encode(saved.plain.as_bytes())) {
                    home.write_private(&path, saved.plain.as_bytes())?;
                }
                let meta = json!({"source":"poll","revision":saved.revision,"etag":saved.etag,
                    "profileHash":byte_hash(saved.plain.as_bytes()),"directory":saved.directory});
                home.write_private(self.cache_path(), &serde_json::to_vec(&meta)?)?;
            } else {
                self.project_standalone(home, saved)?;
            }
            home.write_private(self.record_path(), &serialized)?;
            home.remove_file(self.journal())?;
            Ok(())
        };
        if let Err(e) = apply() {
            self.revert(home, &undo)?;
            return Err(e);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Rollback {
    working: Option<String>,
    current: Option<String>,
    visible: Option<String>,
    legacy: Option<String>,
    #[serde(default)]
    revoked: Option<String>,
}

fn suffix(path: &Path, kind: &str) -> PathBuf {
    let mut file = path.as_os_str().to_owned();
    file.push(".");
    file.push(kind);
    file.into()
}

fn hex_digest(s: &str) -> io::Result<[u8; 32]> {
    if !s.is_ascii() || s.len() != 64 {
        return Err(invalid("invalid saved digest"));
    }
    let mut out = [0u8; 32];
    for (i, part) in out.iter_mut().enumerate() {
        let raw = s
            .get(2 * i..2 * i + 2)
            .ok_or_else(|| invalid("invalid saved digest"))?;
        *part = u8::from_str_radix(raw, 16).map_err(|_| invalid("invalid saved digest"))?;
    }
    Ok(out)
}

fn byte_hash(bytes: &[u8]) -> Value {
    Value::Array(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|b| Value::from(*b))
            .collect(),
    )
}

pub(super) fn optional(
    home: &HomeDir,
    path: impl AsRef<Path>,
    limit: u64,
) -> io::Result<Option<Vec<u8>>> {
    match home.read_bounded(path, limit) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn restore_bytes(home: &HomeDir, path: impl AsRef<Path>, encoded: Option<&str>) -> io::Result<()> {
    if let Some(v) = encoded {
        home.write_private(
            path,
            &STANDARD
                .decode(v)
                .map_err(|_| invalid("invalid directory journal"))?,
        )
    } else {
        match home.remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}
