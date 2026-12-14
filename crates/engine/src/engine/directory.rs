use super::*;

impl Engine {
    pub async fn standalone_source(
        &self,
        source: ProfileSource,
        default_url: Option<String>,
    ) -> Result<ProfileSource, Failure> {
        let Some(home) = self.home() else {
            return Err(Failure::core("directory requires core.init"));
        };
        let data = match &source {
            ProfileSource::File(file) => file.bytes.clone(),
            ProfileSource::Started => match home.read("config.yaml") {
                Ok(data) => data,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && default_url.is_some() => {
                    b"mode: rule\nrules: [\x27MATCH,DIRECT\x27]\n".to_vec()
                }
                Err(_) => return Ok(source),
            },
            _ => return Ok(source),
        };
        let Ok(text) = std::str::from_utf8(&data) else {
            return Ok(source);
        };
        let Ok(mut raw) = concord_config::yaml::parse_document_plain(text) else {
            return Ok(source);
        };
        let cfg = if let Some(v) = raw.root.remove("hub") {
            if raw
                .anchored
                .iter()
                .any(|path| path.first().is_some_and(|k| k == "hub"))
            {
                return Err(Failure::core("aliased hub bootstrap"));
            }
            crate::DirectoryBootstrap::standalone(v)?
        } else if let Some(url) = default_url.filter(|s| !s.is_empty()) {
            crate::DirectoryBootstrap {
                url,
                ..Default::default()
            }
        } else if matches!(source, ProfileSource::Started)
            && let Ok(saved) = home.read_bounded("mesh-bootstrap.json", 4 * 1024 * 1024)
        {
            serde_json::from_slice(&saved).map_err(|_| Failure::core("damaged local bootstrap"))?
        } else {
            return Ok(source);
        };
        if raw.root.contains_key("mesh") {
            return Err(Failure::core(
                "standalone settings must not contain an inline roster",
            ));
        }
        self.directory().bind_source(cfg.clone()).await?;
        if matches!(source, ProfileSource::Started) {
            home.write_private(
                "mesh-bootstrap.json",
                &serde_json::to_vec(&cfg).map_err(|_| Failure::core("invalid bootstrap"))?,
            )?;
        }
        let visible = self.directory().visible().unwrap_or_else(|| {
            let mut text = String::new();
            concord_config::yaml::write_map(&mut text, &raw.root);
            text
        });
        Ok(ProfileSource::Text(visible.into_bytes()))
    }
    pub async fn setup_directory_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
        directory: DirectorySetup,
    ) -> Result<Vec<crate::views::WarningView>, Failure> {
        let (source, read_in) = self.read_source(ticket, request.source).await?;
        let state = self.admitted(ticket).await?;
        let mitm_term = self.mitm.snapshot_active()?;
        let home = Arc::clone(mitm_term.home());
        if read_in.is_some_and(|read_in| !Arc::ptr_eq(&read_in, &home)) {
            return Err(Failure::core("the home changed after the profile was read"));
        }
        let selections = Arc::new(SelectionStore::new());
        let standalone = self.profile_controller.load(Ordering::Relaxed);
        if !standalone {
            selections.replace_all(request.selected);
        }
        let options = self.merge_options(&request.options);
        let keep_running = self.shared.directory.active() || standalone && state.is_some();
        let previous = state.as_ref();
        let Candidate {
            mut built,
            limits: mitm_limits,
            save,
            rejected,
        } = self
            .candidate(&home, source, &selections, &options, previous, keep_running)
            .await?;
        built.restore_selections &= standalone;
        built.applied.controller_port = directory
            .controller_port
            .or_else(|| previous.map(|v| v.controller_port))
            .unwrap_or_default();
        let host_credential = host_credential.filter(|_| rejected.is_none());
        built.applied.inbound_tls = reconcile::InboundTls::from_trust(built.trust.clone());
        if !standalone {
            let settled = &mut built.warnings.settled;
            crate::views::host_owns_controller(&mut built.applied.general, settled);
        }
        #[cfg(test)]
        self.pause_after_setup_read().await;
        let prepared_mitm = self
            .mitm
            .prepare_apply(
                mitm_term,
                &built.mitm,
                std::mem::take(&mut built.modules),
                mitm_limits,
                built.trust.clone(),
                self.shared.proxy_tasks.tasks(),
            )
            .await?;

        let engine = Arc::clone(self);
        let returned = built.warnings.read();
        self.hand_over(async move {
            let committed = Arc::clone(&engine)
                .commit_prepared_setup(
                    state,
                    home,
                    origin,
                    options,
                    selections,
                    built,
                    prepared_mitm,
                    save,
                    host_credential,
                    on_committed,
                    directory.candidate,
                )
                .await;
            engine.lifecycle_changed();
            committed
        })
        .await?;
        rejected.map_or(Ok(returned), Err)
    }
}
