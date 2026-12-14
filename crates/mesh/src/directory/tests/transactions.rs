use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::fs;

fn record(
    channel: &client::Channel,
    document: &Document,
    revision: u64,
    mode: &str,
) -> storage::Saved {
    let yaml = json!({"mesh":document,"mode":mode}).to_string();
    storage::Saved::from_wire(channel, revision, format!("v{revision}"), &yaml).unwrap()
}

#[tokio::test]
async fn membership_deadline_cannot_be_extended_by_a_wall_clock_rollback() {
    let (_a, _d, a, _) = setup("a");
    let (_b, _, b, _) = setup("b");
    let document = doc(&a, &b, 18712, 18713);
    let high = Memory {
        minimum_time: document.valid_until + 1,
        ..Memory::default()
    };
    let v = View::prepare(
        &document,
        a.clone(),
        9,
        0,
        BTreeSet::new(),
        (Arc::from("control.test"), 443),
        &high,
    )
    .unwrap();
    assert_eq!(v.authorization(), "expired");
    assert!(v.lookup("b.test").is_err());
    let restored = without_address(&document, a);
    assert_eq!(restored.authorization(), "approved");
}

#[tokio::test]
async fn expired_address_cannot_open_a_new_flow_on_a_still_valid_grant() {
    let (tmp, d, cfg, mut doc) = managed_fixture().await;
    doc.devices[1].addr = "192.0.2.71".into();
    doc.devices[1].addr_until = now().saturating_sub(1);
    submit_doc(&d, &doc, 5, "rule").await;
    let view = d.inner.view.load_full();
    let peer = view.lookup("b.test").unwrap();
    assert_eq!(view.authorization(), "approved");
    assert!(d.inner.endpoint(&view, &peer).await.is_err());
    let before = lock(&d.inner.identity).as_ref().unwrap().key.uuid.clone();
    d.shutdown().await;
    d.initialize(Arc::new(HomeDir::new(tmp.path())))
        .await
        .unwrap();
    d.bind_source(cfg).await.unwrap();
    assert_eq!(d.inner.view.load().identity.as_ref().unwrap().uuid, before);
    d.shutdown().await;
}

#[tokio::test]
async fn delivery_rejects_same_revision_conflicts_and_late_or_unversioned_responses() {
    let (_temp, d, _cfg, doc) = managed_fixture().await;
    let channel = d.inner.channel.load_full().unwrap();
    let stamp = lock(&d.inner.delivery).sequence;
    for revision in [0, 3, 4] {
        let conflict = record(&channel, &doc, revision, "direct");
        assert!(d.submit(&channel, conflict, stamp, 0).await.is_err());
    }
    submit_doc(&d, &doc, 5, "direct").await;
    let before = d.pending().unwrap().id;
    submit_doc(&d, &doc, 5, "direct").await;
    assert_eq!(d.pending().unwrap().id, before);
    let late = record(&channel, &doc, 6, "global");
    d.notify_network(vec![], true);
    assert!(d.submit(&channel, late, stamp, 0).await.is_err());
    assert_eq!(d.pending().unwrap().id, before);
    let current = record(&channel, &doc, 7, "global");
    let stamp = lock(&d.inner.delivery).sequence;
    d.submit(&channel, current, stamp, 1).await.unwrap();
    assert!(
        d.stage_profile(BTreeSet::new(), Some(&before))
            .await
            .is_err()
    );
    let ticket = d.pending().unwrap().id;
    let plan = d
        .stage_profile(BTreeSet::new(), Some(&ticket))
        .await
        .unwrap();
    let start = lock(&d.inner.delivery).sequence;
    let later = record(&channel, &doc, 8, "direct");
    let queued = d.submit(&channel, later, start, 1);
    tokio::pin!(queued);
    assert!(
        timeout(Duration::from_millis(30), &mut queued)
            .await
            .is_err()
    );
    assert_eq!(d.inner.view.load().revision, 4);
    drop(plan);
    timeout(Duration::from_secs(2), queued)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.pending().unwrap().record.revision, 8);
    assert!(
        d.stage_profile(BTreeSet::new(), Some(&ticket))
            .await
            .is_err()
    );
    d.shutdown().await;
}

#[tokio::test]
async fn recovery_reverts_each_interrupted_file_boundary_before_reading_the_receipt() {
    let (tmp, d, cfg, _doc) = managed_fixture().await;
    let scope = d.inner.channel.load_full().unwrap().scope();
    let directory = tmp.path().join(format!("mesh-directory/{scope}"));
    let journal = directory.join("rollback.json");
    let files = [
        tmp.path().join("config.yaml"),
        tmp.path().join("profiles/55.yaml"),
        tmp.path().join("profiles/providers/55/hub.json"),
        directory.join("current.json"),
    ];
    let original = files.each_ref().map(|path| fs::read(path).unwrap());
    let undo = json!({
        "working":STANDARD.encode(&original[0]),"visible":STANDARD.encode(&original[1]),
        "legacy":STANDARD.encode(&original[2]),"current":STANDARD.encode(&original[3])
    });
    for count in 0..=files.len() {
        d.shutdown().await;
        fs::write(&journal, serde_json::to_vec(&undo).unwrap()).unwrap();
        for p in files.iter().take(count) {
            fs::write(p, b"interrupted").unwrap();
        }
        d.initialize(Arc::new(HomeDir::new(tmp.path())))
            .await
            .unwrap();
        d.bind_source(cfg.clone()).await.unwrap();
        assert_eq!(d.inner.view.load().revision, 4);
        assert_eq!(d.status_json()["channel"]["etag"], "v4");
        assert!(!journal.exists());
        for (path, expected) in files.iter().zip(&original) {
            assert_eq!(&fs::read(path).unwrap(), expected);
        }
    }
    d.shutdown().await;
}

#[tokio::test]
async fn unapproved_drafts_never_take_the_listening_port() {
    let (_tmp, d, _cfg, mut doc) = managed_fixture().await;
    d.start().await;
    let addr = d.inner.view.load().bind.unwrap();
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    doc.devices[0].port = occupied.local_addr().unwrap().port();
    submit_doc(&d, &doc, 5, "global").await;
    let ticket = d.pending().unwrap().id;
    assert!(
        d.stage_profile(BTreeSet::new(), Some(&ticket))
            .await
            .is_err()
    );
    assert_eq!(d.inner.view.load().bind, Some(addr));
    assert_eq!(d.status_json()["channel"]["etag"], "v4");
    drop(occupied);
    let plan = timeout(
        Duration::from_secs(2),
        d.stage_profile(BTreeSet::new(), Some(&ticket)),
    )
    .await
    .unwrap()
    .unwrap();
    drop(plan);
    assert_eq!(d.inner.view.load().revision, 4);
    assert_eq!(d.inner.view.load().bind, Some(addr));
    assert!(
        TcpListener::bind((Ipv4Addr::LOCALHOST, doc.devices[0].port))
            .await
            .is_ok()
    );
    d.shutdown().await;
}

fn disk_fixture(profile_id: u64) -> (client::Channel, Document) {
    let (_tmp, _d, a, _) = setup("a");
    let (_other, _peer, b, _) = setup("b");
    let doc = doc(&a, &b, 16310, 16311);
    let cfg = Bootstrap {
        url: doc.directory_url.clone(),
        profile_id,
        id: "a".into(),
        file: if profile_id == 0 {
            "last.yaml".into()
        } else {
            String::new()
        },
        ..Default::default()
    };
    (client::Channel::new(cfg, a).unwrap(), doc)
}

fn isolated_files(channel: &client::Channel) -> (tempfile::TempDir, HomeDir) {
    let tmp = tempfile::tempdir().unwrap();
    let home = HomeDir::new(tmp.path());
    assert!(channel.restore(&home).unwrap().is_none());
    (tmp, home)
}

#[tokio::test]
async fn standalone_interrupted_install_is_reversible_with_or_without_an_old_copy() {
    let (channel, doc) = disk_fixture(0);
    let scope = format!("mesh-directory/{}", channel.scope());
    let receipt = format!("{scope}/current.json");
    let journal = format!("{scope}/rollback.json");
    let files = [
        "config.yaml",
        "last.yaml",
        "last.yaml.version",
        receipt.as_str(),
    ];
    let old = record(&channel, &doc, 4, "rule");
    let new = record(&channel, &doc, 5, "global");
    let (staging, home) = isolated_files(&channel);
    channel
        .install(&home, &new, Some(b"mode: global\n"))
        .unwrap();
    let after = files.map(|path| fs::read(staging.path().join(path)).unwrap());
    for has_old in [false, true] {
        for interrupted in 0..=files.len() {
            let (tmp, home) = isolated_files(&channel);
            if has_old {
                channel.install(&home, &old, Some(b"mode: rule\n")).unwrap();
            }
            let before = files.map(|path| fs::read(tmp.path().join(path)).ok());
            let encoded = before
                .each_ref()
                .map(|item| item.as_ref().map(|state| STANDARD.encode(state)));
            let undo = json!({"working":encoded[0],"visible":encoded[1],"legacy":encoded[2],"current":encoded[3]});
            home.write_private(&journal, &serde_json::to_vec(&undo).unwrap())
                .unwrap();
            for (path, data) in files.iter().zip(&after).take(interrupted) {
                home.write_private(path, data).unwrap();
            }
            drop(home);
            let boot = HomeDir::new(tmp.path());
            let recovered = channel.restore(&boot).unwrap();
            assert_eq!(
                recovered.as_ref().map(|v| (v.revision, v.etag.as_str())),
                has_old.then_some((4, "v4"))
            );
            assert!(!tmp.path().join(&journal).exists());
            for (path, expected) in files.iter().zip(&before) {
                if let Some(bytes) = expected {
                    assert_eq!(&fs::read(tmp.path().join(path)).unwrap(), bytes);
                } else {
                    assert!(!tmp.path().join(path).exists());
                }
            }
            channel
                .install(&boot, &new, Some(b"mode: global\n"))
                .unwrap();
            let restored = channel.restore(&boot).unwrap().unwrap();
            assert_eq!((restored.revision, restored.etag.as_str()), (5, "v5"));
            assert_eq!(
                files.map(|path| fs::read(tmp.path().join(path)).unwrap()),
                after
            );
        }
    }
}

#[tokio::test]
async fn failed_projection_restores_working_bytes_and_retries_the_same_revision() {
    let (channel, doc) = disk_fixture(0);
    let (tmp, home) = isolated_files(&channel);
    let old = record(&channel, &doc, 20, "rule");
    channel.install(&home, &old, Some(b"mode: rule\n")).unwrap();
    let draft = record(&channel, &doc, 21, "global");
    let mut invalid = record(&channel, &doc, 21, "global");
    invalid.source_hash.truncate(19);
    assert!(
        channel
            .install(&home, &invalid, Some(b"mode: global\n"))
            .is_err()
    );
    assert_eq!(
        fs::read(tmp.path().join("config.yaml")).unwrap(),
        b"mode: rule\n"
    );
    let restored = channel.restore(&home).unwrap().unwrap();
    assert_eq!((restored.revision, restored.etag.as_str()), (20, "v20"));
    channel
        .install(&home, &draft, Some(b"mode: global\n"))
        .unwrap();
    let restored = channel.restore(&home).unwrap().unwrap();
    assert_eq!((restored.revision, restored.etag.as_str()), (21, "v21"));
    assert_eq!(
        fs::read(tmp.path().join("config.yaml")).unwrap(),
        b"mode: global\n"
    );
}

#[tokio::test]
async fn an_incomplete_journal_preserves_the_last_receipt_and_refuses_new_writes() {
    let (channel, doc) = disk_fixture(0);
    let (tmp, home) = isolated_files(&channel);
    channel
        .install(
            &home,
            &record(&channel, &doc, 6, "rule"),
            Some(b"mode: rule\n"),
        )
        .unwrap();
    let root = tmp.path().join("mesh-directory").join(channel.scope());
    let current = root.join("current.json");
    let journal = root.join("rollback.json");
    let prior = fs::read(&current).unwrap();
    let draft = record(&channel, &doc, 7, "global");
    let complete = serde_json::to_vec(&json!({
        "working": STANDARD.encode(b"mode: rule\n"),
        "visible": STANDARD.encode(fs::read(tmp.path().join("last.yaml")).unwrap()),
        "legacy": STANDARD.encode(fs::read(tmp.path().join("last.yaml.version")).unwrap()),
        "current": STANDARD.encode(&prior),
    }))
    .unwrap();
    for end in [0, 1, complete.len() / 2, complete.len() - 1] {
        fs::write(&journal, &complete[..end]).unwrap();
        assert!(channel.restore(&home).is_err());
        assert!(
            channel
                .install(&home, &draft, Some(b"mode: global\n"))
                .is_err()
        );
        assert_eq!(fs::read(&journal).unwrap(), &complete[..end]);
        assert_eq!(fs::read(&current).unwrap(), prior);
        assert_eq!(
            fs::read(tmp.path().join("config.yaml")).unwrap(),
            b"mode: rule\n"
        );
    }
    fs::write(&journal, &complete).unwrap();
    let previous = channel.restore(&home).unwrap().unwrap();
    assert_eq!(previous.revision, 6);
    assert!(!journal.exists());
    fs::write(&current, &prior[..prior.len() / 2]).unwrap();
    assert!(channel.restore(&home).is_err());
    assert_eq!(fs::read(&current).unwrap(), &prior[..prior.len() / 2]);
}

#[tokio::test]
async fn dormant_draft_is_recoverable_until_the_new_receipt_is_committed() {
    let (channel, doc) = disk_fixture(55);
    let (tmp, home) = isolated_files(&channel);
    home.create_dir_all("profiles/providers/55").unwrap();
    let saved = record(&channel, &doc, 8, "rule");
    channel
        .install(&home, &saved, Some(b"mode: rule\n"))
        .unwrap();
    let next = record(&channel, &doc, 9, "direct");
    let bytes = serde_json::to_vec(&next).unwrap();
    let path = channel.draft_path();
    let memory = Memory::default();
    home.write_private(&path, &bytes[..bytes.len() / 2])
        .unwrap();
    assert!(
        channel
            .restore_draft(&home, Some(&saved), &memory)
            .unwrap()
            .is_none()
    );
    home.write_private(&path, &bytes).unwrap();
    let pending = channel
        .restore_draft(&home, Some(&saved), &memory)
        .unwrap()
        .unwrap();
    assert_eq!(pending.content.as_ref(), next.plain);
    assert_eq!(
        fs::read_to_string(tmp.path().join("profiles/55.yaml")).unwrap(),
        saved.plain
    );
    channel
        .install(&home, &next, Some(b"mode: direct\n"))
        .unwrap();
    drop(home);
    let reboot = HomeDir::new(tmp.path());
    let active = channel.restore(&reboot).unwrap().unwrap();
    assert_eq!(active.revision, 9);
    assert!(
        channel
            .restore_draft(&reboot, Some(&active), &memory)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("profiles/55.yaml")).unwrap(),
        next.plain
    );
}
