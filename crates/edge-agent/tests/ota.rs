//! Over-the-air updates end to end without a kernel: bundles signed with
//! `edge-ota`'s code, served by the store, fetched, verified and applied by
//! the agent's OTA client, and reported back (signed with the gateway token).

use edge_agent::ota::{OtaClient, OtaConfig, OtaStateFile, Outcome};
use edge_common::ota::{self, OtaState, PolicySpec, RulesBundle, SyscallRef};
use edge_store::ota::{manifest_for, OtaRepo};
use edge_store::{router, PartitionConfig, Store};
use edge_twin::replay::SnapshotPolicy;
use edge_twin::{Dbc, Rules, Twin};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::mpsc;

const GW: u64 = 0x00c0_ffee_0000_0007;
const TOKEN: &str = "ota-test-token-0007";

fn store_cfg() -> PartitionConfig {
    let rules: Rules = serde_json::from_str(edge_twin::SAMPLE_RULES).unwrap();
    PartitionConfig {
        twin: Twin::new(Dbc::parse(edge_twin::SAMPLE_DBC).unwrap(), rules),
        policy: SnapshotPolicy::default(),
        reorder_window_ns: 50_000_000,
        durable: false,
        segment_events: edge_store::log::DEFAULT_SEGMENT_EVENTS,
        retention: Default::default(),
    }
}

fn bpf_object() -> Vec<u8> {
    let mut o = vec![0u8; 256];
    o[..6].copy_from_slice(b"\x7fELF\x02\x01");
    o[18] = 247; // EM_BPF
    o
}

fn rules(allow: &[&str]) -> RulesBundle {
    RulesBundle {
        policies: vec![PolicySpec {
            comm: "can-bridge".into(),
            uid: Some(1001),
            syscalls: allow.iter().map(|s| SyscallRef::Name(s.to_string())).collect(),
            check_connect: true,
        }],
        connect_allow: vec!["10.0.0.1".parse().unwrap()],
        critical_can_ids: vec![0x123],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_bundles_are_applied_reported_and_never_go_back() {
    let dir = tempfile::tempdir().unwrap();
    let secret = [42u8; 32];
    let repo_dir = dir.path().join("ota");
    let repo = OtaRepo::open(&repo_dir).unwrap();
    let tokens = BTreeMap::from([(GW, TOKEN.as_bytes().to_vec())]);
    let store = Arc::new(
        Store::open(dir.path().join("store"), store_cfg())
            .unwrap()
            .with_tokens(tokens)
            .with_ota(OtaRepo::open(&repo_dir).unwrap()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(store)).await });

    let (tx, mut rx) = mpsc::channel(1);
    let cfg = OtaConfig {
        public_key: Some(ota::hex(&ota::public_key(&secret))),
        url: Some(base.clone()),
        dir: dir.path().join("agent-ota"),
        ..Default::default()
    };
    let mut client = OtaClient::new(cfg.clone(), "mqttsn://unused:1884", GW, Some(TOKEN.as_bytes().to_vec()), None, tx).unwrap();
    // Stand-in for the task that owns the probes: accept everything.
    let applied = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = applied.clone();
    tokio::spawn(async move {
        while let Some(u) = rx.recv().await {
            seen.lock().unwrap().push((u.version, u.rules.clone(), u.probes.clone()));
            let _ = u.reply.send(Outcome::Applied { epoch: u.probes.as_ref().map(|_| 2), detail: "ok".into() });
        }
    });

    // Nothing published yet.
    assert!(client.poll_once().await.unwrap().is_none());

    // v1: rules for every gateway.
    repo.publish(&manifest_for(1, "rules".into(), vec![], Some(rules(&["read", "write"])), &[]), &secret, &[]).unwrap();
    let r = client.poll_once().await.unwrap().expect("v1 applied");
    assert_eq!((r.version, r.state, r.running_version), (1, OtaState::Applied, 1));
    assert!(client.poll_once().await.unwrap().is_none(), "applied once");

    // v2: probes for this architecture plus rules, for this gateway only.
    let obj = bpf_object();
    let arch = std::env::consts::ARCH.to_string();
    let m2 = manifest_for(
        2,
        "probes".into(),
        vec![format!("{GW:016x}")],
        Some(rules(&["read"])),
        &[(arch.clone(), format!("edge-probes.{arch}"), obj.clone())],
    );
    repo.publish(&m2, &secret, &[(format!("edge-probes.{arch}"), obj.clone())]).unwrap();
    let r = client.poll_once().await.unwrap().expect("v2 applied");
    assert_eq!((r.version, r.state, r.epoch), (2, OtaState::Applied, Some(2)));
    let st = OtaStateFile::load(&cfg.dir).unwrap();
    assert_eq!(st.version, 2);
    assert_eq!(std::fs::read(st.probes.as_ref().unwrap()).unwrap(), obj);
    assert_eq!(st.rules.unwrap().policies[0].syscalls, vec![SyscallRef::Name("read".into())]);

    // v3 for another gateway: not offered to this one.
    repo.publish(&manifest_for(3, "other".into(), vec!["0000000000000001".into()], Some(rules(&[])), &[]), &secret, &[])
        .unwrap();
    assert!(client.poll_once().await.unwrap().is_none());

    // v4 signed with another key: rejected, reported, nothing applied.
    repo.publish(&manifest_for(4, "forged".into(), vec![], Some(rules(&["execve"])), &[]), &[9u8; 32], &[]).unwrap();
    let r = client.poll_once().await.unwrap().expect("v4 reported");
    assert_eq!((r.state, r.running_version), (OtaState::Rejected, 2));
    assert!(r.detail.contains("bad signature"), "{}", r.detail);
    assert!(client.poll_once().await.unwrap().is_none(), "a rejected version is not retried");

    // v5 whose probe file was swapped on the store after signing: rejected.
    let m5 = manifest_for(5, "tampered".into(), vec![], None, &[(arch.clone(), "p.o".into(), obj.clone())]);
    let mut evil = obj.clone();
    evil[100] = 1;
    repo.publish(&m5, &secret, &[("p.o".into(), evil)]).unwrap();
    let r = client.poll_once().await.unwrap().expect("v5 reported");
    assert_eq!(r.state, OtaState::Rejected);
    assert!(r.detail.contains("SHA-256"), "{}", r.detail);

    let versions: Vec<u64> = applied.lock().unwrap().iter().map(|a| a.0).collect();
    assert_eq!(versions, vec![1, 2], "only good bundles reached the probes");

    // The store recorded the last report, accepted because it was signed.
    let o: serde_json::Value =
        serde_json::from_str(&reqwest_get(&format!("{base}/api/ota")).await).unwrap();
    assert_eq!(o["gateways"][format!("{GW:016x}")]["version"], 5);
    assert_eq!(o["gateways"][format!("{GW:016x}")]["state"], "rejected");
    assert_eq!(o["bundles"].as_array().unwrap().len(), 5);

    // A report without the gateway's signature is refused.
    let fake = br#"{"gateway":"00c0ffee00000007","version":9,"state":"applied","running_version":9,"wall_ns":0}"#;
    let r = edge_agent::http::request("POST", &format!("{base}/api/ota/{GW:016x}/status"), &[], fake, None).await.unwrap();
    assert_eq!(r.status, 401);
}

async fn reqwest_get(url: &str) -> String {
    let r = edge_agent::http::request("GET", url, &[], &[], None).await.unwrap();
    assert_eq!(r.status, 200);
    String::from_utf8(r.body).unwrap()
}
