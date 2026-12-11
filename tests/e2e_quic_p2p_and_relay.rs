//! End-to-end integration tests connecting real `quinn` QUIC endpoints through
//! `MuxUdpSocket`, `HostRelayAgent`, `nya-relay`, and `connect_smart`.

use std::time::Duration;

use nya_relay::{spawn_server, ServerOptions};
use nya_transport::connect::{
    connect_smart, format_fp_address, query_relays_and_discovery, ConnectPlan, TransportPref,
};
use nya_transport::identity::peer_fingerprint;
use nya_transport::relay_host::{HostRelayAgent, HostRelaySettings};
use nya_transport::{Identity, MuxUdpSocket, PathKind, RelayNodeConfig, RelayTransport, RouteMode};

async fn echo_host_loop(server: nya_transport::quinn::Endpoint, mux: std::sync::Arc<MuxUdpSocket>) {
    while let Some(inc) = server.accept().await {
        let mux = mux.clone();
        tokio::spawn(async move {
            let Ok(conn) = inc.await else { return };
            let host_seen_path = mux.path_of(conn.remote_address());
            while let Ok((mut s, mut r)) = conn.accept_bi().await {
                let Ok(payload) = r.read_to_end(8 << 20).await else { break };
                let reply = format!(
                    "len={};direct={};tcp={};cap={:?}",
                    payload.len(),
                    host_seen_path.is_direct(),
                    host_seen_path.via_tcp(),
                    host_seen_path.relay_cap_kbps()
                );
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.finish();
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_e2e_discovery_multi_relay_failover_udp_tcp_p2p_and_direct_priority() {
    // Live relay node (cap = 15 Mbps) + dead relay node (port 1, simulates single-node outage).
    let relay_live = spawn_server(ServerOptions {
        listen: "127.0.0.1:0".parse().unwrap(),
        probe_port: None,
        tokens: vec!["shared-relay-secret".into()],
        max_session_kbps: 15_000,
    })
    .await
    .unwrap();

    let dead_port = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };

    let relays_cfg = vec![
        RelayNodeConfig {
            server: format!("127.0.0.1:{dead_port}"),
            token: "shared-relay-secret".into(),
            enabled: true,
        },
        RelayNodeConfig {
            server: relay_live.listen_addr.to_string(),
            token: "shared-relay-secret".into(),
            enabled: true,
        },
    ];

    let host_id = Identity::generate().unwrap();
    let host_fp = host_id.fingerprint();
    let host_mux = MuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let host_addr = host_mux.local_socket_addr();
    let host_ep = host_mux.server_endpoint(&host_id).unwrap();

    let agent = HostRelayAgent::spawn(
        host_mux.clone(),
        host_id.clone(),
        HostRelaySettings {
            relays: relays_cfg.clone(),
            discovery_key: "my-private-book".into(),
            server_name: "Home Workstation".into(),
            platform: "macos".into(),
            listen_port: host_addr.port(),
            transport: RelayTransport::Auto,
        },
    );

    let host_task = tokio::spawn(echo_host_loop(host_ep.clone(), host_mux.clone()));

    // Wait briefly for host registration with the live relay.
    for _ in 0..40 {
        if agent.statuses().iter().any(|s| s.state == "online") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        agent.statuses().iter().any(|s| s.state == "online"),
        "host should be online on live relay: {:?}",
        agent.statuses()
    );

    // 1. Zero-knowledge E2EE discovery & wrong-passphrase isolation.
    let wrong_report = query_relays_and_discovery(&relays_cfg, "wrong-passphrase").await;
    assert!(wrong_report.discovered.is_empty());

    let report = query_relays_and_discovery(&relays_cfg, "my-private-book").await;
    assert_eq!(report.relays.len(), 2);
    assert_eq!(report.relays[0].state, "offline");
    assert_eq!(report.relays[1].state, "online");
    assert_eq!(report.discovered.len(), 1);
    assert_eq!(report.discovered[0].fingerprint, host_fp.to_hex());
    assert_eq!(report.discovered[0].name, "Home Workstation");

    let client_id = Identity::generate().unwrap();
    let fp_placeholder = format_fp_address(&host_fp);

    // 2. Pure UDP blind relay (`0x1A`) with multi-relay failover & ABR bitrate cap propagation.
    {
        let sess = connect_smart(
            ConnectPlan {
                direct_targets: vec![fp_placeholder.clone()],
                pinned: Some(host_fp),
                relays: relays_cfg.clone(),
                route_mode: RouteMode::Relay,
                preferred_relay: None,
                transport: TransportPref::Udp,
            },
            &client_id,
        )
        .await
        .expect("UDP relay should succeed via live secondary node");

        assert_eq!(peer_fingerprint(&sess.conn), Some(host_fp));
        assert!(matches!(
            sess.path,
            PathKind::RelayedUdp {
                max_kbps: Some(15_000),
                ..
            }
        ));
        assert_eq!(sess.path.clamp_video_kbps(50_000), 12_750);
        // With FEC datagrams active (up to +50% parity), video ceiling is clamped to 56%
        // so 8_400 * 1.50 = 12_600 kbps <= 85% of the 15_000 kbps relay token bucket!
        assert_eq!(sess.path.clamp_video_kbps_with_fec(50_000, true), 8_400);

        let (mut s, mut r) = sess.conn.open_bi().await.unwrap();
        s.write_all(&vec![0x5Au8; 256 * 1024]).await.unwrap();
        s.finish().unwrap();
        let resp = String::from_utf8(r.read_to_end(1024).await.unwrap()).unwrap();
        assert_eq!(resp, "len=262144;direct=false;tcp=false;cap=Some(15000)");
        sess.conn.close(0u32.into(), b"done");
    }

    // 3. End-to-end dual-TCP blind relay (`NYARLY1`) while host remains in `Auto` (UDP registered!):
    //    both `TransportPref::Tcp` AND `TransportPref::Auto { prefer_tcp: true }` must upgrade
    //    BOTH client<->relay and relay<->host legs to TCP.
    for tr in [TransportPref::Tcp, TransportPref::Auto { prefer_tcp: true }] {
        let sess = connect_smart(
            ConnectPlan {
                direct_targets: vec![fp_placeholder.clone()],
                pinned: Some(host_fp),
                relays: relays_cfg.clone(),
                route_mode: RouteMode::P2p,
                preferred_relay: None,
                transport: tr,
            },
            &client_id,
        )
        .await
        .expect("End-to-end TCP relay should succeed");

        assert!(matches!(
            sess.path,
            PathKind::RelayedTcp {
                max_kbps: Some(15_000),
                ..
            }
        ));
        let (mut s, mut r) = sess.conn.open_bi().await.unwrap();
        s.write_all(b"hello-tcp-relay").await.unwrap();
        s.finish().unwrap();
        let resp = String::from_utf8(r.read_to_end(1024).await.unwrap()).unwrap();
        assert_eq!(resp, "len=15;direct=false;tcp=true;cap=Some(15000)");
        sess.conn.close(0u32.into(), b"done");
    }

    // 4. P2P signaling & hole-punching (`RouteMode::P2p`, ignoring direct address).
    {
        let sess = connect_smart(
            ConnectPlan {
                direct_targets: vec![fp_placeholder.clone()],
                pinned: Some(host_fp),
                relays: relays_cfg.clone(),
                route_mode: RouteMode::P2p,
                preferred_relay: None,
                transport: TransportPref::Udp,
            },
            &client_id,
        )
        .await
        .expect("P2P signaling connect should succeed");

        assert!(!matches!(sess.path, PathKind::RelayedUdp { .. } | PathKind::RelayedTcp { .. }));
        let (mut s, mut r) = sess.conn.open_bi().await.unwrap();
        s.write_all(b"hello-p2p").await.unwrap();
        s.finish().unwrap();
        let resp = String::from_utf8(r.read_to_end(1024).await.unwrap()).unwrap();
        assert!(resp.starts_with("len=9;"));
        sess.conn.close(0u32.into(), b"done");
    }

    // 5. `RouteMode::Auto` Tier 1 Direct IP priority (wins deterministically before contacting relays).
    {
        let t0 = std::time::Instant::now();
        let sess = connect_smart(
            ConnectPlan {
                direct_targets: vec![host_addr.to_string()],
                pinned: Some(host_fp),
                relays: relays_cfg.clone(),
                route_mode: RouteMode::Auto,
                preferred_relay: None,
                transport: TransportPref::Auto { prefer_tcp: false },
            },
            &client_id,
        )
        .await
        .expect("Tier 1 direct connect should succeed");

        assert_eq!(sess.path, PathKind::DirectUdp);
        assert_eq!(sess.direct_addr, Some(host_addr));
        assert!(
            t0.elapsed() < Duration::from_millis(120),
            "LAN direct must win inside Tier 1 window"
        );
        sess.conn.close(0u32.into(), b"done");
    }

    // 6. Host forced `RelayTransport::Tcp`: registers purely via TCP (`TCP 在线`) and serves
    //    sessions over TCP on the host leg even if client connects with default `Auto`.
    {
        agent.update(HostRelaySettings {
            relays: relays_cfg.clone(),
            discovery_key: "my-private-book".into(),
            server_name: "Home Workstation".into(),
            platform: "macos".into(),
            listen_port: host_addr.port(),
            transport: RelayTransport::Tcp,
        });
        for _ in 0..40 {
            if agent
                .statuses()
                .iter()
                .any(|s| s.state == "online" && s.message == "TCP 在线")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            agent
                .statuses()
                .iter()
                .any(|s| s.state == "online" && s.message == "TCP 在线"),
            "host should report TCP 在线: {:?}",
            agent.statuses()
        );

        let sess = connect_smart(
            ConnectPlan {
                direct_targets: vec![fp_placeholder],
                pinned: Some(host_fp),
                relays: relays_cfg,
                route_mode: RouteMode::Relay,
                preferred_relay: None,
                transport: TransportPref::Tcp,
            },
            &client_id,
        )
        .await
        .expect("Host forced-TCP relay session should succeed");

        assert!(sess.path.via_tcp());
        let (mut s, mut r) = sess.conn.open_bi().await.unwrap();
        s.write_all(b"forced-host-tcp").await.unwrap();
        s.finish().unwrap();
        let resp = String::from_utf8(r.read_to_end(1024).await.unwrap()).unwrap();
        assert_eq!(resp, "len=15;direct=false;tcp=true;cap=Some(15000)");
        sess.conn.close(0u32.into(), b"done");
    }

    agent.stop();
    host_ep.close(0u32.into(), b"stop");
    host_task.abort();
    relay_live.stop();
}
