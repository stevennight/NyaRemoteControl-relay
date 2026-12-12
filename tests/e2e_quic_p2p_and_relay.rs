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

/// Regression test for the single-relay Symmetric/Port-Translating Host <-> Cone Client deadlock:
/// * Host sits behind a stateful Symmetric NAT (`ext_to_relay` port `P_relay` != `ext_to_peers` port `P_new`).
/// * `ext_to_relay` drops all packets not from `nya-relay` (so Client probes to `host_pub_addr = P_relay` all drop).
/// * `ext_to_peers` (`P_new`, arbitrary non-sequential port) drops unsolicited inbound packets until Host first
///   sends an outbound `PunchProbe` to `client_addr`.
/// * Client must dynamically discover `P_new` from Host's inbound `PunchProbe`, complete bidirectional
///   `PunchProbe`/`PunchAck` confirmation on `P_new`, and establish direct QUIC over `P_new` without falling back to relay!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_translated_symmetric_host_punches_p2p_without_deadlock() {
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::net::UdpSocket;

    let relay = spawn_server(ServerOptions {
        listen: "127.0.0.1:0".parse().unwrap(),
        probe_port: Some(0),
        tokens: vec!["sym-test-secret".into()],
        max_session_kbps: 10_000,
    })
    .await
    .unwrap();
    let relay_real_addr = relay.listen_addr;

    // Bind host strictly on `127.0.0.1:0` so `local_p2p_addrs` is empty (forcing pure public-addr P2P punch).
    let host_id = Identity::generate().unwrap();
    let host_fp = host_id.fingerprint();
    let host_mux = MuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let host_internal_addr = host_mux.local_socket_addr();
    let host_ep = host_mux.server_endpoint(&host_id).unwrap();
    let host_task = tokio::spawn(echo_host_loop(host_ep.clone(), host_mux.clone()));

    // Simulated Symmetric NAT in front of `host_internal_addr`:
    // 1) `host_side_relay_proxy`: Host sends relay traffic here -> forwarded out from `ext_to_relay` (`P_relay`).
    // 2) `ext_to_peers` (`P_new` != `P_relay`): Host's P2P traffic to any other peer is SNAT'd through `P_new`,
    //    with a strict stateful firewall allowing inbound from `peer` ONLY after Host sent outbound to `peer`!
    // Wait: how do we intercept Host's outbound packets to `Client` when `host_mux` sends directly on localhost?
    // Put a tiny proxy on `client_nat_ext` (`C_ext`) in front of Client, OR intercept at Relay (`PunchNotify`)!
    // Even cleaner: intercept `PunchReply` / `Register` via two tiny UDP NAT sockets:
    // - `nat_for_relay` (`P_relay`): forwards `host_internal_addr <-> relay_real_addr` ONLY (drops Client packets!).
    // - `nat_for_peers` (`P_new`): forwards `host_internal_addr <-> client_proxy_addr` statefully!
    //   Wait: when Host gets `PunchNotify { client_pub_addr }`, Host sends straight from `host_internal_addr` to `client_pub_addr`.
    //   If Client ALSO sits behind a Cone NAT socket `client_cone_ext` (`C_ext`) that translates:
    //   - `client_internal <-> relay_real_addr` (via `C_ext`)
    //   - When `host_internal_addr` sends to `C_ext`, `C_ext` delivers it to `client_internal` as coming from `P_new`
    //     (via `nat_for_peers`), and `nat_for_peers` ONLY forwards `C_ext -> host_internal_addr` after `host_internal_addr`
    //     has sent at least one packet to `C_ext`!
    let nat_for_relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let nat_for_peers = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let p_relay = nat_for_relay.local_addr().unwrap();
    let p_new = nat_for_peers.local_addr().unwrap();
    assert_ne!(p_relay.port(), p_new.port());

    // Relay NAT mapping: Host configures `p_relay_inside` as its relay server!
    let host_to_relay_entry = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let host_relay_cfg_addr = host_to_relay_entry.local_addr().unwrap();

    // Forward `host_internal_addr -> host_to_relay_entry` out through `nat_for_relay -> relay_real_addr`,
    // and ONLY accept replies on `nat_for_relay` from `relay_real_addr` (strict Symmetric NAT pinhole!).
    let n_r1 = nat_for_relay.clone();
    let h_entry1 = host_to_relay_entry.clone();
    let relay_nat_up = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((n, src)) = h_entry1.recv_from(&mut buf).await {
            if src == host_internal_addr {
                let _ = n_r1.send_to(&buf[..n], relay_real_addr).await;
            }
        }
    });
    let n_r2 = nat_for_relay.clone();
    let h_entry2 = host_to_relay_entry.clone();
    let relay_nat_down = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((n, src)) = n_r2.recv_from(&mut buf).await {
            // Strict Endpoint-Dependent Filtering: drop anything not from `relay_real_addr`!
            if src == relay_real_addr {
                let _ = h_entry2.send_to(&buf[..n], host_internal_addr).await;
            }
        }
    });

    // Stateful Host Symmetric NAT peer leg (`p_new`):
    // Host punches towards `c_cone_addr`; `c_cone_sock` presents itself as `client_pub_addr` to Relay & Host,
    // and routes Host<->Client traffic through `nat_for_peers` (`p_new`) so Client genuinely sees source `p_new`
    // (NOT `p_relay` and NOT `host_internal_addr`)!
    let opened_on_host_nat: Arc<Mutex<HashSet<SocketAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    let host_to_client_pkts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let client_to_host_pkts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c_cone_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

    // Client configures `client_relay_entry` as its relay server so Client's packets to Relay ALSO go out via `c_cone_sock`!
    let client_relay_entry = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client_relay_cfg_addr = client_relay_entry.local_addr().unwrap();
    let client_real_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    // Client -> Relay entry -> out via `c_cone_sock` (`c_cone_addr`) to `relay_real_addr`.
    {
        let c_entry = client_relay_entry.clone();
        let c_cone = c_cone_sock.clone();
        let slot = client_real_addr_slot.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            while let Ok((n, client_src)) = c_entry.recv_from(&mut buf).await {
                *slot.lock().unwrap() = Some(client_src);
                let _ = c_cone.send_to(&buf[..n], relay_real_addr).await;
            }
        });
    }

    // Inbound on `c_cone_sock`:
    // * From `relay_real_addr` -> deliver back to Client via `client_relay_entry`.
    // * From `host_internal_addr` -> Host just punched out to `c_cone_addr`! Record pinhole on Host NAT
    //   and deliver to Client FROM `nat_for_peers` (`p_new`)!
    {
        let c_entry = client_relay_entry.clone();
        let c_cone = c_cone_sock.clone();
        let n_peers = nat_for_peers.clone();
        let slot = client_real_addr_slot.clone();
        let opened = opened_on_host_nat.clone();
        let h2c = host_to_client_pkts.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            while let Ok((n, src)) = c_cone.recv_from(&mut buf).await {
                let Some(client_real) = *slot.lock().unwrap() else { continue };
                if src == relay_real_addr {
                    let _ = c_entry.send_to(&buf[..n], client_real).await;
                } else if src == host_internal_addr {
                    opened.lock().unwrap().insert(client_real);
                    h2c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = n_peers.send_to(&buf[..n], client_real).await;
                }
            }
        });
    }

    // Inbound on `nat_for_peers` (`p_new`) from Client:
    // ONLY forwarded to `host_internal_addr` (via `c_cone_sock` so Host sees `c_cone_addr`) if Host already opened pinhole!
    {
        let n_peers = nat_for_peers.clone();
        let c_cone = c_cone_sock.clone();
        let opened = opened_on_host_nat.clone();
        let c2h = client_to_host_pkts.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            while let Ok((n, src)) = n_peers.recv_from(&mut buf).await {
                if opened.lock().unwrap().contains(&src) {
                    c2h.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = c_cone.send_to(&buf[..n], host_internal_addr).await;
                }
            }
        });
    }

    let agent = HostRelayAgent::spawn(
        host_mux.clone(),
        host_id.clone(),
        HostRelaySettings {
            relays: vec![RelayNodeConfig {
                server: host_relay_cfg_addr.to_string(),
                token: "sym-test-secret".into(),
                enabled: true,
            }],
            discovery_key: String::new(),
            server_name: "SymNAT Office PC".into(),
            platform: "windows".into(),
            listen_port: host_internal_addr.port(),
            transport: RelayTransport::Udp,
        },
    );

    for _ in 0..40 {
        if agent.statuses().iter().any(|s| s.state == "online") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(agent.statuses()[0].state, "online");

    let client_id = Identity::generate().unwrap();
    let sess = connect_smart(
        ConnectPlan {
            direct_targets: vec![format_fp_address(&host_fp)],
            pinned: Some(host_fp),
            relays: vec![RelayNodeConfig {
                server: client_relay_cfg_addr.to_string(),
                token: "sym-test-secret".into(),
                enabled: true,
            }],
            route_mode: RouteMode::P2p,
            preferred_relay: None,
            transport: TransportPref::Udp,
        },
        &client_id,
    )
    .await
    .expect("Port-translated Symmetric Host <-> Cone Client P2P must succeed");

    // Must NOT fall back to relay — must connect directly to Host's translated port `p_new`!
    assert!(
        !sess.path.is_relayed(),
        "expected direct P2P hole-punched path, got {:?}",
        sess.path
    );
    assert_eq!(sess.conn.remote_address().port(), p_new.port());

    let (mut s, mut r) = sess.conn.open_bi().await.unwrap();
    s.write_all(b"punched-translated-port").await.unwrap();
    s.finish().unwrap();
    let resp = String::from_utf8(r.read_to_end(1024).await.unwrap()).unwrap();
    assert!(resp.starts_with("len=23;"));
    assert!(
        host_to_client_pkts.load(std::sync::atomic::Ordering::Relaxed) >= 4
            && client_to_host_pkts.load(std::sync::atomic::Ordering::Relaxed) >= 4,
        "all QUIC & punch packets must flow bidirectionally over translated port p_new"
    );

    sess.conn.close(0u32.into(), b"done");
    agent.stop();
    host_ep.close(0u32.into(), b"stop");
    host_task.abort();
    relay_nat_up.abort();
    relay_nat_down.abort();
    relay.stop();
}

/// Regression test for Multi-Relay Cross-Poisoning + Dual-Stack `[::]:0` Relay Normalization:
/// * Relay A has Host registered via **TCP only (`NatHint::TcpOnly`)** (simulating host-side UDP blocked to Relay A),
///   while Client CAN reach Relay A over UDP (so Relay A immediately returns `PunchReply { host_nat_hint: TcpOnly }`!).
/// * Relay B listens on dual-stack `[::]:0` and has Host registered via **UDP** (with simulated 80ms WAN RTT on UDP).
/// * Verify `connect_smart` does NOT prematurely abort P2P at 300ms due to Relay A's `TcpOnly` hint,
///   unwraps `[::ffff:127.0.0.1]` cleanly on Relay B, and succeeds via P2P without falling back to relay!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_relay_tcp_only_node_does_not_poison_healthy_dual_stack_p2p_relay() {
    let relay_a = spawn_server(ServerOptions {
        listen: "127.0.0.1:0".parse().unwrap(),
        probe_port: Some(0),
        tokens: vec!["multi-secret".into()],
        max_session_kbps: 10_000,
    })
    .await
    .unwrap();

    // Relay B bound on dual-stack `[::]:0` (if IPv6 is enabled on test runner, else `127.0.0.1:0`).
    let relay_b = match spawn_server(ServerOptions {
        listen: "[::]:0".parse().unwrap(),
        probe_port: None,
        tokens: vec!["multi-secret".into()],
        max_session_kbps: 10_000,
    })
    .await
    {
        Ok(r) => r,
        Err(_) => {
            spawn_server(ServerOptions {
                listen: "127.0.0.1:0".parse().unwrap(),
                probe_port: None,
                tokens: vec!["multi-secret".into()],
                max_session_kbps: 10_000,
            })
            .await
            .unwrap()
        }
    };
    let relay_b_v4 = std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), relay_b.listen_addr.port());

    // Proxy for Host -> Relay A that forwards TCP (`NYARLY1`) and drops all UDP (forcing Host into `TcpOnly` on Relay A!).
    let tcp_only_proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_a_addr = tcp_only_proxy.local_addr().unwrap();
    // Hold the same UDP port open and blackhole all packets so Host UDP registration fails deterministically.
    let _udp_blackhole = tokio::net::UdpSocket::bind(proxy_a_addr).await.unwrap();
    let relay_a_real = relay_a.listen_addr;
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = tcp_only_proxy.accept().await {
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(relay_a_real).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });

    // Delayed UDP proxy (90ms each way -> ~180ms RTT) in front of Client -> Relay B so Relay A's
    // `TcpOnly` reply arrives at Client ~175ms BEFORE Relay B's healthy `PunchReply`!
    let slow_b_client_sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let slow_b_addr = slow_b_client_sock.local_addr().unwrap();
    let slow_b_task = {
        let front = slow_b_client_sock.clone();
        let back = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_slot = std::sync::Arc::new(std::sync::Mutex::new(None::<std::net::SocketAddr>));
        let f1 = front.clone();
        let b1 = back.clone();
        let s1 = client_slot.clone();
        let up = tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            while let Ok((n, src)) = f1.recv_from(&mut buf).await {
                *s1.lock().unwrap() = Some(src);
                let pkt = buf[..n].to_vec();
                let b = b1.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    let _ = b.send_to(&pkt, relay_b_v4).await;
                });
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            while let Ok((n, _)) = back.recv_from(&mut buf).await {
                let Some(c) = *client_slot.lock().unwrap() else { continue };
                let pkt = buf[..n].to_vec();
                let f = front.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    let _ = f.send_to(&pkt, c).await;
                });
            }
            up.abort();
        })
    };

    let host_id = Identity::generate().unwrap();
    let host_fp = host_id.fingerprint();
    let host_mux = MuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let host_addr = host_mux.local_socket_addr();
    let host_ep = host_mux.server_endpoint(&host_id).unwrap();
    let host_task = tokio::spawn(echo_host_loop(host_ep.clone(), host_mux.clone()));

    let agent = HostRelayAgent::spawn(
        host_mux.clone(),
        host_id.clone(),
        HostRelaySettings {
            relays: vec![
                RelayNodeConfig {
                    server: proxy_a_addr.to_string(),
                    token: "multi-secret".into(),
                    enabled: true,
                },
                RelayNodeConfig {
                    server: relay_b_v4.to_string(),
                    token: "multi-secret".into(),
                    enabled: true,
                },
            ],
            discovery_key: String::new(),
            server_name: "MultiRelay Host".into(),
            platform: "macos".into(),
            listen_port: host_addr.port(),
            transport: RelayTransport::Auto,
        },
    );

    // Wait until BOTH Relay A (TCP fallback takes ~3.3s) and Relay B (UDP immediate) are online!
    for _ in 0..100 {
        let st = agent.statuses();
        if st.len() == 2 && st.iter().all(|s| s.state == "online") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let st = agent.statuses();
    assert_eq!(st[0].state, "online");
    assert!(st[0].message.contains("TCP"), "Relay A must be TCP online: {:?}", st[0]);
    assert_eq!(st[1].state, "online");
    assert!(st[1].message.contains("UDP"), "Relay B must be UDP online: {:?}", st[1]);

    // Client queries Relay A (fast 1ms UDP -> returns `TcpOnly` immediately!) + Relay B (180ms RTT UDP -> returns real `host_pub_addr`).
    let client_id = Identity::generate().unwrap();
    let sess = connect_smart(
        ConnectPlan {
            direct_targets: vec![format_fp_address(&host_fp)],
            pinned: Some(host_fp),
            relays: vec![
                RelayNodeConfig {
                    server: relay_a_real.to_string(),
                    token: "multi-secret".into(),
                    enabled: true,
                },
                RelayNodeConfig {
                    server: slow_b_addr.to_string(),
                    token: "multi-secret".into(),
                    enabled: true,
                },
            ],
            route_mode: RouteMode::P2p,
            preferred_relay: None,
            transport: TransportPref::Auto { prefer_tcp: false },
        },
        &client_id,
    )
    .await
    .expect("Multi-relay P2P must succeed via healthy Relay B despite Relay A being TcpOnly");

    assert!(
        !sess.path.is_relayed(),
        "Relay A TcpOnly must NOT poison Relay B's P2P hole-punch; got {:?}",
        sess.path
    );
    let (mut s, mut r) = sess.conn.open_bi().await.unwrap();
    s.write_all(b"multi-relay-p2p-ok").await.unwrap();
    s.finish().unwrap();
    let resp = String::from_utf8(r.read_to_end(1024).await.unwrap()).unwrap();
    assert!(resp.starts_with("len=18;"));

    sess.conn.close(0u32.into(), b"done");
    agent.stop();
    host_ep.close(0u32.into(), b"stop");
    host_task.abort();
    proxy_task.abort();
    slow_b_task.abort();
    relay_a.stop();
    relay_b.stop();
}
