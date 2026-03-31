use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::config::Config;
use crate::scan::{ScanResult, TlsScanDetails};
use crate::tls::{tls_connect_with_group, TlsGroup};
use crate::utils::{socket_create_and_connect, Target};

const CLIENT_SSL: u32 = 0x0800;

/// Read a MySQL packet header (3 bytes length + 1 byte sequence) and payload
async fn mysql_read_packet(stream: &mut tokio::net::TcpStream) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt;
    use tokio::time::{timeout, Duration as TokioDuration};

    let read_timeout = TokioDuration::from_secs(5);

    let mut header = [0u8; 4];
    timeout(read_timeout, stream.read_exact(&mut header))
        .await
        .map_err(|_| "timeout reading MySQL packet header".to_string())?
        .map_err(|e| format!("read error: {}", e))?;

    let length = header[0] as usize | (header[1] as usize) << 8 | (header[2] as usize) << 16;

    let mut payload = vec![0u8; length];
    timeout(read_timeout, stream.read_exact(&mut payload))
        .await
        .map_err(|_| "timeout reading MySQL packet payload".to_string())?
        .map_err(|e| format!("read error: {}", e))?;

    Ok(payload)
}

/// Parse MySQL HandshakeV10 to check if server supports SSL
fn parse_handshake_v10(payload: &[u8]) -> Result<u32, String> {
    if payload.len() < 5 {
        return Err("handshake too short".to_string());
    }

    let protocol_version = payload[0];
    if protocol_version != 0x0a {
        return Err(format!("unexpected protocol version: {}", protocol_version));
    }

    let mut cursor = Cursor::new(payload);
    cursor.set_position(1);

    // Skip null-terminated server version string
    loop {
        let b = cursor.read_u8().map_err(|e| format!("read error: {}", e))?;
        if b == 0 { break; }
    }

    // Skip thread_id (4 bytes) + auth_plugin_data_part_1 (8 bytes) + filler (1 byte)
    cursor.set_position(cursor.position() + 13);

    // Read capability_flags lower 2 bytes
    let cap_lower = cursor.read_u16::<LittleEndian>().map_err(|e| format!("read error: {}", e))?;

    // Skip character_set (1 byte), status_flags (2 bytes)
    cursor.set_position(cursor.position() + 3);

    // Read capability_flags upper 2 bytes
    let cap_upper = cursor.read_u16::<LittleEndian>().map_err(|e| format!("read error: {}", e))?;

    let capability_flags = (cap_upper as u32) << 16 | cap_lower as u32;
    log::trace!("MySQL capability flags: 0x{:08x}", capability_flags);

    Ok(capability_flags)
}

/// Build MySQL SSLRequest packet (raw bytes)
fn build_ssl_request() -> Vec<u8> {
    // SSLRequest body: 32 bytes
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(&CLIENT_SSL.to_le_bytes());  // capability_flags
    body.extend_from_slice(&0u32.to_le_bytes());        // max_packet_size
    body.push(0);                                        // charset
    body.extend_from_slice(&[0u8; 23]);                 // reserved

    // MySQL packet header: 3 bytes length (LE) + 1 byte sequence (1)
    let length = body.len() as u32;
    let mut packet = Vec::with_capacity(4 + body.len());
    packet.push((length & 0xFF) as u8);
    packet.push(((length >> 8) & 0xFF) as u8);
    packet.push(((length >> 16) & 0xFF) as u8);
    packet.push(0x01); // sequence number
    packet.extend_from_slice(&body);

    packet
}

pub async fn mysql_scan_target(
    config: &Arc<Config>,
    target: &Target,
    hybrid_algos_only: bool,
    scan_nonpqc_algos: bool,
) -> ScanResult {
    log::debug!("MySQL scan: starting scan of {}", target);

    let mut pqc_supported = false;
    let mut pqc_algos: Vec<String> = vec![];
    let mut hybrid_algos: Vec<String> = vec![];
    let mut nonpqc_algos: Vec<String> = vec![];

    let mut groups_to_test: Vec<(String, &TlsGroup)> = vec![];
    for (name, group) in &config.tls_config.groups {
        if hybrid_algos_only && !group.hybrid { continue; }
        if group.pqc {
            groups_to_test.push((name.clone(), group));
        } else if scan_nonpqc_algos {
            groups_to_test.push((name.clone(), group));
        }
    }

    let mut addr: Option<String> = None;

    for (group_name, group_info) in groups_to_test {
        let ret = socket_create_and_connect(&target, config.connection_timeout).await;
        if ret.is_err() {
            let err_msg = ret.unwrap_err().to_string();
            return ScanResult::StartTls {
                protocol: "mysql".to_string(), targetspec: target.clone(), addr: None,
                error: Some(err_msg),
                details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
            };
        }
        let (_addr, stream) = ret.unwrap();
        if addr.is_none() { addr = Some(_addr.to_string()); }

        let mut async_stream = stream;

        // Step 1: Read HandshakeV10
        let handshake = match mysql_read_packet(&mut async_stream).await {
            Ok(h) => h,
            Err(e) => {
                return ScanResult::StartTls {
                    protocol: "mysql".to_string(), targetspec: target.clone(), addr: addr.clone(),
                    error: Some(format!("MySQL handshake read failed: {}", e)),
                    details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
                };
            }
        };

        // Step 2: Check SSL capability
        let caps = match parse_handshake_v10(&handshake) {
            Ok(c) => c,
            Err(e) => {
                return ScanResult::StartTls {
                    protocol: "mysql".to_string(), targetspec: target.clone(), addr: addr.clone(),
                    error: Some(format!("MySQL handshake parse failed: {}", e)),
                    details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
                };
            }
        };

        if caps & CLIENT_SSL == 0 {
            return ScanResult::StartTls {
                protocol: "mysql".to_string(), targetspec: target.clone(), addr: addr.clone(),
                error: Some("server does not support CLIENT_SSL".to_string()),
                details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
            };
        }

        // Step 3: Send SSLRequest
        {
            use tokio::io::AsyncWriteExt;
            let ssl_packet = build_ssl_request();
            if let Err(e) = async_stream.write_all(&ssl_packet).await {
                return ScanResult::StartTls {
                    protocol: "mysql".to_string(), targetspec: target.clone(), addr: addr.clone(),
                    error: Some(format!("MySQL SSLRequest failed: {}", e)),
                    details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
                };
            }
        }

        // Step 4: TLS handshake
        let mut stream = match async_stream.into_std() {
            Ok(s) => s,
            Err(e) => return ScanResult::StartTls {
                protocol: "mysql".to_string(),
                targetspec: target.clone(),
                addr: addr.clone(),
                error: Some(format!("stream conversion failed: {}", e)),
                details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
            },
        };
        stream.set_nonblocking(false).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(config.read_timeout)));

        match tls_connect_with_group(&mut stream, &target.host, group_info.group_id, &group_name, config) {
            Ok(_) => {
                if group_info.pqc && !group_info.hybrid {
                    pqc_supported = true; pqc_algos.push(group_name.clone());
                } else if group_info.pqc {
                    pqc_supported = true; hybrid_algos.push(group_name.clone());
                } else { nonpqc_algos.push(group_name.clone()); }
            }
            Err(e) => { log::trace!("MySQL: {} does not support {} - {}", target, group_name, e); }
        }
    }

    ScanResult::StartTls {
        protocol: "mysql".to_string(), targetspec: target.clone(), addr, error: None,
        details: TlsScanDetails { pqc_supported, pqc_algos: Some(pqc_algos), hybrid_algos: Some(hybrid_algos), nonpqc_algos: Some(nonpqc_algos) },
    }
}
