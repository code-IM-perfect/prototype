use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::scan::{ScanResult, TlsScanDetails};
use crate::tls::{tls_connect_with_group, TlsGroup};
use crate::utils::{socket_create_and_connect, Target};

/// Send PostgreSQL SSLRequest and check response.
/// Returns Ok(true) if server supports SSL, Ok(false) if not, Err on failure.
async fn postgres_ssl_request(stream: &mut tokio::net::TcpStream) -> Result<bool, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{timeout, Duration as TokioDuration};

    let read_timeout = TokioDuration::from_secs(5);

    // PostgreSQL SSLRequest: 8 bytes
    // length=8 (u32 BE), protocol_version=1234 (u16 BE), request_code=5679 (u16 BE)
    // Magic: 0x04d2 0x162f (1234 << 16 | 5679 = 80877103)
    let ssl_request: [u8; 8] = [
        0x00, 0x00, 0x00, 0x08, // length = 8
        0x04, 0xd2,             // protocol = 1234
        0x16, 0x2f,             // request = 5679
    ];

    stream
        .write_all(&ssl_request)
        .await
        .map_err(|e| format!("write error: {}", e))?;

    // Read 1 byte response: 'S' = SSL supported, 'N' = not supported
    let mut buf = [0u8; 1];
    let n = timeout(read_timeout, stream.read(&mut buf))
        .await
        .map_err(|_| "timeout reading PostgreSQL SSL response".to_string())?
        .map_err(|e| format!("read error: {}", e))?;

    if n == 0 {
        return Err("connection closed by server".to_string());
    }

    match buf[0] {
        b'S' => {
            log::trace!("PostgreSQL: SSL supported");
            Ok(true)
        }
        b'N' => {
            log::trace!("PostgreSQL: SSL not supported");
            Ok(false)
        }
        other => Err(format!("unexpected PostgreSQL SSL response: 0x{:02x}", other)),
    }
}

pub async fn postgres_scan_target(
    config: &Arc<Config>,
    target: &Target,
    hybrid_algos_only: bool,
    scan_nonpqc_algos: bool,
) -> ScanResult {
    log::debug!("PostgreSQL scan: starting scan of {}", target);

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
                protocol: "postgres".to_string(), targetspec: target.clone(), addr: None,
                error: Some(err_msg),
                details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
            };
        }
        let (_addr, stream) = ret.unwrap();
        if addr.is_none() { addr = Some(_addr.to_string()); }

        let mut async_stream = stream;
        match postgres_ssl_request(&mut async_stream).await {
            Ok(true) => {} // SSL supported, proceed to TLS
            Ok(false) => {
                return ScanResult::StartTls {
                    protocol: "postgres".to_string(), targetspec: target.clone(), addr: addr.clone(),
                    error: Some("server does not support SSL".to_string()),
                    details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
                };
            }
            Err(e) => {
                return ScanResult::StartTls {
                    protocol: "postgres".to_string(), targetspec: target.clone(), addr: addr.clone(),
                    error: Some(format!("SSL request failed: {}", e)),
                    details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
                };
            }
        }

        let mut stream = match async_stream.into_std() {
            Ok(s) => s,
            Err(e) => return ScanResult::StartTls {
                protocol: "postgres".to_string(),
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
            Err(e) => { log::trace!("PostgreSQL: {} does not support {} - {}", target, group_name, e); }
        }
    }

    ScanResult::StartTls {
        protocol: "postgres".to_string(), targetspec: target.clone(), addr, error: None,
        details: TlsScanDetails { pqc_supported, pqc_algos: Some(pqc_algos), hybrid_algos: Some(hybrid_algos), nonpqc_algos: Some(nonpqc_algos) },
    }
}
