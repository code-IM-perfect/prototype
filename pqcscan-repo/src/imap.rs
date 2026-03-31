use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::scan::{ScanResult, TlsScanDetails};
use crate::tls::{tls_connect_with_group, TlsGroup};
use crate::utils::{socket_create_and_connect, Target};

async fn imap_starttls(stream: &mut tokio::net::TcpStream) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{timeout, Duration as TokioDuration};

    let read_timeout = TokioDuration::from_secs(5);
    let mut buf = [0u8; 4096];

    // Read banner
    let n = timeout(read_timeout, stream.read(&mut buf))
        .await
        .map_err(|_| "timeout reading IMAP banner".to_string())?
        .map_err(|e| format!("read error: {}", e))?;
    let banner = String::from_utf8_lossy(&buf[..n]);
    log::trace!("IMAP banner: {}", banner.trim());
    if !banner.starts_with("* OK") {
        return Err(format!("unexpected IMAP banner: {}", banner.trim()));
    }

    // Send STARTTLS
    stream
        .write_all(b"a001 STARTTLS\r\n")
        .await
        .map_err(|e| format!("write error: {}", e))?;
    let n = timeout(read_timeout, stream.read(&mut buf))
        .await
        .map_err(|_| "timeout reading STARTTLS response".to_string())?
        .map_err(|e| format!("read error: {}", e))?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    log::trace!("IMAP STARTTLS: {}", resp.trim());
    if !resp.contains("OK") {
        return Err(format!("STARTTLS rejected: {}", resp.trim()));
    }

    Ok(())
}

pub async fn imap_scan_target(
    config: &Arc<Config>,
    target: &Target,
    hybrid_algos_only: bool,
    scan_nonpqc_algos: bool,
) -> ScanResult {
    log::debug!("IMAP scan: starting scan of {}", target);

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
                protocol: "imap".to_string(), targetspec: target.clone(), addr: None,
                error: Some(err_msg), details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
            };
        }
        let (_addr, stream) = ret.unwrap();
        if addr.is_none() { addr = Some(_addr.to_string()); }

        let mut async_stream = stream;
        if let Err(e) = imap_starttls(&mut async_stream).await {
            return ScanResult::StartTls {
                protocol: "imap".to_string(), targetspec: target.clone(), addr: addr.clone(),
                error: Some(format!("IMAP STARTTLS failed: {}", e)),
                details: TlsScanDetails { pqc_supported: false, pqc_algos: None, hybrid_algos: None, nonpqc_algos: None },
            };
        }

        let mut stream = match async_stream.into_std() {
            Ok(s) => s,
            Err(e) => return ScanResult::StartTls {
                protocol: "imap".to_string(),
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
            Err(e) => { log::trace!("IMAP: {} does not support {} - {}", target, group_name, e); }
        }
    }

    ScanResult::StartTls {
        protocol: "imap".to_string(), targetspec: target.clone(), addr, error: None,
        details: TlsScanDetails { pqc_supported, pqc_algos: Some(pqc_algos), hybrid_algos: Some(hybrid_algos), nonpqc_algos: Some(nonpqc_algos) },
    }
}
