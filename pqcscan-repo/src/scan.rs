use crate::Target;
use chrono::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::ssh::ssh_scan_target;
use crate::tls::tls_scan_target;
use crate::Config;

#[derive(Serialize, Deserialize, Clone)]
pub struct TlsScanDetails {
    pub pqc_supported: bool,
    pub pqc_algos: Option<Vec<String>>,
    pub hybrid_algos: Option<Vec<String>>,
    pub nonpqc_algos: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Clone)]
pub enum ScanResult {
    Ssh {
        targetspec: Target,
        addr: Option<String>,
        error: Option<String>,
        pqc_supported: bool,
        pqc_algos: Option<Vec<String>>,
        nonpqc_algos: Option<Vec<String>>,
    },
    Tls {
        targetspec: Target,
        addr: Option<String>,
        error: Option<String>,
        pqc_supported: bool,
        pqc_algos: Option<Vec<String>>,
        hybrid_algos: Option<Vec<String>>,
        nonpqc_algos: Option<Vec<String>>,
    },
    StartTls {
        protocol: String,
        targetspec: Target,
        addr: Option<String>,
        error: Option<String>,
        details: TlsScanDetails,
    },
    Done,
}

impl ScanResult {
    pub fn protocol_name(&self) -> &str {
        match self {
            ScanResult::Ssh { .. } => "ssh",
            ScanResult::Tls { .. } => "tls",
            ScanResult::StartTls { protocol, .. } => protocol.as_str(),
            ScanResult::Done => "done",
        }
    }

    pub fn pqc_supported(&self) -> bool {
        match self {
            ScanResult::Ssh { pqc_supported, .. } => *pqc_supported,
            ScanResult::Tls { pqc_supported, .. } => *pqc_supported,
            ScanResult::StartTls { details, .. } => details.pqc_supported,
            ScanResult::Done => false,
        }
    }

    pub fn error(&self) -> Option<&str> {
        match self {
            ScanResult::Ssh { error, .. } => error.as_deref(),
            ScanResult::Tls { error, .. } => error.as_deref(),
            ScanResult::StartTls { error, .. } => error.as_deref(),
            ScanResult::Done => None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Scan {
    pub results: Vec<ScanResult>,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub version: String,
    pub scan_type: ScanType,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub enum ScanType {
    Ssh,
    Tls,
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Postgres,
    Mysql,
}

impl std::fmt::Display for ScanType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanType::Ssh => write!(f, "ssh"),
            ScanType::Tls => write!(f, "tls"),
            ScanType::Smtp => write!(f, "smtp"),
            ScanType::Imap => write!(f, "imap"),
            ScanType::Pop3 => write!(f, "pop3"),
            ScanType::Ftp => write!(f, "ftp"),
            ScanType::Postgres => write!(f, "postgres"),
            ScanType::Mysql => write!(f, "mysql"),
        }
    }
}

pub struct ScanOptions {
    pub num_threads: usize,
    pub targets: Vec<Target>,
    pub scan_type: Option<ScanType>,
    pub scan_hybrid_algos_only: bool,
    pub scan_nonpqc_algos: bool,
}

pub async fn scan_runner(config: Arc<Config>, scan: ScanOptions) -> Scan {
    log::debug!("Scan runner initialized");
    let (tx, rx_orig) = async_channel::unbounded();
    let (results_tx_orig, results_rx) = async_channel::unbounded();
    let targets_cnt = scan.targets.len();

    /* no need to have more threads than targets */
    let mut num_threads = scan.num_threads;
    if num_threads > targets_cnt {
        num_threads = targets_cnt;
        log::debug!(
            "Adjusted thread count to {} (matching target count)",
            num_threads
        );
    }

    let start_time = Utc::now();
    log::info!(
        "Scan started at {}",
        start_time.format("%Y-%m-%d %H:%M:%S UTC")
    );

    /* send all targets into the channel and end with
     * empty targets as a signal for the tasks to exit
     * cleanly. */
    log::debug!("Queuing {} targets for scanning", targets_cnt);
    for target in scan.targets {
        log::trace!("Sending {}", target);
        if let Err(_) = tx.send(target).await {
            log::error!("thread dropped");
        }
    }
    for _ in 0..num_threads {
        if let Err(_) = tx
            .send(Target {
                host: "".to_string(),
                port: 0,
            })
            .await
        {
            log::error!("Thread dropped");
        }
    }

    log::debug!("Spawning {} scan threads", num_threads);
    for no in 1..num_threads + 1 {
        log::trace!("Spawning Scan Thread {}", no);

        let rx = rx_orig.clone();
        let results_tx = results_tx_orig.clone();
        let config = config.clone();
        let scan_type = scan.scan_type.clone().unwrap();
        let hybrid_only = scan.scan_hybrid_algos_only;
        let nonpqc = scan.scan_nonpqc_algos;
        tokio::spawn(async move {
            loop {
                while let Ok(target) = rx.recv().await {
                    /* empty host for a Target means we are asked to quit */
                    if target.host.len() == 0 {
                        log::trace!("Exit requested for Scan Thread {}", no);
                        let _ = results_tx.send(ScanResult::Done).await;
                        break;
                    }

                    log::debug!("Thread {} scanning target: {}", no, target);
                    let result = match scan_type {
                        ScanType::Tls => {
                            tls_scan_target(&config, &target, hybrid_only, nonpqc).await
                        }
                        ScanType::Ssh => ssh_scan_target(&config, &target).await,
                        ScanType::Smtp => {
                            crate::smtp::smtp_scan_target(&config, &target, hybrid_only, nonpqc)
                                .await
                        }
                        ScanType::Imap => {
                            crate::imap::imap_scan_target(&config, &target, hybrid_only, nonpqc)
                                .await
                        }
                        ScanType::Pop3 => {
                            crate::pop3::pop3_scan_target(&config, &target, hybrid_only, nonpqc)
                                .await
                        }
                        ScanType::Ftp => {
                            crate::ftp::ftp_scan_target(&config, &target, hybrid_only, nonpqc)
                                .await
                        }
                        ScanType::Postgres => {
                            crate::postgres::postgres_scan_target(
                                &config, &target, hybrid_only, nonpqc,
                            )
                            .await
                        }
                        ScanType::Mysql => {
                            crate::mysql::mysql_scan_target(
                                &config, &target, hybrid_only, nonpqc,
                            )
                            .await
                        }
                    };
                    let _ = results_tx.send(result).await;
                }

                log::trace!("Exiting Scan Thread {}", no);
                break;
            }
        });
    }

    log::debug!("Collecting scan results from all threads");
    let mut results: Vec<ScanResult> = vec![];
    let mut completed_scans = 0;

    while let Ok(result) = results_rx.recv().await {
        match result {
            ScanResult::Done => {
                num_threads -= 1;
                log::debug!("Thread completed. {} thread(s) remaining", num_threads);
                if num_threads == 0 {
                    break;
                }
            }
            _ => {
                completed_scans += 1;
                if completed_scans % 10 == 0 {
                    log::info!("Progress: {} scans completed", completed_scans);
                }
                results.push(result);
            }
        }
    }

    let end_time = Utc::now();
    log::info!(
        "Scan finished at {}",
        end_time.format("%Y-%m-%d %H:%M:%S UTC")
    );
    log::info!("Total scans completed: {}", completed_scans);

    let scan = Scan {
        results: results,
        start_time: start_time,
        end_time: Utc::now(),
        version: clap::crate_version!().to_string(),
        scan_type: scan.scan_type.unwrap(),
    };

    log::info!("Done scanning. All threads exited.");

    return scan;
}
