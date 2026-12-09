use crate::error::{Error, Result};
use crate::io::build_http_client;
use crate::model::{Finding, ScanPolicy, Severity, Verdict};
use crate::repo::hf::{
    DEFAULT_HF_BASE, HfClient, HfTarget, encode_path_segment, resolve_hf_token,
};
use chrono::{DateTime, Utc};
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, LINK, LOCATION};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;
use tokio::sync::{Mutex, Semaphore};
use url::Url;

const PAGE_LIMIT: usize = 100;
const MAX_REDIRECTS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HubSort {
    /// Top 50% by downloads (popularity) + top 50% by trendingScore (activity), deduplicated.
    Blended,
    /// Top models by 30-day downloads.
    Downloads,
    /// Top models by Hugging Face trendingScore.
    Trending,
    /// Most recently modified models.
    Recent,
}

impl FromStr for HubSort {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blended" | "mixed" | "both" => Ok(HubSort::Blended),
            "downloads" | "popularity" | "popular" => Ok(HubSort::Downloads),
            "trending" | "activity" | "trendingscore" => Ok(HubSort::Trending),
            "recent" | "lastmodified" | "latest" => Ok(HubSort::Recent),
            other => Err(format!(
                "unknown hub sort '{other}' (use blended, downloads, trending, or recent)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HubCrawlOptions {
    pub limit: usize,
    pub sort: HubSort,
    pub filter: Option<String>,
    pub concurrency: usize,
    pub skip_gated: bool,
    pub repo_timeout_secs: u64,
    pub output_jsonl: PathBuf,
    pub summary_md: Option<PathBuf>,
    pub resume: bool,
    pub policy: ScanPolicy,
    pub base_url: String,
    pub token: Option<String>,
}

impl Default for HubCrawlOptions {
    fn default() -> Self {
        let token = resolve_hf_token();
        let has_token = token.is_some();
        Self {
            limit: 1000,
            sort: HubSort::Blended,
            filter: None,
            concurrency: 6,
            skip_gated: !has_token,
            repo_timeout_secs: 45,
            output_jsonl: PathBuf::from("reports/hf-top1000.jsonl"),
            summary_md: Some(PathBuf::from("reports/hf-top1000-summary.md")),
            resume: true,
            policy: ScanPolicy::default(),
            base_url: DEFAULT_HF_BASE.into(),
            token,
        }
    }
}

fn de_gated<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match val {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => b,
        Some(serde_json::Value::String(s)) => !s.is_empty() && !s.eq_ignore_ascii_case("false"),
        _ => true,
    })
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HubRepoCandidate {
    pub id: String,
    #[serde(default)]
    pub downloads: u64,
    #[serde(default)]
    pub likes: u64,
    #[serde(default, rename = "trendingScore")]
    pub trending_score: Option<f64>,
    #[serde(default, deserialize_with = "de_gated")]
    pub gated: bool,
    #[serde(default)]
    pub private: bool,
    #[serde(skip_deserializing, default)]
    pub source_feed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubScanRecord {
    pub repo_id: String,
    pub source_feed: String,
    pub downloads: u64,
    pub likes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trending_score: Option<f64>,
    pub status: String, // "scanned" | "skipped_gated" | "error"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    pub risk_score: u8,
    pub duration_ms: u64,
    pub bytes_transferred: u64,
    pub total_artifact_bytes: u64,
    pub artifacts_scanned: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub scanned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubCrawlSummary {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub elapsed_secs: u64,
    pub sort: HubSort,
    pub filter: Option<String>,
    pub total_candidates: usize,
    pub scanned: usize,
    pub skipped_gated: usize,
    #[serde(default)]
    pub gated_partial: usize,
    pub resumed_cached: usize,
    pub errors: usize,
    pub clean: usize,
    pub advisory: usize,
    pub suspicious: usize,
    pub malicious: usize,
    pub total_bytes_transferred: u64,
    pub total_artifact_bytes: u64,
    pub rule_counts: BTreeMap<String, usize>,
    pub flagged_repos: Vec<HubScanRecord>,
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn parse_next_link(header: &str) -> Option<String> {
    for part in header.split(',') {
        let mut pieces = part.split(';');
        let url_part = pieces.next()?.trim();
        let is_next = pieces.any(|p| p.trim().eq_ignore_ascii_case("rel=\"next\""));
        if is_next && url_part.starts_with('<') && url_part.ends_with('>') {
            return Some(url_part[1..url_part.len() - 1].to_string());
        }
    }
    None
}

async fn fetch_paginated_feed(
    client: &Client,
    base_url: &str,
    token: Option<&str>,
    sort_param: &str,
    feed_label: &str,
    filter: Option<&str>,
    want: usize,
) -> Result<Vec<HubRepoCandidate>> {
    if want == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(want);
    let origin_url = Url::parse(&format!("{}/api/models", base_url.trim_end_matches('/')))
        .map_err(|e| Error::Parse {
            format: "url".into(),
            message: e.to_string(),
        })?;
    let mut next_url = origin_url.clone();
    {
        let mut qp = next_url.query_pairs_mut();
        qp.append_pair("sort", sort_param);
        qp.append_pair("direction", "-1");
        qp.append_pair("limit", &want.min(PAGE_LIMIT).to_string());
        if let Some(f) = filter {
            let trimmed = f.trim();
            if !trimmed.is_empty() {
                qp.append_pair("filter", trimmed);
            }
        }
    }

    let mut pages = 0usize;
    let max_pages = (want / PAGE_LIMIT) + 10;

    while out.len() < want && pages < max_pages {
        pages += 1;
        let mut attempt = 0u32;
        let (items, link_next) = loop {
            attempt += 1;
            let mut current_url = next_url.clone();
            let mut redirects = 0usize;
            let resp = loop {
                let mut req = client.get(current_url.clone());
                if same_origin(&origin_url, &current_url)
                    && let Some(tok) = token
                {
                    req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
                }
                let r = req.send().await?;
                let st = r.status();
                if st.is_redirection() {
                    redirects += 1;
                    if redirects > MAX_REDIRECTS {
                        return Err(Error::HttpStatus {
                            status: 310,
                            url: current_url.to_string(),
                            body: "too many redirects".into(),
                        });
                    }
                    let loc = r
                        .headers()
                        .get(LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| Error::HttpStatus {
                            status: st.as_u16(),
                            url: current_url.to_string(),
                            body: "redirect missing Location header".into(),
                        })?;
                    let resolved = current_url.join(loc).map_err(|e| Error::Parse {
                        format: "url".into(),
                        message: e.to_string(),
                    })?;
                    if !matches!(resolved.scheme(), "http" | "https") {
                        return Err(Error::Parse {
                            format: "url".into(),
                            message: format!("disallowed redirect scheme '{}'", resolved.scheme()),
                        });
                    }
                    current_url = resolved;
                    continue;
                }
                break r;
            };
            let status = resp.status();
            if (status.as_u16() == 429 || status.is_server_error()) && attempt <= 3 {
                tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
                continue;
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(Error::HttpStatus {
                    status: status.as_u16(),
                    url: current_url.to_string(),
                    body: body.chars().take(240).collect(),
                });
            }
            let link_hdr = resp
                .headers()
                .get(LINK)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_next_link)
                .and_then(|u| current_url.join(&u).ok())
                .filter(|u| matches!(u.scheme(), "http" | "https"));
            let parsed: Vec<HubRepoCandidate> = resp.json().await?;
            break (parsed, link_hdr);
        };

        if items.is_empty() {
            break;
        }
        for mut it in items {
            it.source_feed = feed_label.to_string();
            out.push(it);
            if out.len() >= want {
                break;
            }
        }
        match link_next {
            Some(u) => next_url = u,
            None => break,
        }
    }

    Ok(out)
}

/// Discovers top `limit` unique Hugging Face repositories by popularity, activity, or blended.
pub async fn discover_hub_candidates(opts: &HubCrawlOptions) -> Result<Vec<HubRepoCandidate>> {
    if opts.limit == 0 {
        return Ok(Vec::new());
    }
    let client = build_http_client()?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut combined: Vec<HubRepoCandidate> = Vec::with_capacity(opts.limit);

    // Request slightly extra per feed to absorb duplicates and optional gated skips.
    let oversample = if opts.skip_gated {
        (opts.limit as f64 * 1.25) as usize + 20
    } else {
        opts.limit + 20
    };

    let feeds: Vec<(&str, &str, usize, usize)> = match opts.sort {
        HubSort::Downloads => vec![("downloads", "popularity", oversample, opts.limit)],
        HubSort::Trending => vec![("trendingScore", "trending", oversample, opts.limit)],
        HubSort::Recent => vec![("lastModified", "recent", oversample, opts.limit)],
        HubSort::Blended => {
            let half_target = opts.limit.div_ceil(2);
            let half_fetch = oversample.div_ceil(2);
            vec![
                ("trendingScore", "trending", half_fetch, half_target),
                ("downloads", "popularity", half_fetch, opts.limit),
                ("lastModified", "recent", opts.limit / 5 + 20, opts.limit),
            ]
        }
    };

    for (sort_param, label, fetch_count, cumulative_cap) in feeds {
        if combined.len() >= opts.limit {
            break;
        }
        let batch = fetch_paginated_feed(
            &client,
            &opts.base_url,
            opts.token.as_deref(),
            sort_param,
            label,
            opts.filter.as_deref(),
            fetch_count,
        )
        .await?;
        for c in batch {
            if c.private {
                continue;
            }
            if seen.insert(c.id.clone()) {
                combined.push(c);
                if combined.len() >= cumulative_cap.min(opts.limit) {
                    break;
                }
            }
        }
    }

    Ok(combined)
}

/// Loads valid `HubScanRecord`s from a JSONL file, tolerating truncated/corrupt lines
/// (including invalid UTF-8 bytes left by a mid-write crash) and deduplicating by `repo_id`.
fn load_existing_jsonl(path: &Path) -> Result<Vec<HubScanRecord>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut records: Vec<HubScanRecord> = Vec::new();
    let mut index_by_repo: HashMap<String, usize> = HashMap::new();
    let mut raw_line = Vec::new();

    loop {
        raw_line.clear();
        let n = reader.read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        let Ok(line_str) = std::str::from_utf8(&raw_line) else {
            // Skip corrupt/truncated non-UTF-8 line from an interrupted write
            continue;
        };
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<HubScanRecord>(trimmed) {
            if let Some(&existing_idx) = index_by_repo.get(&rec.repo_id) {
                records[existing_idx] = rec;
            } else {
                index_by_repo.insert(rec.repo_id.clone(), records.len());
                records.push(rec);
            }
        }
    }
    Ok(records)
}

fn atomic_write_string(path: &Path, content: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(content.as_bytes())?;
    tmp.flush()?;
    let _ = tmp.as_file().sync_all();
    tmp.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

async fn scan_single_with_retries(
    hf: &HfClient,
    cand: &HubRepoCandidate,
    policy: &ScanPolicy,
    timeout_secs: u64,
) -> HubScanRecord {
    let started = Instant::now();
    let target = HfTarget {
        repo_id: cand.id.clone(),
        revision: "main".into(),
        file_filter: None,
    };

    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let fut = hf.scan_repo(&target, policy, None);
        match tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut).await {
            Ok(Ok((rep, _))) => {
                let total_artifact_bytes: u64 = rep.artifacts.iter().map(|a| a.size).sum();
                let has_auth_error = rep.findings.iter().any(|f| f.id == "WS-AUTH-001");
                let only_card_or_empty = rep.artifacts.iter().all(|a| a.format == "markdown");

                // Do NOT misreport a gated repo whose model/config/template artifacts all returned
                // 401/403 (leaving only 0 artifacts or a public README.md with no findings) as CLEAN!
                if has_auth_error && only_card_or_empty && rep.verdict == Verdict::Clean {
                    return HubScanRecord {
                        repo_id: cand.id.clone(),
                        source_feed: cand.source_feed.clone(),
                        downloads: cand.downloads,
                        likes: cand.likes,
                        trending_score: cand.trending_score,
                        status: "skipped_gated".into(),
                        revision: rep.revision,
                        verdict: None,
                        risk_score: 0,
                        duration_ms: rep.duration_ms,
                        bytes_transferred: rep.total_bytes_transferred,
                        total_artifact_bytes,
                        artifacts_scanned: rep.artifacts.len(),
                        findings: rep.findings,
                        error: Some("gated/auth required (401/403 on model artifacts)".into()),
                        scanned_at: Utc::now(),
                    };
                }

                return HubScanRecord {
                    repo_id: cand.id.clone(),
                    source_feed: cand.source_feed.clone(),
                    downloads: cand.downloads,
                    likes: cand.likes,
                    trending_score: cand.trending_score,
                    status: "scanned".into(),
                    revision: rep.revision,
                    verdict: Some(rep.verdict),
                    risk_score: rep.risk_score,
                    duration_ms: rep.duration_ms,
                    bytes_transferred: rep.total_bytes_transferred,
                    total_artifact_bytes,
                    artifacts_scanned: rep.artifacts.len(),
                    findings: rep.findings,
                    error: None,
                    scanned_at: Utc::now(),
                };
            }
            Ok(Err(Error::HttpStatus { status, .. }))
                if (status == 429 || status >= 500) && attempt <= 4 =>
            {
                let backoff = if status == 429 {
                    (5u64 * attempt as u64).min(30)
                } else {
                    2u64.pow(attempt)
                };
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                continue;
            }
            Ok(Err(Error::HttpStatus { status: 401 | 403, .. })) => {
                return HubScanRecord {
                    repo_id: cand.id.clone(),
                    source_feed: cand.source_feed.clone(),
                    downloads: cand.downloads,
                    likes: cand.likes,
                    trending_score: cand.trending_score,
                    status: "skipped_gated".into(),
                    revision: None,
                    verdict: None,
                    risk_score: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                    bytes_transferred: 0,
                    total_artifact_bytes: 0,
                    artifacts_scanned: 0,
                    findings: Vec::new(),
                    error: Some("gated/auth required (401/403)".into()),
                    scanned_at: Utc::now(),
                };
            }
            Ok(Err(e)) => {
                return HubScanRecord {
                    repo_id: cand.id.clone(),
                    source_feed: cand.source_feed.clone(),
                    downloads: cand.downloads,
                    likes: cand.likes,
                    trending_score: cand.trending_score,
                    status: "error".into(),
                    revision: None,
                    verdict: None,
                    risk_score: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                    bytes_transferred: 0,
                    total_artifact_bytes: 0,
                    artifacts_scanned: 0,
                    findings: Vec::new(),
                    error: Some(e.to_string()),
                    scanned_at: Utc::now(),
                };
            }
            Err(_) => {
                if attempt <= 2 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
                return HubScanRecord {
                    repo_id: cand.id.clone(),
                    source_feed: cand.source_feed.clone(),
                    downloads: cand.downloads,
                    likes: cand.likes,
                    trending_score: cand.trending_score,
                    status: "error".into(),
                    revision: None,
                    verdict: None,
                    risk_score: 0,
                    duration_ms: started.elapsed().as_millis() as u64,
                    bytes_transferred: 0,
                    total_artifact_bytes: 0,
                    artifacts_scanned: 0,
                    findings: Vec::new(),
                    error: Some(format!("timeout after {timeout_secs}s")),
                    scanned_at: Utc::now(),
                };
            }
        }
    }
}

/// Runs a polite, concurrent, resumable zero-download scan across top Hugging Face models.
pub async fn run_hub_crawl<F>(
    opts: &HubCrawlOptions,
    on_progress: F,
) -> Result<HubCrawlSummary>
where
    F: Fn(usize, usize, &HubScanRecord) + Send + Sync + 'static,
{
    let started_at = Utc::now();
    let wall = Instant::now();

    let candidates = discover_hub_candidates(opts).await?;
    let total_candidates = candidates.len();

    if let Some(parent) = opts.output_jsonl.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut all_records = if opts.resume {
        // Keep completed records on resume so previous transient/429 errors retry cleanly.
        // If `skip_gated` is false (user opted into scanning gated repos), also retry prior `skipped_gated`.
        let kept: Vec<HubScanRecord> = load_existing_jsonl(&opts.output_jsonl)?
            .into_iter()
            .filter(|r| {
                r.status == "scanned" || (opts.skip_gated && r.status == "skipped_gated")
            })
            .collect();
        // Atomically rewrite JSONL with deduplicated kept records so a crash never wipes prior progress
        let mut clean_buf = String::new();
        for rec in &kept {
            if let Ok(line) = serde_json::to_string(rec) {
                clean_buf.push_str(&line);
                clean_buf.push('\n');
            }
        }
        atomic_write_string(&opts.output_jsonl, &clean_buf)?;
        kept
    } else {
        if opts.output_jsonl.exists() {
            fs::remove_file(&opts.output_jsonl)?;
        }
        Vec::new()
    };

    let already_done: HashSet<String> = all_records.iter().map(|r| r.repo_id.clone()).collect();
    let resumed_cached = candidates
        .iter()
        .filter(|c| already_done.contains(&c.id))
        .count();

    let pending: Vec<HubRepoCandidate> = candidates
        .into_iter()
        .filter(|c| !already_done.contains(&c.id))
        .collect();

    let jsonl_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&opts.output_jsonl)?;
    let writer = Arc::new(Mutex::new(jsonl_file));
    let completed_records = Arc::new(Mutex::new(Vec::<HubScanRecord>::new()));
    let progress_cb = Arc::new(on_progress);
    let done_counter = Arc::new(std::sync::atomic::AtomicUsize::new(resumed_cached));

    let hf = Arc::new(HfClient::new(&opts.base_url, opts.token.clone())?);
    let sem = Arc::new(Semaphore::new(opts.concurrency.max(1)));
    let policy = Arc::new(opts.policy.clone());
    let skip_gated = opts.skip_gated;
    let timeout_secs = opts.repo_timeout_secs.max(1);

    let mut handles = Vec::with_capacity(pending.len());
    for cand in pending {
        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        let hf_c = hf.clone();
        let pol_c = policy.clone();
        let writer_c = writer.clone();
        let recs_c = completed_records.clone();
        let cb_c = progress_cb.clone();
        let counter_c = done_counter.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let rec = if cand.gated && skip_gated {
                HubScanRecord {
                    repo_id: cand.id.clone(),
                    source_feed: cand.source_feed.clone(),
                    downloads: cand.downloads,
                    likes: cand.likes,
                    trending_score: cand.trending_score,
                    status: "skipped_gated".into(),
                    revision: None,
                    verdict: None,
                    risk_score: 0,
                    duration_ms: 0,
                    bytes_transferred: 0,
                    total_artifact_bytes: 0,
                    artifacts_scanned: 0,
                    findings: Vec::new(),
                    error: None,
                    scanned_at: Utc::now(),
                }
            } else {
                scan_single_with_retries(&hf_c, &cand, &pol_c, timeout_secs).await
            };

            if let Ok(line) = serde_json::to_string(&rec) {
                let mut f = writer_c.lock().await;
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
            let idx = counter_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            cb_c(idx, total_candidates, &rec);
            recs_c.lock().await.push(rec);
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    all_records.extend(completed_records.lock().await.drain(..));

    let summary = build_summary(
        started_at,
        wall.elapsed().as_secs(),
        opts.sort,
        opts.filter.clone(),
        total_candidates,
        resumed_cached,
        &all_records,
    );

    if let Some(ref md_path) = opts.summary_md {
        atomic_write_string(md_path, &render_summary_markdown(&summary))?;
    }

    Ok(summary)
}

fn build_summary(
    started_at: DateTime<Utc>,
    elapsed_secs: u64,
    sort: HubSort,
    filter: Option<String>,
    total_candidates: usize,
    resumed_cached: usize,
    records: &[HubScanRecord],
) -> HubCrawlSummary {
    let mut scanned = 0usize;
    let mut skipped_gated = 0usize;
    let mut gated_partial = 0usize;
    let mut errors = 0usize;
    let mut clean = 0usize;
    let mut advisory = 0usize;
    let mut suspicious = 0usize;
    let mut malicious = 0usize;
    let mut total_bytes_transferred = 0u64;
    let mut total_artifact_bytes = 0u64;
    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut flagged_repos = Vec::new();

    for r in records {
        total_bytes_transferred = total_bytes_transferred.saturating_add(r.bytes_transferred);
        total_artifact_bytes = total_artifact_bytes.saturating_add(r.total_artifact_bytes);
        match r.status.as_str() {
            "scanned" => {
                scanned += 1;
                if r.findings.iter().any(|f| f.id == "WS-AUTH-001") {
                    gated_partial += 1;
                }
                match r.verdict {
                    Some(Verdict::Clean) => clean += 1,
                    Some(Verdict::Advisory) => advisory += 1,
                    Some(Verdict::Suspicious) => {
                        suspicious += 1;
                        flagged_repos.push(r.clone());
                    }
                    Some(Verdict::Malicious) => {
                        malicious += 1;
                        flagged_repos.push(r.clone());
                    }
                    None => {}
                }
                for f in &r.findings {
                    if f.severity >= Severity::Low {
                        *rule_counts.entry(f.id.clone()).or_insert(0) += 1;
                    }
                }
            }
            "skipped_gated" => skipped_gated += 1,
            _ => errors += 1,
        }
    }

    flagged_repos.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.downloads.cmp(&a.downloads))
            .then_with(|| a.repo_id.cmp(&b.repo_id))
    });

    HubCrawlSummary {
        started_at,
        finished_at: Utc::now(),
        elapsed_secs,
        sort,
        filter,
        total_candidates,
        scanned,
        skipped_gated,
        gated_partial,
        resumed_cached,
        errors,
        clean,
        advisory,
        suspicious,
        malicious,
        total_bytes_transferred,
        total_artifact_bytes,
        rule_counts,
        flagged_repos,
    }
}

fn fmt_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Safely truncates a UTF-8 string to at most `max_chars` Unicode scalar values.
pub(crate) fn truncate_utf8(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

/// Escapes characters that could break or inject into a GitHub Flavored Markdown table cell.
pub(crate) fn escape_md_table_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' | '\r' => out.push(' '),
            '|' => out.push_str("\\|"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '`' => out.push_str("\\`"),
            _ => out.push(ch),
        }
    }
    out
}

fn encode_md_hf_repo_url(repo_id: &str) -> String {
    let encoded_segments: Vec<String> = repo_id
        .split('/')
        .map(encode_path_segment)
        .collect();
    format!("https://huggingface.co/{}", encoded_segments.join("/"))
}

pub fn render_summary_markdown(s: &HubCrawlSummary) -> String {
    let bandwidth_savings = if s.total_artifact_bytes == 0 {
        "N/A".to_string()
    } else if s.total_bytes_transferred <= s.total_artifact_bytes {
        let pct = 100.0 * (1.0 - (s.total_bytes_transferred as f64 / s.total_artifact_bytes as f64));
        format!("**{pct:.2}% saved**")
    } else {
        "**0.00% saved**".to_string()
    };

    let mut md = String::new();
    md.push_str("# Hugging Face Hub Zero-Download Security Scan Report\n\n");
    md.push_str(&format!(
        "- **Generated:** {} (`weightscan v{}`)\n",
        s.finished_at.to_rfc3339(),
        crate::model::TOOL_VERSION
    ));
    let filter_display = escape_md_table_cell(s.filter.as_deref().unwrap_or("all"));
    md.push_str(&format!(
        "- **Selection:** top {} models (`sort={:?}`, `filter={}`)\n",
        s.total_candidates, s.sort, filter_display
    ));
    md.push_str(&format!(
        "- **Duration:** {}s | **Bandwidth:** {} transferred vs {} covered ({})\n\n",
        s.elapsed_secs,
        fmt_human_bytes(s.total_bytes_transferred),
        fmt_human_bytes(s.total_artifact_bytes),
        bandwidth_savings
    ));

    md.push_str("## Verdict Summary\n\n");
    md.push_str("| Status / Verdict | Count |\n| :--- | ---: |\n");
    md.push_str(&format!("| **CLEAN** | {} |\n", s.clean));
    md.push_str(&format!("| **ADVISORY** | {} |\n", s.advisory));
    md.push_str(&format!("| **SUSPICIOUS** | {} |\n", s.suspicious));
    md.push_str(&format!("| **MALICIOUS** | {} |\n", s.malicious));
    md.push_str(&format!("| Skipped (gated) | {} |\n", s.skipped_gated));
    if s.gated_partial > 0 {
        md.push_str(&format!(
            "| Scanned (partial gated artifacts) | {} |\n",
            s.gated_partial
        ));
    }
    md.push_str(&format!("| Errors | {} |\n\n", s.errors));

    if !s.rule_counts.is_empty() {
        md.push_str("## Rule Frequency (Low+)\n\n| Rule ID | Hits |\n| :--- | ---: |\n");
        for (rule, cnt) in &s.rule_counts {
            let safe_rule = escape_md_table_cell(rule);
            md.push_str(&format!("| `{safe_rule}` | {cnt} |\n"));
        }
        md.push('\n');
    }

    if s.flagged_repos.is_empty() {
        md.push_str("## Flagged Repositories\n\nNo `SUSPICIOUS` or `MALICIOUS` repositories found.\n");
    } else {
        md.push_str(&format!(
            "## Flagged Repositories ({})\n\n| Repo | Feed | Downloads | Verdict | Score | Rules & Summary |\n| :--- | :--- | ---: | :--- | ---: | :--- |\n",
            s.flagged_repos.len()
        ));
        for r in &s.flagged_repos {
            let v = r
                .verdict
                .map(|x| x.to_string())
                .unwrap_or_else(|| "UNKNOWN".into());
            let non_info: Vec<String> = r
                .findings
                .iter()
                .filter(|f| f.severity >= Severity::Medium)
                .map(|f| {
                    let id_safe = escape_md_table_cell(&f.id);
                    format!("`{id_safe}` ({})", f.severity)
                })
                .collect();
            let rules_cell = if non_info.is_empty() {
                "-".into()
            } else if non_info.len() > 8 {
                let shown = non_info[..8].join(", ");
                format!("{shown}, +{} more", non_info.len() - 8)
            } else {
                non_info.join(", ")
            };
            let safe_repo_label = escape_md_table_cell(&truncate_utf8(&r.repo_id, 120));
            let safe_repo_url = encode_md_hf_repo_url(&r.repo_id);
            let safe_feed = escape_md_table_cell(&r.source_feed);
            md.push_str(&format!(
                "| [{safe_repo_label}]({safe_repo_url}) | {safe_feed} | {} | **{v}** | {} | {rules_cell} |\n",
                r.downloads, r.risk_score
            ));
        }
    }

    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::model::{Category, Confidence, Location};
    use crate::template::sha256_hex;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_hub() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        let base_clone = base.clone();
        let clean = Arc::new(fixtures::build_clean_gguf());
        let evil = Arc::new(fixtures::build_gguf_with_poisoned_template_and_tail().0);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let b = base_clone.clone();
                let clean_b = clean.clone();
                let evil_b = evil.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");

                    if path.starts_with("/api/models?") && !path.contains("cursor=page2") {
                        let body = serde_json::json!([
                            {"id":"org/clean-model","downloads":50000,"likes":100,"trendingScore":42.0,"gated":false},
                            {"id":"org/gated-model","downloads":40000,"likes":80,"trendingScore":30.0,"gated":"auto"}
                        ])
                        .to_string();
                        let next_link = format!("<{b}/api/models?sort=downloads&cursor=page2>; rel=\"next\"");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nLink: {next_link}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models?") && path.contains("cursor=page2") {
                        let body = serde_json::json!([
                            {"id":"org/evil-model","downloads":30000,"likes":5,"trendingScore":12.0,"gated":false}
                        ])
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path == "/api/models/org/clean-model"
                        || path == "/api/models/org/evil-model"
                        || path == "/api/models/org/gated-model"
                    {
                        let body = serde_json::json!({"author":"org","sha":"abc123"}).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/clean-model/tree/") {
                        let body = serde_json::json!([{"type":"file","path":"m.gguf","size":clean_b.len(),"lfs":{"oid":sha256_hex(&clean_b),"size":clean_b.len()}}]).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/evil-model/tree/") {
                        let body = serde_json::json!([{"type":"file","path":"m.gguf","size":evil_b.len(),"lfs":{"oid":sha256_hex(&evil_b),"size":evil_b.len()}}]).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/api/models/org/gated-model/tree/") {
                        // Public README.md + gated weights returning 403 (exact HF gated repo behavior!)
                        let body = serde_json::json!([
                            {"type":"file","path":"README.md","size":16},
                            {"type":"file","path":"model.safetensors","size":1024}
                        ])
                        .to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.contains("/commits/") {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").await;
                    } else if path.contains("/org/gated-model/resolve/") && path.ends_with("/README.md") {
                        let body = b"# Gated Model\n\n!";
                        let head = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-15/16\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    } else if path.contains("/org/gated-model/resolve/") {
                        let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\nConnection: close\r\n\r\ngated").await;
                    } else if path.contains("/resolve/") && path.ends_with("/m.gguf") {
                        let bytes = if path.contains("evil-model") { &evil_b } else { &clean_b };
                        let total = bytes.len();
                        let range_line = req.lines().find(|l| l.to_ascii_lowercase().starts_with("range:")).unwrap_or("");
                        let spec = range_line.split_once("bytes=").map(|(_, r)| r.trim()).unwrap_or("0-0");
                        let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", "0"));
                        let start: usize = s_str.parse().unwrap_or(0);
                        let end: usize = e_str.parse::<usize>().unwrap_or(total - 1).min(total - 1);
                        let slice = &bytes[start..=end];
                        let head = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", slice.len());
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    } else {
                        let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    }
                });
            }
        });
        base
    }

    #[tokio::test]
    async fn crawls_paginated_hub_detects_malicious_skips_gated_and_resumes() {
        let base = spawn_mock_hub().await;
        let dir = TempDir::new().unwrap();
        let jsonl = dir.path().join("hub.jsonl");
        let md = dir.path().join("hub.md");

        let opts = HubCrawlOptions {
            limit: 3,
            sort: HubSort::Downloads,
            concurrency: 2,
            skip_gated: true,
            output_jsonl: jsonl.clone(),
            summary_md: Some(md.clone()),
            resume: true,
            base_url: base.clone(),
            token: None,
            ..Default::default()
        };

        let sum = run_hub_crawl(&opts, |_, _, _| {}).await.unwrap();
        assert_eq!(sum.total_candidates, 3);
        assert_eq!(sum.clean, 1);
        assert_eq!(sum.malicious, 1);
        assert_eq!(sum.skipped_gated, 1);
        assert_eq!(sum.flagged_repos[0].repo_id, "org/evil-model");
        assert!(fs::read_to_string(&md).unwrap().contains("org/evil-model"));

        // Corrupt trailing line (truncated JSON + invalid UTF-8 bytes) simulates mid-write crash!
        {
            let mut f = OpenOptions::new().append(true).open(&jsonl).unwrap();
            f.write_all(b"{\"repo_id\":\"org/partial\xff\xfe").unwrap();
        }

        // Second run with resume=true recovers cleanly from corrupt trailing line and reuses cached entries
        let sum2 = run_hub_crawl(&opts, |_, _, _| {}).await.unwrap();
        assert_eq!(sum2.resumed_cached, 3);
        assert_eq!(sum2.malicious, 1);
        assert_eq!(sum2.clean, 1);
        assert_eq!(sum2.skipped_gated, 1);

        // Third run with skip_gated=false attempts org/gated-model: README is public, weights are 403 ->
        // MUST STILL report as skipped_gated (NOT falsely CLEAN)!
        let opts_inc = HubCrawlOptions {
            skip_gated: false,
            ..opts
        };
        let sum3 = run_hub_crawl(&opts_inc, |_, _, _| {}).await.unwrap();
        assert_eq!(sum3.clean, 1, "gated repo with 403 weights must NOT be counted as clean");
        assert_eq!(sum3.skipped_gated, 1);
        assert_eq!(sum3.malicious, 1);
    }

    #[test]
    fn markdown_summary_escapes_table_cells_handles_utf8_and_zero_artifact_bytes() {
        let now = Utc::now();
        let rec = HubScanRecord {
            repo_id: "org/evil|repo[1]\n(test)日本語モデル".into(),
            source_feed: "trend|ing".into(),
            downloads: 42,
            likes: 1,
            trending_score: None,
            status: "scanned".into(),
            revision: None,
            verdict: Some(Verdict::Malicious),
            risk_score: 90,
            duration_ms: 10,
            bytes_transferred: 512,
            total_artifact_bytes: 0,
            artifacts_scanned: 0,
            findings: vec![Finding {
                id: "WS-TEST|001".into(),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: Category::TrailingPayload,
                title: "bad".into(),
                description: "bad".into(),
                location: Location::default(),
                evidence: vec![],
                remediation: None,
            }],
            error: None,
            scanned_at: now,
        };
        let summary = build_summary(now, 1, HubSort::Downloads, Some("a|b".into()), 1, 0, &[rec]);
        let md = render_summary_markdown(&summary);

        // Zero artifact bytes must show N/A rather than misleading 0.00% saved
        assert!(md.contains("(N/A)"), "md:\n{md}");
        // Pipe, brackets, newlines escaped so the Markdown table row stays intact
        assert!(md.contains(r"org/evil\|repo\[1\] (test)日本語モデル"), "md:\n{md}");
        assert!(md.contains(r"trend\|ing"), "md:\n{md}");
        assert!(md.contains(r"`WS-TEST\|001`"), "md:\n{md}");
        // Multi-byte UTF-8 truncation must never panic
        let trunc = truncate_utf8("日本語モデル名がとても長いテスト", 8);
        assert!(trunc.ends_with("..."));
    }
}
