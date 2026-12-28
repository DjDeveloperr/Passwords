//! Cached, privacy-aware website favicon fetcher and GPU-friendly `64×64` texture manager.
//!
//! Design choices for low GPU & network overhead:
//! - Every favicon is normalized to at most `64×64` RGBA (<= 16 KiB) so Rune packs all site
//!   icons onto shared fixed-size GPU atlas pages rather than allocating standalone textures.
//! - Private/local hosts (`localhost`, `*.local`, `*.lan`, raw IPs) are never queried over the
//!   network.
//! - Icons are cached on disk in `~/.cache/passwords/favicons/<host>.png` (30-day TTL) with
//!   a 24-hour `.miss` cache for unreachable domains, fetched by at most 4 background workers.
//! - Each decoded icon is classified once (`FullBleed`, `LightPlate`, `NeutralPlate`) so dark
//!   brand marks stay crisp in Dark Mode while opaque square icons render full-bleed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use cupertino_kit::{IconBackdrop, classify_icon_backdrop};
use image::imageops::FilterType;
use rune::{Pixels, Waker};

const MAX_ICON_PX: u32 = 64;
const MIN_ICON_PX: u32 = 16;
const MAX_DOWNLOAD_BYTES: usize = 256 * 1024;
const MAX_WORKERS: usize = 4;
const CACHE_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const MISS_TTL: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone)]
pub struct CachedFavicon {
    pub pixels: Pixels,
    pub backdrop: IconBackdrop,
}

struct DecodedFavicon {
    host: String,
    icon: Option<CachedFavicon>,
}

/// Manages in-memory Rune `Pixels`, on-disk PNG cache, and bounded background fetching.
pub struct FaviconStore {
    cache_dir: Option<PathBuf>,
    icons: HashMap<String, Option<CachedFavicon>>,
    queued: HashSet<String>,
    queue: Arc<Mutex<VecDeque<String>>>,
    active_workers: Arc<AtomicUsize>,
    tx: Sender<DecodedFavicon>,
    rx: Receiver<DecodedFavicon>,
    waker: Option<Waker>,
}

impl FaviconStore {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let cache_dir = dirs::cache_dir().map(|d| d.join("passwords").join("favicons"));
        Self {
            cache_dir,
            icons: HashMap::new(),
            queued: HashSet::new(),
            queue: Arc::new(Mutex::new(VecDeque::new())),
            active_workers: Arc::new(AtomicUsize::new(0)),
            tx,
            rx,
            waker: None,
        }
    }

    pub fn set_waker(&mut self, waker: Waker) {
        self.waker = Some(waker);
    }

    /// Look up an already-loaded favicon for any raw URL or domain string.
    pub fn get(&self, raw_domain: &str) -> Option<&CachedFavicon> {
        let host = normalize_favicon_host(raw_domain)?;
        self.icons.get(&host)?.as_ref()
    }

    /// Drain newly decoded favicons from background workers. Returns `true` if any arrived.
    pub fn drain(&mut self) -> bool {
        let mut changed = false;
        while let Ok(res) = self.rx.try_recv() {
            self.queued.remove(&res.host);
            if res.icon.is_some() {
                changed = true;
            }
            self.icons.insert(res.host, res.icon);
        }
        changed
    }

    /// Ensure favicons are loaded (from disk cache immediately, or queued for background fetch
    /// when `allow_network` is true).
    pub fn prefetch<I, S>(&mut self, domains: I, allow_network: bool)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut newly_queued = 0usize;
        for raw in domains {
            let Some(host) = normalize_favicon_host(raw.as_ref()) else {
                continue;
            };
            if self.icons.contains_key(&host) || self.queued.contains(&host) {
                continue;
            }

            if let Some(dir) = &self.cache_dir {
                match read_disk_cache(dir, &host) {
                    DiskLookup::Hit(icon) => {
                        self.icons.insert(host, Some(icon));
                        continue;
                    }
                    DiskLookup::Miss => {
                        self.icons.insert(host, None);
                        continue;
                    }
                    DiskLookup::Absent => {}
                }
            }

            if !allow_network {
                continue;
            }

            self.queued.insert(host.clone());
            if let Ok(mut q) = self.queue.lock() {
                q.push_back(host);
                newly_queued += 1;
            }
        }

        if newly_queued > 0 {
            self.spawn_workers();
        }
    }

    fn spawn_workers(&self) {
        while self.active_workers.load(Ordering::Acquire) < MAX_WORKERS {
            let has_work = self.queue.lock().map(|q| !q.is_empty()).unwrap_or(false);
            if !has_work {
                break;
            }
            let prev = self.active_workers.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_WORKERS {
                self.active_workers.fetch_sub(1, Ordering::AcqRel);
                break;
            }

            let queue = Arc::clone(&self.queue);
            let active = Arc::clone(&self.active_workers);
            let tx = self.tx.clone();
            let waker = self.waker.clone();
            let cache_dir = self.cache_dir.clone();

            std::thread::spawn(move || {
                let client = reqwest::blocking::Client::builder()
                    .timeout(Duration::from_secs(4))
                    .connect_timeout(Duration::from_secs(3))
                    .redirect(reqwest::redirect::Policy::limited(3))
                    .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15")
                    .build()
                    .ok();

                loop {
                    let host = match queue.lock().ok().and_then(|mut q| q.pop_front()) {
                        Some(h) => h,
                        None => break,
                    };

                    let icon = client
                        .as_ref()
                        .and_then(|c| fetch_and_cache_icon(c, cache_dir.as_deref(), &host));
                    let _ = tx.send(DecodedFavicon { host, icon });
                    if let Some(w) = &waker {
                        w();
                    }
                }
                active.fetch_sub(1, Ordering::AcqRel);
            });
        }
    }
}

/// Normalizes a domain/URL into a safe public hostname suitable for favicon lookup & caching.
/// Returns `None` for empty strings, raw IP addresses, or private/local hostnames.
pub fn normalize_favicon_host(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    if let Some((before_slash, _)) = s.split_once('/') {
        s = before_slash.to_string();
    }
    if let Some((_, after_at)) = s.rsplit_once('@') {
        s = after_at.to_string();
    }
    if s.starts_with('[') {
        return None; // IPv6 literal
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    let host = s.trim_start_matches("www.").trim_end_matches('.');
    if host.is_empty() || host.len() > 180 || !host.contains('.') {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    if host.contains("..") || host.starts_with('.') || host.starts_with('-') {
        return None;
    }
    const PRIVATE_TLDS: &[&str] = &[
        ".local",
        ".lan",
        ".home",
        ".internal",
        ".localhost",
        ".arpa",
        ".localdomain",
    ];
    if PRIVATE_TLDS.iter().any(|tld| host.ends_with(tld)) {
        return None;
    }
    Some(host.to_string())
}

enum DiskLookup {
    Hit(CachedFavicon),
    Miss,
    Absent,
}

fn read_disk_cache(dir: &Path, host: &str) -> DiskLookup {
    let png_path = dir.join(format!("{host}.png"));
    if is_fresh(&png_path, CACHE_TTL)
        && let Ok(bytes) = std::fs::read(&png_path)
        && let Some(icon) = decode_favicon_bytes(&bytes)
    {
        return DiskLookup::Hit(icon);
    }

    let miss_path = dir.join(format!("{host}.miss"));
    if is_fresh(&miss_path, MISS_TTL) {
        return DiskLookup::Miss;
    }

    DiskLookup::Absent
}

fn is_fresh(path: &Path, ttl: Duration) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age < ttl)
        .unwrap_or(false)
}

fn fetch_and_cache_icon(
    client: &reqwest::blocking::Client,
    cache_dir: Option<&Path>,
    host: &str,
) -> Option<CachedFavicon> {
    // 1. Direct high-res Apple touch icon (zero third-party contact)
    // 2. High-res 128px PNG fallback for sites without an apple-touch-icon
    // 3. DuckDuckGo ICO fallback
    let candidates = [
        format!("https://{host}/apple-touch-icon.png"),
        format!("https://www.google.com/s2/favicons?domain={host}&sz=128"),
        format!("https://icons.duckduckgo.com/ip3/{host}.ico"),
    ];

    for (idx, url) in candidates.iter().enumerate() {
        let Some(bytes) = download_limited(client, url) else {
            continue;
        };
        let Some((w, h, rgba, backdrop)) = decode_and_normalize(&bytes) else {
            continue;
        };
        // Skip tiny 16px generic placeholder icons when we still have a higher-res fallback.
        if idx == 0 && w.max(h) < 32 {
            continue;
        }
        if let Some(dir) = cache_dir {
            save_disk_png(dir, host, w, h, &rgba);
        }
        return Some(CachedFavicon {
            pixels: Pixels::from_rgba(w, h, rgba),
            backdrop,
        });
    }

    if let Some(dir) = cache_dir {
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::write(dir.join(format!("{host}.miss")), b"");
    }
    None
}

fn download_limited(client: &reqwest::blocking::Client, url: &str) -> Option<Vec<u8>> {
    let resp = client.get(url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut buf = Vec::with_capacity(8192);
    let mut limited = resp.take((MAX_DOWNLOAD_BYTES + 1) as u64);
    limited.read_to_end(&mut buf).ok()?;
    if buf.is_empty() || buf.len() > MAX_DOWNLOAD_BYTES {
        return None;
    }
    Some(buf)
}

fn decode_favicon_bytes(bytes: &[u8]) -> Option<CachedFavicon> {
    let (w, h, rgba, backdrop) = decode_and_normalize(bytes)?;
    Some(CachedFavicon {
        pixels: Pixels::from_rgba(w, h, rgba),
        backdrop,
    })
}

fn decode_and_normalize(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>, IconBackdrop)> {
    let img = image::load_from_memory(bytes).ok()?;
    let (w, h) = (img.width(), img.height());
    if w < MIN_ICON_PX || h < MIN_ICON_PX || w > 2048 || h > 2048 {
        return None;
    }
    let img = if w > MAX_ICON_PX || h > MAX_ICON_PX {
        img.resize(MAX_ICON_PX, MAX_ICON_PX, FilterType::Lanczos3)
    } else {
        img
    };
    let rgba = img.to_rgba8();
    let (nw, nh) = rgba.dimensions();
    let raw = rgba.into_raw();
    let backdrop = classify_icon_backdrop(nw, nh, &raw);
    Some((nw, nh, raw, backdrop))
}

fn save_disk_png(dir: &Path, host: &str, w: u32, h: u32, rgba: &[u8]) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let Some(img) = image::RgbaImage::from_raw(w, h, rgba.to_vec()) else {
        return;
    };
    let tmp = dir.join(format!(".{host}.tmp"));
    let dest = dir.join(format!("{host}.png"));
    if img.save_with_format(&tmp, image::ImageFormat::Png).is_ok() {
        let _ = std::fs::rename(&tmp, &dest);
        let _ = std::fs::remove_file(dir.join(format!("{host}.miss")));
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host_filters_private_and_extracts_public() {
        assert_eq!(
            normalize_favicon_host("https://www.GitHub.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_favicon_host("console.aws.amazon.com:443/iam").as_deref(),
            Some("console.aws.amazon.com")
        );
        assert_eq!(normalize_favicon_host("localhost:8080"), None);
        assert_eq!(normalize_favicon_host("192.168.1.1"), None);
        assert_eq!(normalize_favicon_host("router.local"), None);
        assert_eq!(normalize_favicon_host("../etc/passwd"), None);
    }

    #[test]
    #[ignore = "live network test that warms ~/.cache/passwords/favicons/ for demo sites"]
    fn warm_mock_favicons_cache() {
        let dir = dirs::cache_dir()
            .expect("cache_dir")
            .join("passwords")
            .join("favicons");
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(6))
            .connect_timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15")
            .build()
            .unwrap();
        let hosts = [
            "icloud.com",
            "aws.amazon.com",
            "cloudflare.com",
            "github.com",
            "linear.app",
            "netflix.com",
            "stripe.com",
        ];
        for host in hosts {
            let icon = fetch_and_cache_icon(&client, Some(&dir), host);
            println!(
                "{host:18} -> {}",
                match &icon {
                    Some(c) => format!("{:?} {:?}", c.pixels.size(), c.backdrop),
                    None => "MISS".into(),
                }
            );
            assert!(icon.is_some(), "expected favicon for {host}");
        }
    }
}
