use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zip::ZipArchive;

pub const ORT_RUNTIME_URL: &str =
    "https://github.com/microsoft/onnxruntime/releases/download/v1.23.2/onnxruntime-win-x64-1.23.2.zip";
pub const ORT_NUGET_URL: &str =
    "https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/1.23.2/microsoft.ml.onnxruntime.1.23.2.nupkg";

pub const EXPECTED_ORT_NUGET_SHA256: &str =
    "25fe172f7fcdf34f2b5b02c8b997f6b88abc282956849d4af4335af23d0c4e4a";
pub const EXPECTED_ORT_DLL_SHA256: &str =
    "dec964ab1ee36cc9b0ae247d13b376627992fc57dec0454354017ab8fd84f1ea";
pub const EXPECTED_ORT_PROVIDERS_DLL_SHA256: &str =
    "a2b3a50956aa75a9879c8472bc7df4f7a8072bcd2db19a1b7d988e7688f293ef";

const MAX_ORT_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

fn download_bytes(url: &str) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build();
    let resp = agent
        .get(url)
        .set("User-Agent", "syki-gate-fetch-ort/0.1")
        .call()
        .map_err(|e| format!("HTTP GET {url} failed: {e}"))?;
    let mut reader = resp.into_reader().take(MAX_ORT_ARCHIVE_BYTES + 1);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Read stream failed: {e}"))?;
    if buf.len() as u64 > MAX_ORT_ARCHIVE_BYTES {
        return Err(format!(
            "Downloaded archive exceeds maximum allowed size ({MAX_ORT_ARCHIVE_BYTES} bytes)"
        ));
    }
    Ok(buf)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn file_matches_sha256(path: &Path, expected: &str) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    sha256_hex(&bytes).eq_ignore_ascii_case(expected)
}

pub fn expected_dll_sha256(fname: &str) -> Option<&'static str> {
    if fname.eq_ignore_ascii_case("onnxruntime.dll") {
        Some(EXPECTED_ORT_DLL_SHA256)
    } else if fname.eq_ignore_ascii_case("onnxruntime_providers_shared.dll") {
        Some(EXPECTED_ORT_PROVIDERS_DLL_SHA256)
    } else {
        None
    }
}

pub fn run_fetch_ort(dest_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    let target_dir = match dest_dir {
        Some(d) => d,
        None => {
            let exe = std::env::current_exe()
                .map_err(|e| format!("current_exe failed: {e}"))?;
            exe.parent()
                .ok_or_else(|| "exe has no parent dir".to_string())?
                .to_path_buf()
        }
    };

    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("create_dir_all {}: {e}", target_dir.display()))?;

    let main_dest = target_dir.join("onnxruntime.dll");
    let prov_dest = target_dir.join("onnxruntime_providers_shared.dll");
    if file_matches_sha256(&main_dest, EXPECTED_ORT_DLL_SHA256)
        && file_matches_sha256(&prov_dest, EXPECTED_ORT_PROVIDERS_DLL_SHA256)
    {
        eprintln!(
            "[fetch-ort] Existing DLLs in {} already match expected SHA-256; skipping download.",
            target_dir.display()
        );
        return Ok(main_dest);
    }

    eprintln!("[fetch-ort] Downloading {ORT_NUGET_URL} ...");
    let (zip_bytes, is_nuget) = match download_bytes(ORT_NUGET_URL) {
        Ok(bytes) => {
            let actual_pkg_sha = sha256_hex(&bytes);
            if !actual_pkg_sha.eq_ignore_ascii_case(EXPECTED_ORT_NUGET_SHA256) {
                return Err(format!(
                    "NuGet archive SHA-256 mismatch (Fail-Closed): expected {EXPECTED_ORT_NUGET_SHA256}, actual {actual_pkg_sha}"
                ));
            }
            (bytes, true)
        }
        Err(e) => {
            eprintln!("[fetch-ort] NuGet URL unavailable ({e}); falling back to GitHub release {ORT_RUNTIME_URL} ...");
            let b = download_bytes(ORT_RUNTIME_URL)?;
            (b, false)
        }
    };

    let zip_sha = sha256_hex(&zip_bytes);
    eprintln!("[fetch-ort] Downloaded {} bytes (Archive SHA-256: {zip_sha})", zip_bytes.len());

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("Invalid ZIP archive: {e}"))?;

    let mut main_dll_path: Option<PathBuf> = None;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| format!("ZIP entry error: {e}"))?;
        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        let rel_str = rel_path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if is_nuget && !rel_str.starts_with("runtimes/win-x64/native/") {
            continue;
        }
        let Some(fname) = rel_path.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()) else {
            continue;
        };
        let Some(expected_sha) = expected_dll_sha256(&fname) else {
            continue;
        };

        let mut buf = Vec::new();
        entry
            .take(MAX_ORT_ARCHIVE_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Read {fname} from ZIP failed: {e}"))?;

        let dll_sha = sha256_hex(&buf);
        if !dll_sha.eq_ignore_ascii_case(expected_sha) {
            return Err(format!(
                "{fname} SHA-256 mismatch (Fail-Closed): expected {expected_sha}, actual {dll_sha}"
            ));
        }

        let dest = target_dir.join(&fname);
        if file_matches_sha256(&dest, expected_sha) {
            eprintln!(
                "[fetch-ort] Existing {} already matches expected SHA-256; skipping replace.",
                dest.display()
            );
            if fname.eq_ignore_ascii_case("onnxruntime.dll") {
                main_dll_path = Some(dest);
            }
            continue;
        }
        let tmp = target_dir.join(format!(".{fname}.tmp"));
        {
            let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
            f.write_all(&buf).map_err(|e| format!("write {}: {e}", tmp.display()))?;
            f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        }
        let _ = fs::remove_file(&dest);
        if let Err(e) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("rename {}: {e}", dest.display()));
        }

        eprintln!("[fetch-ort] Verified & installed {} (SHA-256: {dll_sha})", dest.display());
        if fname.eq_ignore_ascii_case("onnxruntime.dll") {
            main_dll_path = Some(dest);
        }
    }

    main_dll_path.ok_or_else(|| "onnxruntime.dll not found in downloaded archive".to_string())
}

pub fn resolve_ort_dll(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("onnxruntime.dll");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
