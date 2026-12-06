use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

pub const ORT_RUNTIME_URL: &str =
    "https://github.com/microsoft/onnxruntime/releases/download/v1.23.2/onnxruntime-win-x64-1.23.2.zip";
pub const ORT_NUGET_URL: &str =
    "https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/1.23.2/microsoft.ml.onnxruntime.1.23.2.nupkg";

fn download_bytes(url: &str) -> Result<Vec<u8>, String> {
    let resp = ureq::get(url)
        .set("User-Agent", "syki-gate-fetch-ort/0.1")
        .call()
        .map_err(|e| format!("HTTP GET {url} failed: {e}"))?;
    let mut reader = resp.into_reader();
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Read stream failed: {e}"))?;
    Ok(buf)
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

    eprintln!("[fetch-ort] Downloading {ORT_RUNTIME_URL} ...");
    let (zip_bytes, is_nuget) = match download_bytes(ORT_RUNTIME_URL) {
        Ok(b) => (b, false),
        Err(e) => {
            eprintln!("[fetch-ort] Primary URL unavailable ({e}); falling back to official NuGet {ORT_NUGET_URL} ...");
            (download_bytes(ORT_NUGET_URL)?, true)
        }
    };

    let mut zip_hasher = Sha256::new();
    zip_hasher.update(&zip_bytes);
    let zip_sha = format!("{:x}", zip_hasher.finalize());
    eprintln!("[fetch-ort] Downloaded {} bytes (Archive SHA-256: {zip_sha})", zip_bytes.len());

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("Invalid ZIP archive: {e}"))?;

    let wanted = ["onnxruntime.dll", "onnxruntime_providers_shared.dll"];
    let mut main_dll_path: Option<PathBuf> = None;

    for i in 0..archive.len() {
        let mut entry = archive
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
        if !wanted.iter().any(|&w| w.eq_ignore_ascii_case(&fname)) {
            continue;
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("Read {fname} from ZIP failed: {e}"))?;

        let mut hasher = Sha256::new();
        hasher.update(&buf);
        let dll_sha = format!("{:x}", hasher.finalize());

        let dest = target_dir.join(&fname);
        let tmp = target_dir.join(format!(".{fname}.tmp"));
        {
            let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
            f.write_all(&buf).map_err(|e| format!("write {}: {e}", tmp.display()))?;
            f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        }
        let _ = fs::remove_file(&dest);
        fs::rename(&tmp, &dest).map_err(|e| format!("rename {}: {e}", dest.display()))?;

        eprintln!("[fetch-ort] Installed {} (SHA-256: {dll_sha})", dest.display());
        if fname.eq_ignore_ascii_case("onnxruntime.dll") {
            main_dll_path = Some(dest);
        }
    }

    main_dll_path.ok_or_else(|| "onnxruntime.dll not found in downloaded ZIP".to_string())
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
