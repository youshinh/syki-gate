use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub fn default_token_path() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("syki-gate").join("session.token");
        }
    }
    std::env::temp_dir().join("syki-gate").join("session.token")
}

pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG available for session token");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual = format!("{:x}", hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_hex) {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {}, actual {}",
            path.display(),
            expected_hex,
            actual
        ));
    }
    Ok(actual)
}

#[cfg(windows)]
pub fn harden_dll_search_path() -> Result<(), String> {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    };

    unsafe {
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) == 0 {
            return Err(format!(
                "SetDefaultDllDirectories failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // Empty string removes current working directory from DLL search order
        let empty: [u16; 1] = [0];
        if SetDllDirectoryW(empty.as_ptr()) == 0 {
            return Err(format!(
                "SetDllDirectoryW(\"\") failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn harden_dll_search_path() -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn write_session_token_atomic(path: &Path, token: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, SET_ACCESS,
        SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
        NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
    }

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("session.token"),
        std::process::id()
    );
    let tmp_path = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    // Create empty temp file, apply current-user-only protected DACL, THEN write token & atomically replace.
    {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("create tmp {}: {e}", tmp_path.display()))?;
    }

    // Apply current-user-only protected DACL (inheritance disabled) to tmp_path before atomic replace
    unsafe {
        let mut h_token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_token) == 0 {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut needed: u32 = 0;
        GetTokenInformation(h_token, TokenUser, ptr::null_mut(), 0, &mut needed);
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            h_token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        );
        CloseHandle(h_token);
        if ok == 0 {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "GetTokenInformation failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let user_sid = token_user.User.Sid;

        let mut ea: EXPLICIT_ACCESS_W = std::mem::zeroed();
        ea.grfAccessPermissions = 0x1000_0000; // GENERIC_ALL
        ea.grfAccessMode = SET_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee = TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: user_sid as *mut u16,
        };

        let mut p_dacl: *mut ACL = ptr::null_mut();
        let acl_res = SetEntriesInAclW(1, &ea, ptr::null(), &mut p_dacl);
        if acl_res != ERROR_SUCCESS {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("SetEntriesInAclW failed: {acl_res}"));
        }

        let mut wide_tmp: Vec<u16> = tmp_path.as_os_str().encode_wide().collect();
        wide_tmp.push(0);

        let sec_res = SetNamedSecurityInfoW(
            wide_tmp.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            p_dacl,
            ptr::null_mut(),
        );
        if !p_dacl.is_null() {
            LocalFree(p_dacl as HLOCAL);
        }
        if sec_res != ERROR_SUCCESS {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("SetNamedSecurityInfoW failed: {sec_res}"));
        }

        // Now write token into the ACL-protected temp file before atomic replace
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    format!("open tmp for write {}: {e}", tmp_path.display())
                })?;
            if let Err(e) = f.write_all(token.as_bytes()).and_then(|_| f.sync_all()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("write tmp {}: {e}", tmp_path.display()));
            }
        }

        let mut wide_dest: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide_dest.push(0);
        if MoveFileExW(
            wide_tmp.as_ptr(),
            wide_dest.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ) == 0
        {
            let err = std::io::Error::last_os_error();
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("MoveFileExW failed: {err}"));
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn write_session_token_atomic(path: &Path, token: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("session.token"),
        std::process::id()
    );
    let tmp_path = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("create tmp {}: {e}", tmp_path.display()))?;
    if let Err(e) = f.write_all(token.as_bytes()).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write tmp {}: {e}", tmp_path.display()));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename {}: {e}", path.display()));
    }
    Ok(())
}
