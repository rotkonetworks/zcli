// webcam QR scanner
//
// Linux: zbarcam. macOS: a small AVFoundation + Vision helper that build.rs
// compiles with the system swiftc and embeds in the binary.
//
// All camera entry points (zcli scan, zcli init import-fvk, and the
// airgap response reader) go through this module. ZCLI_CAM=none disables
// the camera; when no camera is usable the interactive callers fall back to
// manual input.

use std::process::{Command, Stdio};

use crate::error::Error;

#[cfg(target_os = "macos")]
const MACOS_HELPER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/zcli-qrscan"));

#[cfg(target_os = "macos")]
const MACOS_HELPER_AVAILABLE: bool = !MACOS_HELPER.is_empty();
#[cfg(not(target_os = "macos"))]
const MACOS_HELPER_AVAILABLE: bool = false;

/// camera selector from ZCLI_CAM, or the platform default
pub fn configured_device() -> String {
    std::env::var("ZCLI_CAM")
        .ok()
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| default_device().to_string())
}

/// default camera selector: the first v4l2 device on Linux, the system
/// default camera on macOS
pub fn default_device() -> &'static str {
    if cfg!(target_os = "macos") {
        "default"
    } else {
        "/dev/video0"
    }
}

/// whether device names a camera this platform can try to open.
/// none disables scanning.
fn camera_available(device: &str) -> bool {
    if device.eq_ignore_ascii_case("none") {
        return false;
    }
    if cfg!(target_os = "linux") {
        // unchanged Linux behavior: only scan when the v4l2 node exists
        std::path::Path::new(device).exists()
    } else if cfg!(target_os = "macos") {
        MACOS_HELPER_AVAILABLE
    } else {
        false
    }
}

/// decode raw scanner output into QR payload bytes
///
/// zigner puts binary data in the QR as hex, so hex is decoded first;
/// anything else (e.g. UR strings) is returned as raw UTF-8 bytes.
pub fn decode_payload(output: &[u8]) -> Result<Vec<u8>, Error> {
    let text = String::from_utf8_lossy(output);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Error::Other("no QR detected".into()));
    }

    let line = trimmed.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        return Err(Error::Other("no QR detected".into()));
    }

    // try hex decode first (zigner binary QR data)
    if let Ok(bytes) = hex::decode(line) {
        return Ok(bytes);
    }

    // return raw bytes (e.g. UR strings)
    Ok(line.as_bytes().to_vec())
}

/// scan a QR code from the webcam
pub fn scan_qr(device: &str, timeout_secs: u64) -> Result<Vec<u8>, Error> {
    if device.eq_ignore_ascii_case("none") {
        return Err(Error::Other(
            "camera scanning disabled (ZCLI_CAM=none)".into(),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        scan_qr_macos(device, timeout_secs)
    }
    #[cfg(not(target_os = "macos"))]
    {
        scan_qr_zbarcam(device, timeout_secs)
    }
}

/// scan a QR code from the webcam via zbarcam
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn scan_qr_zbarcam(device: &str, timeout_secs: u64) -> Result<Vec<u8>, Error> {
    // check zbarcam exists
    let which = Command::new("which")
        .arg("zbarcam")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !matches!(which, Ok(ref s) if s.success()) {
        return Err(Error::Other(
            "zbarcam not found — install zbar-tools".into(),
        ));
    }

    eprintln!("scanning with zbarcam ({}s timeout)...", timeout_secs);

    // zbarcam doesn't flush stdout when piped, so use script(1) to force a pty
    // or just run via shell with timeout and capture
    let output = Command::new("timeout")
        .args([
            &format!("{}s", timeout_secs),
            "zbarcam",
            "--nodisplay",
            "--oneshot",
            "--raw",
            "--prescale=1920x1080",
            "-Sdisable",
            "-Sqrcode.enable",
            device,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| Error::Other(format!("spawn zbarcam: {}", e)))?;

    let text = String::from_utf8_lossy(&output.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Error::Other("zbarcam: no QR detected".into()));
    }

    let line = trimmed.lines().next().unwrap_or("");
    eprintln!("QR decoded ({} bytes)", line.len());

    // try hex decode first (zigner binary QR data)
    if let Ok(bytes) = hex::decode(line) {
        return Ok(bytes);
    }

    // return raw bytes (e.g. UR strings)
    Ok(line.as_bytes().to_vec())
}

/// map a camera selector to the helper's camera index argument.
/// default, and the Linux-style /dev/video0 or 0, mean the default camera.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_camera_index(device: &str) -> Option<usize> {
    let d = device.trim();
    if d.is_empty() || d == "default" || d == "/dev/video0" || d == "0" {
        return None;
    }
    d.strip_prefix("/dev/video")
        .unwrap_or(d)
        .parse::<usize>()
        .ok()
}

/// extract the embedded helper to the user cache (once per build) and return its path
#[cfg(target_os = "macos")]
fn macos_helper_path() -> Result<std::path::PathBuf, Error> {
    use std::os::unix::fs::PermissionsExt;

    if MACOS_HELPER.is_empty() {
        return Err(Error::Other(
            "camera helper not built (swiftc was unavailable at build time)".into(),
        ));
    }
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join("Library/Caches"))
        })
        .ok_or_else(|| Error::Other("cannot locate cache directory".into()))?;
    let dir = base.join("zcli");
    std::fs::create_dir_all(&dir)?;

    // content-addressed name so upgrades replace the helper
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in MACOS_HELPER {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let path = dir.join(format!("qrscan-{:016x}", hash));
    if std::fs::metadata(&path).map(|m| m.len()).ok() != Some(MACOS_HELPER.len() as u64) {
        let tmp = dir.join(format!("qrscan-{:016x}.{}.tmp", hash, std::process::id()));
        std::fs::write(&tmp, MACOS_HELPER)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&tmp, &path)?;
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
fn scan_qr_macos(device: &str, timeout_secs: u64) -> Result<Vec<u8>, Error> {
    let helper = macos_helper_path()?;
    eprintln!(
        "scanning with camera ({}s timeout; macOS may ask for camera access)...",
        timeout_secs
    );

    let mut cmd = Command::new(&helper);
    match macos_camera_index(device) {
        Some(index) => cmd.arg(index.to_string()),
        None => cmd.arg("default"),
    };
    cmd.arg(timeout_secs.to_string());
    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| Error::Other(format!("spawn camera helper: {}", e)))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let err = err.trim();
        return Err(Error::Other(if err.is_empty() {
            "camera scan failed".into()
        } else {
            err.to_string()
        }));
    }
    decode_payload(&output.stdout).map_err(|_| Error::Other("camera: no QR detected".into()))
}

/// what the caller is scanning, for prompt wording
#[derive(Clone, Copy, Debug)]
pub enum ScanTarget {
    /// zigner FVK export (zcli init import-fvk)
    FvkExport,
    /// zigner signature response (airgap tx send)
    AirgapResponse,
}

/// shared interactive flow: try the camera, then fall back to manual.
///
/// The camera is skipped when ZCLI_CAM=none, when no usable camera exists,
/// or on platforms without a scanner; a failed scan falls back too.
pub fn scan_or_manual<F>(target: ScanTarget, manual: F) -> Result<Vec<u8>, Error>
where
    F: FnOnce() -> Result<Vec<u8>, Error>,
{
    let device = configured_device();
    if camera_available(&device) {
        match target {
            ScanTarget::FvkExport => {
                eprintln!("show zigner FVK export QR to camera ({})...", device);
            }
            ScanTarget::AirgapResponse => {
                eprintln!("hold zigner QR up to camera ({})...", device);
                eprintln!("(press Ctrl+C to cancel, or set ZCLI_CAM=none to skip)");
            }
        }
        match scan_qr(&device, 60) {
            Ok(data) => {
                match target {
                    ScanTarget::FvkExport => eprintln!("QR decoded ({} bytes)", data.len()),
                    ScanTarget::AirgapResponse => {
                        eprintln!("\rQR decoded ({} bytes)                    ", data.len())
                    }
                }
                return Ok(data);
            }
            Err(e) => match target {
                ScanTarget::FvkExport => eprintln!("camera scan failed: {}", e),
                ScanTarget::AirgapResponse => {
                    eprintln!("\rcamera scan failed: {}                    ", e);
                    eprintln!("falling back to manual input...");
                }
            },
        }
    }
    if matches!(target, ScanTarget::FvkExport) {
        eprintln!("enter FVK export hex:");
    }
    manual()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_hex_encoded_zigner_bytes() {
        let got = decode_payload(b"53040101deadbeef\n").unwrap();
        assert_eq!(got, hex::decode("53040101deadbeef").unwrap());
    }

    #[test]
    fn keeps_raw_ur_utf8_bytes() {
        let ur = "ur:bytes/1-1/lpadascfadaxcywenbpljkhdcahkadae";
        assert_eq!(decode_payload(ur.as_bytes()).unwrap(), ur.as_bytes());
    }

    #[test]
    fn trims_whitespace_and_uses_first_line() {
        let got = decode_payload(b"\n  53040101deadbeef  \r\nsecond line\n\n").unwrap();
        assert_eq!(got, hex::decode("53040101deadbeef").unwrap());
        let ur = decode_payload(b"   ur:bytes/abc   \nnoise\n").unwrap();
        assert_eq!(ur, b"ur:bytes/abc");
    }

    #[test]
    fn empty_output_is_an_error() {
        assert!(decode_payload(b"").is_err());
        assert!(decode_payload(b"  \n\t\n").is_err());
    }

    #[test]
    fn none_disables_camera() {
        assert!(!camera_available("none"));
        assert!(!camera_available("NONE"));
        assert!(scan_qr("none", 1).is_err());
    }

    #[test]
    fn default_device_per_platform() {
        if cfg!(target_os = "macos") {
            assert_eq!(default_device(), "default");
        } else {
            assert_eq!(default_device(), "/dev/video0");
        }
    }

    #[test]
    fn linux_missing_device_is_unavailable() {
        if cfg!(target_os = "linux") {
            assert!(!camera_available("/dev/video-does-not-exist"));
        }
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            assert!(!camera_available("/dev/video0"));
        }
    }

    #[test]
    fn macos_camera_index_mapping() {
        assert_eq!(macos_camera_index("default"), None);
        assert_eq!(macos_camera_index("/dev/video0"), None);
        assert_eq!(macos_camera_index("0"), None);
        assert_eq!(macos_camera_index("1"), Some(1));
        assert_eq!(macos_camera_index("/dev/video2"), Some(2));
    }
}
