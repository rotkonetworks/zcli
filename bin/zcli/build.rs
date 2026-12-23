fn main() -> Result<(), Box<dyn std::error::Error>> {
    // only run proto codegen for CLI builds (not wasm)
    if std::env::var("CARGO_FEATURE_CLI").is_ok() {
        tonic_build::configure()
            .build_server(false)
            .build_client(false)
            .compile(
                &["proto/zidecar.proto", "proto/lightwalletd.proto"],
                &["proto"],
            )?;
    }

    // macOS camera QR scanner: compile the Swift helper (AVFoundation +
    // Vision, both part of macOS) and embed it in the binary. If swiftc is
    // unavailable the helper is empty and camera scanning falls back to
    // manual input.
    println!("cargo:rerun-if-changed=src/macos_qrscan.swift");
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR")?).join("zcli-qrscan");
    let target_macos = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos");
    let host_macos = cfg!(target_os = "macos");
    let mut built = false;
    if target_macos && host_macos && std::env::var("CARGO_FEATURE_CLI").is_ok() {
        let status = std::process::Command::new("swiftc")
            .args(["-O", "src/macos_qrscan.swift", "-o"])
            .arg(&out)
            .status();
        built = matches!(status, Ok(s) if s.success());
        if !built {
            println!("cargo:warning=swiftc failed to build the macOS QR scanner; camera scanning disabled");
        }
    }
    if !built {
        std::fs::write(&out, [])?;
    }
    Ok(())
}
