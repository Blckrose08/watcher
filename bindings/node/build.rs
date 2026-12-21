fn main() {
    napi_build::setup();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let lib_path = out.join("node.lib");
        if !lib_path.exists() {
            let status = std::process::Command::new("curl.exe")
                .args(["-fsSL", "-o"])
                .arg(&lib_path)
                .arg("https://nodejs.org/dist/v22.14.0/win-x64/node.lib")
                .status()
                .expect("curl.exe");
            assert!(status.success(), "download node.lib failed");
        }
        println!("cargo:rustc-link-search=native={}", out.display());
        println!("cargo:rustc-link-lib=node");
        println!("cargo:rustc-link-lib=delayimp");
        println!("cargo:rustc-link-arg=/DELAYLOAD:node.exe");
    }
}
