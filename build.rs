use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/unveilzip.rc");
    println!("cargo:rerun-if-changed=assets/unveilzip.ico");
    println!("cargo:rerun-if-changed=assets/unveilzip.manifest");
    println!("cargo:rerun-if-changed=assets/index.html");
    println!("cargo:rerun-if-changed=assets/styles.css");
    println!("cargo:rerun-if-changed=assets/i18n.json");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let res_path = out_dir.join("unveilzip.res");
    let rc_path = PathBuf::from("assets/unveilzip.rc");
    let res_str = res_path.to_str().unwrap();
    let rc_str = rc_path.to_str().unwrap();

    let status = Command::new("rc.exe")
        .args(["/fo", res_str, rc_str])
        .status()
        .or_else(|_| {
            Command::new("llvm-rc")
                .args(["/C", "65001", "/FO", res_str, rc_str])
                .status()
        })
        .or_else(|_| {
            Command::new("llvm-rc-14")
                .args(["/C", "65001", "/FO", res_str, rc_str])
                .status()
        });

    match status {
        Ok(st) if st.success() && res_path.is_file() => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        other => {
            println!("cargo:warning=Resource compiler skipped/failed: {other:?}");
        }
    }
}
