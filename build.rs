use std::{
    env,
    fs::{self, File},
    io::Write,
    path::PathBuf,
};

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-env-changed=SERVER_UPDATE_BUILD_VERSION");
    let version = match env::var("SERVER_UPDATE_BUILD_VERSION") {
        Ok(version) if !version.is_empty() => {
            println!("cargo:rustc-env=SERVER_BUILD_VERSION={version}");
            version
        }
        _ => env::var("CARGO_PKG_VERSION").unwrap(),
    };
    // Cargo keeps the compiled version per target, while this source file is shared.
    let build_date = hbb_common::chrono::Local::now().format("%Y-%m-%d %H:%M");
    fs::write(
        "src/version.rs",
        format!(
            "pub const VERSION: &str = env!(\"MAIN_PKG_VERSION\");\n\
             #[allow(dead_code)]\npub const BUILD_DATE: &str = \"{build_date}\";\n"
        ),
    )
    .unwrap();

    // Build a temporary file path
    let tmp_dir = env::var("TMP")
        .or_else(|_| env::var("TEMP"))
        .or_else(|_| env::var("TMPDIR"))
        .unwrap_or_else(|_| "/tmp".to_string());
    let mut path = PathBuf::from(tmp_dir);
    path.push("version-8659B48F-5726-433D-BEC2-C7042FE9D93B.txt");

    // write the version to the file
    let mut file = File::create(&path).unwrap();
    file.write_fmt(format_args!("{}", version)).unwrap();

    // Pass also the version to the build script
    println!("cargo:rustc-env=MAIN_PKG_VERSION={}", version);
}
