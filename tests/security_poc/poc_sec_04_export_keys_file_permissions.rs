//! SEC-04: `export-keys` and `merge` write every stored private key to a JSON
//! file with `std::fs::write` (src/cli.rs:312 and src/cli.rs:328), which creates
//! the file with mode 0666 & ~umask - normally 0644, i.e. world-readable. The
//! file holds WIF private keys and RSA private PEMs in cleartext.
//!
//! Secure behaviour: a file that contains private keys is created with
//! owner-only permissions (0600).

use std::process::Command;

use crate::harness::Scratch;

#[cfg(unix)]
#[test]
fn poc_sec_04_exported_private_keys_are_world_readable() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::new("sec04");
    let cfg_path = scratch.root.join("km.yaml");
    let db_path = scratch.db("store");
    let out_path = scratch.root.join("export.json");

    std::fs::write(
        &cfg_path,
        format!(
            "key_manager:\n  network: \"regtest\"\n  mnemonic_passphrase: \"\"\n\
             key_storage:\n  password: \"secret password_123__ABC\"\n  path: \"{db_path}\"\n"
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_key-manager");

    let run = |args: &[&str]| {
        let out = Command::new(bin)
            .arg("--configuration")
            .arg(&cfg_path)
            .args(args)
            .output()
            .expect("run key-manager");
        assert!(
            out.status.success(),
            "key-manager {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run(&["next-keypair", "-t", "p2wpkh"]);
    run(&["export-keys", "-o", out_path.to_str().unwrap()]);

    let json = std::fs::read_to_string(&out_path).unwrap();
    assert!(
        json.contains("private_key_wif"),
        "export contains private key material"
    );

    let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
    eprintln!(
        "SEC-04: {} created with mode {:#o}",
        out_path.display(),
        mode
    );
    eprintln!(
        "SEC-04: first 240 bytes of the export:\n{}",
        &json[..json.len().min(240)]
    );

    assert_eq!(
        mode & 0o077,
        0,
        "SECURE BEHAVIOUR: a file holding cleartext private keys must be created \
         0600; export-keys created it {mode:#o}"
    );
}
