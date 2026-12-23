//! Release pipeline for the measured tee-service image (spec §9).
//!
//! ```text
//! cargo xtask vendor                     # cargo vendor (network) + source-replacement config
//! cargo xtask builder                    # build the pinned builder image
//! cargo xtask build                      # measured binary, docker --network=none
//! cargo xtask oci                        # deterministic OCI layout in dist/oci
//! cargo xtask compose                    # dist/app-compose.json + compose hash
//! cargo xtask measure                    # MRTD/RTMR0-2 + imageId per build/vm-configs/*.json
//! cargo xtask manifest                   # dist/manifest.json (its sha256 = buildManifestHash)
//! cargo xtask release [--commit REV] [--allow-unready]
//!                                        # all of the above from a clean worktree
//! cargo xtask verify-release --commit REV --manifest FILE [--allow-unready]
//! cargo xtask checkpoint                 # refresh ws_checkpoint from the beacon sources
//! cargo xtask propose-calldata --manifest FILE [--registry ADDR]
//! ```

mod checkpoint;
mod measure;
mod oci;
mod util;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use alloy_primitives::{Address, B256, FixedBytes};
use alloy_sol_types::{SolCall, sol};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

use util::{dist, git, git_info, output, read_json, run, sha256_file, sha256_hex, sha256_tree, write_json};

#[derive(Debug, Deserialize)]
struct ReleaseConfig {
    network: String,
    image_repo: String,
    builder_snapshot: String,
}

fn app_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn release_config(root: &Path) -> Result<ReleaseConfig> {
    read_json(&root.join("build/release.json"))
}

fn builder_tag(root: &Path) -> Result<String> {
    let h = sha256_file(&root.join("build/builder.Dockerfile"))?;
    Ok(format!("cpv2-tee-builder:{}", &h[..16]))
}

// --- steps ---------------------------------------------------------------------------

fn vendor(root: &Path) -> Result<()> {
    let vendor_dir = root.join("vendor");
    if vendor_dir.exists() {
        fs::remove_dir_all(&vendor_dir)?;
    }
    let cfg = output(
        Command::new("cargo")
            .current_dir(root)
            .args(["vendor", "--locked", "--versioned-dirs", "vendor"]),
    )?;
    // Absolute path as seen inside the builder container.
    let cfg = cfg.replace("directory = \"vendor\"", "directory = \"/build/vendor\"");
    ensure!(cfg.contains("/build/vendor"), "unexpected cargo vendor output:\n{cfg}");
    fs::write(vendor_dir.join("config.toml"), format!("{cfg}\n"))?;
    let hash = sha256_tree(&vendor_dir, &["config.toml"])?;
    write_json(&dist(root)?.join("vendor.json"), &json!({ "vendor_sha256": hash }))?;
    eprintln!("vendor tree sha256 {hash}");
    Ok(())
}

fn builder(root: &Path) -> Result<String> {
    let tag = builder_tag(root)?;
    let have = Command::new("docker").args(["image", "inspect", &tag]).output()?.status.success();
    if !have {
        let rc = release_config(root)?;
        run(Command::new("docker")
            .current_dir(root)
            .args(["build", "--build-arg"])
            .arg(format!("SNAPSHOT={}", rc.builder_snapshot))
            .args(["-f", "build/builder.Dockerfile", "-t", &tag, "build"]))?;
    }
    Ok(tag)
}

fn build(root: &Path) -> Result<()> {
    ensure!(root.join("vendor/config.toml").exists(), "run `cargo xtask vendor` first");
    let tag = builder(root)?;
    let gi = git_info(root)?;
    if gi.dirty {
        eprintln!("WARNING: working tree has uncommitted changes; this build is not a release");
    }
    let out = root.join("target/measured");
    fs::create_dir_all(&out)?;
    let uid = output(Command::new("id").arg("-u"))?;
    let gid = output(Command::new("id").arg("-g"))?;
    run(Command::new("docker")
        .args(["run", "--rm", "--network=none", "--user", &format!("{uid}:{gid}")])
        .arg("-v")
        .arg(format!("{}:/build:ro", root.display()))
        .arg("-v")
        .arg(format!("{}:/out", out.display()))
        .args(["--tmpfs", "/cargo", "--tmpfs", "/tmp"])
        .args(["-e", "CARGO_HOME=/cargo", "-e", "CARGO_TARGET_DIR=/out", "-e", "HOME=/tmp"])
        .args(["-e", "TZ=UTC", "-e", "LC_ALL=C"])
        .arg("-e")
        .arg(format!("SOURCE_DATE_EPOCH={}", gi.source_date_epoch))
        .arg("-e")
        .arg(format!("GIT_COMMIT={}", gi.commit))
        .arg(&tag)
        .args([
            "cargo",
            "--config",
            "build/cargo-config.toml",
            "--config",
            "vendor/config.toml",
            "build",
            "--release",
            "--locked",
            "--frozen",
            "--offline",
            "-p",
            "tee-service",
        ]))?;
    let bin = out.join("x86_64-unknown-linux-musl/release/tee-service");
    let dst = dist(root)?.join("tee-service");
    fs::copy(&bin, &dst)?;
    let sha = sha256_file(&dst)?;
    write_json(
        &dist(root)?.join("build.json"),
        &json!({
            "commit": gi.commit,
            "source_date_epoch": gi.source_date_epoch,
            "dirty": gi.dirty,
            "builder_tag": tag,
            "binary_sha256": sha,
            "binary_size": fs::metadata(&dst)?.len(),
        }),
    )?;
    eprintln!("tee-service sha256 {sha}");
    Ok(())
}

fn oci(root: &Path) -> Result<()> {
    let b: Value = read_json(&dist(root)?.join("build.json"))?;
    let binary = fs::read(dist(root)?.join("tee-service"))?;
    let sde = b["source_date_epoch"].as_u64().context("build.json: source_date_epoch")?;
    let tag = env!("CARGO_PKG_VERSION");
    let img = oci::write_layout(&dist(root)?.join("oci"), &binary, sde, tag)?;
    write_json(
        &dist(root)?.join("oci.json"),
        &json!({ "digest": img.digest, "layer_digest": img.layer_digest, "tag": tag }),
    )?;
    eprintln!("OCI image {}", img.digest);
    Ok(())
}

fn compose(root: &Path) -> Result<B256> {
    let rc = release_config(root)?;
    let o: Value = read_json(&dist(root)?.join("oci.json"))?;
    let image_ref = format!("{}@{}", rc.image_repo, o["digest"].as_str().context("oci.json: digest")?);
    let tpl = fs::read_to_string(root.join("build/compose.template.json"))?;
    ensure!(tpl.matches("{{IMAGE}}").count() == 1, "template must contain exactly one {{IMAGE}}");
    let rendered = tpl.replace("{{IMAGE}}", &image_ref);
    fs::write(dist(root)?.join("app-compose.json"), &rendered)?;
    // dstack: compose-hash = sha256(app-compose.json bytes).
    let compose_hash = B256::from(util::sha256(rendered.as_bytes()));
    write_json(
        &dist(root)?.join("compose.json"),
        &json!({ "image_ref": image_ref, "compose_hash": compose_hash }),
    )?;
    eprintln!("compose hash {compose_hash}");
    Ok(compose_hash)
}

fn measure_cmd(root: &Path) -> Result<()> {
    let c: Value = read_json(&dist(root)?.join("compose.json"))?;
    let compose_hash: B256 = c["compose_hash"].as_str().context("compose.json")?.parse()?;
    let image_dir = measure::fetch_os_image(root)?;
    let policy_hash = tee_policy::active().policy_hash();
    let ms = measure::measure_all(root, &image_dir, compose_hash, policy_hash)?;
    for m in &ms {
        eprintln!("{}: imageId {}", m.vm_config, m.image_id);
    }
    write_json(&dist(root)?.join("measurements.json"), &serde_json::to_value(&ms)?)
}

fn toolchain_channel(root: &Path) -> Result<String> {
    let t = fs::read_to_string(root.join("rust-toolchain.toml"))?;
    t.lines()
        .find_map(|l| l.trim().strip_prefix("channel").map(|r| r.trim_start_matches([' ', '=']).trim().trim_matches('"').to_string()))
        .context("rust-toolchain.toml: channel")
}

fn manifest(root: &Path, allow_unready: bool) -> Result<PathBuf> {
    let d = dist(root)?;
    let build: Value = read_json(&d.join("build.json"))?;
    let vendor: Value = read_json(&d.join("vendor.json"))?;
    let oci: Value = read_json(&d.join("oci.json"))?;
    let compose: Value = read_json(&d.join("compose.json"))?;
    let images: Value = read_json(&d.join("measurements.json"))?;
    let os_image: Value = read_json(&root.join("build/os-image.lock"))?;
    let rc = release_config(root)?;
    let policy = tee_policy::active();

    let mut problems: Vec<String> = policy.release_problems().iter().map(|s| format!("policy: {s} not set")).collect();
    if rc.image_repo.contains("REPLACE_ME") {
        problems.push("build/release.json: image_repo not set".into());
    }
    if build["dirty"].as_bool() != Some(false) {
        problems.push("built from a dirty working tree".into());
    }
    ensure!(allow_unready || problems.is_empty(), "not release-ready: {problems:?}");
    ensure!(rc.network == "sepolia", "xtask is compiled for the sepolia policy only");

    let builder_from = fs::read_to_string(root.join("build/builder.Dockerfile"))?
        .lines()
        .find(|l| l.starts_with("FROM "))
        .map(|l| l.trim_start_matches("FROM ").to_string())
        .context("builder.Dockerfile: FROM")?;

    let m = json!({
        "schema": "cpv2-tee-build-manifest/v1",
        "release_ready": problems.is_empty(),
        "problems": problems,
        "network": rc.network,
        "chain_id": policy.chain_id,
        "policy_hash": policy.policy_hash(),
        "source": {
            "commit": build["commit"],
            "source_date_epoch": build["source_date_epoch"],
            "cargo_lock_sha256": sha256_file(&root.join("Cargo.lock"))?,
            "vendor_sha256": vendor["vendor_sha256"],
        },
        "toolchain": {
            "rust": toolchain_channel(root)?,
            "builder_base": builder_from,
            "builder_dockerfile_sha256": sha256_file(&root.join("build/builder.Dockerfile"))?,
            "apt_snapshot": rc.builder_snapshot,
            "cargo_config_sha256": sha256_file(&root.join("build/cargo-config.toml"))?,
        },
        "binary": {
            "path": format!("/{}", oci::BINARY_PATH),
            "sha256": build["binary_sha256"],
            "size": build["binary_size"],
        },
        "oci": { "digest": oci["digest"], "layer_digest": oci["layer_digest"], "image_ref": compose["image_ref"] },
        "compose": {
            "template_sha256": sha256_file(&root.join("build/compose.template.json"))?,
            "compose_hash": compose["compose_hash"],
        },
        "os_image": os_image,
        "image_id_scheme": "keccak256(abi.encode(uint8 platform=1 (TDX), bytes mrtd, bytes rtmr0, bytes rtmr1, bytes rtmr2, bytes32 composeHash, bytes32 policyHash)); one imageId per dstack VM config (RTMR0 depends on it)",
        "images": images,
    });
    let p = d.join("manifest.json");
    write_json(&p, &m)?;
    eprintln!("manifest {} (buildManifestHash 0x{})", p.display(), sha256_file(&p)?);
    Ok(p)
}

fn all_steps(root: &Path, allow_unready: bool) -> Result<PathBuf> {
    vendor(root)?;
    build(root)?;
    oci(root)?;
    compose(root)?;
    measure_cmd(root)?;
    manifest(root, allow_unready)
}

/// Full pipeline from a clean detached worktree at `rev`; returns the manifest path
/// under `dist/release/<commit>/`.
fn release(root: &Path, rev: &str, allow_unready: bool) -> Result<PathBuf> {
    let top = PathBuf::from(git(root, &["rev-parse", "--show-toplevel"])?);
    let commit = git(root, &["rev-parse", &format!("{rev}^{{commit}}")])?;
    let app_rel = root.strip_prefix(&top).context("app root outside the git repository")?.to_path_buf();
    let wt = root.join("target/release-worktrees").join(&commit);
    if wt.exists() {
        let _ = run(Command::new("git").arg("-C").arg(&top).args(["worktree", "remove", "--force"]).arg(&wt));
        if wt.exists() {
            fs::remove_dir_all(&wt)?;
        }
    }
    run(Command::new("git").arg("-C").arg(&top).args(["worktree", "add", "--detach"]).arg(&wt).arg(&commit))?;
    let result = (|| {
        let wroot = wt.join(&app_rel);
        ensure!(wroot.join("Cargo.toml").exists(), "{} does not contain the app at {commit}", app_rel.display());
        // Reuse the OS image download cache.
        let cache = root.join("target/xtask");
        if cache.exists() {
            fs::create_dir_all(wroot.join("target"))?;
            let link = wroot.join("target/xtask");
            if !link.exists() {
                std::os::unix::fs::symlink(&cache, &link)?;
            }
        }
        let m = all_steps(&wroot, allow_unready)?;
        let out = root.join("dist/release").join(&commit);
        if out.exists() {
            fs::remove_dir_all(&out)?;
        }
        fs::create_dir_all(&out)?;
        for f in ["manifest.json", "app-compose.json", "tee-service"] {
            fs::copy(wroot.join("dist").join(f), out.join(f))?;
        }
        copy_dir(&wroot.join("dist/oci"), &out.join("oci"))?;
        let _ = m;
        Ok(out.join("manifest.json"))
    })();
    let _ = run(Command::new("git").arg("-C").arg(&top).args(["worktree", "remove", "--force"]).arg(&wt));
    result
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let p = e.path();
        if e.file_type()?.is_dir() {
            copy_dir(&p, &to.join(e.file_name()))?;
        } else {
            fs::copy(&p, to.join(e.file_name()))?;
        }
    }
    Ok(())
}

fn verify_release(root: &Path, rev: &str, published: &Path, allow_unready: bool) -> Result<()> {
    let ours = release(root, rev, allow_unready)?;
    let a = fs::read(&ours)?;
    let b = fs::read(published).with_context(|| format!("read {}", published.display()))?;
    if a == b {
        println!("OK: rebuilt manifest is byte-identical (sha256 {})", sha256_hex(&a));
        return Ok(());
    }
    let va: Value = serde_json::from_slice(&a)?;
    let vb: Value = serde_json::from_slice(&b)?;
    eprintln!("MISMATCH between {} and {}:", ours.display(), published.display());
    diff_values("", &va, &vb);
    if Command::new("diffoscope").arg("--version").output().is_ok() {
        eprintln!("diffoscope is available: compare the published binary with {}", ours.with_file_name("tee-service").display());
    }
    bail!("release does not reproduce")
}

fn diff_values(path: &str, a: &Value, b: &Value) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<_> = x.keys().chain(y.keys()).collect();
            for k in keys {
                diff_values(&format!("{path}.{k}"), x.get(k).unwrap_or(&Value::Null), y.get(k).unwrap_or(&Value::Null));
            }
        }
        _ if a != b => eprintln!("  {path}: rebuilt {a} != published {b}"),
        _ => {}
    }
}

sol! {
    struct Image {
        bytes32 imageId;
        bytes20 sourceCommit;
        bytes32 buildManifestHash;
        bytes32 policyHash;
        uint64 proposedAt;
        uint64 activeFrom;
        uint64 revokedAt;
    }
    function propose(Image img) external;
}

fn propose_calldata(manifest_path: &Path, registry: Option<Address>) -> Result<()> {
    let bytes = fs::read(manifest_path)?;
    let m: Value = serde_json::from_slice(&bytes)?;
    ensure!(m["release_ready"].as_bool() == Some(true), "manifest is not release-ready: {}", m["problems"]);
    let manifest_hash = B256::from(util::sha256(&bytes));
    let commit: FixedBytes<20> = m["source"]["commit"].as_str().context("source.commit")?.parse()?;
    let policy_hash: B256 = m["policy_hash"].as_str().context("policy_hash")?.parse()?;
    let to = registry.unwrap_or(tee_policy::active().image_registry);
    println!("ImageRegistry: {to}");
    println!("buildManifestHash: {manifest_hash}");
    for img in m["images"].as_array().context("images")? {
        let image_id: B256 = img["image_id"].as_str().context("image_id")?.parse()?;
        let call = proposeCall {
            img: Image {
                imageId: image_id,
                sourceCommit: commit,
                buildManifestHash: manifest_hash,
                policyHash: policy_hash,
                proposedAt: 0,
                activeFrom: 0,
                revokedAt: 0,
            },
        };
        println!("\n# {} imageId {image_id}", img["vm_config"].as_str().unwrap_or("?"));
        println!("0x{}", hex::encode(call.abi_encode()));
    }
    Ok(())
}

// --- CLI -----------------------------------------------------------------------------

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = app_root();
    let unready = flag(&args, "--allow-unready");
    match args.first().map(String::as_str) {
        Some("vendor") => vendor(&root),
        Some("builder") => builder(&root).map(|t| println!("{t}")),
        Some("build") => build(&root),
        Some("oci") => oci(&root),
        Some("compose") => compose(&root).map(|_| ()),
        Some("measure") => measure_cmd(&root),
        Some("manifest") => manifest(&root, unready).map(|_| ()),
        Some("release") => {
            let rev = opt(&args, "--commit").unwrap_or_else(|| "HEAD".into());
            let p = release(&root, &rev, unready)?;
            println!("{}", p.display());
            Ok(())
        }
        Some("verify-release") => {
            let rev = opt(&args, "--commit").context("--commit REV required")?;
            let m = opt(&args, "--manifest").context("--manifest FILE required")?;
            verify_release(&root, &rev, Path::new(&m), unready)
        }
        Some("checkpoint") => checkpoint::refresh(&root),
        Some("propose-calldata") => {
            let m = opt(&args, "--manifest").map_or_else(|| root.join("dist/manifest.json"), PathBuf::from);
            let reg = opt(&args, "--registry").map(|r| r.parse()).transpose()?;
            propose_calldata(&m, reg)
        }
        _ => {
            eprintln!("{}", include_str!("main.rs").lines().skip(2).take(14).map(|l| l.trim_start_matches("//! ")).collect::<Vec<_>>().join("\n"));
            bail!("unknown or missing subcommand")
        }
    }
}
