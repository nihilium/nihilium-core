//! Deterministic OCI image layout for the static binary: one uncompressed tar layer with
//! sorted entries, fixed owner, mode and mtime (`SOURCE_DATE_EPOCH`), and a config whose
//! `created` is `SOURCE_DATE_EPOCH`. The image digest is the manifest's sha256.
//!
//! Push without re-encoding (digest preserved):
//! `skopeo copy --preserve-digests oci:dist/oci:<tag> docker://<repo>:<tag>`

use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use serde_json::json;

use crate::util::{rfc3339, sha256_hex, write_json};

pub const BINARY_PATH: &str = "usr/local/bin/tee-service";
const LAYER_MEDIA: &str = "application/vnd.oci.image.layer.v1.tar";
const CONFIG_MEDIA: &str = "application/vnd.oci.image.config.v1+json";
const MANIFEST_MEDIA: &str = "application/vnd.oci.image.manifest.v1+json";

/// ustar header for one entry.
fn header(name: &str, mode: u32, size: u64, mtime: u64, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let put = |h: &mut [u8; 512], off: usize, bytes: &[u8]| h[off..off + bytes.len()].copy_from_slice(bytes);
    assert!(name.len() < 100, "tar name too long: {name}");
    put(&mut h, 0, name.as_bytes());
    put(&mut h, 100, format!("{mode:07o}\0").as_bytes());
    put(&mut h, 108, b"0000000\0"); // uid
    put(&mut h, 116, b"0000000\0"); // gid
    put(&mut h, 124, format!("{size:011o}\0").as_bytes());
    put(&mut h, 136, format!("{mtime:011o}\0").as_bytes());
    put(&mut h, 148, b"        "); // checksum placeholder
    h[156] = typeflag;
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    h
}

/// The single layer: parent directories, then the binary.
pub fn layer_tar(binary: &[u8], mtime: u64) -> Vec<u8> {
    let mut t = Vec::new();
    for dir in ["usr/", "usr/local/", "usr/local/bin/"] {
        t.extend_from_slice(&header(dir, 0o755, 0, mtime, b'5'));
    }
    t.extend_from_slice(&header(BINARY_PATH, 0o755, binary.len() as u64, mtime, b'0'));
    t.extend_from_slice(binary);
    t.resize(t.len().div_ceil(512) * 512, 0);
    t.extend_from_slice(&[0u8; 1024]);
    t
}

pub struct OciImage {
    pub digest: String,
    pub layer_digest: String,
}

fn put_blob(dir: &Path, bytes: &[u8]) -> Result<String> {
    let hex = sha256_hex(bytes);
    let blobs = dir.join("blobs/sha256");
    fs::create_dir_all(&blobs)?;
    fs::write(blobs.join(&hex), bytes)?;
    Ok(format!("sha256:{hex}"))
}

/// Writes an OCI image layout to `out` (replacing it) and returns the manifest digest.
pub fn write_layout(out: &Path, binary: &[u8], source_date_epoch: u64, tag: &str) -> Result<OciImage> {
    ensure!(!binary.is_empty(), "empty binary");
    if out.exists() {
        fs::remove_dir_all(out)?;
    }
    fs::create_dir_all(out)?;
    let created = rfc3339(source_date_epoch);

    let layer = layer_tar(binary, source_date_epoch);
    let layer_digest = put_blob(out, &layer)?;

    let config = json!({
        "architecture": "amd64",
        "os": "linux",
        "created": created,
        "config": {
            "Entrypoint": [format!("/{BINARY_PATH}")],
            "Env": ["PATH=/usr/local/bin"],
            "ExposedPorts": { "8080/tcp": {} },
            // root: the dstack guest-agent socket is root-owned; the container is the
            // only workload in its CVM.
            "User": "0:0",
            "WorkingDir": "/"
        },
        "rootfs": { "type": "layers", "diff_ids": [layer_digest] },
        "history": [{ "created": created, "created_by": "cargo xtask oci" }]
    });
    let config_bytes = serde_json::to_vec(&config)?;
    let config_digest = put_blob(out, &config_bytes)?;

    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA,
        "config": { "mediaType": CONFIG_MEDIA, "digest": config_digest, "size": config_bytes.len() },
        "layers": [{ "mediaType": LAYER_MEDIA, "digest": layer_digest, "size": layer.len() }]
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let digest = put_blob(out, &manifest_bytes)?;

    write_json(
        &out.join("index.json"),
        &json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{
                "mediaType": MANIFEST_MEDIA,
                "digest": digest,
                "size": manifest_bytes.len(),
                "annotations": { "org.opencontainers.image.ref.name": tag }
            }]
        }),
    )?;
    fs::write(out.join("oci-layout"), b"{\"imageLayoutVersion\":\"1.0.0\"}\n")?;
    // docker-archive index (as `docker save` writes alongside index.json), so the layout
    // tarred up loads with `docker load`. Does not affect the image digest.
    let blob = |d: &str| format!("blobs/sha256/{}", d.trim_start_matches("sha256:"));
    write_json(
        &out.join("manifest.json"),
        &json!([{
            "Config": blob(&config_digest),
            "RepoTags": [format!("cpv2-tee-verifier:{tag}")],
            "Layers": [blob(&layer_digest)]
        }]),
    )?;
    Ok(OciImage { digest, layer_digest })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_is_deterministic_and_well_formed() {
        let a = layer_tar(b"\x7fELF-ish", 1_700_000_000);
        assert_eq!(a, layer_tar(b"\x7fELF-ish", 1_700_000_000));
        assert_ne!(a, layer_tar(b"\x7fELF-ish", 1_700_000_001));
        assert_eq!(a.len() % 512, 0);
        // Header checksum of the first entry verifies.
        let h = &a[..512];
        let stored = u32::from_str_radix(std::str::from_utf8(&h[148..154]).unwrap(), 8).unwrap();
        let mut c = h.to_vec();
        c[148..156].copy_from_slice(b"        ");
        assert_eq!(stored, c.iter().map(|&b| b as u32).sum::<u32>());
    }
}
