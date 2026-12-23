//! dstack OS image + VM config → MRTD, RTMR0-2 (via `dstack-mr`, the same computation
//! dstack's own verifier performs), and the spec §8.1 `imageId` for each VM config.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use dstack_mr::Machine;
use dstack_types::{ImageInfo, VmConfig};
use serde::{Deserialize, Serialize};
use tee_attest::Platform;
use tee_attest::image::ImageMeasurements;

use crate::util::{read_json, run, sha256_file};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OsImageLock {
    pub name: String,
    pub version: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmMeasurement {
    /// File name under build/vm-configs/.
    pub vm_config: String,
    pub vm_config_sha256: String,
    pub mrtd: String,
    pub rtmr0: String,
    pub rtmr1: String,
    pub rtmr2: String,
    pub image_id: String,
}

/// Download (cached) and unpack the pinned OS image; returns the directory holding
/// `metadata.json`.
pub fn fetch_os_image(root: &Path) -> Result<PathBuf> {
    let lock: OsImageLock = read_json(&root.join("build/os-image.lock"))?;
    let cache = root.join("target/xtask");
    fs::create_dir_all(&cache)?;
    let tarball = cache.join(format!("{}-{}.tar.gz", lock.name, lock.version));
    if !tarball.exists() || sha256_file(&tarball)? != lock.sha256 {
        eprintln!("downloading {}", lock.url);
        let mut resp = ureq::get(&lock.url).call().with_context(|| format!("GET {}", lock.url))?;
        let tmp = tarball.with_extension("part");
        let mut f = fs::File::create(&tmp)?;
        std::io::copy(&mut resp.body_mut().as_reader(), &mut f)?;
        fs::rename(&tmp, &tarball)?;
    }
    let got = sha256_file(&tarball)?;
    ensure!(got == lock.sha256, "OS image sha256 {got} != pinned {}", lock.sha256);

    let dir = cache.join(format!("{}-{}", lock.name, lock.version));
    if !dir.join(".unpacked").exists() {
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        run(Command::new("tar").arg("-xzf").arg(&tarball).arg("-C").arg(&dir))?;
        fs::write(dir.join(".unpacked"), &lock.sha256)?;
    }
    find_metadata_dir(&dir)
}

fn find_metadata_dir(dir: &Path) -> Result<PathBuf> {
    if dir.join("metadata.json").exists() {
        return Ok(dir.to_path_buf());
    }
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() && p.join("metadata.json").exists() {
            return Ok(p);
        }
    }
    bail!("no metadata.json under {}", dir.display())
}

fn arr48(v: &[u8], what: &str) -> Result<[u8; 48]> {
    v.try_into().map_err(|_| anyhow::anyhow!("{what}: expected 48 bytes, got {}", v.len()))
}

/// Mirrors `dstack-mr diagnose` / dstack's verifier: VmConfig fields drive the machine
/// model; the image metadata supplies firmware, kernel, initrd and cmdline.
pub fn measure_vm(image_dir: &Path, vm: &VmConfig) -> Result<ImageMeasurementsNoCompose> {
    let info: ImageInfo = read_json(&image_dir.join("metadata.json"))?;
    let firmware = image_dir.join(&info.bios).display().to_string();
    let kernel = image_dir.join(&info.kernel).display().to_string();
    let initrd = image_dir.join(&info.initrd).display().to_string();
    let cmdline = dstack_mr::tdx::measured_kernel_cmdline(&info.cmdline);
    let ovmf_variant = vm.ovmf_variant.or(info.ovmf_variant).unwrap_or_default();
    let m = Machine::builder()
        .cpu_count(vm.cpu_count)
        .memory_size(vm.memory_size)
        .firmware(&firmware)
        .kernel(&kernel)
        .initrd(&initrd)
        .kernel_cmdline(&cmdline)
        .root_verity(true)
        .hotplug_off(vm.hotplug_off)
        .maybe_two_pass_add_pages(vm.qemu_single_pass_add_pages)
        .normalized_setup_header(info.kernel_header_normalized)
        .maybe_pic(vm.pic)
        .maybe_qemu_version(vm.qemu_version.clone())
        .maybe_pci_hole64_size(if vm.pci_hole64_size > 0 { Some(vm.pci_hole64_size) } else { None })
        .hugepages(vm.hugepages)
        .numa_nodes(&vm.numa_nodes)
        .num_gpus(vm.num_gpus)
        .num_nics(vm.num_nics)
        .num_verity_volumes(vm.num_verity_volumes)
        .extra_root_devices(&vm.extra_root_devices)
        .swtpm(vm.swtpm)
        .num_nvswitches(vm.num_nvswitches)
        .host_share_mode(vm.host_share_mode.clone())
        .ovmf_variant(ovmf_variant)
        .build()
        .measure()
        .context("dstack-mr measure")?;
    Ok(ImageMeasurementsNoCompose {
        mrtd: arr48(&m.mrtd, "mrtd")?,
        rtmr0: arr48(&m.rtmr0, "rtmr0")?,
        rtmr1: arr48(&m.rtmr1, "rtmr1")?,
        rtmr2: arr48(&m.rtmr2, "rtmr2")?,
    })
}

pub struct ImageMeasurementsNoCompose {
    pub mrtd: [u8; 48],
    pub rtmr0: [u8; 48],
    pub rtmr1: [u8; 48],
    pub rtmr2: [u8; 48],
}

/// Every build/vm-configs/*.json, sorted by name.
pub fn measure_all(
    root: &Path,
    image_dir: &Path,
    compose_hash: alloy_primitives::B256,
    policy_hash: alloy_primitives::B256,
) -> Result<Vec<VmMeasurement>> {
    let mut configs: Vec<PathBuf> = fs::read_dir(root.join("build/vm-configs"))?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<_>>()?;
    configs.retain(|p| p.extension().is_some_and(|e| e == "json"));
    configs.sort();
    ensure!(!configs.is_empty(), "no VM configs in build/vm-configs");
    let mut out = Vec::new();
    for p in configs {
        let vm: VmConfig = read_json(&p)?;
        let m = measure_vm(image_dir, &vm).with_context(|| format!("measure {}", p.display()))?;
        let image_id = ImageMeasurements {
            platform: Platform::Tdx,
            mrtd: m.mrtd,
            rtmr0: m.rtmr0,
            rtmr1: m.rtmr1,
            rtmr2: m.rtmr2,
            compose_hash,
        }
        .image_id(policy_hash);
        out.push(VmMeasurement {
            vm_config: p.file_name().unwrap().to_string_lossy().into_owned(),
            vm_config_sha256: sha256_file(&p)?,
            mrtd: hex::encode(m.mrtd),
            rtmr0: hex::encode(m.rtmr0),
            rtmr1: hex::encode(m.rtmr1),
            rtmr2: hex::encode(m.rtmr2),
            image_id: image_id.to_string(),
        });
    }
    Ok(out)
}
