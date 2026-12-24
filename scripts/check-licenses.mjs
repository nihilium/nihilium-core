#!/usr/bin/env node
/**
 * License gate for the distributed artifacts.
 *
 * Scope (see GPL-MIGRATION-PLAN.md): only code that leaves the repo must be permissive. circom,
 * snarkjs, circomlib and circom_tester are build-time-only tools and are allowed here as long as
 * they stay dev-only and never reach a published tarball or a browser bundle.
 *
 * Two independent checks, because the two failure modes are different:
 *
 *   1. Dependency graph  — walks the *production* dependencies of the published packages out of
 *      package-lock.json. Catches a GPL package becoming an install-time requirement of a consumer.
 *   2. Built output      — greps the emitted bundles. Catches the case that actually shipped once
 *      already: a GPL dep demoted to dev but still inlined into dist/ by the bundler.
 *
 * Exits non-zero on any finding, so it can gate `build` and `prepublishOnly`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Packages published to npm — everything they pull in at runtime is distributed. */
const PUBLISHED_WORKSPACES = ['packages/client-sdk', 'packages/groth16-ark'];

const COPyleft = /GPL|AGPL/i;

/**
 * Strings that only exist if the library was compiled into the bundle.
 *
 * Markers must be *internal* to the GPL library — never a public API name this codebase has had to
 * reimplement. `stringifyBigInts`, `unstringifyBigInts` and `calculateWTNSBin` were the original
 * choices and all three became false positives once `src/utils/scalar.ts` and
 * `src/witness/calculator.ts` shipped functions under those same names. What is left here is
 * library-internal plumbing whose names would never be chosen here, checked against the installed
 * build of each package.
 */
const BUNDLE_FINGERPRINTS = [
  { name: 'snarkjs', markers: ['groth16ExportSolidityCallData', 'fflonkExportSolidityVerifier', 'processR1csMultiplicationConstraint', 'calculateLagrangeEvaluations'] },
  { name: 'circom_runtime', markers: ['WitnessCalculatorCircom2', '_doCalculateWitness', 'idSection1lengthHex', 'logFinishComponent'] },
  { name: 'circomlibjs', markers: ['buildPoseidonWasm', 'poseidonConstants', 'buildMimcSponge', 'buildPedersenHash'] },
  { name: 'ffjavascript', markers: ['computeVanishingPolinomial', 'prepareLagrangeEvaluation', 'g1m_multiexpAffine_chunk', 'batchApplyKey'] },
];

/** Path fragment identifying each library inside node_modules, for sourcemap provenance. */
const GPL_PACKAGES = ['snarkjs', 'ffjavascript', 'circomlibjs', 'circom_runtime'];

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function licenseOf(entry, pkgPath) {
  let lic = entry?.license;
  if (lic && typeof lic === 'object') lic = lic.type;
  if (!lic) {
    // Some registry metadata omits the license; fall back to the installed manifest.
    const installed = path.join(ROOT, 'node_modules', pkgPath.replace(/^node_modules\//, ''), 'package.json');
    try {
      lic = readJson(installed).license;
    } catch {
      lic = undefined;
    }
  }
  return lic || 'UNKNOWN';
}

/** Resolve a bare specifier the way npm's lockfile nests them. */
function resolveDepKey(lock, parentKey, name) {
  if (parentKey) {
    const nested = `${parentKey}/node_modules/${name}`;
    if (lock[nested]) return nested;
  }
  const flat = `node_modules/${name}`;
  return lock[flat] ? flat : null;
}

function walkProductionGraph(lock) {
  const pkgs = lock.packages;
  const seen = new Map();
  const queue = [];
  for (const ws of PUBLISHED_WORKSPACES) {
    if (!pkgs[ws]) throw new Error(`Workspace missing from package-lock.json: ${ws}`);
    queue.push({ key: ws, via: [] });
  }
  while (queue.length) {
    const { key, via } = queue.shift();
    const entry = pkgs[key];
    const deps = entry?.dependencies || {};
    for (const name of Object.keys(deps)) {
      const next = resolveDepKey(pkgs, key, name);
      const childKey = next || `node_modules/${name}`;
      if (seen.has(childKey)) continue;
      seen.set(childKey, [...via, key]);
      if (next) queue.push({ key: next, via: [...via, key] });
    }
  }
  return seen;
}

function checkGraph() {
  const findings = [];
  const lock = readJson(path.join(ROOT, 'package-lock.json'));
  if (!lock.packages) {
    return [{ fatal: 'package-lock.json has no "packages" map — regenerate it with npm install' }];
  }
  const graph = walkProductionGraph(lock);
  for (const [pkgKey, via] of graph) {
    const lic = licenseOf(lock.packages[pkgKey], pkgKey);
    if (COPyleft.test(lic)) {
      findings.push({ pkg: pkgKey.replace(/^node_modules\//, ''), license: lic, via });
    }
  }
  return findings.sort((a, b) => (a.pkg || '').localeCompare(b.pkg || ''));
}

function* walkFiles(dir) {
  for (const dirent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, dirent.name);
    if (dirent.isDirectory()) yield* walkFiles(full);
    else if (/\.(m?js|cjs|map)$/i.test(dirent.name)) yield full;
  }
}

/**
 * A source map states exactly which files went into a bundle, so it is stronger evidence than any
 * string match: a GPL file listed in `sources` means GPL source text was compiled in, and a comment
 * that merely *mentions* `buildPoseidon` no longer trips the gate.
 */
function checkSourceMapProvenance(file) {
  let map;
  try {
    map = readJson(file);
  } catch {
    return []; // not a v3 source map we understand; the fingerprint scan still covers its text
  }
  const sources = Array.isArray(map.sources) ? map.sources : [];
  const hits = sources.filter((s) => GPL_PACKAGES.some((p) => s.includes(`node_modules/${p}/`)));
  if (!hits.length) return [];
  return [{
    file: path.relative(ROOT, file),
    library: [...new Set(hits.map((s) => GPL_PACKAGES.find((p) => s.includes(`node_modules/${p}/`))))].join(', '),
    markers: hits.slice(0, 3),
    size: fs.statSync(file).size,
  }];
}

function checkBundles() {
  const findings = [];
  for (const ws of PUBLISHED_WORKSPACES) {
    const dist = path.join(ROOT, ws, 'dist');
    const pkgDir = path.join(ROOT, ws);
    // groth16-ark emits pkg-web / pkg-web-mt / pkg-node instead of dist/.
    const dirs = fs.existsSync(dist)
      ? [dist]
      : ['pkg-web', 'pkg-web-mt', 'pkg-node'].map((d) => path.join(pkgDir, d)).filter((d) => fs.existsSync(d));
    for (const dir of dirs) {
      for (const file of walkFiles(dir)) {
        if (file.endsWith('.map')) {
          findings.push(...checkSourceMapProvenance(file));
          continue;
        }
        const text = fs.readFileSync(file, 'utf8');
        for (const { name, markers } of BUNDLE_FINGERPRINTS) {
          const hit = markers.filter((m) => text.includes(m));
          if (hit.length) {
            findings.push({
              file: path.relative(ROOT, file),
              library: name,
              markers: hit,
              size: fs.statSync(file).size,
            });
            break;
          }
        }
      }
    }
  }
  return findings;
}

/**
 * A gate that matches nothing is indistinguishable from a clean tree, so verify the markers still
 * detect the libraries they name. If a dependency bumps and a marker disappears, this says so
 * instead of quietly passing.
 */
function checkMarkersAreLive() {
  const dead = [];
  for (const { name, markers } of BUNDLE_FINGERPRINTS) {
    const entry = path.join(ROOT, 'node_modules', name, 'build', 'main.cjs');
    if (!fs.existsSync(entry)) continue; // tool not installed in this checkout (prod-only install)
    const text = fs.readFileSync(entry, 'utf8');
    const live = markers.filter((m) => text.includes(m));
    if (!live.length) dead.push({ pkg: name, markers });
  }
  return dead;
}

/**
 * Rust crates compiled into the shipped wasm: nihilium-crypto (inlined into the client-sdk bundle through
 * @nihilium-pq/crypto-rs), nihilium-seal-wasm (the seal cryptography, through @nihilium-pq/seal-crypto; its
 * dependency nihilium-seal lives in the enclave workspace and is reached by path) and groth16-ark (the prover wasm). Walks their normal (non-dev, non-build) dependency
 * graph for wasm32 from `cargo metadata` and reports any copyleft licence. Skipped, with a notice, when cargo is
 * not installed: the npm checks above still run.
 */
const SHIPPED_CRATES = ['nihilium-crypto', 'nihilium-seal-wasm', 'groth16-ark'];

function checkRustCrates() {
  let meta;
  try {
    meta = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--locked', '--filter-platform', 'wasm32-unknown-unknown'], {
      cwd: ROOT, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
    }));
  } catch {
    return { skipped: true, findings: [], crates: 0 };
  }
  const byId = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const roots = meta.packages.filter((p) => SHIPPED_CRATES.includes(p.name) && meta.workspace_members.includes(p.id));
  const seen = new Map();
  const queue = roots.map((r) => [r.id, [r.name]]);
  while (queue.length) {
    const [id, via] = queue.shift();
    if (seen.has(id)) continue;
    seen.set(id, via);
    for (const d of nodes.get(id)?.deps ?? []) {
      if (!d.dep_kinds.some((k) => k.kind === null)) continue; // normal dependencies only
      queue.push([d.pkg, [...via, byId.get(d.pkg).name]]);
    }
  }
  const findings = [];
  for (const [id, via] of seen) {
    const p = byId.get(id);
    const license = p.license ?? (p.license_file ? `file: ${p.license_file}` : 'UNKNOWN');
    if (COPyleft.test(license) && !/\bOR\b.*\b(MIT|Apache|BSD)|(MIT|Apache|BSD)[^ ]*\s+OR\b/i.test(license)) {
      findings.push({ crate: `${p.name}@${p.version}`, license, via });
    } else if (license === 'UNKNOWN') {
      findings.push({ crate: `${p.name}@${p.version}`, license, via });
    }
  }
  return { skipped: false, findings, crates: seen.size };
}

function main() {
  const json = process.argv.includes('--json');
  const graph = checkGraph();
  const bundles = checkBundles();
  const deadMarkers = checkMarkersAreLive();
  const rust = checkRustCrates();

  if (json) {
    console.log(JSON.stringify({ graph, bundles, deadMarkers, rust }, null, 2));
  } else {
    console.log('License gate — copyleft check on distributed code\n');

    console.log(`1. Production dependency graph of ${PUBLISHED_WORKSPACES.join(', ')}`);
    const fatal = graph.find((f) => f.fatal);
    if (fatal) {
      console.log(`   ERROR: ${fatal.fatal}`);
    } else if (!graph.length) {
      console.log('   OK — no copyleft packages reachable from a published workspace.');
    } else {
      for (const f of graph) {
        console.log(`   GPL  ${f.pkg}  (${f.license})`);
        console.log(`        reached via ${f.via.map((v) => v.replace(/^node_modules\//, '')).join(' -> ')}`);
      }
    }

    console.log('\n2. Built bundles');
    if (!bundles.length) {
      console.log('   OK — no copyleft fingerprints found in the emitted bundles.');
    } else {
      for (const b of bundles) {
        console.log(`   GPL  ${b.library} inlined into ${b.file} (${(b.size / 1024).toFixed(0)} KB)`);
        console.log(`        matched: ${b.markers.join(', ')}`);
      }
    }

    console.log('\n3. Gate self-check');
    if (!deadMarkers.length) {
      console.log('   OK — every fingerprint still matches the library it names.');
    } else {
      for (const d of deadMarkers) {
        console.log(`   STALE  none of ${d.pkg}'s markers (${d.markers.join(', ')}) appear in its installed build.`);
      }
      console.log('        The gate would miss this library; pick markers that are internal to it and re-verify.');
    }

    console.log(`\n4. Rust crates in the shipped wasm (${SHIPPED_CRATES.join(', ')})`);
    if (rust.skipped) {
      console.log('   SKIPPED — cargo not available.');
    } else if (!rust.findings.length) {
      console.log(`   OK — ${rust.crates} crates, none copyleft or unlicensed.`);
    } else {
      for (const f of rust.findings) {
        console.log(`   ${f.license === 'UNKNOWN' ? 'UNKNOWN' : 'GPL'}  ${f.crate}  (${f.license})`);
        console.log(`        reached via ${f.via.join(' -> ')}`);
      }
    }

    const total = graph.length + bundles.length + deadMarkers.length + rust.findings.length;
    console.log(`\n${total === 0 ? 'PASS' : `FAIL — ${total} finding(s)`}`);
  }

  process.exit(graph.length + bundles.length + deadMarkers.length + rust.findings.length > 0 ? 1 : 0);
}

main();
