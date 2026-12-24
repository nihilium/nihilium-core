// Process-tree memory sampling via Linux /proc. PSS (proportional set size) is used so pages
// shared between the processes of a tree (e.g. Chrome's renderer/GPU/browser) are not
// double-counted when summed.
import * as fs from "node:fs";

export function descendants(root: number): number[] {
    const children = new Map<number, number[]>();
    for (const d of fs.readdirSync("/proc")) {
        if (!/^\d+$/.test(d)) continue;
        try {
            const stat = fs.readFileSync(`/proc/${d}/stat`, "utf8");
            const ppid = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]);
            (children.get(ppid) ?? children.set(ppid, []).get(ppid)!).push(Number(d));
        } catch { /* process exited */ }
    }
    const out = [root];
    for (let i = 0; i < out.length; i++) out.push(...(children.get(out[i]) ?? []));
    return out;
}

export function treePssMiB(root: number): number {
    let kb = 0;
    for (const pid of descendants(root)) {
        try {
            const m = /^Pss:\s+(\d+) kB/m.exec(fs.readFileSync(`/proc/${pid}/smaps_rollup`, "utf8"));
            if (m) kb += Number(m[1]);
        } catch { /* process exited */ }
    }
    return kb / 1024;
}

export const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

/**
 * Samples `root`'s tree every 40 ms and folds in the BENCH:{event} markers a benchmark emits:
 * `ready` fixes the idle level, each timed iter-start/iter-end pair yields one per-proof peak.
 */
export class MarkerSampler {
    current: number;
    private iterPeak = 0;
    private timer: ReturnType<typeof setInterval>;
    readonly r: { times: number[]; iterPeaks: number[]; ok: boolean; blank: number; baseline?: number; proof?: any; [k: string]: any };

    private root: number;

    constructor(root: number, blank: number) {
        this.root = root;
        this.current = blank;
        this.r = { times: [], iterPeaks: [], ok: false, blank };
        this.timer = setInterval(() => this.sample(), 40);
    }

    private sample() {
        this.current = treePssMiB(this.root);
        this.iterPeak = Math.max(this.iterPeak, this.current);
    }

    /** Returns true on the `done` event. */
    onMarker(e: any): boolean {
        if (e.event === "start") this.r.blank = treePssMiB(this.root);
        if (e.event === "ready") {
            const { event, proof, ...rest } = e;
            Object.assign(this.r, rest);
            this.r.baseline = this.current;
            if (proof) this.r.proof = proof;
        }
        if (e.event === "key-parsed") this.r.keyParseMs = e.ms;
        if (e.event === "iter-start") this.iterPeak = this.current;
        if (e.event === "iter-end" && e.timed) {
            this.sample();
            this.r.times.push(e.ms);
            this.r.iterPeaks.push(this.iterPeak);
        }
        if (e.event === "error") throw new Error(e.message);
        return e.event === "done";
    }

    stop() { clearInterval(this.timer); }
}

export function printTable(title: string, results: Record<string, any>, labels: Record<string, string>, baseKey: string) {
    const base = results[baseKey] ? median(results[baseKey].times) : undefined;
    console.log(title);
    console.log(`  ${"variant".padEnd(28)} ${"median ms".padStart(10)} ${"min ms".padStart(8)} ${"speedup".padStart(8)} ${"idle MiB".padStart(9)} ${"peak MiB".padStart(9)} ${"peak range".padStart(12)}`);
    for (const [variant, r] of Object.entries<any>(results)) {
        const med = median(r.times);
        const lo = Math.min(...r.iterPeaks), hi = Math.max(...r.iterPeaks);
        const d = (x: number) => (x - r.blank).toFixed(0);
        console.log(`  ${(labels[variant] ?? variant).padEnd(28)} ${med.toFixed(0).padStart(10)} ${Math.min(...r.times).toFixed(0).padStart(8)} ${(base ? (base / med).toFixed(2) + "x" : "-").padStart(8)} ${d(r.baseline).padStart(9)} ${d(hi).padStart(9)} ${`${d(lo)}-${d(hi)}`.padStart(12)}${r.ok ? "" : "  VERIFY FAILED"}`);
    }
    console.log();
}

/** Verifies a variant's first proof with the crypto-rs verifier in the runner process (outside the measured tree). */
export async function verifyInRunner(r: { proof?: any; ok: boolean }, arkvkPath: string): Promise<void> {
    if (!r.proof) return; // native bench verifies internally and reports ok itself
    const { createRequire } = await import("node:module");
    const rs = createRequire(import.meta.url)("@nihilium-pq/crypto-rs");
    const verifier = new rs.Groth16Verifier(fs.readFileSync(arkvkPath));
    r.ok = verifier.verify(Buffer.from(r.proof.proof.slice(2), "hex"), r.proof.publicSignals);
    verifier.free();
    delete r.proof;
}
