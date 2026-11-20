import { SnarkjsBackend } from './snarkjs-backend';
import { ArkworksBackend } from './ark-backend';
export { SnarkjsBackend, loadSnarkjs } from './snarkjs-backend';
export { ArkworksBackend, canUseArkThreads } from './ark-backend';
function envDefault() {
    const fromEnv = typeof process !== 'undefined' ? process.env?.NIHILIUM_PROVER : undefined;
    return fromEnv === 'snarkjs' ? 'snarkjs' : 'arkworks';
}
// Kept on globalThis, not in module scope: the browser client-sdk ends up with two copies of this
// package (its own import plus the one inlined into @nihilium/core's bundle), and the setting must
// reach the circuits core actually proves with.
const GLOBAL_KEY = '__nihiliumProverBackend';
/**
 * Backend used by every circuit that does not set `backend` explicitly. Default: arkworks
 * (NIHILIUM_PROVER=snarkjs in Node switches it back). Circuits without an arkworks prover wasm
 * configured fall back to snarkjs unless they ask for arkworks explicitly.
 */
export function setDefaultProverBackend(name) {
    if (name !== 'snarkjs' && name !== 'arkworks')
        throw new Error(`Unknown prover backend: ${name}`);
    globalThis[GLOBAL_KEY] = name;
}
export function getDefaultProverBackend() {
    return globalThis[GLOBAL_KEY] ?? envDefault();
}
export function createBackend(name) {
    return name === 'arkworks' ? new ArkworksBackend() : new SnarkjsBackend();
}
