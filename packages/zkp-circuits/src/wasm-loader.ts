// Works in both Node and the browser



export type RuntimeEnv = 'node' | 'browser';

export function detectEnvironment(): RuntimeEnv {
  // Avoid false positives in edge runtimes
  return (typeof process !== 'undefined' && process.versions?.node) ? 'node' : 'browser';
}

function isHttpLike(p: string) {
  return /^https?:\/\//i.test(p);
}
function isDataOrBlob(p: string) {
  return /^(data:|blob:)/i.test(p);
}
function isAbsFsPath(p: string) {
  // Extremely conservative; library consumers shouldn’t need absolute FS paths
  return /^([/\\]|[A-Za-z]:[/\\])/.test(p);
}

/**
 * Resolve a configured artifact location.
 * - http(s)/data/blob URLs and absolute filesystem paths are kept as they are.
 * - A relative path is resolved against the working directory in Node, and kept as a (page-relative) URL in the
 *   browser.
 */
export async function resolvePath(userPath: string, env: RuntimeEnv): Promise<string> {
  if (!userPath) throw new Error('Empty path');
  if (isHttpLike(userPath) || isDataOrBlob(userPath) || isAbsFsPath(userPath)) {
    return userPath;
  }
  if (env === 'node') {
    const path = await import('path');
    return path.resolve(userPath);
  }
  return userPath;
}

/** Read an artifact: fetch in the browser, read from disk in Node. */
export async function loadAsArrayBuffer(resolved: string): Promise<ArrayBuffer> {
  if (detectEnvironment() === 'browser' && !isAbsFsPath(resolved)) {
    const r = await fetch(resolved);
    if (!r.ok) throw new Error(`Fetch failed ${r.status} for ${resolved}`);
    return await r.arrayBuffer();
  } else {
    const { readFile } = await import('fs/promises'); // Remove 'node:' prefix
    const buf = await readFile(resolved as unknown as string);
    return (buf as unknown as Buffer).buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  }
}
