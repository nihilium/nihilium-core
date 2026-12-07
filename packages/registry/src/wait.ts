/**
 * Wait until the RPC reports a state change that a mined transaction made.
 *
 * Public RPC endpoints balance requests over several nodes, and some of them can be a block or two behind the
 * node that returned the receipt. A call made right after `tx.wait()` (for example `addKey` after `register`)
 * can then be estimated against the old state and revert. Polling the view the next call depends on, until it
 * shows the new state, avoids that.
 */
export async function waitForState(
  check: () => Promise<boolean>,
  what: string,
  { attempts = 30, delayMs = 2000 }: { attempts?: number; delayMs?: number } = {},
): Promise<void> {
  for (let i = 0; i < attempts; i++) {
    if (await check()) return;
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
  throw new Error(`${what}: the transaction was mined, but the RPC still does not show it after ${(attempts * delayMs) / 1000} s`);
}
