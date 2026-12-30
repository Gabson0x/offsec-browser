/**
 * Timeout race with an actionable error — ported in spirit from
 * chrome-devtools-mcp's utils/raceWithTimeout.ts: when a browser operation
 * exceeds its deadline, say what timed out, how long it waited, and what to
 * change. Pure utility, unit-testable.
 */
export function withTimeout(promise, ms, label = "operation") {
  const limit = Math.max(1, Number(ms) || 30000);
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new Error(
            `${label} timed out after ${limit}ms — increase the timeout, or check that the target is reachable and not waiting on something (a dialog, a slow API).`,
          ),
        ),
      limit,
    );
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}