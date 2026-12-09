/**
 * The diagnostics run their subprocesses through runArgsAsync (diagnose.ts), which calls
 * node:child_process `execFile`. Most suites script those subprocesses as one synchronous
 * `execFileSync`-shaped fake (return the stdout, or throw an error carrying stdout/stderr
 * buffers, as execFileSync does). This turns such a fake into an `execFile`, so ONE script
 * answers both entry points -- the sync runArgs that resolveConfig still uses and the async
 * one -- and the REAL runArgs / runArgsAsync shaping is what the tests exercise.
 *
 * The translation mirrors what Node's execFile reports for the same outcomes:
 *   - a return value     -> callback(null, stdout, "")
 *   - a thrown error     -> callback(error, stdout, stderr), the streams decoded from the
 *                           error's buffers, the error itself (message, code) passed through;
 *                           an exit `status` with no `code` becomes the numeric `code`
 *   - code "ETIMEDOUT"   -> how execFile reports its OWN timeout kill: `killed: true`, no
 *                           exit code, signal SIGTERM (execFileSync says ETIMEDOUT instead)
 *
 * The callback runs on a later microtask, never synchronously, as a real child's would
 * (a microtask rather than setImmediate, which a suite on fake timers would freeze).
 * The returned stand-in child has the stdin runArgsAsync closes.
 */
export type SyncExecFake = (cmd: string, args: string[], opts?: never) => unknown;

export function execFileFromSync(fake: SyncExecFake) {
  return (cmd: string, args: string[], opts: unknown, cb?: unknown) => {
    const callback = (typeof opts === "function" ? opts : cb) as
      | ((err: Error | null, stdout: string, stderr: string) => void)
      | undefined;
    const options = typeof opts === "function" ? undefined : opts;
    queueMicrotask(() => {
      let out: unknown;
      try {
        out = fake(cmd, args, options as never);
      } catch (e: unknown) {
        const err = e as Error & { stdout?: unknown; stderr?: unknown; code?: unknown };
        const text = (v: unknown) => (v === undefined || v === null ? "" : String(v));
        if (err && typeof err === "object" && err.code === "ETIMEDOUT") {
          const killed = Object.assign(new Error(err.message ?? "killed"), {
            killed: true,
            code: null,
            signal: "SIGTERM",
          });
          callback?.(killed, text(err.stdout), text(err.stderr));
          return;
        }
        // execFileSync reports a non-zero exit as `status`; execFile as a numeric `code`.
        const status = (err as { status?: unknown } | null)?.status;
        if (err && typeof err === "object" && err.code === undefined && typeof status === "number") {
          err.code = status;
        }
        callback?.(err, text(err?.stdout), text(err?.stderr));
        return;
      }
      callback?.(null, out === undefined || out === null ? "" : String(out), "");
    });
    return {
      stdin: { end: () => {}, on: () => {} },
      on: () => {},
      kill: () => true,
    };
  };
}

/**
 * A scripted `runArgs` (the shape diagnose.js mocks replace it with) as `runArgsAsync`, so a
 * suite that stubs the module export covers both. Settles on a later microtask; a fake
 * that throws rejects (runArgsAsync itself never does, so such a fake is a test bug).
 */
export function runArgsAsyncFrom<A extends unknown[], R>(fake: (...args: A) => R): (...args: A) => Promise<R> {
  return (...args: A) =>
    new Promise<R>((resolve, reject) =>
      queueMicrotask(() => {
        try {
          resolve(fake(...args));
        } catch (e) {
          reject(e);
        }
      }),
    );
}

/**
 * A `node:child_process` mock object whose `execFileSync` is the suite's fake, with an
 * `execFile` added that answers from that same fake (execFileFromSync). For use as the
 * return value of a `vi.mock("node:child_process", ...)` factory.
 */
export function withAsyncExecFile<M extends { execFileSync: unknown }>(mod: M): M & { execFile: unknown } {
  return { ...mod, execFile: execFileFromSync(mod.execFileSync as SyncExecFake) };
}

/**
 * A `../diagnose.js` mock object whose `runArgs` is the suite's scripted fake, with a
 * `runArgsAsync` added that answers through that same fake (so its call log and any
 * vi.fn() counts see both). For use as the return value of a `vi.mock` factory.
 */
export function withRunArgsAsync<M extends { runArgs: (...args: never[]) => unknown }>(
  mod: M,
): M & { runArgsAsync: unknown } {
  const runArgs = mod.runArgs as (...args: unknown[]) => unknown;
  return { ...mod, runArgsAsync: runArgsAsyncFrom((...args: unknown[]) => runArgs(...args)) };
}

/**
 * resolveConfig's hostVerifier uses ssh2's ASYNC form, `(key, verify) => void`: it answers
 * through the callback once its known_hosts lookups finish. This calls it the way ssh2
 * does (a non-undefined return would be a synchronous answer) and resolves to the answer.
 */
export function asyncVerifier(hostVerifier: unknown): (key: Buffer) => Promise<boolean> {
  const hv = hostVerifier as (key: Buffer, verify: (valid: boolean) => void) => unknown;
  return (key: Buffer) =>
    new Promise<boolean>((resolve) => {
      const ret = hv(key, (valid) => resolve(valid));
      if (ret !== undefined) resolve(ret as boolean);
    });
}
