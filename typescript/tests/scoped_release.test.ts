import fs from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { type RuntimeOps, makeErrnoError } from "../src/fs.js";
import { ForeignEntriesLeftoverError, LockLostError, type XfLock } from "../src/index.js";
import {
  acquireXflockSyncWithOps,
  acquireXflockWithOps,
  releaseXflockSyncWithOps,
  releaseXflockWithOps,
  withXflockSyncWithOps,
  withXflockWithOps,
} from "../src/locking.js";
import { heldDir, ownerFilename, reprString } from "../src/protocol.js";
import { type FaultRuntime, createFaultRuntime, entriesOf } from "./fault_helpers.js";

const OPTIONS = { timeoutMs: 0, fsync: false };

/** Every scoped form, with `body` run inside the scope. */
const SCOPES: Readonly<
  Record<
    string,
    (lockPath: string, ops: RuntimeOps, body: (held: XfLock) => void) => void | Promise<void>
  >
> = {
  withXflock: (lockPath, ops, body) => withXflockWithOps(lockPath, OPTIONS, body, ops),
  withXflockSync: (lockPath, ops, body) => {
    withXflockSyncWithOps(lockPath, OPTIONS, body, ops);
  },
  using: (lockPath, ops, body) => {
    using held = acquireXflockSyncWithOps(lockPath, OPTIONS, ops);
    body(held);
  },
  "await using": async (lockPath, ops, body) => {
    await using held = await acquireXflockWithOps(lockPath, OPTIONS, ops);
    body(held);
  },
};

/** Return what `scope` throws, or `undefined`. */
async function errorOf(scope: () => void | Promise<void>): Promise<unknown> {
  try {
    await scope();
    return undefined;
  } catch (err) {
    return err;
  }
}

/** Runtime whose retire rename fails with `EIO`, without effect, while `failing()` is true. */
function withFailingRetire(rt: FaultRuntime, failing: () => boolean): RuntimeOps {
  return {
    ...rt.ops,
    fs: {
      ...rt.ops.fs,
      rename(src, dst) {
        if (failing() && path.basename(dst).startsWith("retire-")) {
          throw makeErrnoError("EIO", "Input/output error");
        }
        rt.ops.fs.rename(src, dst);
      },
    },
  };
}

describe("the end of a lock scope (one release attempt, never silent)", () => {
  for (const [name, scope] of Object.entries(SCOPES)) {
    it(`${name}: a release error names the lock and the token`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        let failing = true;
        const ops = withFailingRetire(rt, () => failing);
        const seen: XfLock[] = [];
        const err = await errorOf(() => scope(lockPath, ops, (held) => void seen.push(held)));
        const [held] = seen;
        expect(err).toMatchObject({ code: "EIO" });
        const { message } = err as Error;
        expect(message).toContain("Input/output error");
        expect(message).toContain(
          `releaseXflock(${reprString(lockPath)}, { token: '${held!.token}' })`,
        );
        expect(held!.released).toBe(false);
        failing = false;
        expect(await releaseXflockWithOps(lockPath, { token: held!.token }, ops)).toBe(true);
        expect(entriesOf(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: a lost lock is reported`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const err = await errorOf(() =>
          scope(lockPath, rt.ops, ({ token }) => {
            expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
          }),
        );
        expect(err).toBeInstanceOf(LockLostError);
        expect((err as LockLostError).lockPath).toBe(lockPath);
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: foreign entries left over mean that the lock is released`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const seen: XfLock[] = [];
        const err = await errorOf(() =>
          scope(lockPath, rt.ops, (held) => {
            seen.push(held);
            fs.writeFileSync(path.join(heldDir(lockPath), "z.txt"), "");
            fs.writeFileSync(path.join(heldDir(lockPath), "a.txt"), "");
          }),
        );
        const [held] = seen;
        expect(err).toBeInstanceOf(ForeignEntriesLeftoverError);
        expect(err).toMatchObject({ lockPath, entries: ["a.txt", "z.txt"], code: "ENOTEMPTY" });
        // The message names both, and nothing asks the caller to release the lock again.
        expect((err as Error).message).toContain(ownerFilename(held!.token));
        expect((err as Error).message).not.toContain("releaseXflock(");
        expect(held!.released).toBe(true);
        expect(held!.releaseSync()).toBe(false);
        expect(fs.readdirSync(heldDir(lockPath)).sort()).toEqual(["a.txt", "z.txt"]);
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: after an error of the body, foreign entries left over still mean released`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const seen: XfLock[] = [];
        const boom = new Error("boom");
        const err = (await errorOf(() =>
          scope(lockPath, rt.ops, (held) => {
            seen.push(held);
            fs.writeFileSync(path.join(heldDir(lockPath), "a.txt"), "");
            throw boom;
          }),
        )) as Error & { error?: Error; suppressed?: Error };
        expect(seen[0]!.released).toBe(true);
        // `using` throws a SuppressedError that carries both. The functions add a note to `boom`.
        const inUsing = err !== boom;
        expect(inUsing ? err.suppressed : err).toBe(boom);
        const { message } = inUsing ? err.error! : err;
        expect(message).toContain("released lock");
        expect(message).toContain("foreign entries remain: 'a.txt'");
        expect(message).not.toMatch(/did not succeed|failed to release|releaseXflock\(/);
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: a released handle or another process ends the scope quietly`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const early = (held: XfLock) => {
          expect(held.releaseSync()).toBe(true);
        };
        expect(await errorOf(() => scope(lockPath, rt.ops, early))).toBeUndefined();
        let pid = rt.ops.fs.getPid();
        const forked = { ...rt.ops, fs: { ...rt.ops.fs, getPid: () => pid } };
        const inChild = () => void (pid += 1);
        expect(await errorOf(() => scope(lockPath, forked, inChild))).toBeUndefined();
        expect(fs.readdirSync(heldDir(lockPath))).toHaveLength(1);
      } finally {
        rt.cleanup();
      }
    });
  }

  for (const name of ["withXflock", "withXflockSync"] as const) {
    it(`${name}: a body that throws what cannot carry a note never hides the release error`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        for (const thrown of [
          "boom",
          undefined,
          null,
          { status: 1 },
          Object.freeze(new Error("e")),
        ]) {
          let token = "";
          const label = `thrown: ${JSON.stringify(thrown)}`;
          const body = (held: XfLock): never => {
            token = held.token;
            // eslint-disable-next-line @typescript-eslint/only-throw-error -- that is the case here
            throw thrown;
          };
          const lost = await errorOf(() =>
            SCOPES[name]!(lockPath, rt.ops, (held) => {
              releaseXflockSyncWithOps(lockPath, { token: held.token }, rt.ops);
              body(held);
            }),
          );
          expect(lost, label).toBeInstanceOf(LockLostError);
          expect(lost).toHaveProperty("cause", thrown);

          let failing = true;
          const ops = withFailingRetire(rt, () => failing);
          const failed = await errorOf(() => SCOPES[name]!(lockPath, ops, body));
          expect(failed, label).toMatchObject({ code: "EIO" });
          expect(failed).toHaveProperty("cause", thrown);
          expect((failed as Error).message).toContain(
            `releaseXflock(${reprString(lockPath)}, { token: '${token}' })`,
          );
          failing = false;
          expect(releaseXflockSyncWithOps(lockPath, { token }, ops)).toBe(true);
        }
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: the error of the body wins and carries the release error or the loss`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        let token = "";
        const boom = new Error("boom");
        const lost = await errorOf(() =>
          SCOPES[name]!(lockPath, rt.ops, (held) => {
            token = held.token;
            releaseXflockSyncWithOps(lockPath, { token }, rt.ops);
            throw boom;
          }),
        );
        expect(lost).toBe(boom);
        expect(boom.message).toMatch(/^boom\n.*no longer held by this acquisition/);
        expect(boom.message).toContain(token);

        const bang = new Error("bang");
        const failed = await errorOf(() =>
          SCOPES[name]!(
            lockPath,
            withFailingRetire(rt, () => true),
            (held) => {
              token = held.token;
              throw bang;
            },
          ),
        );
        expect(failed).toBe(bang);
        expect(bang.message).toMatch(/^bang\n.*Input\/output error/);
        expect(bang.message).toContain(
          `releaseXflock(${reprString(lockPath)}, { token: '${token}' })`,
        );
      } finally {
        rt.cleanup();
      }
    });
  }
});
