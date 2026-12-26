import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  LOCK_FORMAT_VERSION,
  LockTimeoutError,
  acquireXflock,
  acquireXflockSync,
  releaseXflock,
  withXflock,
} from "../src/index.js";
import {
  type LockOptions,
  type StepGen,
  type XfLock,
  acquireXflockSyncWithOps,
  acquireXflockWithOps,
  pruneExpiredSidecarsSync,
  releaseXflockSyncWithOps,
  runAsync,
  runSync,
  withXflockSyncWithOps,
} from "../src/locking.js";
import { type RuntimeOps, makeErrnoError, throwIfAborted } from "../src/fs.js";
import { clearIdentityCache } from "../src/liveness.js";
import {
  INITIAL_PIDNS,
  type LocalLivenessScope,
  type OwnerIdentity,
  type OwnerRecord,
  type PidProbeOutcome,
  evaluateEarlierBoot,
  evaluateLivenessScope,
  evaluatePidProbe,
  isValidToken,
  locktmpDir,
  newLockToken,
  parseOwnerRecord,
  parseTokenTimestampUtc,
  reprString,
  serializeOwnerRecord,
  validateLockPath,
} from "../src/protocol.js";
import {
  TEST_BOOT_UUID,
  TEST_MACHINE_ID_HASH,
  TEST_TIMENS,
  createFaultRuntime,
  writeOwnerFile,
} from "./fault_helpers.js";

const TS_ROOT = path.resolve(import.meta.dirname, "..");

let builtBundleDir = "";
let builtModuleUrl = "";

beforeAll(() => {
  builtBundleDir = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-ts-async-bundle-"));
  fs.writeFileSync(
    path.join(builtBundleDir, "package.json"),
    JSON.stringify({ type: "module" }),
    "utf8",
  );
  const tscCli = path.join(TS_ROOT, "node_modules", "typescript", "bin", "tsc");
  execFileSync(
    process.execPath,
    [
      tscCli,
      "src/index.ts",
      "--outDir",
      builtBundleDir,
      "--rootDir",
      "src",
      "--module",
      "NodeNext",
      "--moduleResolution",
      "NodeNext",
      "--target",
      "ES2022",
      "--lib",
      "ES2022,ESNext.Disposable",
      "--skipLibCheck",
      "--strict",
      "--noEmit",
      "false",
    ],
    { cwd: TS_ROOT, stdio: "pipe" },
  );
  builtModuleUrl = pathToFileURL(path.join(builtBundleDir, "index.js")).href;
});

afterAll(() => {
  if (builtBundleDir) {
    fs.rmSync(builtBundleDir, { recursive: true, force: true });
  }
});

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/** Deterministic mulberry32 PRNG for reproducible property & state-machine tests. */
function makeRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("Async AbortSignal cancellation torture", () => {
  it("pre-aborted signal rejects immediately without touching the filesystem", async () => {
    const tmpDir = makeTempDir("xflock-preabort-");
    try {
      const lockPath = path.join(tmpDir, "preabort.lock");
      const reason = new Error("caller pre-aborted");
      const ctrl = new AbortController();
      ctrl.abort(reason);

      await expect(acquireXflock(lockPath, { timeoutMs: 5000, signal: ctrl.signal })).rejects.toBe(
        reason,
      );
      expect(fs.readdirSync(tmpDir)).toEqual([]);

      let callbackRan = false;
      await expect(
        withXflock(lockPath, { timeoutMs: 5000, signal: ctrl.signal }, () => {
          callbackRan = true;
        }),
      ).rejects.toBe(reason);
      expect(callbackRan).toBe(false);
      expect(fs.readdirSync(tmpDir)).toEqual([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("mid-contention abort cleans up stageDir, preserves holder, and handles 20 concurrent waiters", async () => {
    const tmpDir = makeTempDir("xflock-abort-torture-");
    try {
      const lockPath = path.join(tmpDir, "torture.lock");
      const holder = await acquireXflock(lockPath, { timeoutMs: 500, fsync: false });

      const abortedReasons: unknown[] = [];
      const succeededTokens: string[] = [];
      let overlapDetected = false;
      let activeInside = 0;

      const waiters: Promise<void>[] = [];
      for (let i = 0; i < 20; i += 1) {
        if (i % 2 === 0) {
          // Half abort at staggered times during contention.
          const ctrl = new AbortController();
          const abortReason = new Error(`abort-waiter-${i}`);
          setTimeout(
            () => {
              ctrl.abort(abortReason);
            },
            15 + i * 3,
          );
          waiters.push(
            acquireXflock(lockPath, {
              timeoutMs: 10_000,
              pollIntervalMs: 10,
              fsync: false,
              signal: ctrl.signal,
            }).then(
              async (lk) => {
                // If somehow acquired right before abort fired, release cleanly.
                await lk.release();
              },
              (err: unknown) => {
                abortedReasons.push(err);
              },
            ),
          );
        } else {
          // Other half wait cleanly and enter serialized critical section after holder releases.
          waiters.push(
            withXflock(
              lockPath,
              { timeoutMs: 15_000, pollIntervalMs: 10, fsync: false },
              async (lk) => {
                activeInside += 1;
                if (activeInside > 1) {
                  overlapDetected = true;
                }
                succeededTokens.push(lk.token);
                await new Promise((resolve) => setTimeout(resolve, 2));
                activeInside -= 1;
              },
            ),
          );
        }
      }

      // Let aborting waiters cancel while holder still owns the lock.
      await new Promise((resolve) => setTimeout(resolve, 120));
      expect(fs.existsSync(lockPath)).toBe(true);
      expect(await holder.release()).toBe(true);

      await Promise.all(waiters);

      expect(overlapDetected).toBe(false);
      expect(abortedReasons.length).toBe(10);
      expect(succeededTokens.length).toBe(10);
      expect(new Set(succeededTokens).size).toBe(10);
      expect(fs.readdirSync(tmpDir)).toEqual([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 20_000);
});

describe("an abort while an acquisition cleans up", () => {
  /** `ops` whose first sleep for which `when` holds is interrupted by an abort of `ctrl`. */
  function abortDuringSleep(
    ops: RuntimeOps,
    ctrl: AbortController,
    reason: unknown,
    when: () => boolean,
  ): RuntimeOps {
    return {
      ...ops,
      clock: {
        ...ops.clock,
        sleepSync(ms) {
          ops.clock.sleepSync(ms);
          if (when()) {
            ctrl.abort(reason);
          }
        },
        async sleepAsync(ms, signal) {
          await ops.clock.sleepAsync(ms, signal);
          if (when()) {
            ctrl.abort(reason);
          }
          throwIfAborted(signal);
        },
      },
    };
  }

  type LockCall = (p: string, options: LockOptions, ops: RuntimeOps) => Promise<XfLock>;
  const variants: readonly (readonly [string, LockCall])[] = [
    ["acquireXflock", acquireXflockWithOps],
    [
      "acquireXflockSync",
      // eslint-disable-next-line @typescript-eslint/require-await -- an error must reject
      async (p, options, ops) => acquireXflockSyncWithOps(p, options, ops),
    ],
  ];

  for (const [name, acquire] of variants) {
    it(`${name}: does not interrupt the rollback of a failed acquisition`, async () => {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "rollback.lock");
        let failedRetires = 0;
        const ctrl = new AbortController();
        const ops = abortDuringSleep(
          {
            ...rt.ops,
            fs: {
              ...rt.ops.fs,
              rename(src, dst) {
                if (path.basename(dst).startsWith("retire-") && failedRetires === 0) {
                  failedRetires += 1;
                  throw makeErrnoError("EIO", "retire failed", src);
                }
                rt.baseFs.rename(src, dst);
                if (dst === lockPath) {
                  throw makeErrnoError("EIO", "publish applied, reply lost", dst);
                }
              },
            },
          },
          ctrl,
          new Error("cancelled"),
          () => failedRetires === 1,
        );
        const err: unknown = await acquire(
          lockPath,
          { timeoutMs: 5000, fsync: false, signal: ctrl.signal },
          ops,
        ).catch((e: unknown) => e);
        expect(ctrl.signal.aborted).toBe(true);
        expect(err).toBeInstanceOf(Error);
        expect(err).toMatchObject({ code: "EIO" });
        expect(fs.existsSync(lockPath)).toBe(false);
        const next = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
        expect(next.releaseSync()).toBe(true);
        expect(fs.readdirSync(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: tells the caller how to release a lock that it could not roll back`, async () => {
      const frozen = Object.freeze(new Error("cancelled"));
      for (const reason of [undefined, "stop", new Error("cancelled"), frozen]) {
        const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
        try {
          // After the publish, the removal of an expired stage has to wait, and the abort comes.
          const lockPath = path.join(rt.rootDir, "stays.lock");
          const expired = path.join(locktmpDir(lockPath), `stage-${newLockToken()}`);
          fs.mkdirSync(expired, { recursive: true });
          const oldS = rt.clock.nowMs() / 1000 - 7200;
          fs.utimesSync(expired, oldS, oldS);
          const ctrl = new AbortController();
          const ops = abortDuringSleep(
            {
              ...rt.ops,
              fs: {
                ...rt.ops.fs,
                rmdir(p) {
                  if (p === expired) {
                    throw makeErrnoError("EBUSY", "sharing violation", p);
                  }
                  rt.baseFs.rmdir(p);
                },
                rename(src, dst) {
                  if (path.basename(dst).startsWith("retire-")) {
                    throw makeErrnoError("EIO", "retire failed", src);
                  }
                  rt.baseFs.rename(src, dst);
                },
              },
            },
            ctrl,
            reason,
            () => fs.existsSync(lockPath),
          );
          const options = { timeoutMs: 5000, fsync: false, signal: ctrl.signal };
          const err: unknown = await acquire(lockPath, options, ops).catch((e: unknown) => e);
          const [ownerFile] = fs.readdirSync(lockPath);
          const token = /^owner-(.*)\.json$/.exec(ownerFile!)![1]!;
          expect(err).toBeInstanceOf(Error);
          expect((err as Error).message).toContain(`{ token: ${reprString(token)} }) releases it`);
          if (reason === frozen) {
            expect(err).toMatchObject({ code: "EIO", cause: frozen });
          } else if (reason === "stop") {
            expect(err).toMatchObject({ name: "AbortError" });
          } else {
            expect(err).toBe(ctrl.signal.reason);
          }
          expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
        } finally {
          rt.cleanup();
        }
      }
    });

    it(`${name}: does not interrupt the removal of the stage after a timeout`, async () => {
      const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
      try {
        const lockPath = path.join(rt.rootDir, "held.lock");
        const token = writeOwnerFile(lockPath, { owner: { pidns: null, timens: null } });
        let stageRmdirs = 0;
        const ctrl = new AbortController();
        const ops = abortDuringSleep(
          {
            ...rt.ops,
            fs: {
              ...rt.ops.fs,
              rmdir(p) {
                if (path.basename(p).startsWith("stage-")) {
                  stageRmdirs += 1;
                  if (stageRmdirs === 1) {
                    throw makeErrnoError("EBUSY", "sharing violation", p);
                  }
                }
                rt.baseFs.rmdir(p);
              },
            },
          },
          ctrl,
          new Error("cancelled"),
          () => stageRmdirs === 1,
        );
        const options = { timeoutMs: 0, fsync: false, signal: ctrl.signal };
        const err: unknown = await acquire(lockPath, options, ops).catch((e: unknown) => e);
        expect(ctrl.signal.aborted).toBe(true);
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect(fs.readdirSync(rt.rootDir)).toEqual(["held.lock"]);
        expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: takes nothing if the signal was aborted before the call`, async () => {
      const rt = createFaultRuntime();
      try {
        const signal = AbortSignal.abort(new Error("cancelled"));
        const lockPath = path.join(rt.rootDir, "free.lock");
        const options = { timeoutMs: 5000, fsync: false, signal };
        const err: unknown = await acquire(lockPath, options, rt.ops).catch((e: unknown) => e);
        expect(err).toBe(signal.reason);
        expect(fs.readdirSync(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    });

    it(`${name}: takes effect after the removal of a stage that vanished`, async () => {
      const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
      try {
        const lockPath = path.join(rt.rootDir, "stage.lock");
        let ownerCreates = 0;
        let stageRmdirs = 0;
        const reason = new Error("cancelled");
        const ctrl = new AbortController();
        const ops = abortDuringSleep(
          {
            ...rt.ops,
            fs: {
              ...rt.ops.fs,
              open(p, flags, mode) {
                if (path.basename(p).startsWith("owner-") && ownerCreates === 0) {
                  ownerCreates += 1;
                  throw makeErrnoError("ENOENT", "stage vanished", p);
                }
                return rt.baseFs.open(p, flags, mode);
              },
              rmdir(p) {
                if (path.basename(p).startsWith("stage-")) {
                  stageRmdirs += 1;
                  if (stageRmdirs === 1) {
                    throw makeErrnoError("EBUSY", "sharing violation", p);
                  }
                }
                rt.baseFs.rmdir(p);
              },
            },
          },
          ctrl,
          reason,
          () => stageRmdirs === 1,
        );
        const outcome: unknown = await acquire(
          lockPath,
          { timeoutMs: 5000, fsync: false, signal: ctrl.signal },
          ops,
        ).catch((e: unknown) => e);
        expect(ctrl.signal.aborted).toBe(true);
        expect(outcome).toBe(reason);
        expect(stageRmdirs).toBeGreaterThan(1);
        expect(fs.readdirSync(rt.rootDir)).toEqual([]);
      } finally {
        rt.cleanup();
      }
    });
  }

  function* sleeper(onAbort: (abort: unknown) => string): StepGen<string> {
    try {
      yield { sleepMs: 1 };
      return "not aborted";
    } catch (abort) {
      return onAbort(abort);
    }
  }

  it("reaches the caller as the reason itself, also if no step handles it", async () => {
    const reason = new Error("cancelled");
    const signal = AbortSignal.abort(reason);
    const rt = createFaultRuntime();
    try {
      const escape = (abort: unknown): never => {
        throw abort;
      };
      await expect(runAsync(sleeper(escape), rt.ops, signal)).rejects.toBe(reason);
      expect(() => runSync(sleeper(escape), rt.ops, signal)).toThrow(reason);
    } finally {
      rt.cleanup();
    }
  });

  it("never drops the value of steps that complete in spite of it", async () => {
    const signal = AbortSignal.abort(new Error("cancelled"));
    const rt = createFaultRuntime();
    try {
      await expect(
        runAsync(
          sleeper(() => "completed"),
          rt.ops,
          signal,
        ),
      ).resolves.toBe("completed");
      expect(
        runSync(
          sleeper(() => "completed"),
          rt.ops,
          signal,
        ),
      ).toBe("completed");
    } finally {
      rt.cleanup();
    }
  });
});

describe("Event-loop non-starvation & worker_threads contention", () => {
  it("does not starve event loop or libuv threadpool under UV_THREADPOOL_SIZE=4", async () => {
    const tmpDir = makeTempDir("xflock-nostarve-");
    try {
      const lockPath = path.join(tmpDir, "starve.lock");
      const probeFile = path.join(tmpDir, "probe.txt");
      fs.writeFileSync(probeFile, "hello-libuv", "utf8");

      const script = `
        import fs from "node:fs/promises";
        const mod = await import(${JSON.stringify(builtModuleUrl)});
        const lockPath = ${JSON.stringify(lockPath)};
        const probeFile = ${JSON.stringify(probeFile)};

        const holder = await mod.acquireXflock(lockPath, { timeoutMs: 2000, fsync: false });

        let ticks = 0;
        const interval = setInterval(() => { ticks += 1; }, 10);

        // Launch 10 concurrent contended async waiters (> UV_THREADPOOL_SIZE=4).
        const ctrls = [];
        const waiters = [];
        for (let i = 0; i < 10; i += 1) {
          const c = new AbortController();
          ctrls.push(c);
          waiters.push(
            mod.acquireXflock(lockPath, {
              timeoutMs: 10000,
              pollIntervalMs: 15,
              fsync: false,
              signal: c.signal,
            }).catch(() => null),
          );
        }

        // Perform concurrent async libuv file reads while 10 waiters are contending.
        const reads = [];
        for (let i = 0; i < 8; i += 1) {
          reads.push(fs.readFile(probeFile, "utf8"));
        }
        const contents = await Promise.all(reads);
        await new Promise((r) => setTimeout(r, 120));

        clearInterval(interval);
        for (const c of ctrls) { c.abort(); }
        await Promise.all(waiters);
        await holder.release();

        process.stdout.write(JSON.stringify({ ticks, readCount: contents.length, ok: contents.every((s) => s === "hello-libuv") }));
      `;

      const out = await new Promise<string>((resolve, reject) => {
        const cp = spawn(process.execPath, ["--input-type=module", "-e", script], {
          env: { ...process.env, UV_THREADPOOL_SIZE: "4" },
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        cp.stdout.on("data", (d: Buffer) => {
          stdout += d.toString("utf8");
        });
        cp.stderr.on("data", (d: Buffer) => {
          stderr += d.toString("utf8");
        });
        cp.on("error", reject);
        cp.on("close", (code) => {
          if (code !== 0) {
            reject(new Error(`non-starvation child failed (${code}): ${stderr}`));
          } else {
            resolve(stdout);
          }
        });
      });

      const parsed = JSON.parse(out) as { ticks: number; readCount: number; ok: boolean };
      expect(parsed.ok).toBe(true);
      expect(parsed.readCount).toBe(8);
      // 120ms window with 10ms interval should deliver >= 5 ticks cleanly without starvation!
      expect(parsed.ticks).toBeGreaterThanOrEqual(5);
      expect(fs.readdirSync(tmpDir)).toEqual(["probe.txt"]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 20_000);

  it("serializes concurrent releaseXflock races across worker_threads sharing process.pid", async () => {
    const tmpDir = makeTempDir("xflock-wt-race-");
    try {
      const lockPath = path.join(tmpDir, "wtrace.lock");
      const raceWorkerScript = `
        import { parentPort, workerData } from "node:worker_threads";
        const mod = await import(workerData.moduleUrl);
        const barrier = new Int32Array(workerData.barrierSab);
        Atomics.add(barrier, 0, 1);
        Atomics.notify(barrier, 0);
        Atomics.wait(barrier, 1, 0);
        const res = await mod.releaseXflock(workerData.lockPath, { token: workerData.token });
        parentPort.postMessage(res);
      `;

      // Run 8 rounds where 4 workers + main thread synchronize at a ready barrier before racing.
      // Pure Node on Windows delegates `fs.renameSync` to libuv `MoveFileExW` with
      // `FILE_SHARE_DELETE`, which allows multiple concurrent V8 isolates / processes on NTFS
      // to report `true` for the same token (documented non-full-v1 Windows boundary in
      // `typescript/README.md` and `conformance/fs-policy-matrix.md`, tracked in `xf-zdkt`).
      // Enforce strict single-winner across `worker_threads` on Linux and macOS (full v1),
      // while always enforcing same-event-loop handle/release serialization on every OS.
      if (process.platform !== "win32") {
        const workerCount = 4;
        for (let round = 0; round < 8; round += 1) {
          const lease = await acquireXflock(lockPath, { timeoutMs: 5000, fsync: false });
          const barrierSab = new SharedArrayBuffer(8);
          const barrier = new Int32Array(barrierSab);
          const workerPromises: Promise<boolean>[] = [];
          for (let w = 0; w < workerCount; w += 1) {
            workerPromises.push(
              new Promise<boolean>((resolve, reject) => {
                const worker = new Worker(raceWorkerScript, {
                  eval: true,
                  workerData: {
                    moduleUrl: builtModuleUrl,
                    lockPath,
                    token: lease.token,
                    barrierSab,
                  },
                });
                let result: boolean | null = null;
                worker.on("message", (msg: boolean) => {
                  result = msg;
                });
                worker.on("error", reject);
                worker.on("exit", (code) => {
                  if (code !== 0 || result === null) {
                    reject(new Error(`race worker exited with code ${code}`));
                  } else {
                    resolve(result);
                  }
                });
              }),
            );
          }
          // Wait until all 4 workers finish importing and block on the go-flag before releasing them.
          const readyDeadline = Date.now() + 10_000;
          while (Atomics.load(barrier, 0) < workerCount) {
            if (Date.now() > readyDeadline) {
              Atomics.store(barrier, 1, 1);
              Atomics.notify(barrier, 1);
              throw new Error("worker_threads barrier timed out waiting for workers to load");
            }
            await new Promise((r) => setTimeout(r, 2));
          }
          Atomics.store(barrier, 1, 1);
          Atomics.notify(barrier, 1);
          const mainPromise = releaseXflock(lockPath, { token: lease.token });
          const outcomes = await Promise.all([mainPromise, ...workerPromises]);
          const winners = outcomes.filter((x) => x).length;
          expect(winners).toBe(1);
          expect(fs.existsSync(lockPath)).toBe(false);
        }
      }

      // Also race handle.release() and releaseXflock() concurrently from the same event loop.
      const opLease = await acquireXflock(lockPath, { timeoutMs: 5000, fsync: false });
      const sameLoopOpResults = await Promise.all([
        releaseXflock(lockPath, { token: opLease.token }),
        releaseXflock(lockPath, { token: opLease.token }),
        releaseXflock(lockPath, { token: opLease.token }),
        releaseXflock(lockPath, { token: opLease.token }),
      ]);
      expect(sameLoopOpResults.filter((x) => x).length).toBe(1);
      expect(fs.existsSync(lockPath)).toBe(false);

      const h = await acquireXflock(lockPath, { timeoutMs: 5000, fsync: false });
      const sameHandleResults = await Promise.all([
        h.release(),
        h.release(),
        h.release(),
        h.release(),
      ]);
      expect(sameHandleResults.filter((x) => x).length).toBe(1);
      expect(h.released).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 25_000);
});

describe("Seeded deterministic property tests", () => {
  it("token generation, grammar, and UTC parsing round-trip across 500 generated tokens", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 500; i += 1) {
      const tok = newLockToken();
      expect(isValidToken(tok)).toBe(true);
      expect(seen.has(tok)).toBe(false);
      seen.add(tok);
      const epochS = parseTokenTimestampUtc(tok);
      expect(epochS).not.toBeNull();
      expect(epochS!).toBeGreaterThan(1_577_836_800); // > 2020-01-01
    }
  });

  it("strict RFC 8259 bigint owner-record serializer/parser round-trips & rejects mutations", () => {
    const rng = makeRng(0x5eed1234);
    const highU64Values: bigint[] = [
      0n,
      1n,
      9007199254740991n, // 2^53 - 1
      9007199254740992n, // 2^53
      9007199254740993n, // 2^53 + 1 (corrupted by IEEE 754 float!)
      18446744073709551615n, // u64::MAX
    ];

    for (let i = 0; i < 200; i += 1) {
      const tok = newLockToken();
      const pid = 1 + Math.floor(rng() * 4_000_000_000);
      const ticks =
        i < highU64Values.length
          ? highU64Values[i]!
          : (BigInt(Math.floor(rng() * 0xffffffff)) << 32n) |
            BigInt(Math.floor(rng() * 0xffffffff));
      const createTime = Math.floor(rng() * 2_000_000_000) + Math.round(rng() * 1000) / 1000;
      const rec: OwnerRecord = {
        format: LOCK_FORMAT_VERSION,
        token: tok,
        lock_name: `prop-${i}.lock`,
        owner: {
          host: `host-${i % 17}.local`,
          pid,
          machine_id: TEST_MACHINE_ID_HASH,
          boot_id: TEST_BOOT_UUID,
          pidns: INITIAL_PIDNS,
          timens: TEST_TIMENS,
          start_ticks: ticks,
          create_time: createTime,
        },
      };
      const bytes = serializeOwnerRecord(rec);
      const parsed = parseOwnerRecord(bytes, tok);
      expect(parsed).not.toBeNull();
      expect(parsed!.token).toBe(tok);
      expect(parsed!.owner.pid).toBe(pid);
      expect(parsed!.owner.start_ticks).toBe(ticks);
      expect(parsed!.owner.create_time).toBe(createTime);

      // Mutating a byte into float syntax or u64 overflow must reject cleanly!
      const rawStr = Buffer.from(bytes).toString("utf8");
      const floatPid = rawStr.replace(`"pid":${pid}`, `"pid":${pid}.0`);
      expect(parseOwnerRecord(Buffer.from(floatPid, "utf8"), tok)).toBeNull();
      const overflowTicks = rawStr.replace(
        `"start_ticks":${ticks.toString()}`,
        `"start_ticks":18446744073709551616`,
      );
      expect(parseOwnerRecord(Buffer.from(overflowTicks, "utf8"), tok)).toBeNull();
    }
  });

  it("Rule 6 pure evaluator preserves fail-closed safety invariants across 500 random tuples", () => {
    const rng = makeRng(0xc0ffee42);
    const platforms = ["linux", "darwin", "win32", "other"] as const;
    const hosts = ["host-a", "host-b", "(none)"];
    const mids = [TEST_MACHINE_ID_HASH, "ffffffffffffffffffffffffffffffff", null];
    const boots = [TEST_BOOT_UUID, "11111111-1111-4111-8111-111111111111", null];
    const pidnss = [INITIAL_PIDNS, "pid:[4026539999]", null];
    const timenss = [TEST_TIMENS, "time:[4026539999]", "", null];
    const probeStates: readonly PidProbeOutcome["state"][] = ["dead", "alive", "unknown"];
    const pick = <T>(arr: readonly T[]): T => arr[Math.floor(rng() * arr.length)]!;

    for (let i = 0; i < 500; i += 1) {
      const platform = pick(platforms);
      const local: LocalLivenessScope = {
        platform,
        host: pick(hosts),
        machineId: pick(mids),
        bootId: pick(boots),
        pidns: platform === "linux" ? pick(pidnss) : null,
        timens: platform === "linux" ? pick(timenss) : null,
      };
      const owner: OwnerIdentity = {
        host: pick(hosts),
        pid: 1000 + Math.floor(rng() * 50_000),
        machine_id: pick(mids),
        boot_id: pick(boots),
        pidns: pick(pidnss),
        timens: pick(timenss),
        start_ticks: rng() > 0.5 ? 500n : null,
        create_time: rng() > 0.5 ? 1_700_001_000 : null,
      };
      const verifiedLocal = rng() > 0.5;
      const bootTimeUtc = 1_700_000_000;
      const tokenEpochS = rng() > 0.5 ? 1_600_000_000 : 1_750_000_000;

      const decision = evaluateLivenessScope(owner, local, tokenEpochS);

      // Invariant 1: mismatched machine_id NEVER passes scope.
      if (owner.machine_id !== local.machineId) {
        expect(decision.action).toBe("unknown");
      }
      // Invariant 2: on Linux, missing or mismatched pidns NEVER passes scope.
      if (
        platform === "linux" &&
        (owner.pidns === null || local.pidns === null || owner.pidns !== local.pidns)
      ) {
        expect(decision.action).toBe("unknown");
      }
      // Invariant 3: earlier-boot NEVER proves dead unless verifiedLocal && token pre-boot margin!
      if (decision.action === "need_earlier_boot_check") {
        expect(platform !== "linux" || local.pidns === INITIAL_PIDNS).toBe(true);
        const eb = evaluateEarlierBoot({
          isVerifiedLocalFs: verifiedLocal,
          bootTimeUtc,
          tokenUtc: tokenEpochS,
        });
        if (!verifiedLocal || tokenEpochS >= bootTimeUtc - 60) {
          expect(eb).toBe("unknown");
        } else {
          expect(eb).toBe("dead");
        }
      }
      // Invariant 4: PID probe NEVER proves dead on "unknown" state or matching ticks.
      if (decision.action === "need_pid_probe") {
        const st = pick(probeStates);
        const verdict = evaluatePidProbe(
          platform,
          { state: st, actualStartTicks: 500n, actualCreateTime: 1_700_001_000 },
          { expectedStartTicks: owner.start_ticks, expectedCreateTime: owner.create_time },
        );
        if (st === "dead") {
          expect(verdict).toBe("dead");
        } else if (st === "unknown") {
          expect(verdict).toBeNull();
        } else {
          expect(verdict).not.toBe("dead");
        }
      }
    }
  });
});

describe("Randomized multi-actor state-machine fuzzer", () => {
  it("preserves mutual exclusion (activeHolders <= 1) across 250 seeded operations", () => {
    const rng = makeRng(0xdecafbad);
    interface Actor {
      readonly id: number;
      readonly pid: number;
      startTicks: bigint;
      alive: boolean;
      holding: boolean;
      token: string | null;
      staleTokens: string[];
    }

    const actors: Actor[] = Array.from({ length: 5 }, (_, idx) => ({
      id: idx,
      pid: 10_000 + idx,
      startTicks: BigInt(100 + idx),
      alive: true,
      holding: false,
      token: null,
      staleTokens: [],
    }));
    // The runtime reports the PID of the actor that acts, and a respawned actor has a new start time.
    // With one fixed PID, /proc belonged to somebody else, every holder was "unknown", and no lock of
    // a crashed actor was ever reclaimed. `reclaims` shows that it happens now.
    let current = actors[0]!;
    let reclaims = 0;
    const rt = createFaultRuntime({
      verifiedLocal: true,
      pid: () => current.pid,
      startTicksOf(pid) {
        const target = actors.find((a) => a.pid === pid);
        return target?.alive ? target.startTicks : null;
      },
    });
    try {
      const lockPath = path.join(rt.rootDir, "fuzz.lock");
      let onDiskToken: string | null = null;
      const assertInvariant = (): void => {
        const liveHolders = actors.filter((a) => a.holding && a.alive);
        expect(liveHolders.length).toBeLessThanOrEqual(1);
      };

      for (let step = 0; step < 250; step += 1) {
        const actor = actors[Math.floor(rng() * actors.length)]!;
        current = actor;
        const op = rng();

        if (!actor.alive) {
          // Respawn actor (new process without old hold; orphaned token may remain on disk).
          actor.alive = true;
          actor.startTicks += 1000n;
          clearIdentityCache(rt.ops);
          if (actor.token !== null) {
            actor.staleTokens.push(actor.token);
          }
          actor.holding = false;
          actor.token = null;
          continue;
        }

        if (op < 0.4) {
          // Attempt acquire (reclaimDead=true).
          try {
            const lease = acquireXflockSyncWithOps(
              lockPath,
              { timeoutMs: 0, reclaimDead: true, fsync: false },
              rt.ops,
            );
            if (onDiskToken !== null) {
              reclaims += 1;
            }
            // If anyone else was holding, they MUST have been crashed (dead)!
            for (const other of actors) {
              if (other.id !== actor.id && other.holding) {
                expect(other.alive).toBe(false);
                if (other.token !== null) {
                  other.staleTokens.push(other.token);
                }
                other.holding = false;
                other.token = null;
              }
            }
            expect(actor.holding).toBe(false);
            actor.holding = true;
            actor.token = lease.token;
            onDiskToken = lease.token;
          } catch (err) {
            expect(err).toBeInstanceOf(LockTimeoutError);
          }
        } else if (op < 0.68) {
          // Clean release if holding.
          if (actor.holding && actor.token !== null) {
            const released = releaseXflockSyncWithOps(lockPath, { token: actor.token }, rt.ops);
            expect(released).toBe(true);
            actor.staleTokens.push(actor.token);
            actor.holding = false;
            actor.token = null;
            onDiskToken = null;
          }
        } else if (op < 0.8) {
          // Crash holder (simulating SIGKILL; lock directory stays on disk!).
          if (actor.holding) {
            actor.alive = false;
          }
        } else if (op < 0.92) {
          // Stale late release using an old token must NEVER delete a live successor!
          const staleCandidates = actor.staleTokens.filter((t) => t !== onDiskToken);
          if (staleCandidates.length > 0) {
            const staleTok = staleCandidates[Math.floor(rng() * staleCandidates.length)]!;
            const released = releaseXflockSyncWithOps(lockPath, { token: staleTok }, rt.ops);
            expect(released).toBe(false);
          }
        } else {
          // Periodic sidecar pruning pass.
          rt.clock.sleepSync(1000);
          pruneExpiredSidecarsSync(lockPath, 300, {
            nowS: rt.clock.nowMs() / 1000.0,
            ops: rt.ops,
          });
        }

        assertInvariant();
      }

      // Clean up any remaining live or orphaned crashed holder on disk.
      if (onDiskToken !== null) {
        expect(releaseXflockSyncWithOps(lockPath, { token: onDiskToken }, rt.ops)).toBe(true);
        onDiskToken = null;
      }
      expect(fs.existsSync(lockPath)).toBe(false);
      expect(reclaims).toBeGreaterThan(0);

      // Verify one final fresh acquire succeeds via real API.
      const finalLease = acquireXflockSync(lockPath, { timeoutMs: 0, fsync: false });
      expect(finalLease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  });

  it("never swallows AbortSignal across reclaim, probeFsNow, or errno-coded abort reasons", async () => {
    // 1. Abort mid-reclaimDeadLockGen with a custom error carrying `.code = "ENOENT"`.
    const rt1 = createFaultRuntime();
    try {
      const lockPath = path.join(rt1.rootDir, "abort-reclaim.lock");
      writeOwnerFile(lockPath, { owner: { pid: 99998 } });
      const ac = new AbortController();
      const customErrnoAbort = Object.assign(new Error("caller-cancelled"), { code: "ENOENT" });
      let retireAttempts = 0;
      const ops = {
        ...rt1.ops,
        fs: {
          ...rt1.ops.fs,
          rename(src: string, dst: string) {
            if (path.basename(dst).startsWith("retire-")) {
              retireAttempts += 1;
              if (retireAttempts === 1) {
                ac.abort(customErrnoAbort);
                throw makeErrnoError("EACCES", "transient", src);
              }
            }
            rt1.baseFs.rename(src, dst);
          },
        },
        clock: {
          ...rt1.clock,
          async sleepAsync(ms: number, signal?: AbortSignal): Promise<void> {
            if (signal?.aborted) {
              throw signal.reason instanceof Error
                ? signal.reason
                : new Error(String(signal.reason));
            }
            rt1.clock.advance(ms);
            await Promise.resolve();
          },
        },
      };
      await expect(
        acquireXflockWithOps(
          lockPath,
          { timeoutMs: 30_000, pollIntervalMs: 10, fsync: false, signal: ac.signal },
          ops,
        ),
      ).rejects.toBe(customErrnoAbort);
      // Original dead lock still intact (never acquired after abort).
      expect(fs.existsSync(lockPath)).toBe(true);
    } finally {
      rt1.cleanup();
    }

    // 2. Abort mid-probeFsNowGen during post-commit pruning rolls back acquired lock.
    const rt2 = createFaultRuntime();
    try {
      const lockPath = path.join(rt2.rootDir, "abort-prune.lock");
      const locktmp = path.join(rt2.rootDir, ".abort-prune.lock.locktmp");
      fs.mkdirSync(path.join(locktmp, "stage-20000101T000000Z-000000-stale001"), {
        recursive: true,
      });
      const ac = new AbortController();
      const abortErr = new Error("abort-during-prune");
      let openAttempts = 0;
      let postCommitLstats = 0;
      const ops = {
        ...rt2.ops,
        fs: {
          ...rt2.ops.fs,
          lstat(targetPath: string) {
            if (targetPath === lockPath && fs.existsSync(lockPath) && postCommitLstats < 2) {
              postCommitLstats += 1;
              throw makeErrnoError("ENOENT", "force probeFsNowGen fallback", targetPath);
            }
            return rt2.ops.fs.lstat(targetPath);
          },
          open(targetPath: string, flags: number, mode?: number) {
            if (path.basename(targetPath).startsWith("retire-")) {
              openAttempts += 1;
              if (openAttempts <= 5) {
                if (openAttempts === 5) {
                  ac.abort(abortErr);
                }
                throw makeErrnoError("ENOENT", "locktmp vanished", targetPath);
              }
            }
            return rt2.ops.fs.open(targetPath, flags, mode);
          },
        },
        clock: {
          ...rt2.clock,
          async sleepAsync(ms: number, signal?: AbortSignal): Promise<void> {
            if (signal?.aborted) {
              throw signal.reason instanceof Error
                ? signal.reason
                : new Error(String(signal.reason));
            }
            rt2.clock.advance(ms);
            await Promise.resolve();
          },
        },
      };
      await expect(
        acquireXflockWithOps(
          lockPath,
          { timeoutMs: 30_000, pollIntervalMs: 10, fsync: false, signal: ac.signal },
          ops,
        ),
      ).rejects.toBe(abortErr);
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      rt2.cleanup();
    }
  });

  it("handles year 0001-0099 token UTC, Windows drive-relative and non-collapsing paths, and frozen errors", () => {
    // H1: Year 0050 must match Python (`0050-01-01T00:00:00Z`), not 1950!
    expect(parseTokenTimestampUtc("00500101T000000Z-000000-a")).toBe(-60_589_296_000);

    // H2: Windows drive-relative path anchors onto cwd drive; relative `sym/..` does not lexically collapse.
    expect(validateLockPath("\\foo.lock", "C:\\work", "win32")).toBe("C:\\foo.lock");
    expect(validateLockPath("sym/../foo.lock", "/base/dir", "linux")).toBe(
      "/base/dir/sym/../foo.lock",
    );

    // L2: A frozen body error is the cause of the release error in `withXflockSync`.
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "frozen-body.lock");
      const frozenErr: Error = Object.freeze(new Error("frozen caller boom"));
      const ops = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (path.basename(dst).startsWith("retire-")) {
              throw makeErrnoError("EIO", "disk error on release", src);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      expect(() => {
        withXflockSyncWithOps(
          lockPath,
          { timeoutMs: 100, fsync: false },
          () => {
            throw frozenErr;
          },
          ops,
        );
      }).toThrow(expect.objectContaining({ code: "EIO", cause: frozenErr }));
    } finally {
      rt.cleanup();
    }
  });
});
