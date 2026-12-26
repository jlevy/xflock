import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  type RuntimeOps,
  defaultRuntimeOps,
  dropStaleDirCache,
  fsyncIfSupported,
  getErrnoCode,
  makeErrnoError,
  readRegularFile,
  revalidateParentDir,
} from "../src/fs.js";
import {
  DEFAULT_LOCK_POLL_INTERVAL_MS,
  DEFAULT_LOCK_TIMEOUT_MS,
  LOCK_FORMAT_VERSION,
  LOCK_OWNER_FILE_PREFIX,
  LockLostError,
  LockTimeoutError,
  XfLock,
  acquireXflock,
  acquireXflockSync,
  releaseXflock,
  releaseXflockSync,
  withXflock,
  withXflockSync,
} from "../src/index.js";
import {
  buildOwnerIdentity,
  localBootId,
  localMachineId,
  probeOwnerLiveness,
} from "../src/liveness.js";
import {
  acquireXflockSyncWithOps,
  acquireXflockWithOps,
  clearRuntimeState,
  inspectLockPathGen,
  pruneExpiredSidecarsSync,
  releaseForContextExitAsync,
  releaseForContextExitSync,
  releaseXflockSyncWithOps,
  releaseXflockWithOps,
  runSync,
  withXflockWithOps,
} from "../src/locking.js";
import {
  EXACT_BOOT_ID_RE,
  INITIAL_PIDNS,
  MAX_OWNER_BYTES,
  isTextField,
  locktmpDir,
  newLockToken,
  ownerFilename,
  serializeOwnerRecord,
  validateLockPath,
} from "../src/protocol.js";
import {
  TEST_BOOT_TIME_UTC,
  TEST_BOOT_UUID,
  TEST_OTHER_BOOT_UUID,
  TEST_MACHINE_ID_HASH,
  TEST_SELF_START_TICKS,
  TEST_TIMENS,
  createFaultRuntime,
  patchStat,
  testOwner,
  writeOwnerFile,
} from "./fault_helpers.js";

const TS_ROOT = path.resolve(import.meta.dirname, "..");

let builtBundleDir = "";
let builtModuleUrl = "";

beforeAll(() => {
  // Compile a fresh ESM build into an isolated temp directory via `tsc` (runs natively on
  // Node 20+, Linux, macOS, and Windows without invoking `tsdown` or `.cmd` shims) so
  // child_process and worker_threads tests work even on a clean checkout.
  builtBundleDir = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-ts-bundle-"));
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

describe("xflock native mapped tests", () => {
  it("xflock_async_worker_threads_and_child_process_mutual_exclusion_counter_oracle", async () => {
    const tmpDir = makeTempDir("xflock-oracle-");
    try {
      const lockPath = path.join(tmpDir, "counter.lock");
      const counterPath = path.join(tmpDir, "counter.txt");
      fs.writeFileSync(counterPath, "0", "utf8");

      const incrementsPerActor = 10;
      const asyncActorCount = 3;
      const workerCount = 2;
      const childCount = 2;

      const runAsyncActor = async (): Promise<void> => {
        for (let i = 0; i < incrementsPerActor; i += 1) {
          await withXflock(
            lockPath,
            { timeoutMs: 20_000, pollIntervalMs: 5, fsync: false },
            async () => {
              const cur = Number(fs.readFileSync(counterPath, "utf8").trim());
              await new Promise((resolve) => setTimeout(resolve, 1));
              fs.writeFileSync(counterPath, String(cur + 1), "utf8");
            },
          );
        }
      };

      const workerScript = `
        import fs from "node:fs";
        import { parentPort, workerData } from "node:worker_threads";
        const mod = await import(workerData.moduleUrl);
        for (let i = 0; i < workerData.iters; i += 1) {
          await mod.withXflock(
            workerData.lockPath,
            { timeoutMs: 20000, pollIntervalMs: 5, fsync: false },
            () => {
              const cur = Number(fs.readFileSync(workerData.counterPath, "utf8").trim());
              fs.writeFileSync(workerData.counterPath, String(cur + 1), "utf8");
            },
          );
        }
        parentPort.postMessage("ok");
      `;

      const runWorker = (): Promise<void> =>
        new Promise((resolve, reject) => {
          const w = new Worker(workerScript, {
            eval: true,
            workerData: {
              moduleUrl: builtModuleUrl,
              lockPath,
              counterPath,
              iters: incrementsPerActor,
            },
          });
          w.on("error", reject);
          w.on("exit", (code) => {
            if (code !== 0) {
              reject(new Error(`worker exited with code ${code}`));
            } else {
              resolve();
            }
          });
        });

      const childScript = `
        import fs from "node:fs";
        const mod = await import(${JSON.stringify(builtModuleUrl)});
        const lockPath = ${JSON.stringify(lockPath)};
        const counterPath = ${JSON.stringify(counterPath)};
        for (let i = 0; i < ${incrementsPerActor}; i += 1) {
          mod.withXflockSync(
            lockPath,
            { timeoutMs: 20000, pollIntervalMs: 5, fsync: false },
            () => {
              const cur = Number(fs.readFileSync(counterPath, "utf8").trim());
              fs.writeFileSync(counterPath, String(cur + 1), "utf8");
            },
          );
        }
      `;

      const runChild = (): Promise<void> =>
        new Promise((resolve, reject) => {
          const cp = spawn(process.execPath, ["--input-type=module", "-e", childScript], {
            stdio: ["ignore", "pipe", "pipe"],
          });
          let stderr = "";
          cp.stderr.on("data", (chunk: Buffer) => {
            stderr += chunk.toString("utf8");
          });
          cp.on("error", reject);
          cp.on("close", (code) => {
            if (code !== 0) {
              reject(new Error(`child exited with code ${code}: ${stderr}`));
            } else {
              resolve();
            }
          });
        });

      const tasks: Promise<void>[] = [];
      for (let i = 0; i < asyncActorCount; i += 1) {
        tasks.push(runAsyncActor());
      }
      for (let i = 0; i < workerCount; i += 1) {
        tasks.push(runWorker());
      }
      for (let i = 0; i < childCount; i += 1) {
        tasks.push(runChild());
      }
      await Promise.all(tasks);

      const expectedTotal = (asyncActorCount + workerCount + childCount) * incrementsPerActor;
      expect(Number(fs.readFileSync(counterPath, "utf8").trim())).toBe(expectedTotal);
      expect(fs.existsSync(lockPath)).toBe(false);
      expect(fs.existsSync(locktmpDir(lockPath))).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 30_000);

  it("relative_lock_path_anchored_across_chdir", () => {
    const tmpDir = makeTempDir("xflock-chdir-");
    const origCwd = process.cwd();
    try {
      const dirA = path.join(tmpDir, "a");
      const dirB = path.join(tmpDir, "b");
      fs.mkdirSync(dirA);
      fs.mkdirSync(dirB);

      process.chdir(dirA);
      const expectedAbs = path.join(process.cwd(), "anchored.lock");
      const lease = acquireXflockSync("anchored.lock", { timeoutMs: 500, fsync: false });
      expect(lease.lockPath).toBe(expectedAbs);

      process.chdir(dirB);
      expect(fs.existsSync(expectedAbs)).toBe(true);
      expect(lease.releaseSync()).toBe(true);
      expect(fs.existsSync(expectedAbs)).toBe(false);
      expect(fs.existsSync(path.join(dirB, "anchored.lock"))).toBe(false);

      // Final symlink component must NOT be dereferenced via realpath (refused with ENOTDIR).
      if (process.platform !== "win32") {
        const realTarget = path.join(dirA, "real-target");
        fs.mkdirSync(realTarget);
        const symName = "sym.lock";
        fs.symlinkSync(realTarget, path.join(dirA, symName));
        process.chdir(dirA);
        try {
          acquireXflockSync(symName, { timeoutMs: 0, fsync: false });
          expect.unreachable();
        } catch (err) {
          expect(getErrnoCode(err)).toBe("ENOTDIR");
        }
      }
    } finally {
      process.chdir(origCwd);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("refuses a relative lock path if the working directory has no name in valid UTF-8", () => {
    if (process.platform !== "linux") {
      return; // Other systems have no such directory names.
    }
    const tmpDir = makeTempDir("xflock-latin1-");
    try {
      const latin1Name = Buffer.from("caf\xe9", "latin1");
      fs.mkdirSync(Buffer.concat([Buffer.from(`${tmpDir}/`), latin1Name]));
      const script = path.join(tmpDir, "child.mjs");
      fs.writeFileSync(
        script,
        `const { acquireXflockSync, releaseXflockSync } = await import(${JSON.stringify(builtModuleUrl)});
         const refusals = [
           () => acquireXflockSync("app.lock", { timeoutMs: 0, makeParents: true }),
           () => releaseXflockSync("app.lock", { token: "20261225T000000Z-000000-a" }),
         ].map((call) => {
           try {
             return String(call());
           } catch (err) {
             return err.name + ": " + err.message;
           }
         });
         const held = acquireXflockSync(${JSON.stringify(path.join(tmpDir, "absolute.lock"))}, { timeoutMs: 0 });
         console.log(JSON.stringify({ refusals, absolute: held.releaseSync() }));`,
      );
      const stdout = execFileSync(
        "sh",
        [
          "-c",
          'cd "$1"/caf$(printf "\\351") && exec "$2" "$3"',
          "sh",
          tmpDir,
          process.execPath,
          script,
        ],
        { encoding: "utf8" },
      );
      const refused = expect.stringMatching(
        /^RangeError: cannot anchor a relative lock path.*pass an absolute lock path/,
      ) as unknown;
      expect(JSON.parse(stdout)).toEqual({ refusals: [refused, refused], absolute: true });
      const left = fs.readdirSync(tmpDir, { encoding: "buffer" }).map((n) => n.toString("latin1"));
      expect(left.sort()).toEqual(["caf\xe9", "child.mjs"]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("needs a usable working directory only for a relative lock path", async () => {
    const rt = createFaultRuntime();
    try {
      const failing = (member: "getCwd" | "statIdentity"): RuntimeOps => ({
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          [member]: () => {
            throw makeErrnoError("ENOENT", "no such file or directory");
          },
        },
      });
      const moved: RuntimeOps = {
        ...rt.ops,
        fs: { ...rt.ops.fs, statIdentity: (p: string) => (p === "." ? "1:2" : "1:3") },
      };
      const absolute = path.join(rt.rootDir, "x.lock");
      for (const ops of [failing("getCwd"), failing("statIdentity"), moved]) {
        const refused = /cannot anchor a relative lock path/;
        expect(() => acquireXflockSyncWithOps("x.lock", { timeoutMs: 0 }, ops)).toThrow(refused);
        const held = acquireXflockSyncWithOps(absolute, { timeoutMs: 0 }, ops);
        const token = held.token;
        expect(() => releaseXflockSyncWithOps("x.lock", { token }, ops)).toThrow(refused);
        await expect(releaseXflockWithOps("x.lock", { token }, ops)).rejects.toThrow(refused);
        expect(await releaseXflockWithOps(absolute, { token }, ops)).toBe(true);
      }
      const held = acquireXflockSyncWithOps("x.lock", { timeoutMs: 0 }, rt.ops);
      expect(held.lockPath).toBe(absolute);
      expect(held.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  });

  it("contention_polling_is_jittered", () => {
    const samples: number[] = [];
    for (let i = 0; i < 200; i += 1) {
      const j = defaultRuntimeOps.clock.pollJitter();
      expect(j).toBeGreaterThanOrEqual(0.5);
      expect(j).toBeLessThanOrEqual(1.5);
      samples.push(j);
    }
    const spread = Math.max(...samples) - Math.min(...samples);
    expect(spread).toBeGreaterThan(0.2);

    // Verify contention sleeps use pollJitter() scaling in acquireXflockSyncWithOps.
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "jitter.lock");
      writeOwnerFile(lockPath, {
        owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS },
      });
      const sleepDurations: number[] = [];
      let jitterIdx = 0;
      const jitterPattern = [0.6, 1.4, 0.8, 1.2, 0.55, 1.45];
      const ops: RuntimeOps = {
        ...rt.ops,
        clock: {
          ...rt.ops.clock,
          pollJitter() {
            const val = jitterPattern[jitterIdx % jitterPattern.length]!;
            jitterIdx += 1;
            return val;
          },
          sleepSync(ms: number) {
            sleepDurations.push(ms);
            rt.ops.clock.sleepSync(ms);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs: 300, pollIntervalMs: 50, reclaimDead: false, fsync: false },
          ops,
        ),
      ).toThrow(LockTimeoutError);
      expect(sleepDurations.length).toBeGreaterThanOrEqual(3);
      expect(new Set(sleepDurations).size).toBeGreaterThan(1);
    } finally {
      rt.cleanup();
    }
  });

  it("foreign_procfs_makes_local_liveness_unknown", () => {
    let killCalls = 0;
    const rt = createFaultRuntime({
      platform: "linux",
      fsOverrides: {
        readlink(p: string) {
          if (p === "/proc/self/ns/pid") {
            throw makeErrnoError("ENOENT", "foreign /proc without ns/pid", p);
          }
          if (p === "/proc/self/ns/time") {
            return TEST_TIMENS;
          }
          throw makeErrnoError("ENOENT", "not found", p);
        },
        kill0() {
          killCalls += 1;
          throw makeErrnoError("ESRCH", "kill");
        },
      },
    });
    try {
      const lockPath = path.join(rt.rootDir, "foreignproc.lock");
      writeOwnerFile(lockPath, {
        owner: {
          host: "fault-host.local",
          pid: 77777,
          machine_id: TEST_MACHINE_ID_HASH,
          boot_id: TEST_BOOT_UUID,
          pidns: INITIAL_PIDNS,
          timens: TEST_TIMENS,
          start_ticks: 100n,
        },
      });
      const verdict = probeOwnerLiveness(rt.ops, {
        host: "fault-host.local",
        pid: 77777,
        machine_id: TEST_MACHINE_ID_HASH,
        boot_id: TEST_BOOT_UUID,
        pidns: INITIAL_PIDNS,
        timens: TEST_TIMENS,
        start_ticks: 100n,
        create_time: null,
      });
      expect(verdict).toBeNull();
      expect(killCalls).toBe(0);

      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
      }
    } finally {
      rt.cleanup();
    }
  });

  it("unusual_node_name_is_recorded_as_unknown_host", () => {
    const unusualNames = [
      "",
      "bad\nhost",
      "bad\u0000host",
      "bad\u001bhost",
      "x".repeat(300),
      // What Node returns for a name with bytes that are not UTF-8.
      "caf\ufffd-a",
    ];
    for (const rawName of unusualNames) {
      const rt = createFaultRuntime({
        fsOverrides: {
          hostname: () => rawName,
        },
      });
      try {
        const identity = buildOwnerIdentity(rt.ops);
        expect(identity.host).toBe("(none)");
        expect(isTextField(identity.host, false)).toBe(true);
        // The name in the record is not the name of this host, so no process is judged by it: not
        // this one, and not one that is gone.
        expect(probeOwnerLiveness(rt.ops, identity)).toBeNull();
        expect(probeOwnerLiveness(rt.ops, { ...identity, pid: 77_777 })).toBeNull();
      } finally {
        rt.cleanup();
      }
    }

    // On a host that is really called "(none)", the name matches and the boot ID decides (XF-LIV-01),
    // so a holder that is gone is dead, as in Python. A generic name without a machine ID never
    // proves an earlier boot (Rule 6.2).
    const rtNone = createFaultRuntime({ host: "(none)", machineIdBytes: null });
    try {
      const lockPath = path.join(rtNone.rootDir, "none.lock");
      const token = "20200101T000000Z-000000-1111111111111111";
      const owner = testOwner({ host: "(none)", machine_id: null });
      writeOwnerFile(lockPath, { token, owner });
      const probe = (bootId: string) =>
        probeOwnerLiveness(rtNone.ops, { ...owner, boot_id: bootId }, { lockPath, token });
      expect(probe(TEST_BOOT_UUID)).toBe(false);
      expect(probe(TEST_OTHER_BOOT_UUID)).toBeNull();
    } finally {
      rtNone.cleanup();
    }
  });

  it("local_boot_id_is_in_the_canonical_form_rule_6_2_takes", () => {
    const liveBoot = localBootId(defaultRuntimeOps);
    if (process.platform === "win32") {
      expect(liveBoot === null || liveBoot.startsWith("boot:")).toBe(true);
    } else if (liveBoot !== null) {
      expect(EXACT_BOOT_ID_RE.test(liveBoot)).toBe(true);
      expect(liveBoot).not.toBe("00000000-0000-0000-0000-000000000000");
    }

    // Synthetic lowercase/uppercase UUID canonicalization on Linux & macOS.
    const rtLinux = createFaultRuntime({
      platform: "linux",
      bootId: "aabbccdd-1122-3344-5566-77889900aabb",
    });
    try {
      const b = localBootId(rtLinux.ops);
      expect(b).toBe("aabbccdd-1122-3344-5566-77889900aabb");
      expect(b !== null && EXACT_BOOT_ID_RE.test(b)).toBe(true);
    } finally {
      rtLinux.cleanup();
    }
  });

  it("container_never_proves_an_earlier_boot_from_its_pid_namespace", () => {
    const containerPidns = "pid:[4026539999]";
    const earlierBoot = "11111111-1111-4111-8111-111111111111";
    const rt = createFaultRuntime({
      platform: "linux",
      pidns: containerPidns,
      verifiedLocal: true,
    });
    try {
      const lockPath = path.join(rt.rootDir, "container_boot.lock");
      const oldToken = "20200101T000000Z-000000-1111111111111111";
      writeOwnerFile(lockPath, {
        token: oldToken,
        owner: {
          host: "fault-host.local",
          pid: 9999,
          machine_id: TEST_MACHINE_ID_HASH,
          boot_id: earlierBoot,
          pidns: containerPidns,
          timens: TEST_TIMENS,
          start_ticks: 50n,
        },
      });
      const verdict = probeOwnerLiveness(
        rt.ops,
        {
          host: "fault-host.local",
          pid: 9999,
          machine_id: TEST_MACHINE_ID_HASH,
          boot_id: earlierBoot,
          pidns: containerPidns,
          timens: TEST_TIMENS,
          start_ticks: 50n,
          create_time: null,
        },
        { lockPath, token: oldToken },
      );
      expect(verdict).toBeNull();
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, reclaimDead: true }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
      }
    } finally {
      rt.cleanup();
    }
  });

  it("initial_pid_namespace_still_reclaims_an_earlier_boot_owner", () => {
    const earlierBoot = "11111111-1111-4111-8111-111111111111";
    const rt = createFaultRuntime({
      platform: "linux",
      pidns: INITIAL_PIDNS,
      verifiedLocal: true,
    });
    try {
      const lockPath = path.join(rt.rootDir, "initns_boot.lock");
      const oldToken = "20200101T000000Z-000000-2222222222222222";
      writeOwnerFile(lockPath, {
        token: oldToken,
        owner: {
          host: "fault-host.local",
          pid: 4242, // Even if PID 4242 is alive now, Rule 6.2 proves earlier boot!
          machine_id: TEST_MACHINE_ID_HASH,
          boot_id: earlierBoot,
          pidns: INITIAL_PIDNS,
          timens: TEST_TIMENS,
          start_ticks: TEST_SELF_START_TICKS,
        },
      });
      const lease = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 0, reclaimDead: true, fsync: false },
        rt.ops,
      );
      expect(lease.token).not.toBe(oldToken);
      expect(lease.releaseSync()).toBe(true);
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      rt.cleanup();
    }
  });

  it("windows_flushes_a_real_file_through_flush_file_buffers", () => {
    // 1. Live fsync=true acquire on current OS flushes owner file cleanly.
    const tmpDir = makeTempDir("xflock-fsync-");
    try {
      const lockPath = path.join(tmpDir, "durable.lock");
      const lease = acquireXflockSync(lockPath, { timeoutMs: 500, fsync: true });
      expect(lease.releaseSync()).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // 2. libuv calls FlushFileBuffers for fsync. Win32 flushes the owner file, but no directory.
    // Unsupported winerrors are ignored, others propagate.
    const flushedFds: number[] = [];
    const rtWin = createFaultRuntime({
      platform: "win32",
      pidns: null,
      timens: null,
      fsOverrides: (inner) => ({
        fsync(fd) {
          flushedFds.push(fd);
          inner.fsync(fd);
        },
      }),
    });
    try {
      const lockPath = path.join(rtWin.rootDir, "winflush.lock");
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: true }, rtWin.ops);
      expect(flushedFds).toHaveLength(1);
      expect(lease.releaseSync()).toBe(true);

      // Unsupported winerrors (ERROR_INVALID_FUNCTION=1, ERROR_NOT_SUPPORTED=50) ignored; EPERM(5) propagates.
      for (const winerr of [1, 50]) {
        const opsUnsup: RuntimeOps = {
          ...rtWin.ops,
          fs: {
            ...rtWin.ops.fs,
            fsync() {
              const err = makeErrnoError("EPERM", `winerror ${winerr}`);
              err.winerror = winerr;
              throw err;
            },
          },
        };
        expect(() => {
          fsyncIfSupported(opsUnsup, 99);
        }).not.toThrow();
      }
      const opsDenied: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          fsync() {
            const err = makeErrnoError("EACCES", "winerror 5");
            err.winerror = 5;
            throw err;
          },
        },
      };
      expect(() => {
        fsyncIfSupported(opsDenied, 99);
      }).toThrow(/winerror 5/);
    } finally {
      rtWin.cleanup();
    }
  });

  it("timeout_zero_skips_fs_clock_probe_and_macos_machine_id", () => {
    // 1. timeoutMs=0 skips sidecar pruning and fs-clock probe completely.
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "tz.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });
      const oldRetire = path.join(lt, `retire-${newLockToken()}.json`);
      fs.writeFileSync(oldRetire, "{}", "utf8");
      const oldTime = new Date(Date.now() - 86_400_000);
      fs.utimesSync(oldRetire, oldTime, oldTime);

      let probeOpens = 0;
      let scanCalls = 0;
      const ops: RuntimeOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p.includes("retire-")) {
              probeOpens += 1;
            }
            return rt.ops.fs.open(p, flags, mode);
          },
          scanDir(p: string) {
            scanCalls += 1;
            return rt.ops.fs.scanDir(p);
          },
        },
      };
      const lease = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
      expect(probeOpens).toBe(0);
      expect(scanCalls).toBe(0);
      expect(fs.existsSync(oldRetire)).toBe(true);
      expect(lease.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }

    // 2. On macOS, live localMachineId returns a 32-char lowercase hex HMAC-SHA256 digest.
    if (process.platform === "darwin") {
      const mid = localMachineId(defaultRuntimeOps);
      expect(mid).not.toBeNull();
      expect(mid).toMatch(/^[0-9a-f]{32}$/);
    }
  });

  it("win_read_regular_file_live_and_bounded", () => {
    const tmpDir = makeTempDir("xflock-readreg-");
    try {
      // 1. Live valid, exact boundary (64 KiB), oversized (64 KiB + 1), directory, symlink.
      const small = path.join(tmpDir, "small.json");
      fs.writeFileSync(small, '{"ok":true}', "utf8");
      const rSmall = readRegularFile(defaultRuntimeOps, small, MAX_OWNER_BYTES);
      expect(rSmall.status).toBe("ok");
      expect(Buffer.from(rSmall.data!).toString("utf8")).toBe('{"ok":true}');

      const exact = path.join(tmpDir, "exact.bin");
      fs.writeFileSync(exact, Buffer.alloc(MAX_OWNER_BYTES, 0x20));
      const rExact = readRegularFile(defaultRuntimeOps, exact, MAX_OWNER_BYTES);
      expect(rExact.status).toBe("ok");
      expect(rExact.data!.byteLength).toBe(MAX_OWNER_BYTES);

      const over = path.join(tmpDir, "over.bin");
      fs.writeFileSync(over, Buffer.alloc(MAX_OWNER_BYTES + 1, 0x20));
      const rOver = readRegularFile(defaultRuntimeOps, over, MAX_OWNER_BYTES);
      expect(rOver.status).toBe("oversized");

      const subDir = path.join(tmpDir, "dir");
      fs.mkdirSync(subDir);
      const rDir = readRegularFile(defaultRuntimeOps, subDir, MAX_OWNER_BYTES);
      expect(rDir.status).toBe("invalid");

      if (process.platform !== "win32") {
        const sym = path.join(tmpDir, "sym.json");
        fs.symlinkSync(small, sym);
        try {
          const rSym = readRegularFile(defaultRuntimeOps, sym, MAX_OWNER_BYTES);
          expect(rSym.status).toBe("invalid");
        } catch (err) {
          expect(["ELOOP", "EMLINK", "EFTYPE"]).toContain(getErrnoCode(err));
        }
      }

      // 2. Simulated win32 readRegularFile refuses reparse points and enforces 64 KiB bound.
      const rtWin = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
      try {
        const winRec = path.join(rtWin.rootDir, "win.json");
        fs.writeFileSync(winRec, '{"win":1}', "utf8");
        expect(readRegularFile(rtWin.ops, winRec, MAX_OWNER_BYTES).status).toBe("ok");

        const opsReparse: RuntimeOps = {
          ...rtWin.ops,
          fs: {
            ...rtWin.ops.fs,
            lstat: (p: string) => patchStat(rtWin.baseFs.lstat(p), { isReparsePoint: true }),
          },
        };
        expect(readRegularFile(opsReparse, winRec, MAX_OWNER_BYTES).status).toBe("invalid");
      } finally {
        rtWin.cleanup();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("prune_expired_sidecars_caps_work_per_acquire_and_drains_across_passes", () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "cap.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });

      const totalExpired = 80;
      const oldEpochS = rt.clock.nowMs() / 1000.0 - 7200;
      for (let i = 0; i < totalExpired; i += 1) {
        const tok = newLockToken();
        const sd = path.join(lt, `stage-${tok}`);
        fs.mkdirSync(sd);
        const rec = serializeOwnerRecord({
          format: LOCK_FORMAT_VERSION,
          token: tok,
          lock_name: "cap.lock",
          owner: {
            host: "fault-host.local",
            pid: 4242,
            machine_id: TEST_MACHINE_ID_HASH,
            boot_id: TEST_BOOT_UUID,
            pidns: null,
            timens: null,
            start_ticks: null,
            create_time: null,
          },
        });
        fs.writeFileSync(path.join(sd, ownerFilename(tok)), rec);
        fs.utimesSync(sd, oldEpochS, oldEpochS);
      }

      // Pass 1: default cap is 64 -> leaves exactly 16!
      const pruned1 = pruneExpiredSidecarsSync(lockPath, 300, {
        nowS: rt.clock.nowMs() / 1000.0,
        ops: rt.ops,
      });
      expect(pruned1).toBe(true);
      expect(fs.readdirSync(lt).length).toBe(totalExpired - 64);

      // Pass 2: drains remaining 16 and removes empty .locktmp/.
      const pruned2 = pruneExpiredSidecarsSync(lockPath, 300, {
        nowS: rt.clock.nowMs() / 1000.0,
        ops: rt.ops,
      });
      expect(pruned2).toBe(true);
      expect(fs.existsSync(lt)).toBe(false);
    } finally {
      rt.cleanup();
    }
  });

  it("prune_reads_a_bounded_number_of_names", () => {
    // A huge `.locktmp/` of names that xflock ignores does not slow down every acquire.
    const rt = createFaultRuntime();
    const readSync = vi.spyOn(fs.Dir.prototype, "readSync");
    const closeSync = vi.spyOn(fs.Dir.prototype, "closeSync");
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt);
      const limit = 1024; // MAX_PRUNE_CANDIDATES_PER_ACQUIRE * MAX_PRUNE_SCAN_MULTIPLIER
      for (let i = 0; i < 2 * limit; i += 1) {
        fs.writeFileSync(path.join(lt, `.nfs${i.toString(16).padStart(8, "0")}`), "");
      }
      const nowS = rt.clock.nowMs() / 1000.0;
      expect(pruneExpiredSidecarsSync(lockPath, 300, { nowS, ops: rt.ops })).toBe(false);
      expect(readSync).toHaveBeenCalledTimes(limit);
      expect(closeSync).toHaveBeenCalledTimes(1);
      expect(fs.readdirSync(lt)).toHaveLength(2 * limit);
    } finally {
      readSync.mockRestore();
      closeSync.mockRestore();
      rt.cleanup();
    }
  });

  it("prune_throttled_per_interval_skipped_on_timeout_zero_and_avoids_hol_starvation", () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "throttle.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });

      const addExpiredRetire = (count: number): void => {
        const oldEpochS = rt.clock.nowMs() / 1000.0 - 7200;
        for (let i = 0; i < count; i += 1) {
          const tok = newLockToken();
          const f = path.join(lt, `retire-${tok}.json`);
          const rec = serializeOwnerRecord({
            format: LOCK_FORMAT_VERSION,
            token: tok,
            lock_name: "throttle.lock",
            owner: {
              host: "fault-host.local",
              pid: 4242,
              machine_id: null,
              boot_id: null,
              pidns: null,
              timens: null,
              start_ticks: null,
              create_time: null,
            },
          });
          fs.writeFileSync(f, rec);
          fs.utimesSync(f, oldEpochS, oldEpochS);
        }
      };

      // Place 200 foreign entries alongside 5 expired retire receipts so HoL entries come first.
      for (let i = 0; i < 200; i += 1) {
        fs.writeFileSync(path.join(lt, `000-foreign-${String(i).padStart(4, "0")}`), "keep");
      }
      addExpiredRetire(5);

      let scanCount = 0;
      const ops: RuntimeOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          scanDir(p: string) {
            scanCount += 1;
            return rt.ops.fs.scanDir(p);
          },
          lstat(p: string) {
            const st = rt.baseFs.lstat(p);
            if (path.basename(p).startsWith("retire-")) {
              const oldMs = rt.clock.nowMs() - 7_200_000;
              return patchStat(st, { mtimeMs: oldMs, ctimeMs: oldMs });
            }
            return st;
          },
        },
      };

      // 1. timeoutMs=0 skips pruning completely.
      const l0 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, ops);
      expect(scanCount).toBe(0);
      expect(l0.releaseSync()).toBe(true);

      // 2. timeoutMs > 0 prunes expired receipts past 200 foreign entries (no HoL starvation!).
      const l1 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 1000, fsync: false }, ops);
      expect(scanCount).toBe(1);
      const afterFirst = fs.readdirSync(lt).filter((n) => n.startsWith("retire-"));
      expect(afterFirst.length).toBe(0);
      expect(l1.releaseSync()).toBe(true);

      // 3. Immediate second acquire within retentionS / 4 is throttled (no rescan!).
      addExpiredRetire(3);
      const l2 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 1000, fsync: false }, ops);
      expect(scanCount).toBe(1);
      expect(l2.releaseSync()).toBe(true);

      // 4. Advance monotonic clock past retentionS / 4 (> 75s) -> pruning resumes!
      rt.clock.sleepSync(80_000);
      const l3 = acquireXflockSyncWithOps(lockPath, { timeoutMs: 1000, fsync: false }, ops);
      expect(scanCount).toBe(2);
      const afterThird = fs.readdirSync(lt).filter((n) => n.startsWith("retire-"));
      expect(afterThird.length).toBe(0);
      expect(l3.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  });

  it("process_identity_cached_and_start_ticks_skips_btime", () => {
    const reads = new Map<string, number>();
    const taken = (key: string): number => {
      const n = reads.get(key) ?? 0;
      reads.delete(key);
      return n;
    };
    const count = (key: string): void => {
      reads.set(key, (reads.get(key) ?? 0) + 1);
    };
    const rt = createFaultRuntime({
      platform: "linux",
      startTicksOf: (pid) => (pid === 4242 ? TEST_SELF_START_TICKS : 500n),
      fsOverrides: (base) => ({
        readFileBytes(p) {
          count(p);
          return base.readFileBytes(p);
        },
        readlink(p) {
          count(p);
          return base.readlink(p);
        },
        execText(exe, args) {
          count(path.posix.basename(exe));
          return base.execText(exe, args);
        },
      }),
    });

    try {
      const id1 = buildOwnerIdentity(rt.ops);
      const id2 = buildOwnerIdentity(rt.ops);
      expect(id1.boot_id).toBe(TEST_BOOT_UUID);
      expect(id2).toEqual(id1);
      expect(id1.pidns).toBe(INITIAL_PIDNS);
      expect(id1.timens).toBe(TEST_TIMENS);
      expect(id1.start_ticks).toBe(TEST_SELF_START_TICKS);

      // Immutable fields cached after first call!
      for (const once of [
        "/proc/sys/kernel/random/boot_id",
        "/proc/self/ns/pid",
        "/proc/thread-self/ns/time",
        "/proc/4242/stat",
        "/proc/stat",
        "getconf",
      ]) {
        expect(taken(once), once).toBe(1);
      }
      // The machine ID can change under a running process.
      expect(taken("/etc/machine-id")).toBe(2);

      // Probing an owner record that carries start_ticks skips btime!
      const owner = testOwner({
        pid: 9999,
        start_ticks: 500n,
        create_time: TEST_BOOT_TIME_UTC + 5,
      });
      expect(probeOwnerLiveness(rt.ops, owner)).toBe(true);
      expect(taken("/proc/9999/stat")).toBe(1);
      expect(taken("/proc/stat")).toBe(0);
      expect(probeOwnerLiveness(rt.ops, { ...owner, start_ticks: null })).toBe(true);
      expect(taken("/proc/stat")).toBe(1);
      expect(taken("getconf")).toBe(0);
    } finally {
      rt.cleanup();
    }
  });

  it("refresh_does_not_list_or_touch_a_local_parent", () => {
    let utimesCalls = 0;
    let lutimesCalls = 0;
    let readdirCalls = 0;

    // 1. Verified local filesystem: ZERO parent touch or readdir calls!
    const rtLocal = createFaultRuntime({
      platform: "linux",
      verifiedLocal: true,
      fsOverrides: {
        utimes() {
          utimesCalls += 1;
        },
        lutimes() {
          lutimesCalls += 1;
        },
        readdir() {
          readdirCalls += 1;
          return [];
        },
      },
    });
    try {
      const lockPath = path.join(rtLocal.rootDir, "local.lock");
      revalidateParentDir(rtLocal.ops, rtLocal.rootDir);
      dropStaleDirCache(rtLocal.ops, rtLocal.rootDir, lockPath);
      expect(utimesCalls).toBe(0);
      expect(lutimesCalls).toBe(0);
      expect(readdirCalls).toBe(0);
    } finally {
      rtLocal.cleanup();
    }

    // 2. Network / unverified filesystem: revalidates parent via utimes + readdir!
    const rtNet = createFaultRuntime({
      platform: "linux",
      verifiedLocal: false,
      fsOverrides: {
        utimes() {
          utimesCalls += 1;
        },
        lutimes() {
          lutimesCalls += 1;
        },
        readdir() {
          readdirCalls += 1;
          return [];
        },
      },
    });
    try {
      const lockPath = path.join(rtNet.rootDir, "net.lock");
      revalidateParentDir(rtNet.ops, rtNet.rootDir);
      expect(utimesCalls).toBe(1);
      expect(readdirCalls).toBe(1);
      dropStaleDirCache(rtNet.ops, rtNet.rootDir, lockPath);
      expect(utimesCalls).toBe(2);
      expect(readdirCalls).toBe(2);
    } finally {
      rtNet.cleanup();
    }
  });

  it("live_host_and_machine_id_reflect_post_snapshot_rotation", () => {
    let currentHost = "vm-before-clone.local";
    let currentMid = Buffer.from("0123456789abcdef0123456789abcdef", "ascii");
    const rt = createFaultRuntime({
      platform: "linux",
      fsOverrides: {
        hostname: () => currentHost,
        readFileBytes: (p) => (p === "/etc/machine-id" ? currentMid : rt.baseFs.readFileBytes(p)),
      },
    });
    try {
      const idBefore = buildOwnerIdentity(rt.ops);
      expect(idBefore.host).toBe("vm-before-clone.local");
      expect(idBefore.machine_id).toMatch(/^[0-9a-f]{32}$/);

      // Rotate hostname and platform machine-id WITHOUT clearing identity cache!
      currentHost = "vm-after-clone.local";
      currentMid = Buffer.from("fedcba9876543210fedcba9876543210", "ascii");

      const idAfter = buildOwnerIdentity(rt.ops);
      expect(idAfter.host).toBe("vm-after-clone.local");
      expect(idAfter.machine_id).toMatch(/^[0-9a-f]{32}$/);
      expect(idAfter.machine_id).not.toBe(idBefore.machine_id);
      // Immutable boot_id remains cached and equal.
      expect(idAfter.boot_id).toBe(idBefore.boot_id);
    } finally {
      rt.cleanup();
    }
  });
});

describe("public API ergonomics, disposables, and validation", () => {
  it("supports Symbol.dispose and Symbol.asyncDispose idempotently", async () => {
    const tmpDir = makeTempDir("xflock-dispose-");
    try {
      const lockSyncPath = path.join(tmpDir, "sync-disp.lock");
      const syncHandle = acquireXflockSync(lockSyncPath, { timeoutMs: 500, fsync: false });
      expect(syncHandle.released).toBe(false);
      syncHandle[Symbol.dispose]();
      expect(syncHandle.released).toBe(true);
      expect(fs.existsSync(lockSyncPath)).toBe(false);
      // Calling dispose a second time is a safe no-op.
      syncHandle[Symbol.dispose]();

      const lockAsyncPath = path.join(tmpDir, "async-disp.lock");
      const asyncHandle = await acquireXflock(lockAsyncPath, { timeoutMs: 500, fsync: false });
      expect(asyncHandle.released).toBe(false);
      await asyncHandle[Symbol.asyncDispose]();
      expect(asyncHandle.released).toBe(true);
      expect(fs.existsSync(lockAsyncPath)).toBe(false);
      await asyncHandle[Symbol.asyncDispose]();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports 2-arg and 3-arg withXflock/withXflockSync overloads and early release", async () => {
    const tmpDir = makeTempDir("xflock-overloads-");
    try {
      const p1 = path.join(tmpDir, "two-arg.lock");
      const r1 = await withXflock(p1, (lk) => {
        expect(lk).toBeInstanceOf(XfLock);
        expect(fs.existsSync(p1)).toBe(true);
        return "async-2arg";
      });
      expect(r1).toBe("async-2arg");
      expect(fs.existsSync(p1)).toBe(false);

      const p2 = path.join(tmpDir, "two-arg-sync.lock");
      const r2 = withXflockSync(p2, (lk) => {
        expect(lk.releaseSync()).toBe(true);
        expect(lk.released).toBe(true);
        return "sync-early-release";
      });
      expect(r2).toBe("sync-early-release");
      expect(fs.existsSync(p2)).toBe(false);

      // External deletion during critical section raises LockLostError on normal exit.
      const p3 = path.join(tmpDir, "lost.lock");
      await expect(
        withXflock(p3, { timeoutMs: 500, fsync: false }, async (lk) => {
          expect(await releaseXflock(p3, { token: lk.token })).toBe(true);
        }),
      ).rejects.toBeInstanceOf(LockLostError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("validates public options, tokens, paths, constants, and zero runtime deps", async () => {
    expect(LOCK_FORMAT_VERSION).toBe("xflock/v1.0");
    expect(DEFAULT_LOCK_TIMEOUT_MS).toBe(30_000);
    expect(DEFAULT_LOCK_POLL_INTERVAL_MS).toBe(50);
    expect(LOCK_OWNER_FILE_PREFIX).toBe("owner-");

    const pkg = JSON.parse(fs.readFileSync(path.join(TS_ROOT, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    expect(Object.keys(pkg.dependencies ?? {})).toEqual([]);

    const tmpDir = makeTempDir("xflock-val-");
    try {
      const p = path.join(tmpDir, "val.lock");
      expect(() => acquireXflockSync(p, { timeoutMs: -1 })).toThrow(RangeError);
      expect(() => acquireXflockSync(p, { timeoutMs: Number.NaN })).toThrow(RangeError);
      expect(() => acquireXflockSync(p, { timeoutMs: Number.POSITIVE_INFINITY })).toThrow(
        RangeError,
      );
      expect(() => acquireXflockSync(p, { pollIntervalMs: -1 })).toThrow(RangeError);
      expect(() => acquireXflockSync(p, { pollIntervalMs: Number.NaN })).toThrow(RangeError);
      expect(() => acquireXflockSync("")).toThrow(RangeError);
      expect(() => releaseXflockSync(p, { token: "not-a-valid-token" })).toThrow(RangeError);
      await expect(releaseXflock(p, { token: "bad" })).rejects.toThrow(RangeError);
      expect(() =>
        // @ts-expect-error runtime guard for JS callers omitting callback
        withXflockSync(p, { timeoutMs: 0 }),
      ).toThrow(TypeError);
      await expect(
        // @ts-expect-error runtime guard for JS callers omitting callback
        withXflock(p, { timeoutMs: 0 }),
      ).rejects.toThrow(TypeError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("protocol coverage: parents, fs-clock probe, foreign leftovers, diagnostics, recovery", () => {
  it("enforces makeParents=false ENOENT and makeParents=true nested creation", async () => {
    const tmpDir = makeTempDir("xflock-parents-");
    try {
      const nested = path.join(tmpDir, "a", "b", "c", "nested.lock");
      try {
        acquireXflockSync(nested, { timeoutMs: 0, makeParents: false });
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOENT");
      }
      const lease = await acquireXflock(nested, {
        timeoutMs: 500,
        makeParents: true,
        fsync: false,
      });
      expect(fs.existsSync(nested)).toBe(true);
      expect(await lease.release()).toBe(true);
      expect(fs.existsSync(nested)).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("acquire_reports_why_the_parent_cannot_be_examined", () => {
    const tmpDir = makeTempDir("xflock-parent-error-");
    try {
      const options = { timeoutMs: 0, makeParents: false };
      const acquireBelow = (parent: string): unknown => {
        try {
          return acquireXflockSync(path.join(tmpDir, parent, "x.lock"), options);
        } catch (err) {
          return err;
        }
      };
      const missing = /lock parent directory does not exist/;
      expect(acquireBelow("missing")).toMatchObject({ code: "ENOENT", message: missing });
      fs.writeFileSync(path.join(tmpDir, "file"), "");
      expect(acquireBelow("file")).toMatchObject({ code: "ENOENT", message: missing });
      if (process.platform !== "win32") {
        fs.symlinkSync("loop", path.join(tmpDir, "loop"));
        expect(acquireBelow("loop")).toMatchObject({ code: "ENOENT", message: missing });
        expect(acquireBelow("a".repeat(300))).toMatchObject({ code: "ENAMETOOLONG" });
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("handles foreign leftover entries on sync and async release (including >10 leftovers & SMB silly-rename)", async () => {
    const rt = createFaultRuntime();
    try {
      // 1. Sync release with 12 foreign files retires owner file, marks handle released, lists leftovers + (+2 more).
      const lock1 = path.join(rt.rootDir, "foreign1.lock");
      const h1 = acquireXflockSyncWithOps(lock1, { timeoutMs: 0, fsync: false }, rt.ops);
      for (let i = 0; i < 12; i += 1) {
        fs.writeFileSync(path.join(lock1, `extra-${String(i).padStart(2, "0")}.txt`), "x");
      }
      expect(() => h1.releaseSync()).toThrow(/\(\+2 more\)/);
      expect(h1.released).toBe(true);
      expect(fs.existsSync(path.join(lock1, ownerFilename(h1.token)))).toBe(false);
      // Duplicate release after ForeignEntriesLeftoverError returns false cleanly.
      expect(h1.releaseSync()).toBe(false);

      // 2. Async release with foreign entry marks handle released and rejects.
      const lock2 = path.join(rt.rootDir, "foreign2.lock");
      const h2 = await acquireXflockWithOps(lock2, { timeoutMs: 0, fsync: false }, rt.ops);
      fs.writeFileSync(path.join(lock2, "stray.bin"), "y");
      await expect(h2.release()).rejects.toThrow(/stray\.bin/);
      expect(h2.released).toBe(true);
      expect(await h2.release()).toBe(false);

      // 3. Operator release on lock with foreign entry + another valid owner token returns false (doesn't touch successor).
      const lock3 = path.join(rt.rootDir, "foreign3.lock");
      const h3 = acquireXflockSyncWithOps(lock3, { timeoutMs: 0, fsync: false }, rt.ops);
      fs.writeFileSync(path.join(lock3, "note.txt"), "keep");
      expect(releaseXflockSyncWithOps(lock3, { token: newLockToken() }, rt.ops)).toBe(false);
      expect(fs.existsSync(path.join(lock3, ownerFilename(h3.token)))).toBe(true);

      // 4. Linux SMB silly-rename leftover inside <lock> retries rmdir until server clears it.
      const rtSmb = createFaultRuntime({ linuxSmb: true });
      try {
        const lockSmb = path.join(rtSmb.rootDir, "smbsilly.lock");
        const tok = writeOwnerFile(lockSmb);
        const silly = path.join(lockSmb, ".__smb00001");
        fs.writeFileSync(silly, "");
        let rmdirTries = 0;
        const opsSmb: RuntimeOps = {
          ...rtSmb.ops,
          fs: {
            ...rtSmb.ops.fs,
            rmdir(p: string) {
              if (p === lockSmb && rmdirTries < 2) {
                rmdirTries += 1;
                if (rmdirTries === 2) {
                  fs.unlinkSync(silly);
                }
                throw makeErrnoError("ENOTEMPTY", "silly rename lingering", p);
              }
              rtSmb.baseFs.rmdir(p);
            },
          },
        };
        expect(releaseXflockSyncWithOps(lockSmb, { token: tok }, opsSmb)).toBe(true);
        expect(rmdirTries).toBe(2);
      } finally {
        rtSmb.cleanup();
      }
    } finally {
      rt.cleanup();
    }
  });

  it("covers fs-clock probeFsNowGen (with transient locktmp race & fallback) and diverse sidecar kinds", () => {
    const rt = createFaultRuntime();
    try {
      const lockPath = path.join(rt.rootDir, "fsclock.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt, { recursive: true });

      const oldS = rt.clock.nowMs() / 1000.0 - 7200;
      // Expired empty stage-* dir
      const emptyStage = path.join(lt, `stage-${newLockToken()}`);
      fs.mkdirSync(emptyStage);
      fs.utimesSync(emptyStage, oldS, oldS);

      // Expired clean-* dir with valid owner file
      const cleanValid = path.join(lt, `clean-${newLockToken()}`);
      fs.mkdirSync(cleanValid);
      const cleanTok = newLockToken();
      fs.writeFileSync(
        path.join(cleanValid, ownerFilename(cleanTok)),
        serializeOwnerRecord({
          format: LOCK_FORMAT_VERSION,
          token: cleanTok,
          owner: {
            host: "fault-host.local",
            pid: 4242,
            machine_id: null,
            boot_id: null,
            pidns: null,
            timens: null,
            start_ticks: null,
            create_time: null,
          },
        }),
      );
      fs.utimesSync(cleanValid, oldS, oldS);

      // Expired clean-* dir with 0-byte abandoned owner file
      const cleanEmptyRec = path.join(lt, `clean-${newLockToken()}`);
      fs.mkdirSync(cleanEmptyRec);
      fs.writeFileSync(path.join(cleanEmptyRec, ownerFilename(newLockToken())), "");
      fs.utimesSync(cleanEmptyRec, oldS, oldS);

      // Expired stage-* dir with foreign entry -> must NOT be pruned (skipped)!
      const badStage = path.join(lt, `stage-${newLockToken()}`);
      fs.mkdirSync(badStage);
      fs.writeFileSync(path.join(badStage, "not-an-owner.txt"), "keep");
      fs.utimesSync(badStage, oldS, oldS);

      // Expired retire-* file with invalid JSON -> must NOT be pruned (skipped)!
      const badRetire = path.join(lt, `retire-${newLockToken()}.json`);
      fs.writeFileSync(badRetire, "not json!!!");
      fs.utimesSync(badRetire, oldS, oldS);

      // Inject one transient ENOENT during probeFsNowGen open so retry loop executes!
      let probeFailOnce = true;
      const opsRace: RuntimeOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (probeFailOnce && p.includes("retire-")) {
              probeFailOnce = false;
              throw makeErrnoError("ENOENT", "transient locktmp race on probe", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };

      // Omit nowS so probeFsNowGen() runs live!
      const pruned = pruneExpiredSidecarsSync(lockPath, 300, { ops: opsRace });
      expect(pruned).toBe(true);
      expect(probeFailOnce).toBe(false);
      expect(fs.existsSync(emptyStage)).toBe(false);
      expect(fs.existsSync(cleanValid)).toBe(false);
      expect(fs.existsSync(cleanEmptyRec)).toBe(false);
      expect(fs.existsSync(badStage)).toBe(true);
      expect(fs.existsSync(badRetire)).toBe(true);

      // Also verify fallback to clock.nowMs() when probeFsNowGen open fails with EACCES.
      const emptyStage2 = path.join(lt, `stage-${newLockToken()}`);
      fs.mkdirSync(emptyStage2);
      fs.utimesSync(emptyStage2, oldS, oldS);
      const opsFallback: RuntimeOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p.includes("retire-")) {
              throw makeErrnoError("EACCES", "probe open denied", p);
            }
            return rt.ops.fs.open(p, flags, mode);
          },
        },
      };
      expect(pruneExpiredSidecarsSync(lockPath, 300, { ops: opsFallback })).toBe(true);
      expect(fs.existsSync(emptyStage2)).toBe(false);
    } finally {
      rt.cleanup();
    }
  });

  it("covers timeout diagnostics (self, unverified, unsupported v2, reclaimDead=false), cross-PID refusal, and async body error notes", async () => {
    const rt = createFaultRuntime();
    try {
      clearRuntimeState(rt.ops);

      // 1. Reentrant self-lock timeout diagnostic.
      const selfLock = path.join(rt.rootDir, "self.lock");
      const hSelf = acquireXflockSyncWithOps(selfLock, { timeoutMs: 0, fsync: false }, rt.ops);
      try {
        acquireXflockSyncWithOps(selfLock, { timeoutMs: 0, fsync: false }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("running");
        expect(te.message).toContain("not reentrant");
      }
      expect(hSelf.releaseSync()).toBe(true);

      // 2. Unverified live PID (no start_ticks / create_time).
      const unvLock = path.join(rt.rootDir, "unv.lock");
      writeOwnerFile(unvLock, {
        owner: { pid: 4242, start_ticks: null, create_time: null },
      });
      try {
        acquireXflockSyncWithOps(unvLock, { timeoutMs: 0, fsync: false }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("unknown");
        expect(te.message).toContain("start time could not be checked");
      }

      // 3. Unsupported newer lock format xflock/v2.0 -> holderState="invalid", newer version message.
      const v2Lock = path.join(rt.rootDir, "v2.lock");
      const v2Tok = newLockToken();
      fs.mkdirSync(v2Lock);
      fs.writeFileSync(
        path.join(v2Lock, ownerFilename(v2Tok)),
        JSON.stringify({ format: "xflock/v2.0", token: v2Tok, owner: { host: "h", pid: 1 } }),
      );
      try {
        acquireXflockSyncWithOps(v2Lock, { timeoutMs: 0, fsync: false }, rt.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("invalid");
        expect(te.message).toContain("newer version of xflock");
      }

      // 4. Dead holder with reclaimDead=false.
      const deadLock = path.join(rt.rootDir, "dead_noreclaim.lock");
      writeOwnerFile(deadLock, { owner: { pid: 77777 } });
      try {
        acquireXflockSyncWithOps(
          deadLock,
          { timeoutMs: 0, reclaimDead: false, fsync: false },
          rt.ops,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("dead");
        expect(te.message).toContain("reclaimDead=false");
      }

      // 5. Cross-PID handle release refusal (simulated fork) + context exit skip in child PID.
      let curPid = 4242;
      const opsPid: RuntimeOps = {
        ...rt.ops,
        fs: { ...rt.ops.fs, getPid: () => curPid },
      };
      const pidLock = path.join(rt.rootDir, "pid.lock");
      const hPid = acquireXflockSyncWithOps(pidLock, { timeoutMs: 0, fsync: false }, opsPid);
      curPid = 9999;
      expect(() => hPid.releaseSync()).toThrow(/refusing to release lock/);
      await expect(hPid.release()).rejects.toThrow(/refusing to release lock/);
      expect(releaseForContextExitSync(hPid)).toBe(true);
      expect(await releaseForContextExitAsync(hPid)).toBe(true);
      curPid = 4242;
      expect(hPid.releaseSync()).toBe(true);

      // 6. Async withXflockWithOps body error + release failure attaches note & propagates body error.
      const asyncBodyLock = path.join(rt.rootDir, "asyncbody.lock");
      let failRename = false;
      const opsAsyncErr: RuntimeOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          rename(src: string, dst: string) {
            if (failRename && src.includes("owner-")) {
              throw makeErrnoError("EIO", "async release disk error", src);
            }
            rt.baseFs.rename(src, dst);
          },
        },
      };
      let capturedTok = "";
      try {
        await withXflockWithOps(
          asyncBodyLock,
          { timeoutMs: 0, fsync: false },
          (lk) => {
            capturedTok = lk.token;
            failRename = true;
            throw new Error("async body boom");
          },
          opsAsyncErr,
        );
        expect.unreachable();
      } catch (err) {
        expect((err as Error).message).toContain("async body boom");
        expect((err as Error).message).toContain("failed to release lock");
      }
      failRename = false;
      expect(await releaseXflockWithOps(asyncBodyLock, { token: capturedTok }, rt.ops)).toBe(true);
    } finally {
      rt.cleanup();
    }
  });

  it("covers win32 DELETE_PENDING inspect retries, reconcile exhaustion, direct-unlink SMB EIO, and sync signal abort", () => {
    // 1. win32 DELETE_PENDING transient EACCES retries inside inspectLockPathGen (readdir + open) & rmdir empty.
    const rtWin = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const lockWin = path.join(rtWin.rootDir, "windp.lock");
      writeOwnerFile(lockWin, { owner: { pid: 4242 } });
      let readdirFails = 2;
      let openFails = 2;
      const opsWin: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          readdir(p: string) {
            if (p === lockWin && readdirFails > 0) {
              readdirFails -= 1;
              throw makeErrnoError("EACCES", "win DELETE_PENDING readdir", p);
            }
            return rtWin.baseFs.readdir(p);
          },
          open(p: string, flags: number, mode?: number) {
            if (p.includes("owner-") && p.startsWith(lockWin) && openFails > 0) {
              openFails -= 1;
              throw makeErrnoError("EACCES", "win DELETE_PENDING open", p);
            }
            return rtWin.ops.fs.open(p, flags, mode);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          lockWin,
          { timeoutMs: 0, reclaimDead: false, fsync: false },
          opsWin,
        ),
      ).toThrow(LockTimeoutError);
      expect(readdirFails).toBe(0);
      expect(openFails).toBe(0);

      // Empty lock on win32 with transient EACCES on rmdir succeeds via retryWinPermissionGen!
      const emptyWin = path.join(rtWin.rootDir, "emptywin.lock");
      fs.mkdirSync(emptyWin);
      let rmdirFails = 2;
      const opsWinRmdir: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          rename(src: string, dst: string) {
            if (dst === emptyWin && fs.existsSync(emptyWin)) {
              throw makeErrnoError("EEXIST", "empty exists", dst);
            }
            rtWin.baseFs.rename(src, dst);
          },
          rmdir(p: string) {
            if (p === emptyWin && rmdirFails > 0) {
              rmdirFails -= 1;
              throw makeErrnoError("EACCES", "win transient rmdir EACCES", p);
            }
            rtWin.baseFs.rmdir(p);
          },
        },
      };
      const hEmpty = acquireXflockSyncWithOps(
        emptyWin,
        { timeoutMs: 500, fsync: false },
        opsWinRmdir,
      );
      expect(rmdirFails).toBe(0);
      expect(hEmpty.releaseSync()).toBe(true);
    } finally {
      rtWin.cleanup();
    }

    // 2. Direct-unlink fallback with Linux SMB EIO after unlink succeeded -> recovers on ENOENT!
    const rtSmb = createFaultRuntime({ linuxSmb: true });
    try {
      const lockSmb = path.join(rtSmb.rootDir, "smbunlink.lock");
      const tok = writeOwnerFile(lockSmb);
      let unlinkEioOnce = true;
      const opsDirect: RuntimeOps = {
        ...rtSmb.ops,
        fs: {
          ...rtSmb.ops.fs,
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (p === locktmpDir(lockSmb)) {
              throw makeErrnoError("ENOSPC", "full disk", p);
            }
            rtSmb.baseFs.mkdir(p, mode, recursive);
          },
          unlink(p: string) {
            if (p.includes("owner-") && unlinkEioOnce) {
              unlinkEioOnce = false;
              rtSmb.baseFs.unlink(p);
              throw makeErrnoError("EIO", "SMB EIO after unlink", p);
            }
            rtSmb.baseFs.unlink(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockSmb, { token: tok }, opsDirect)).toBe(true);
      expect(fs.existsSync(lockSmb)).toBe(false);
    } finally {
      rtSmb.cleanup();
    }

    // 3. Sync acquire with AbortSignal aborted mid-sleep unwinds generator & cleans stageDir!
    const rtAbort = createFaultRuntime();
    try {
      const lockAbort = path.join(rtAbort.rootDir, "syncabort.lock");
      writeOwnerFile(lockAbort, { owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS } });
      const ctrl = new AbortController();
      const abortReason = new Error("sync-mid-sleep-abort");
      const opsAbort: RuntimeOps = {
        ...rtAbort.ops,
        clock: {
          ...rtAbort.ops.clock,
          sleepSync(ms: number) {
            ctrl.abort(abortReason);
            rtAbort.ops.clock.sleepSync(ms);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          lockAbort,
          { timeoutMs: 5000, pollIntervalMs: 10, fsync: false, signal: ctrl.signal },
          opsAbort,
        ),
      ).toThrow(/sync-mid-sleep-abort/);
      // Staged directory cleaned up; holder's lock still intact!
      expect(fs.existsSync(locktmpDir(lockAbort))).toBe(false);
      expect(fs.existsSync(lockAbort)).toBe(true);
    } finally {
      rtAbort.cleanup();
    }

    // 4. Operator release on non-dir / symlink / unexpected lock directory raises ENOTDIR / EIO.
    const rtErr = createFaultRuntime();
    try {
      const regFile = path.join(rtErr.rootDir, "file.lock");
      fs.writeFileSync(regFile, "data");
      try {
        releaseXflockSyncWithOps(regFile, { token: newLockToken() }, rtErr.ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOTDIR");
      }

      const badDir = path.join(rtErr.rootDir, "bad.lock");
      fs.mkdirSync(badDir);
      fs.writeFileSync(path.join(badDir, "foreign.txt"), "data");
      try {
        releaseXflockSyncWithOps(badDir, { token: newLockToken() }, rtErr.ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EIO");
      }
    } finally {
      rtErr.cleanup();
    }
  });

  it("covers locktmp ENOTDIR/SMB recovery, retire requireRealDir races, and win32 lstat/open exhaustion", () => {
    // 1. Existing regular file at .locktmp raises ENOTDIR.
    const rtFileLt = createFaultRuntime();
    try {
      const lockPath = path.join(rtFileLt.rootDir, "filelt.lock");
      fs.writeFileSync(locktmpDir(lockPath), "not-a-dir");
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rtFileLt.ops);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("ENOTDIR");
      }
    } finally {
      rtFileLt.cleanup();
    }

    // 2. Linux SMB transient ENOTDIR on locktmp lstat + transient EIO on locktmp mkdir both recover!
    const rtSmbLt = createFaultRuntime({ linuxSmb: true });
    try {
      const lockPath = path.join(rtSmbLt.rootDir, "smblt.lock");
      const lt = locktmpDir(lockPath);
      fs.mkdirSync(lt);
      let lstatEnotdirOnce = true;
      let mkdirEioOnce = true;
      const opsSmbLt: RuntimeOps = {
        ...rtSmbLt.ops,
        fs: {
          ...rtSmbLt.ops.fs,
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (p === lt && mkdirEioOnce) {
              mkdirEioOnce = false;
              throw makeErrnoError("EIO", "transient SMB mkdir EIO", p);
            }
            rtSmbLt.baseFs.mkdir(p, mode, recursive);
          },
          lstat(p: string) {
            if (p === lt && lstatEnotdirOnce) {
              lstatEnotdirOnce = false;
              throw makeErrnoError("ENOTDIR", "stale SMB locktmp ENOTDIR", p);
            }
            return rtSmbLt.baseFs.lstat(p);
          },
        },
      };
      const h = acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, opsSmbLt);
      expect(mkdirEioOnce).toBe(false);
      expect(lstatEnotdirOnce).toBe(false);
      expect(h.releaseSync()).toBe(true);
    } finally {
      rtSmbLt.cleanup();
    }

    // 3. retireLockGen: lock vanishes between inspect and requireRealDir, plus SMB EIO retry during inspect & requireRealDir.
    const rtRet = createFaultRuntime({ linuxSmb: true, verifiedLocal: false });
    try {
      // (a) Vanishes right before requireRealDir -> returns false cleanly.
      const lockVanish = path.join(rtRet.rootDir, "vanishdir.lock");
      const tokV = writeOwnerFile(lockVanish);
      let lstatHits = 0;
      const opsVanish: RuntimeOps = {
        ...rtRet.ops,
        fs: {
          ...rtRet.ops.fs,
          lstat(p: string) {
            if (p === lockVanish) {
              lstatHits += 1;
              // Hits 1-3 are during inspectLockPathGen; hit 4 is requireRealDirGen!
              if (lstatHits >= 4) {
                if (fs.existsSync(lockVanish)) {
                  fs.rmSync(lockVanish, { recursive: true, force: true });
                }
                throw makeErrnoError("ENOENT", "vanished before requireRealDir", p);
              }
            }
            return rtRet.baseFs.lstat(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockVanish, { token: tokV }, opsVanish)).toBe(false);

      // (b) Transient SMB EIO during inspect AND during requireRealDir retries and succeeds!
      const lockSmbRel = path.join(rtRet.rootDir, "smbrel.lock");
      const tokS = writeOwnerFile(lockSmbRel);
      let inspectEioOnce = true;
      let reqDirEioOnce = true;
      let relLstats = 0;
      const opsSmbRel: RuntimeOps = {
        ...rtRet.ops,
        fs: {
          ...rtRet.ops.fs,
          lstat(p: string) {
            if (p === lockSmbRel) {
              relLstats += 1;
              if (relLstats === 1 && inspectEioOnce) {
                inspectEioOnce = false;
                throw makeErrnoError("EIO", "SMB inspect EIO", p);
              }
              if (relLstats === 5 && reqDirEioOnce) {
                reqDirEioOnce = false;
                throw makeErrnoError("EIO", "SMB requireRealDir EIO", p);
              }
            }
            return rtRet.baseFs.lstat(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockSmbRel, { token: tokS }, opsSmbRel)).toBe(true);
      expect(inspectEioOnce).toBe(false);
      expect(reqDirEioOnce).toBe(false);

      // (c) Direct-unlink fallback with SMB EIO until deadline passes, then final lstat confirms ENOENT!
      const lockDirect = path.join(rtRet.rootDir, "directdead.lock");
      const tokD = writeOwnerFile(lockDirect);
      let unlinkedOnce = false;
      const opsDirectDead: RuntimeOps = {
        ...rtRet.ops,
        fs: {
          ...rtRet.ops.fs,
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (p === locktmpDir(lockDirect)) {
              throw makeErrnoError("ENOSPC", "full disk", p);
            }
            rtRet.baseFs.mkdir(p, mode, recursive);
          },
          unlink(p: string) {
            if (p.includes("owner-")) {
              if (!unlinkedOnce) {
                unlinkedOnce = true;
                rtRet.baseFs.unlink(p);
              }
              throw makeErrnoError("EIO", "persistent SMB EIO after unlink", p);
            }
            rtRet.baseFs.unlink(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockDirect, { token: tokD }, opsDirectDead)).toBe(true);
      expect(fs.existsSync(lockDirect)).toBe(false);
    } finally {
      rtRet.cleanup();
    }

    // 4. win32 lstat transient EACCES retries & exhaustion + readdir ESTALE + open ENOENT exhaustion.
    const rtWin = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const lockW1 = path.join(rtWin.rootDir, "winlstat.lock");
      writeOwnerFile(lockW1, { owner: { pid: 4242 } });
      let lstatFails = 2;
      const opsWinLstat: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          lstat(p: string) {
            if (p === lockW1 && lstatFails > 0) {
              lstatFails -= 1;
              throw makeErrnoError("EACCES", "win lstat DELETE_PENDING", p);
            }
            return rtWin.baseFs.lstat(p);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(
          lockW1,
          { timeoutMs: 0, reclaimDead: false, fsync: false },
          opsWinLstat,
        ),
      ).toThrow(LockTimeoutError);
      expect(lstatFails).toBe(0);

      // Persistent win32 lstat EACCES across all retries -> timeout with holderState="unknown" (io_error)!
      const opsWinLstatAlways: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          lstat(p: string) {
            if (p === lockW1) {
              throw makeErrnoError("EACCES", "persistent win lstat EACCES", p);
            }
            return rtWin.baseFs.lstat(p);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(
          lockW1,
          { timeoutMs: 0, reclaimDead: false, fsync: false },
          opsWinLstatAlways,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
      }

      // Release on win32 with transient EACCES during inspect and requireRealDir retries cleanly.
      const lockW2 = path.join(rtWin.rootDir, "winrel.lock");
      const tokW2 = writeOwnerFile(lockW2);
      let winRelInspectFails = 6; // exhausts 5 retries inside inspectLockPathGen, then outer retireLockGen retries!
      const opsWinRel: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          lstat(p: string) {
            if (p === lockW2 && winRelInspectFails > 0) {
              winRelInspectFails -= 1;
              throw makeErrnoError("EACCES", "win release lstat EACCES", p);
            }
            return rtWin.baseFs.lstat(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockW2, { token: tokW2 }, opsWinRel)).toBe(true);
    } finally {
      rtWin.cleanup();
    }
  });

  it("covers reconcileLostRename exhaustion, unsettled-token adoption & rollback, and inspect transition races", () => {
    // 1. reconcileLostRenameGen: staged inode committed at <lock> with corrupt owner JSON across all 3 attempts -> EIO!
    const rtRec = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rtRec.rootDir, "reconcile_corrupt.lock");
      let renameCorrupted = false;
      const opsCorrupt: RuntimeOps = {
        ...rtRec.ops,
        fs: {
          ...rtRec.ops.fs,
          rename(src: string, dst: string) {
            if (!renameCorrupted && dst === lockPath) {
              renameCorrupted = true;
              rtRec.baseFs.rename(src, dst);
              // Corrupt the owner JSON inside the committed inode so reconcile hits "unexpected" x3!
              for (const entry of fs.readdirSync(lockPath)) {
                fs.writeFileSync(path.join(lockPath, entry), "{corrupt!!!");
              }
              throw makeErrnoError("ENOENT", "lost NFSv3 RENAME reply", src);
            }
            rtRec.baseFs.rename(src, dst);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, opsCorrupt);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EIO");
        expect((err as Error).message).toContain("could not confirm whether lock");
      }
    } finally {
      rtRec.cleanup();
    }

    // 2. Unsettled token adoption: rename 1 commits on server & throws ENOENT, first reconcile sees stale ENOENT,
    //    stage 1 abandoned as unsettled, stage 2 created -> rename 2 hits EEXIST -> waiter inspects and ADOPTS token 1!
    const rtAdopt = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rtAdopt.rootDir, "adopt.lock");
      let firstRenameDone = false;
      let hideLockOnce = true;
      const opsAdopt: RuntimeOps = {
        ...rtAdopt.ops,
        fs: {
          ...rtAdopt.ops.fs,
          rename(src: string, dst: string) {
            if (!firstRenameDone && dst === lockPath) {
              firstRenameDone = true;
              rtAdopt.baseFs.rename(src, dst);
              throw makeErrnoError("ENOENT", "lost reply on rename 1", src);
            }
            rtAdopt.baseFs.rename(src, dst);
          },
          lstat(p: string) {
            if (firstRenameDone && hideLockOnce && p === lockPath) {
              hideLockOnce = false;
              throw makeErrnoError("ENOENT", "stale negative cache during reconcile", p);
            }
            return rtAdopt.baseFs.lstat(p);
          },
        },
      };
      const adopted = acquireXflockSyncWithOps(
        lockPath,
        { timeoutMs: 500, fsync: false },
        opsAdopt,
      );
      expect(firstRenameDone).toBe(true);
      expect(hideLockOnce).toBe(false);
      // Adopted token 1 is live on disk and stage 2 was cleaned up!
      expect(fs.existsSync(path.join(lockPath, ownerFilename(adopted.token)))).toBe(true);
      expect(adopted.releaseSync()).toBe(true);
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      rtAdopt.cleanup();
    }

    // 3. Unsettled token rollback: same lost rename + stale reconcile, then stage 2 hits fatal EIO -> rollback retires token 1!
    const rtUnsetRoll = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockPath = path.join(rtUnsetRoll.rootDir, "unsetroll.lock");
      let firstRenameDone = false;
      let hideLockCount = 1;
      let renameCount = 0;
      const opsRoll: RuntimeOps = {
        ...rtUnsetRoll.ops,
        fs: {
          ...rtUnsetRoll.ops.fs,
          rename(src: string, dst: string) {
            if (dst === lockPath) {
              renameCount += 1;
              if (!firstRenameDone) {
                firstRenameDone = true;
                rtUnsetRoll.baseFs.rename(src, dst);
                throw makeErrnoError("ENOENT", "lost reply 1", src);
              }
              throw makeErrnoError("EIO", "fatal EIO on stage 2 commit", dst);
            }
            rtUnsetRoll.baseFs.rename(src, dst);
          },
          lstat(p: string) {
            if (firstRenameDone && hideLockCount > 0 && p === lockPath) {
              hideLockCount -= 1;
              throw makeErrnoError("ENOENT", "stale negative cache", p);
            }
            return rtUnsetRoll.baseFs.lstat(p);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 500, fsync: false }, opsRoll),
      ).toThrow(/fatal EIO on stage 2 commit/);
      expect(renameCount).toBe(2);
      // Rollback found unsettled token 1 via findUnsettledTokenGen and retired it!
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      rtUnsetRoll.cleanup();
    }

    // 4. inspectLockPathGen transition retries: owner file disappears (ENOENT) on open across all 4 attempts -> io_error!
    const rtTrans = createFaultRuntime();
    try {
      const lockPath = path.join(rtTrans.rootDir, "trans.lock");
      writeOwnerFile(lockPath, { owner: { pid: 4242 } });
      const opsMissingRec: RuntimeOps = {
        ...rtTrans.ops,
        fs: {
          ...rtTrans.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p.includes("owner-") && p.startsWith(lockPath)) {
              throw makeErrnoError("ENOENT", "phantom missing owner file", p);
            }
            return rtTrans.ops.fs.open(p, flags, mode);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, opsMissingRec);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
        expect((err as LockTimeoutError).message).toContain("missing owner-");
      }

      // readdir ESTALE during non-raising inspect returns absent -> times out as contended!
      const opsReaddirEstale: RuntimeOps = {
        ...rtTrans.ops,
        fs: {
          ...rtTrans.ops.fs,
          readdir(p: string) {
            if (p === lockPath) {
              throw makeErrnoError("ESTALE", "stale readdir", p);
            }
            return rtTrans.baseFs.readdir(p);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, opsReaddirEstale);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("contended");
      }
    } finally {
      rtTrans.cleanup();
    }
  });

  it("covers stage-vanished restaging, persistent open ESTALE / readdir EACCES, pruning races, and dead-reclaim-failed diagnostics", () => {
    // 1. Stage vanishes right before fsyncDir (fsync=true) AND right before final lstat(stageDir) -> restages cleanly!
    const rtStage = createFaultRuntime();
    try {
      const lock1 = path.join(rtStage.rootDir, "stagevanish_fsync.lock");
      let vanishBeforeDirOpen = true;
      const opsVanishFsync: RuntimeOps = {
        ...rtStage.ops,
        fs: {
          ...rtStage.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (vanishBeforeDirOpen && path.basename(p).startsWith("stage-")) {
              vanishBeforeDirOpen = false;
              fs.rmSync(p, { recursive: true, force: true });
              throw makeErrnoError("ENOENT", "stage vanished before fsyncDir", p);
            }
            return rtStage.ops.fs.open(p, flags, mode);
          },
        },
      };
      const h1 = acquireXflockSyncWithOps(lock1, { timeoutMs: 500, fsync: true }, opsVanishFsync);
      expect(vanishBeforeDirOpen).toBe(false);
      expect(h1.releaseSync()).toBe(true);
      clearRuntimeState(rtStage.ops);

      const lock2 = path.join(rtStage.rootDir, "stagevanish_lstat.lock");
      let vanishBeforeLstat = true;
      const opsVanishLstat: RuntimeOps = {
        ...rtStage.ops,
        fs: {
          ...rtStage.ops.fs,
          lstat(p: string) {
            if (vanishBeforeLstat && path.basename(p).startsWith("stage-")) {
              vanishBeforeLstat = false;
              fs.rmSync(p, { recursive: true, force: true });
              throw makeErrnoError("ENOENT", "stage vanished before lstat", p);
            }
            return rtStage.baseFs.lstat(p);
          },
        },
      };
      const h2 = acquireXflockSyncWithOps(lock2, { timeoutMs: 500, fsync: false }, opsVanishLstat);
      expect(vanishBeforeLstat).toBe(false);
      expect(h2.releaseSync()).toBe(true);

      // Locktmp vanishes right when mkdir(stageDir) runs -> retries locktmp creation!
      const lock3 = path.join(rtStage.rootDir, "ltvanish_mkdir.lock");
      let vanishLtOnce = true;
      const opsVanishLt: RuntimeOps = {
        ...rtStage.ops,
        fs: {
          ...rtStage.ops.fs,
          mkdir(p: string, mode: number, recursive?: boolean) {
            if (vanishLtOnce && path.basename(p).startsWith("stage-")) {
              vanishLtOnce = false;
              fs.rmSync(locktmpDir(lock3), { recursive: true, force: true });
              throw makeErrnoError("ENOENT", "locktmp vanished before stage mkdir", p);
            }
            rtStage.baseFs.mkdir(p, mode, recursive);
          },
        },
      };
      const h3 = acquireXflockSyncWithOps(lock3, { timeoutMs: 500, fsync: false }, opsVanishLt);
      expect(vanishLtOnce).toBe(false);
      expect(h3.releaseSync()).toBe(true);
    } finally {
      rtStage.cleanup();
    }

    // 2. Persistent open ESTALE (non-raising), persistent lstat EIO, and inode-swap during corrupt JSON read!
    const rtInsp = createFaultRuntime();
    try {
      const lockEstale = path.join(rtInsp.rootDir, "open_estale.lock");
      writeOwnerFile(lockEstale, { owner: { pid: 4242 } });
      const opsOpenEstale: RuntimeOps = {
        ...rtInsp.ops,
        fs: {
          ...rtInsp.ops.fs,
          open(p: string, flags: number, mode?: number) {
            if (p.includes("owner-") && p.startsWith(lockEstale)) {
              throw makeErrnoError("ESTALE", "persistent open ESTALE", p);
            }
            return rtInsp.ops.fs.open(p, flags, mode);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockEstale, { timeoutMs: 0, fsync: false }, opsOpenEstale);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
      }

      // Persistent non-raising lstat EIO -> io_error -> holderState="unknown".
      const opsLstatEio: RuntimeOps = {
        ...rtInsp.ops,
        fs: {
          ...rtInsp.ops.fs,
          lstat(p: string) {
            if (p === lockEstale) {
              throw makeErrnoError("EIO", "lstat disk EIO", p);
            }
            return rtInsp.baseFs.lstat(p);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockEstale, { timeoutMs: 0, fsync: false }, opsLstatEio);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
      }

      // Dead holder whose reclaim fails transiently with EIO -> dead-not-reclaimed-before-timeout message!
      const lockDeadFail = path.join(rtInsp.rootDir, "deadfail.lock");
      writeOwnerFile(lockDeadFail, { owner: { pid: 77777 } });
      const opsDeadFail: RuntimeOps = {
        ...rtInsp.ops,
        fs: {
          ...rtInsp.ops.fs,
          rename(src: string, dst: string) {
            if (src.includes("owner-")) {
              throw makeErrnoError("EIO", "reclaim EIO", src);
            }
            rtInsp.baseFs.rename(src, dst);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(
          lockDeadFail,
          { timeoutMs: 0, reclaimDead: true, fsync: false },
          opsDeadFail,
        );
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        const te = err as LockTimeoutError;
        expect(te.holderState).toBe("dead");
        expect(te.message).toContain("not reclaimed before the timeout");
      }

      // Lock directory vanishes after ENOTEMPTY during finalizeLockDirAfterRetireGen (readdir sees empty -> rmdir)!
      const lockFinal = path.join(rtInsp.rootDir, "final_empty.lock");
      const tokF = writeOwnerFile(lockFinal);
      let rmdirOnce = true;
      const opsFinal: RuntimeOps = {
        ...rtInsp.ops,
        fs: {
          ...rtInsp.ops.fs,
          rmdir(p: string) {
            if (p === lockFinal && rmdirOnce) {
              rmdirOnce = false;
              throw makeErrnoError("ENOTEMPTY", "transient ENOTEMPTY on empty dir", p);
            }
            rtInsp.baseFs.rmdir(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockFinal, { token: tokF }, opsFinal)).toBe(true);
      expect(rmdirOnce).toBe(false);
    } finally {
      rtInsp.cleanup();
    }

    // 3. win32 persistent readdir EACCES exhaustion & transient requireRealDir EACCES on release!
    const rtWin = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
    try {
      const lockW = path.join(rtWin.rootDir, "win_rd_exh.lock");
      const tokW = writeOwnerFile(lockW, { owner: { pid: 4242 } });
      const opsRdAlways: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          readdir(p: string) {
            if (p === lockW) {
              throw makeErrnoError("EACCES", "persistent win readdir EACCES", p);
            }
            return rtWin.baseFs.readdir(p);
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockW, { timeoutMs: 0, fsync: false }, opsRdAlways);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("unknown");
      }

      // Transient win32 EACCES specifically on requireRealDirGen during release!
      let lstatCount = 0;
      const opsReqDirWin: RuntimeOps = {
        ...rtWin.ops,
        fs: {
          ...rtWin.ops.fs,
          lstat(p: string) {
            if (p === lockW) {
              lstatCount += 1;
              if (lstatCount === 4) {
                throw makeErrnoError("EACCES", "transient requireRealDir EACCES", p);
              }
            }
            return rtWin.baseFs.lstat(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockW, { token: tokW }, opsReqDirWin)).toBe(true);
    } finally {
      rtWin.cleanup();
    }

    // 4. Pruner: fresh (non-expired) sidecars kept, vanishing stage/retire ENOENT races skipped cleanly!
    const rtPrune = createFaultRuntime();
    try {
      const lockP = path.join(rtPrune.rootDir, "prunerace.lock");
      const lt = locktmpDir(lockP);
      fs.mkdirSync(lt, { recursive: true });
      const freshStage = path.join(lt, `stage-${newLockToken()}`);
      const freshRetire = path.join(lt, `retire-${newLockToken()}.json`);
      const vanishEmpty = path.join(lt, `stage-${newLockToken()}`);
      const vanishRename = path.join(lt, `stage-${newLockToken()}`);
      const vanishUnlink = path.join(lt, `retire-${newLockToken()}.json`);
      fs.mkdirSync(freshStage);
      fs.writeFileSync(freshRetire, "{}");
      fs.mkdirSync(vanishEmpty);
      fs.mkdirSync(vanishRename);
      const vrTok = path.basename(vanishRename).slice("stage-".length);
      fs.writeFileSync(
        path.join(vanishRename, ownerFilename(vrTok)),
        serializeOwnerRecord({
          format: LOCK_FORMAT_VERSION,
          token: vrTok,
          owner: {
            host: "fault-host.local",
            pid: 4242,
            machine_id: null,
            boot_id: null,
            pidns: null,
            timens: null,
            start_ticks: null,
            create_time: null,
          },
        }),
      );
      fs.writeFileSync(vanishUnlink, "");

      const oldS = rtPrune.clock.nowMs() / 1000.0 - 7200;
      const freshMs = rtPrune.clock.nowMs();
      const oldMs = freshMs - 7_200_000;
      fs.utimesSync(vanishEmpty, oldS, oldS);
      fs.utimesSync(vanishRename, oldS, oldS);
      fs.utimesSync(vanishUnlink, oldS, oldS);

      const opsPruneRace: RuntimeOps = {
        ...rtPrune.ops,
        fs: {
          ...rtPrune.ops.fs,
          lstat(p: string) {
            const st = rtPrune.baseFs.lstat(p);
            if (p === freshStage || p === freshRetire) {
              return patchStat(st, { mtimeMs: freshMs, ctimeMs: freshMs });
            }
            if (p === vanishUnlink || p === vanishEmpty || p === vanishRename) {
              return patchStat(st, { mtimeMs: oldMs, ctimeMs: oldMs });
            }
            return st;
          },
          rmdir(p: string) {
            if (p === vanishEmpty) {
              rtPrune.baseFs.rmdir(p);
              throw makeErrnoError("ENOENT", "already removed", p);
            }
            rtPrune.baseFs.rmdir(p);
          },
          rename(src: string, dst: string) {
            if (src === vanishRename) {
              fs.rmSync(src, { recursive: true, force: true });
              throw makeErrnoError("ENOENT", "vanished before detach rename", src);
            }
            rtPrune.baseFs.rename(src, dst);
          },
          unlink(p: string) {
            if (p === vanishUnlink) {
              rtPrune.baseFs.unlink(p);
              throw makeErrnoError("ENOENT", "already unlinked", p);
            }
            rtPrune.baseFs.unlink(p);
          },
        },
      };
      pruneExpiredSidecarsSync(lockP, 300, { nowS: freshMs / 1000.0, ops: opsPruneRace });
      expect(fs.existsSync(freshStage)).toBe(true);
      expect(fs.existsSync(freshRetire)).toBe(true);
    } finally {
      rtPrune.cleanup();
    }

    // 5. Linux SMB ensureLocktmpDirGen: lstat ENOTDIR -> recheck EIO -> retries and succeeds;
    //    plus verifyRetireReceiptGen SMB EIO on locktmp lstat retries and verifies receipt!
    const rtSmb = createFaultRuntime({ linuxSmb: true });
    try {
      const lockSmb = path.join(rtSmb.rootDir, "smb_ens_recheck.lock");
      const lt = locktmpDir(lockSmb);
      fs.mkdirSync(lt);
      let ltHit = 0;
      const opsSmbEns: RuntimeOps = {
        ...rtSmb.ops,
        fs: {
          ...rtSmb.ops.fs,
          lstat(p: string) {
            if (p === lt) {
              ltHit += 1;
              if (ltHit === 1) {
                throw makeErrnoError("ENOTDIR", "stale SMB ENOTDIR", p);
              }
              if (ltHit === 2) {
                throw makeErrnoError("EIO", "recheck SMB EIO", p);
              }
            }
            return rtSmb.baseFs.lstat(p);
          },
        },
      };
      const h = acquireXflockSyncWithOps(lockSmb, { timeoutMs: 500, fsync: false }, opsSmbEns);
      expect(ltHit).toBeGreaterThanOrEqual(3);
      expect(h.releaseSync()).toBe(true);

      // verifyRetireReceiptGen: lost rename throws SMB EIO, first locktmp lstat during receipt check throws SMB EIO, second succeeds!
      const lockRcpt = path.join(rtSmb.rootDir, "smb_rcpt_lstat.lock");
      const tokR = writeOwnerFile(lockRcpt);
      let renameRan = false;
      let rcptLstatEio = true;
      const opsRcpt: RuntimeOps = {
        ...rtSmb.ops,
        fs: {
          ...rtSmb.ops.fs,
          rename(src: string, dst: string) {
            if (!renameRan && src.includes("owner-")) {
              renameRan = true;
              rtSmb.baseFs.rename(src, dst);
              throw makeErrnoError("EIO", "SMB EIO after retire rename", dst);
            }
            rtSmb.baseFs.rename(src, dst);
          },
          lstat(p: string) {
            if (renameRan && rcptLstatEio && p === locktmpDir(lockRcpt)) {
              rcptLstatEio = false;
              throw makeErrnoError("EIO", "SMB EIO on receipt locktmp lstat", p);
            }
            return rtSmb.baseFs.lstat(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockRcpt, { token: tokR }, opsRcpt)).toBe(true);
      expect(rcptLstatEio).toBe(false);
    } finally {
      rtSmb.cleanup();
    }

    // 6. Inspect invalid non-regular owner entry, oversized owner file, inode swap during corrupt read,
    //    and unsettled-token rollback when another valid holder owns <lock>.
    const rtExtra = createFaultRuntime({ verifiedLocal: false });
    try {
      const lockDirOwner = path.join(rtExtra.rootDir, "dirowner.lock");
      fs.mkdirSync(lockDirOwner);
      fs.mkdirSync(path.join(lockDirOwner, ownerFilename(newLockToken())));
      try {
        acquireXflockSyncWithOps(lockDirOwner, { timeoutMs: 0, fsync: false }, rtExtra.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("invalid");
      }

      const lockOversized = path.join(rtExtra.rootDir, "oversized.lock");
      fs.mkdirSync(lockOversized);
      fs.writeFileSync(
        path.join(lockOversized, ownerFilename(newLockToken())),
        Buffer.alloc(MAX_OWNER_BYTES + 10, 0x20),
      );
      try {
        acquireXflockSyncWithOps(lockOversized, { timeoutMs: 0, fsync: false }, rtExtra.ops);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect((err as LockTimeoutError).holderState).toBe("invalid");
        expect((err as LockTimeoutError).message).toContain("exceeds max size");
      }

      // Unsettled token rollback when another valid holder owns <lock> leaves other holder untouched!
      const lockOther = path.join(rtExtra.rootDir, "unset_other.lock");
      const otherTok = writeOwnerFile(lockOther, { owner: { pid: 4242 } });
      let firstStageRemoved = false;
      const opsOther: RuntimeOps = {
        ...rtExtra.ops,
        fs: {
          ...rtExtra.ops.fs,
          rename(src: string, dst: string) {
            if (dst === lockOther) {
              if (!firstStageRemoved) {
                firstStageRemoved = true;
                fs.rmSync(src, { recursive: true, force: true });
                throw makeErrnoError("ENOENT", "stage pruned", src);
              }
              throw makeErrnoError("EIO", "stage 2 fatal EIO", dst);
            }
            rtExtra.baseFs.rename(src, dst);
          },
        },
      };
      expect(() =>
        acquireXflockSyncWithOps(lockOther, { timeoutMs: 500, fsync: false }, opsOther),
      ).toThrow(/stage 2 fatal EIO/);
      expect(fs.existsSync(path.join(lockOther, ownerFilename(otherTok)))).toBe(true);

      // Corrupt JSON read while <lock> inode changes mid-inspection retries cleanly!
      const lockSwap = path.join(rtExtra.rootDir, "inodeswap.lock");
      const swapTok = newLockToken();
      fs.mkdirSync(lockSwap);
      fs.writeFileSync(path.join(lockSwap, ownerFilename(swapTok)), "{bad");
      let swapped = false;
      let swapLstatCount = 0;
      const opsSwap: RuntimeOps = {
        ...rtExtra.ops,
        fs: {
          ...rtExtra.ops.fs,
          lstat(p: string) {
            const st = rtExtra.baseFs.lstat(p);
            if (p === lockSwap) {
              swapLstatCount += 1;
              if (!swapped && swapLstatCount >= 3) {
                swapped = true;
                // Replace lockSwap content with valid JSON and simulated new inode!
                fs.rmSync(lockSwap, { recursive: true, force: true });
                writeOwnerFile(lockSwap, {
                  owner: { pid: 4242, start_ticks: TEST_SELF_START_TICKS },
                });
                return patchStat(rtExtra.baseFs.lstat(p), { ino: st.ino + 7777n });
              }
            }
            return st;
          },
        },
      };
      try {
        acquireXflockSyncWithOps(lockSwap, { timeoutMs: 0, fsync: false }, opsSwap);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(LockTimeoutError);
        expect(swapped).toBe(true);
        expect((err as LockTimeoutError).holderState).toBe("running");
      }
    } finally {
      rtExtra.cleanup();
    }
  });

  it("covers abort rollback sleeps (sync & async), raising lstatLiveDir EIO, and SMB ENOTDIR lstat recheck", async () => {
    // 1. Async & sync abort during post-commit where rollback encounters one transient EIO (yields an uninterruptible retry sleep).
    for (const mode of ["sync", "async"] as const) {
      const rt = createFaultRuntime({ platform: "win32", pidns: null, timens: null });
      try {
        const lockPath = path.join(rt.rootDir, `abort_roll_${mode}.lock`);
        const ctrl = new AbortController();
        let unlinkFails = 1;
        const ops: RuntimeOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            unlink(p: string) {
              if (p.includes("owner-") && unlinkFails > 0) {
                unlinkFails -= 1;
                throw makeErrnoError(
                  "EACCES",
                  "transient win unlink EACCES during abort unwind",
                  p,
                );
              }
              rt.baseFs.unlink(p);
            },
          },
          clock: {
            ...rt.ops.clock,
            sleepSync(ms: number) {
              ctrl.abort(new Error(`abort-${mode}`));
              rt.ops.clock.sleepSync(ms);
            },
            async sleepAsync(ms: number, sig?: AbortSignal) {
              if (sig !== undefined && !sig.aborted) {
                ctrl.abort(new Error(`abort-${mode}`));
              }
              await rt.ops.clock.sleepAsync(ms, sig);
            },
          },
        };
        writeOwnerFile(lockPath, { owner: { pid: 4242 } });
        if (mode === "sync") {
          expect(() =>
            acquireXflockSyncWithOps(
              lockPath,
              { timeoutMs: 5000, pollIntervalMs: 10, fsync: false, signal: ctrl.signal },
              ops,
            ),
          ).toThrow(/abort-sync/);
        } else {
          await expect(
            acquireXflockWithOps(
              lockPath,
              { timeoutMs: 5000, pollIntervalMs: 10, fsync: false, signal: ctrl.signal },
              ops,
            ),
          ).rejects.toThrow(/abort-async/);
        }
        expect(unlinkFails).toBe(0);
        expect(fs.existsSync(locktmpDir(lockPath))).toBe(false);
      } finally {
        rt.cleanup();
      }
    }

    // 2. Raising inspect (during release) propagates EIO from lstatLiveDirGen + SMB ENOTDIR on lstat rechecks cleanly!
    const rtSmb = createFaultRuntime({ linuxSmb: true });
    try {
      const lockEio = path.join(rtSmb.rootDir, "live_eio.lock");
      const tokEio = writeOwnerFile(lockEio);
      let lstatHits = 0;
      const opsLiveEio: RuntimeOps = {
        ...rtSmb.ops,
        fs: {
          ...rtSmb.ops.fs,
          lstat(p: string) {
            if (p === lockEio) {
              lstatHits += 1;
              // Hit 1 succeeds (initial stat), hit 2 (lstatLiveDirGen after readdir) raises EIO!
              if (lstatHits >= 2) {
                throw makeErrnoError("EIO", "live dir EIO", p);
              }
            }
            return rtSmb.baseFs.lstat(p);
          },
        },
      };
      // Use non-SMB ops so EIO is not retried for 60s
      const opsLiveEioPosix: RuntimeOps = {
        ...opsLiveEio,
        fs: { ...opsLiveEio.fs, statfsMagic: () => 0xef53 },
      };
      try {
        releaseXflockSyncWithOps(lockEio, { token: tokEio }, opsLiveEioPosix);
        expect.unreachable();
      } catch (err) {
        expect(getErrnoCode(err)).toBe("EIO");
      }

      // Transient ENOTDIR on SMB lockPath lstat rechecks and succeeds!
      const lockEnotdir = path.join(rtSmb.rootDir, "smb_enotdir_lstat.lock");
      const tokNd = writeOwnerFile(lockEnotdir);
      let enotdirOnce = true;
      const opsNd: RuntimeOps = {
        ...rtSmb.ops,
        fs: {
          ...rtSmb.ops.fs,
          lstat(p: string) {
            if (p === lockEnotdir && enotdirOnce) {
              enotdirOnce = false;
              throw makeErrnoError("ENOTDIR", "stale SMB lock ENOTDIR", p);
            }
            return rtSmb.baseFs.lstat(p);
          },
        },
      };
      expect(releaseXflockSyncWithOps(lockEnotdir, { token: tokNd }, opsNd)).toBe(true);
      expect(enotdirOnce).toBe(false);
    } finally {
      rtSmb.cleanup();
    }
  });

  // A file ID can be unknown (0) at one look only, for example while Windows does not let us open
  // the path, and that can last as long as the record cannot be read. The lock is still there: a
  // release must not say it was lost. Two known IDs do show that another directory is there now.
  it("an_unknown_file_id_does_not_make_a_lock_look_replaced", () => {
    for (const { listedId, readId, replaced } of [
      { listedId: 7n, readId: 0n, replaced: false },
      { listedId: 0n, readId: 7n, replaced: false },
      { listedId: 7n, readId: 8n, replaced: true },
    ]) {
      const rt = createFaultRuntime();
      try {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const token = writeOwnerFile(lockPath);
        let readable = false;
        let reads = 0;
        let afterRead = false;
        const ops: RuntimeOps = {
          ...rt.ops,
          fs: {
            ...rt.ops.fs,
            readdir(p: string) {
              afterRead = false;
              return rt.baseFs.readdir(p);
            },
            open(p: string, flags: number, mode?: number) {
              if (path.dirname(p) === lockPath) {
                reads += 1;
                afterRead = true;
                if (!readable) {
                  throw makeErrnoError("EIO", "Input/output error", p);
                }
              }
              return rt.baseFs.open(p, flags, mode);
            },
            lstat(p: string) {
              const st = rt.baseFs.lstat(p);
              const id = afterRead ? readId : listedId;
              return p === lockPath ? patchStat(st, { dev: Number(id), ino: id }) : st;
            },
          },
        };
        const release = () => releaseXflockSyncWithOps(lockPath, { token }, ops);
        if (replaced) {
          expect(release()).toBe(false);
        } else {
          expect(release).toThrow("Input/output error");
        }
        // A corrupt record is read again only if another directory is there now.
        const ownerFile = path.join(lockPath, ownerFilename(token));
        const record = fs.readFileSync(ownerFile);
        fs.writeFileSync(ownerFile, "{");
        [readable, reads] = [true, 0];
        expect(runSync(inspectLockPathGen(ops, lockPath), ops).kind).toBe("unexpected");
        expect(reads).toBe(replaced ? 4 : 1);
        fs.writeFileSync(ownerFile, record);
        expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
      } finally {
        rt.cleanup();
      }
    }
  });

  it("reads an exact file ID, and every other value as fs.Stats has it", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-stat-"));
    try {
      const file = path.join(root, "f");
      fs.writeFileSync(file, "abc", { mode: 0o640 });
      fs.utimesSync(file, 1e9, 1e9 + 0.123456); // A part of a millisecond.
      const fd = fs.openSync(file, "r");
      try {
        const expected = fs.lstatSync(file);
        const { ino } = fs.lstatSync(file, { bigint: true });
        const { mode, size, dev, mtimeMs, ctimeMs, uid, gid } = expected;
        expect(mtimeMs % 1).not.toBe(0);
        const ops = defaultRuntimeOps.fs;
        for (const st of [ops.lstat(file), ops.stat(file), ops.fstat(fd)]) {
          expect(st).toMatchObject({ mode, size, dev, ino, mtimeMs, ctimeMs, uid, gid });
          expect([st.isFile, st.isDirectory, st.isSymbolicLink]).toEqual([true, false, false]);
        }
      } finally {
        fs.closeSync(fd);
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("notices a replaced lock although a JS number cannot tell the two file IDs apart", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "xflock-file-id-"));
    const real = { lstat: fs.lstatSync, open: fs.openSync };
    try {
      const lockPath = path.join(root, "x.lock");
      const { token } = acquireXflockSync(lockPath, { timeoutMs: 0 });
      let fileId = 2n ** 53n;
      vi.spyOn(fs, "lstatSync").mockImplementation(((p: string, options?: fs.StatSyncOptions) => {
        const st = real.lstat(p, options)!;
        if (path.basename(p) === "x.lock") {
          st.ino = typeof st.ino === "bigint" ? fileId : Number(fileId);
        }
        return st;
      }) as typeof fs.lstatSync);
      vi.spyOn(fs, "openSync").mockImplementation((p, flags, mode) => {
        if (path.basename(path.dirname(String(p))) !== "x.lock") {
          return real.open(p, flags, mode);
        }
        fileId += 1n;
        throw makeErrnoError("EIO", "the record was read while the lock was replaced", String(p));
      });
      expect(releaseXflockSync(lockPath, { token })).toBe(false);
    } finally {
      vi.restoreAllMocks();
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("snapshots releaseXflock options.token before entering the async release queue (A2)", async () => {
    const tmpDir = makeTempDir("xflock-token-snap-");
    try {
      const lockPath = path.join(tmpDir, "snap.lock");
      const firstLease = await acquireXflock(lockPath, { timeoutMs: 2000, fsync: false });
      const firstTok = firstLease.token;

      // Start an async release that occupies the per-path queue while we queue a second release
      // with a mutable options object and immediately overwrite `opts.token` with a successor token.
      const releaseOpts = { token: firstTok };
      const firstRelPromise = releaseXflock(lockPath, { token: firstTok });
      const queuedRelPromise = releaseXflock(lockPath, releaseOpts);

      // Mutate `releaseOpts.token` before the queued release runs.
      const fakeLaterTok = newLockToken();
      releaseOpts.token = fakeLaterTok;

      expect(await firstRelPromise).toBe(true);
      // Acquire a successor lock, and confirm the queued release used the captured `firstTok`.
      const secondLease = await acquireXflock(lockPath, { timeoutMs: 2000, fsync: false });
      releaseOpts.token = secondLease.token;
      expect(await queuedRelPromise).toBe(false);
      // Successor lock must still be held and cleanly releasable!
      expect(await secondLease.release()).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("preserves POSIX symlinked-parent '..' traversal across stage, lock, and retire (A3)", async () => {
    if (process.platform === "win32") {
      return;
    }
    const tmpDir = makeTempDir("xflock-symparent-");
    try {
      const realParent = path.join(tmpDir, "real");
      const realSub = path.join(realParent, "sub");
      const otherDir = path.join(tmpDir, "other");
      fs.mkdirSync(realSub, { recursive: true });
      fs.mkdirSync(otherDir, { recursive: true });
      const symPath = path.join(otherDir, "sym");
      fs.symlinkSync(realSub, symPath);

      // Kernel traversal of `other/sym/../app.lock` resolves to `real/app.lock`, NOT `other/app.lock`.
      const traversedLock = `${symPath}/../app.lock`;
      const lease = await acquireXflock(traversedLock, { timeoutMs: 2000, fsync: false });
      expect(lease.lockPath).toBe(traversedLock);
      expect(fs.existsSync(path.join(realParent, "app.lock", ownerFilename(lease.token)))).toBe(
        true,
      );
      expect(fs.existsSync(path.join(otherDir, "app.lock"))).toBe(false);
      expect(fs.existsSync(path.join(otherDir, ".app.lock.locktmp"))).toBe(false);

      // Contended inspection via the same traversed path sees the exact holder token.
      await expect(
        acquireXflock(traversedLock, { timeoutMs: 0, reclaimDead: false, fsync: false }),
      ).rejects.toSatisfy(
        (err: unknown) => err instanceof LockTimeoutError && err.holderToken === lease.token,
      );

      expect(await lease.release()).toBe(true);
      expect(fs.existsSync(path.join(realParent, "app.lock"))).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("yields real event-loop turns under async contention when pollIntervalMs is 0 (A4)", async () => {
    const tmpDir = makeTempDir("xflock-poll0-");
    try {
      const lockPath = path.join(tmpDir, "poll0.lock");

      // 1. Scheduled holder release succeeds promptly instead of stalling until timeout.
      const holder = await acquireXflock(lockPath, { timeoutMs: 2000, fsync: false });
      setTimeout(() => {
        void holder.release();
      }, 25);
      const started = Date.now();
      const waiter = await acquireXflock(lockPath, {
        timeoutMs: 3000,
        pollIntervalMs: 0,
        reclaimDead: false,
        fsync: false,
      });
      expect(Date.now() - started).toBeLessThan(2000);
      expect(await waiter.release()).toBe(true);

      // 2. Scheduled AbortController abort cancels promptly while polling at 0ms.
      const holder2 = await acquireXflock(lockPath, { timeoutMs: 2000, fsync: false });
      const ac = new AbortController();
      const cancelErr = new Error("abort-poll0");
      setTimeout(() => {
        ac.abort(cancelErr);
      }, 25);
      const abortStart = Date.now();
      await expect(
        acquireXflock(lockPath, {
          timeoutMs: 3000,
          pollIntervalMs: 0,
          reclaimDead: false,
          fsync: false,
          signal: ac.signal,
        }),
      ).rejects.toBe(cancelErr);
      expect(Date.now() - abortStart).toBeLessThan(2000);
      expect(await holder2.release()).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects async functions and Promise/thenable returns in withXflockSync (A5)", () => {
    const tmpDir = makeTempDir("xflock-sync-async-");
    try {
      const lockPath = path.join(tmpDir, "syncguard.lock");
      let asyncBodyRan = false;

      // Ordinary async function is rejected BEFORE acquiring the lock or invoking the callback.
      expect(() =>
        withXflockSync(lockPath, { timeoutMs: 1000, fsync: false }, (async () => {
          await Promise.resolve();
          asyncBodyRan = true;
          return 1;
        }) as unknown as () => number),
      ).toThrow(TypeError);
      expect(asyncBodyRan).toBe(false);
      expect(fs.existsSync(lockPath)).toBe(false);

      // Plain function returning a Promise/thenable is rejected and releases the lock cleanly.
      expect(() =>
        withXflockSync(lockPath, { timeoutMs: 1000, fsync: false }, (() =>
          Promise.resolve(42)) as unknown as () => number),
      ).toThrow(TypeError);
      expect(fs.existsSync(lockPath)).toBe(false);

      // Normal synchronous callback succeeds.
      expect(withXflockSync(lockPath, { timeoutMs: 1000, fsync: false }, () => 99)).toBe(99);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("bounds retained memory on 1-byte short reads in readRegularFile (A6)", () => {
    const rt = createFaultRuntime();
    try {
      const payload = Buffer.from("x".repeat(64), "ascii");
      const target = path.join(rt.rootDir, "short.json");
      fs.writeFileSync(target, payload);

      let readCalls = 0;
      let cursor = 0;
      const shortOps: RuntimeOps = {
        ...rt.ops,
        fs: {
          ...rt.ops.fs,
          read(_fd: number, buffer: Uint8Array, offset: number, length: number): number {
            readCalls += 1;
            if (cursor >= payload.byteLength) {
              return 0;
            }
            expect(length).toBeGreaterThanOrEqual(1);
            buffer[offset] = payload[cursor]!;
            cursor += 1;
            return 1;
          },
        },
      };
      const okRes = readRegularFile(shortOps, target, 64);
      expect(okRes.status).toBe("ok");
      expect(okRes.data?.byteLength).toBe(64);
      expect(okRes.data?.buffer.byteLength).toBe(64);
      expect(readCalls).toBe(65);

      cursor = 0;
      const overRes = readRegularFile(shortOps, target, 63);
      expect(overRes.status).toBe("oversized");
      expect(overRes.data).toBeNull();
    } finally {
      rt.cleanup();
    }
  });

  it("blocks a synchronous waiter for the whole pause", () => {
    // Without the pause, a waiter would poll in a busy loop.
    const { clock } = defaultRuntimeOps;
    const start = clock.monotonicMs();
    clock.sleepSync(30);
    expect(clock.monotonicMs() - start).toBeGreaterThan(29);
  });

  it("handles Windows drive-relative paths consistently and guards XfLock construction (A8, A10)", () => {
    expect(validateLockPath("C:app.lock", "C:\\dir", "win32")).toBe("C:\\dir\\app.lock");
    expect(validateLockPath("c:sub\\app.lock", "C:\\dir", "win32")).toBe("C:\\dir\\sub\\app.lock");
    expect(validateLockPath("C:app.lock", "C:\\", "win32")).toBe("C:\\app.lock");
    expect(() => validateLockPath("C:.", "C:\\dir", "win32")).toThrow(RangeError);
    expect(() => validateLockPath("C:..", "C:\\dir", "win32")).toThrow(RangeError);
    expect(() => validateLockPath("C:nul.lock", "C:\\dir", "win32")).toThrow(RangeError);
    expect(() => validateLockPath("D:app.lock", "C:\\dir", "win32")).toThrow(RangeError);

    expect(
      () => new (XfLock as unknown as new (...a: unknown[]) => XfLock)(Symbol("bad"), "/x", "t"),
    ).toThrow(TypeError);
  });
});
