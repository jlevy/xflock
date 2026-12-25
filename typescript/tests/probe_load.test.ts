/** How often a waiter starts a subprocess to identify the holder on macOS and Windows. */
import fs from "node:fs";
import path from "node:path";

import { describe, expect, it, vi } from "vitest";

import { buildOwnerIdentity } from "../src/liveness.js";
import { LockTimeoutError, type XfLock } from "../src/index.js";
import { acquireXflockSyncWithOps, acquireXflockWithOps } from "../src/locking.js";
import { ownerFilename } from "../src/protocol.js";
import {
  type FaultRuntime,
  type FaultRuntimeConfig,
  TEST_BOOT_TIME_UTC,
  TEST_MACHINE_ID_HASH,
  createFaultRuntime,
  createVirtualClock,
  writeOwnerFile,
} from "./fault_helpers.js";

interface Subprocess {
  /** Virtual time since the runtime was created. */
  readonly atMs: number;
  readonly command: string;
}

/** Runtime that records every subprocess. */
function countingRuntime(config: FaultRuntimeConfig): {
  readonly rt: FaultRuntime;
  readonly started: Subprocess[];
} {
  const started: Subprocess[] = [];
  const clock = createVirtualClock();
  const startMs = clock.monotonicMs();
  const rt = createFaultRuntime({
    pidns: null,
    timens: null,
    clock,
    ...config,
    fsOverrides: (base) => ({
      execText(exe, args) {
        const command = `${path.win32.basename(exe)} ${args.join(" ")}`;
        started.push({ atMs: clock.monotonicMs() - startMs, command });
        return base.execText(exe, args);
      },
    }),
  });
  return { rt, started };
}

describe("macOS: probes of the holder while waiting", () => {
  const HOLDER = 7777;
  const SUCCESSOR = 8888;

  /** A lock held by `pid`, and the PIDs that run. */
  function heldLock(): ReturnType<typeof countingRuntime> & {
    readonly lockPath: string;
    readonly running: Set<number>;
    readonly publish: (pid: number) => string;
  } {
    const running = new Set([4242, HOLDER, SUCCESSOR]);
    const { rt, started } = countingRuntime({
      platform: "darwin",
      startTicksOf: (pid) => (running.has(pid) ? 1000n : null),
    });
    const lockPath = path.join(rt.rootDir, "x.lock");
    const publish = (pid: number): string =>
      writeOwnerFile(lockPath, {
        owner: { ...buildOwnerIdentity(rt.ops), pid, create_time: TEST_BOOT_TIME_UTC + 10 },
        platform: "darwin",
      });
    publish(HOLDER);
    started.length = 0;
    return { rt, started, lockPath, running, publish };
  }

  const times = (started: readonly Subprocess[], pid?: number): number[] => [
    ...new Set(
      started
        .filter(({ command }) => pid === undefined || command.startsWith(`ps -p ${pid} `))
        .map(({ atMs }) => atMs),
    ),
  ];

  it("probes a live holder at most once per second", () => {
    const { rt, started, lockPath } = heldLock();
    try {
      let err: unknown;
      try {
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 3000, pollIntervalMs: 50 }, rt.ops);
      } catch (caught) {
        err = caught;
      }
      expect(err).toBeInstanceOf(LockTimeoutError);
      expect((err as LockTimeoutError).holderState).toBe("running");
      expect(rt.clock.sleeps.length).toBeGreaterThanOrEqual(59);
      expect(times(started, HOLDER)).toEqual([0, 1000, 2000, 3000]);
      // Nothing else in the loop starts a subprocess either.
      expect(times(started)).toEqual([0, 1000, 2000, 3000]);
    } finally {
      rt.cleanup();
    }
  });

  it("probes a new holder in the same poll", async () => {
    const { rt, started, lockPath, publish } = heldLock();
    try {
      let replaced = false;
      const ops = {
        ...rt.ops,
        clock: {
          ...rt.clock,
          async sleepAsync(ms: number, signal?: AbortSignal): Promise<void> {
            await rt.clock.sleepAsync(ms, signal);
            if (!replaced && rt.clock.sleeps.length === 5) {
              replaced = true;
              fs.rmSync(lockPath, { recursive: true });
              publish(SUCCESSOR);
              started.length = 0;
            }
          },
        },
      };
      await expect(
        acquireXflockWithOps(lockPath, { timeoutMs: 900, pollIntervalMs: 50 }, ops),
      ).rejects.toBeInstanceOf(LockTimeoutError);
      // First at 250 ms, in the poll that sees the new token, and then only at the deadline.
      expect(times(started, SUCCESSOR)).toEqual([250, 900]);
    } finally {
      rt.cleanup();
    }
  });

  it("reclaims within a second, and before the timeout, if the holder dies while it waits", () => {
    for (const [timeoutMs, acquiredAtMs] of [
      [5000, 1000],
      [600, 600],
    ] as const) {
      const { rt, lockPath, running } = heldLock();
      try {
        const start = rt.clock.monotonicMs();
        const ops = {
          ...rt.ops,
          clock: {
            ...rt.clock,
            sleepSync(ms: number): void {
              rt.clock.sleepSync(ms);
              if (rt.clock.sleeps.length === 2) {
                running.delete(HOLDER);
              }
            },
          },
        };
        const held: XfLock = acquireXflockSyncWithOps(
          lockPath,
          { timeoutMs, pollIntervalMs: 50 },
          ops,
        );
        expect(rt.clock.monotonicMs() - start).toBe(acquiredAtMs);
        expect(fs.readdirSync(lockPath)).toEqual([ownerFilename(held.token)]);
        expect(held.releaseSync()).toBe(true);
      } finally {
        rt.cleanup();
      }
    }
  });
});

describe("Windows: runs of reg.exe", () => {
  const isReg = ({ command }: Subprocess): boolean => command.startsWith("reg.exe query ");

  it("start once per acquire, and never while waiting", () => {
    const { rt, started } = countingRuntime({ platform: "win32" });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const options = { timeoutMs: 0, fsync: false };
      const first = acquireXflockSyncWithOps(lockPath, options, rt.ops);
      expect(started.filter(isReg)).toHaveLength(1);
      expect(first.releaseSync()).toBe(true);
      const held = acquireXflockSyncWithOps(lockPath, options, rt.ops);
      expect(started.filter(isReg)).toHaveLength(2);

      started.length = 0;
      expect(() =>
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 1000, pollIntervalMs: 50 }, rt.ops),
      ).toThrow(LockTimeoutError);
      expect(rt.clock.sleeps.length).toBeGreaterThanOrEqual(20);
      // The one run is for the record that the waiter stages.
      expect(started.map(({ atMs }) => atMs)).toEqual([0]);
      expect(started.every(isReg)).toBe(true);
      expect(held.releaseSync()).toBe(true);
    } finally {
      rt.cleanup();
    }
  });

  it("take the program from a drive, not from a share or a relative path", () => {
    const programs: string[] = [];
    const rt = createFaultRuntime({
      platform: "win32",
      pidns: null,
      timens: null,
      fsOverrides: (base) => ({
        execText(exe, args) {
          programs.push(exe);
          return base.execText(exe, args);
        },
      }),
    });
    try {
      for (const root of ["D:\\Win", "\\\\server\\share", "D:Win", "Win", "", undefined]) {
        vi.stubEnv("SystemRoot", root);
        const lockPath = path.join(rt.rootDir, "x.lock");
        acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops).releaseSync();
      }
    } finally {
      vi.unstubAllEnvs();
      rt.cleanup();
    }
    const standard = "C:\\Windows\\System32\\reg.exe";
    expect(programs[0]).toBe("D:\\Win\\System32\\reg.exe");
    expect(programs.slice(1)).toEqual(Array.from({ length: 5 }, () => standard));
  });

  it("affect one record if they fail", () => {
    let runs = 0;
    const rt = createFaultRuntime({
      platform: "win32",
      pidns: null,
      timens: null,
      fsOverrides: (base) => ({
        execText(exe, args) {
          runs += 1;
          return runs === 1 ? null : base.execText(exe, args);
        },
      }),
    });
    try {
      const lockPath = path.join(rt.rootDir, "x.lock");
      const recorded = (): unknown => {
        const held = acquireXflockSyncWithOps(lockPath, { timeoutMs: 0, fsync: false }, rt.ops);
        const file = path.join(lockPath, ownerFilename(held.token));
        const record = JSON.parse(fs.readFileSync(file, "utf8")) as {
          machine_id: unknown;
        };
        expect(held.releaseSync()).toBe(true);
        return record.machine_id;
      };
      expect(recorded()).toBeNull();
      expect(recorded()).toBe(TEST_MACHINE_ID_HASH);
    } finally {
      rt.cleanup();
    }
  });
});
