/**
 * Rule 6 of the specification (docs/xflock-spec.md) as `probeOwnerLiveness` applies it to raw facts.
 * Each test has the name of the Python test that it ports
 * (`conformance/test-mapping/test-mapping.json`).
 */
import fs from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { type FsOps, isVerifiedLocalFilesystem } from "../src/fs.js";
import { LockTimeoutError } from "../src/index.js";
import { buildOwnerIdentity, probeOwnerLiveness } from "../src/liveness.js";
import { acquireXflockSyncWithOps, releaseXflockSyncWithOps } from "../src/locking.js";
import {
  INITIAL_PIDNS,
  type OwnerIdentity,
  bootIdsMatch,
  hashMachineId,
  nstgidNamesOnly,
  ownerFilename,
  parseLinuxBtime,
  parseLinuxProcStat,
} from "../src/protocol.js";
import {
  type FaultRuntime,
  type FaultRuntimeConfig,
  TEST_BOOT_TIME_UTC,
  TEST_BOOT_UUID,
  TEST_MACHINE_ID_BYTES,
  TEST_MAC_UUID,
  TEST_OTHER_BOOT_UUID,
  createFaultRuntime,
  linuxProcStat,
  testOwner,
  writeOwnerFile,
} from "./fault_helpers.js";

const NOW = { timeoutMs: 0, fsync: false };
const CONTAINER_PIDNS = "pid:[4026532999]";
/** A token from long before `TEST_BOOT_TIME_UTC`. */
const OLD_TOKEN = "20200101T000000Z-000000-1111111111111111";
const DARWIN = { platform: "darwin", pidns: null, timens: null } as const;

/** What a runtime was asked about processes other than its own. */
interface Probes {
  readonly seen: string[];
}

/** Run `body` on a machine that records every question about another process. */
function onMachine(
  config: FaultRuntimeConfig,
  body: (rt: FaultRuntime, probes: Probes) => void,
): void {
  const probes: Probes = { seen: [] };
  const extra = config.fsOverrides;
  const own = typeof config.pid === "number" ? config.pid : 4242;
  const rt = createFaultRuntime({
    ...config,
    fsOverrides: (base) => {
      const fsOps: FsOps = {
        ...base,
        ...(typeof extra === "function" ? extra(base) : extra),
      };
      const ask = (pid: string | number | undefined): void => {
        if (String(pid) !== String(own)) {
          probes.seen.push(String(pid));
        }
      };
      return {
        ...fsOps,
        kill0(pid) {
          ask(pid);
          fsOps.kill0(pid);
        },
        readFileBytes(p) {
          const pid = /^\/proc\/([0-9]+)\/stat$/.exec(p)?.[1];
          if (pid !== undefined) {
            ask(pid);
          }
          return fsOps.readFileBytes(p);
        },
        execText(exe, args, env) {
          if (exe === "/bin/ps") {
            ask(args[1]);
          }
          return fsOps.execText(exe, args, env);
        },
      };
    },
  });
  try {
    body(rt, probes);
  } finally {
    rt.cleanup();
  }
}

/** The verdict on `patch` of this machine's own identity, for a lock of long ago. */
function verdict(rt: FaultRuntime, patch: Partial<OwnerIdentity>): boolean | null {
  const owner = { ...buildOwnerIdentity(rt.ops), pid: 7777, ...patch };
  return probeOwnerLiveness(rt.ops, owner, { lockPath: rt.rootDir, token: OLD_TOKEN });
}

/** The time in seconds as the timestamp of a token. */
function tokenAt(unixS: number, suffix: string): string {
  const [date, time] = new Date(unixS * 1000).toISOString().split("T") as [string, string];
  const stamp = `${date.replaceAll("-", "")}T${time.slice(0, 8).replaceAll(":", "")}Z`;
  return `${stamp}-000000-${suffix.padEnd(16, "0")}`;
}

function holderStateOf(rt: FaultRuntime, lockPath: string): string {
  try {
    acquireXflockSyncWithOps(lockPath, NOW, rt.ops);
  } catch (err) {
    expect(err).toBeInstanceOf(LockTimeoutError);
    return (err as LockTimeoutError).holderState;
  }
  return "acquired";
}

describe("which owners are in scope (XF-LIV-01)", () => {
  it("stdlib_liveness_edge_cases_and_linux_proc_stat_parser", () => {
    onMachine({}, (rt, probes) => {
      for (const pid of [true, false, 0, -10, "1234", 1234.5, {}, 2 ** 32 + 4242]) {
        const owner = testOwner({ pid: pid as number });
        expect(probeOwnerLiveness(rt.ops, owner), JSON.stringify(pid)).toBeNull();
      }
      // Without a boot ID or a PID namespace, no PID is probed.
      expect(probeOwnerLiveness(rt.ops, testOwner({ boot_id: null }))).toBeNull();
      expect(probeOwnerLiveness(rt.ops, testOwner({ pidns: null }))).toBeNull();
      expect(probes.seen).toEqual([]);
      expect(probeOwnerLiveness(rt.ops, testOwner())).toBe(false);

      const lockPath = path.join(rt.rootDir, "strict.lock");
      for (const owner of [{ boot_id: null }, { pidns: null }]) {
        const token = writeOwnerFile(lockPath, { owner });
        expect(holderStateOf(rt, lockPath)).toBe("unknown");
        expect(releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toBe(true);
      }
    });
    onMachine({ platform: "other", pidns: null, timens: null }, (rt) => {
      expect(verdict(rt, { pid: 4242 })).toBeNull();
      expect(verdict(rt, { pid: 7777, boot_id: TEST_BOOT_UUID })).toBeNull();
    });

    // The name of a process may hold spaces and parentheses.
    const stat = (state: string) => `1234 (my (weird) proc) ${state} ${"0 ".repeat(18)}500 0 0`;
    expect(parseLinuxProcStat(stat("S"), 100, 1000)).toEqual({
      alive: true,
      createTime: 1005,
      startTicks: 500n,
    });
    expect(parseLinuxProcStat(stat("Z"), 100, 1000)?.alive).toBe(false);

    const uuid = "11111111-2222-3333-4444-abcdefabcdef";
    for (const [recorded, current, same] of [
      ["boot:1700000000", "boot:1700000001", true],
      ["boot:1700000000", "boot:1700000005", true],
      ["boot:1700000000", "boot:1700000006", false],
      [uuid, uuid, true],
      [uuid, uuid.toUpperCase(), true],
      [uuid, TEST_BOOT_UUID, false],
      ["boot:1700000000", uuid, false],
    ] as const) {
      expect(bootIdsMatch(recorded, current), `${recorded} ${current}`).toBe(same);
    }
  });

  it("linux_dual_unknown_pidns_fails_closed_without_probing_pid", () => {
    onMachine({ pidns: null }, (rt, probes) => {
      expect(verdict(rt, { pidns: null, boot_id: TEST_BOOT_UUID })).toBeNull();
      expect(probes.seen).toEqual([]);
    });
    // macOS has no PID namespaces, so there the PID is probed.
    onMachine(DARWIN, (rt, probes) => {
      expect(verdict(rt, { pidns: null })).toBe(false);
      expect(probes.seen).toContain("7777");
    });
  });

  it("container_still_reclaims_a_dead_owner_of_its_own_boot", () => {
    onMachine({ pidns: CONTAINER_PIDNS }, (rt, probes) => {
      expect(verdict(rt, {})).toBe(false);
      expect(probes.seen).toContain("7777");
      const lockPath = path.join(rt.rootDir, "x.lock");
      writeOwnerFile(lockPath, { owner: { ...buildOwnerIdentity(rt.ops), pid: 7777 } });
      expect(holderStateOf(rt, lockPath)).toBe("acquired");
    });
  });

  it("machine_id_is_a_keyed_hash_of_the_platform_id", () => {
    expect(hashMachineId(TEST_MACHINE_ID_BYTES)).toBe("37c7ebc6409b69a8a2a7a1d716905d57");
    for (const [platform, raw] of [
      ["linux", TEST_MACHINE_ID_BYTES.toString()],
      ["darwin", TEST_MAC_UUID],
      ["win32", "3f2504e0-4f89-11d3-9a0c-0305e82c3301"],
    ] as const) {
      const config = { platform, machineIdBytes: Buffer.from(raw, "ascii") };
      onMachine(platform === "linux" ? config : { ...config, pidns: null, timens: null }, (rt) => {
        const lockPath = path.join(rt.rootDir, "x.lock");
        const lock = acquireXflockSyncWithOps(lockPath, NOW, rt.ops);
        const text = fs.readFileSync(path.join(lockPath, ownerFilename(lock.token)), "utf8");
        expect(text).toContain(`"machine_id":"${hashMachineId(Buffer.from(raw, "ascii"))}"`);
        expect(text.toLowerCase()).not.toContain(raw.toLowerCase());
        expect(lock.releaseSync()).toBe(true);
      });
    }
  });
});

describe("owners of an earlier boot (XF-LIV-02)", () => {
  it("earlier_boot_rule_decision_table", () => {
    for (const [label, config, recordedPidns, expected] of [
      ["linux-initial", {}, INITIAL_PIDNS, false],
      // A PID namespace does not outlive a boot, so an equal number is a coincidence.
      ["linux-container", { pidns: CONTAINER_PIDNS }, CONTAINER_PIDNS, null],
      ["linux-recorded-in-container", {}, CONTAINER_PIDNS, null],
      ["linux-reader-in-container", { pidns: CONTAINER_PIDNS }, INITIAL_PIDNS, null],
      ["linux-foreign-procfs", { procfsOwn: false }, INITIAL_PIDNS, null],
      ["linux-unrecorded", {}, null, null],
      ["macos-no-namespaces", DARWIN, null, false],
    ] as const) {
      onMachine(config, (rt, probes) => {
        const owner = { boot_id: TEST_OTHER_BOOT_UUID, pidns: recordedPidns };
        expect(verdict(rt, owner), label).toBe(expected);
        expect(probes.seen, label).toEqual([]);
      });
    }
  });

  it("earlier_boot_rule_takes_only_rfc4122_boot_uuids", () => {
    const local = "a1b2c3d4-1111-4222-8333-abcdefabcdef";
    const upper = local.toUpperCase();
    const other = "a1b2c3d4-0000-4000-8000-00000000000f";
    for (const [platform, localId, recorded, expected] of [
      ["linux", local, other, false],
      ["linux", local, other.toUpperCase(), false],
      ["darwin", upper, other.toUpperCase(), false],
      ["darwin", upper, other, false],
      ["linux", upper, other, false],
      ["darwin", local, other, false],
      // The same boot in the other letter case: the PID is probed, and the process runs.
      ["linux", local, upper, true],
      ["darwin", upper, local, true],
      // Any other form is unknown.
      ["linux", local, local.replaceAll("-", ""), null],
      ["linux", local, `{${local}}`, null],
      ["linux", local, "btime:1766150796", null],
      ["linux", local, "boot:1766150796", null],
      ["darwin", upper, upper.replaceAll("-", ""), null],
    ] as const) {
      const base = platform === "darwin" ? DARWIN : {};
      const config = { ...base, bootId: localId, startTicksOf: () => 100n };
      onMachine(config, (rt, probes) => {
        const label = `${platform} ${localId} ${recorded}`;
        const owner = { boot_id: recorded, start_ticks: null, create_time: null };
        expect(verdict(rt, owner), label).toBe(expected);
        expect(probes.seen.includes("7777"), label).toBe(expected === true);
      });
    }
  });

  it("this_boot_written_another_way_never_proves_a_live_owner_dead", () => {
    const current = "a1b2c3d4-1111-4222-8333-abcdefabcdef";
    onMachine({ bootId: current }, (rt) => {
      const own = { pid: 4242 };
      expect(verdict(rt, own)).toBe(true);
      expect(verdict(rt, { ...own, boot_id: current.toUpperCase() })).toBe(true);
      for (const rewritten of [current.replaceAll("-", ""), `{${current}}`, "btime:1766150796"]) {
        expect(verdict(rt, { ...own, boot_id: rewritten }), rewritten).toBeNull();
      }
      const other = "00000000-0000-4000-8000-00000000000a";
      expect(verdict(rt, { ...own, boot_id: other })).toBe(false);
      expect(verdict(rt, { ...own, boot_id: other.toUpperCase() })).toBe(false);
    });
  });

  it("earlier_boot_rule_needs_a_specific_host_name", () => {
    for (const [host, expected] of [
      ["worker-01.example", false],
      ["", null],
      ["localhost", null],
      ["LOCALHOST.localdomain", null],
      ["localhost6.localdomain6", null],
      ["(none)", null],
      ["(NONE)", null],
    ] as const) {
      onMachine({ host }, (rt, probes) => {
        expect(verdict(rt, { host, boot_id: TEST_OTHER_BOOT_UUID }), host).toBe(expected);
        expect(probes.seen, host).toEqual([]);
      });
    }
  });

  it("q3_cloned_vm_earlier_boot_requires_local_fs_and_token_before_boot_time", () => {
    // A cloned machine has the machine ID and the host name of its original, which may still run.
    for (const [label, tokenS, verifiedLocal, state] of [
      ["after the boot", TEST_BOOT_TIME_UTC + 10, true, "unknown"],
      ["59 s before the boot", TEST_BOOT_TIME_UTC - 59, true, "unknown"],
      ["61 s before the boot, not local", TEST_BOOT_TIME_UTC - 61, false, "unknown"],
      ["61 s before the boot", TEST_BOOT_TIME_UTC - 61, true, "acquired"],
    ] as const) {
      for (const base of [{}, DARWIN]) {
        onMachine({ ...base, verifiedLocal }, (rt) => {
          const lockPath = path.join(rt.rootDir, "clone.lock");
          const token = tokenAt(tokenS, "clone");
          const owner = { ...buildOwnerIdentity(rt.ops), boot_id: TEST_OTHER_BOOT_UUID };
          writeOwnerFile(lockPath, { token, owner });
          expect(holderStateOf(rt, lockPath), label).toBe(state);
        });
      }
    }
  });
});

describe("what the kernel reports (XF-LIV-03, XF-LIV-04)", () => {
  it("nstgid_decides_whether_procfs_belongs_to_our_pid_namespace", () => {
    expect(nstgidNamesOnly("Name:\tnode\nNStgid:\t42\n", 42)).toBe(true);
    expect(nstgidNamesOnly("NStgid:\t4242\t42\n", 42)).toBe(false);
    expect(nstgidNamesOnly("NStgid:\t7\n", 42)).toBe(false);
    expect(nstgidNamesOnly("Name:\tnode\n", 42)).toBeNull();
  });

  it("procfs_status_and_stat_split_strictly_on_newline", () => {
    // A process can put any of these characters into its name.
    for (const sep of ["\r", "\v", "\f", "\x1c", "\u2028", "\u2029"]) {
      const label = JSON.stringify(sep);
      const outer = `Name:\tfoo${sep}NStgid:\t1\nNStgid:\t4242\t1\n`;
      expect(nstgidNamesOnly(outer, 1), label).toBe(false);
      expect(nstgidNamesOnly(`Name:\tfoo${sep}NStgid:\t1\nState:\tR\n`, 1), label).toBeNull();
      expect(parseLinuxBtime(`cpu 0 0${sep}btime 1\nbtime 1700001234\n`), label).toBe(
        1_700_001_234,
      );
    }
  });

  it("zombie_thread_group_leader_with_live_threads_is_alive", () => {
    const line = (state: string, threads: number) =>
      `7777 (leader) ${state} ${"0 ".repeat(16)}${threads} 0 500 0 0`;
    for (const [state, threads, expected] of [
      ["Z", 2, true],
      ["Z", 1, false],
      ["Z", 0, false],
      ["X", 3, false],
    ] as const) {
      const fsOverrides = (base: FsOps): Partial<FsOps> => ({
        readFileBytes: (p) =>
          p === "/proc/7777/stat" ? Buffer.from(line(state, threads)) : base.readFileBytes(p),
      });
      onMachine({ fsOverrides }, (rt) => {
        expect(verdict(rt, { start_ticks: 500n }), `${state} ${threads}`).toBe(expected);
      });
    }
  });

  it("q1_linux_create_time_only_never_judges_live_holder_dead_after_btime_step", () => {
    let btime = 1000;
    const fsOverrides = (base: FsOps): Partial<FsOps> => ({
      readFileBytes(p) {
        switch (p) {
          case "/proc/stat":
            return Buffer.from(`cpu  0 0 0 0\nbtime ${btime}\n`);
          case "/proc/7777/stat":
            return Buffer.from(linuxProcStat(7777, 500n));
          default:
            return base.readFileBytes(p);
        }
      },
    });
    onMachine({ fsOverrides }, (rt) => {
      const lockPath = path.join(rt.rootDir, "step.lock");
      const owner = { pid: 7777, start_ticks: null, create_time: 1005 };
      const token = writeOwnerFile(lockPath, { owner });
      expect(holderStateOf(rt, lockPath)).toBe("running");
      // A forward step of the clock moves the start time that Linux derives from `btime`.
      btime = 1002;
      expect(holderStateOf(rt, lockPath)).toBe("unknown");
      expect(fs.existsSync(path.join(lockPath, ownerFilename(token)))).toBe(true);
    });
    // The writer never records a creation time without start ticks on Linux.
    onMachine({ startTicksOf: () => null }, (rt) => {
      expect(buildOwnerIdentity(rt.ops)).toMatchObject({ start_ticks: null, create_time: null });
    });
  });

  it("mountinfo_carriage_return_cannot_forge_a_mount", () => {
    const forged = "7 1 0:7 / /evil\r36 1 0:9 / /x rw - ext4 forged rw\n";
    const isLocal = (mountinfo: string): boolean => {
      let result = false;
      const fsOverrides = (base: FsOps): Partial<FsOps> => ({
        readFileBytes: (p) =>
          p === "/proc/self/mountinfo" ? Buffer.from(mountinfo) : base.readFileBytes(p),
      });
      onMachine({ fsOverrides }, (rt) => {
        result = isVerifiedLocalFilesystem(rt.ops, rt.rootDir);
      });
      return result;
    };
    expect(isLocal(`${forged}36 1 0:9 / /mnt rw,relatime shared:1 - 9p host rw\n`)).toBe(false);
    expect(isLocal(`${forged}36 1 0:9 / /mnt rw,relatime shared:1 - ext4 host rw\n`)).toBe(true);
  });
});
