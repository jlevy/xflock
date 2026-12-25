/**
 * Liveness, identity, and file-system classification from raw facts: file content, link targets,
 * errno codes, and command output. Nothing here replaces a decision of `src/`.
 */
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  type FsOps,
  createDefaultFsOps,
  isVerifiedLocalFilesystem,
  macosMountIsLocal,
  makeErrnoError,
  parseMacosDf,
} from "../src/fs.js";
import {
  buildOwnerIdentity,
  parseMacosBootTime,
  parseMacosPlatformUuid,
  parseMacosPs,
  parseWindowsMachineGuid,
  probeOwnerLiveness,
} from "../src/liveness.js";
import { INITIAL_PIDNS, hashMachineId } from "../src/protocol.js";
import {
  type FaultRuntimeConfig,
  TEST_BOOT_TIME_UTC,
  TEST_BOOT_UUID,
  TEST_MAC_UUID,
  TEST_OTHER_BOOT_UUID,
  TEST_SELF_START_TICKS,
  createFaultRuntime,
  macosPsLine,
  testOwner,
} from "./fault_helpers.js";

type Runtime = ReturnType<typeof createFaultRuntime>;

function withRuntime(config: FaultRuntimeConfig, body: (rt: Runtime) => void): void {
  const rt = createFaultRuntime(config);
  try {
    body(rt);
  } finally {
    rt.cleanup();
  }
}

/** Overrides that answer `readFileBytes(target)` with `answer`. */
const fileContent =
  (target: string | RegExp, answer: () => string) =>
  (base: FsOps): Partial<FsOps> => ({
    readFileBytes: (p) =>
      (typeof target === "string" ? p === target : target.test(p))
        ? Buffer.from(answer())
        : base.readFileBytes(p),
  });

const denied = (): never => {
  throw makeErrnoError("EACCES", "permission denied");
};

describe("the seam between src/ and the operating system", () => {
  it("has only members that return raw facts", () => {
    // Before you add a member: it must return what the operating system says (bytes, a link target,
    // an errno error, the output of a command), never what that means ("alive", "local file
    // system", "this boot"). A test that replaces a conclusion does not run the code that draws it.
    expect(Object.keys(createDefaultFsOps()).sort()).toEqual([
      "access",
      "close",
      "execText",
      "fstat",
      "fsync",
      "getCwd",
      "getPid",
      "getUid",
      "hostname",
      "kill0",
      "lstat",
      "lutimes",
      "mkdir",
      "open",
      "osConstants",
      "platform",
      "read",
      "readFileBytes",
      "readdir",
      "readlink",
      "realpath",
      "rename",
      "rmdir",
      "scanDir",
      "stat",
      "statIdentity",
      "statfsMagic",
      "unlink",
      "uptimeS",
      "utimes",
      "write",
    ]);
  });
});

describe("parsers of command output", () => {
  it("reads IOPlatformUUID from ioreg", () => {
    const out = (uuid: string) =>
      `+-o Root  <class IORegistryEntry, id 0x100000100, retain 11>\n` +
      `  +-o J314sAP  <class IOPlatformExpertDevice, id 0x10000020f, registered, matched>\n` +
      `      {\n        "IOPlatformUUID" = "${uuid}"\n      }\n`;
    expect(parseMacosPlatformUuid(out("0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"))).toEqual(
      Buffer.from(TEST_MAC_UUID, "ascii"),
    );
    expect(parseMacosPlatformUuid(out("00000000-0000-0000-0000-000000000000"))).toBeNull();
    expect(parseMacosPlatformUuid(out("0A1B2C3D"))).toBeNull();
    expect(parseMacosPlatformUuid("+-o Root\n")).toBeNull();
  });

  it("reads kern.boottime from sysctl", () => {
    expect(
      parseMacosBootTime("{ sec = 1766150000, usec = 250000 } Fri Dec 19 13:13:20 2025\n"),
    ).toBe(1_766_150_000.25);
    expect(parseMacosBootTime("{ sec = 0, usec = 0 } Thu Jan  1 00:00:00 1970\n")).toBeNull();
    expect(parseMacosBootTime("{ sec = 1766150000, usec = 1000000 }\n")).toBeNull();
    expect(parseMacosBootTime("")).toBeNull();
  });

  it("reads the state and the start time from ps", () => {
    const createTime = Date.UTC(2025, 11, 5, 3, 4, 5) / 1000;
    expect(parseMacosPs("Ss   Fri Dec  5 03:04:05 2025    \n")).toEqual({
      alive: true,
      createTime,
      startTicks: null,
    });
    expect(macosPsLine(createTime, "Ss")).toBe("Ss    Fri Dec  5 03:04:05 2025    \n");
    // A zombie has exited.
    expect(parseMacosPs("Z    Fri Dec  5 03:04:05 2025    \n")?.alive).toBe(false);
    expect(parseMacosPs("S    Fri Foo  5 03:04:05 2025    \n")).toEqual({
      alive: true,
      createTime: null,
      startTicks: null,
    });
    expect(parseMacosPs("")).toBeNull();
    expect(parseMacosPs("S    ven. 5 déc. 03:04:05 2025\n")).toBeNull();
  });

  it("reads MachineGuid from reg query", () => {
    const guid = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
    const out =
      `\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n` +
      `    MachineGuid    REG_SZ    ${guid}\r\n\r\n`;
    expect(parseWindowsMachineGuid(out)).toBe(guid);
    expect(parseWindowsMachineGuid(out.replace("REG_SZ", "REG_BINARY"))).toBeNull();
    expect(parseWindowsMachineGuid("ERROR: The system was unable to find the key.\r\n")).toBeNull();
  });

  it("reads the mount of a path from df and mount", () => {
    const header = "Filesystem 512-blocks Used Available Capacity  Mounted on\n";
    expect(
      parseMacosDf(`${header}/dev/disk3s5 965595304 53186568 71584 43%    /Volumes/My Disk\n`),
    ).toEqual({ device: "/dev/disk3s5", mountPoint: "/Volumes/My Disk" });
    // `df -l` lists no line for a path that is not on a local file system.
    expect(parseMacosDf(header)).toBeNull();
    expect(parseMacosDf("")).toBeNull();

    const mounts =
      "/dev/disk3s5 on /Volumes/My Disk (apfs, local, journaled, nobrowse)\n" +
      "//user@server/share on /Volumes/share (smbfs, nodev, nosuid, mounted by user)\n" +
      "/dev/disk9 on /Volumes/fuse (macfuse, local, synchronous)\n" +
      "/dev/disk7 on /Volumes/remote (apfs, journaled)\n";
    expect(macosMountIsLocal(mounts, "/dev/disk3s5", "/Volumes/My Disk")).toBe(true);
    expect(macosMountIsLocal(mounts, "/dev/disk3s6", "/Volumes/My Disk")).toBe(false);
    expect(macosMountIsLocal(mounts, "//user@server/share", "/Volumes/share")).toBe(false);
    expect(macosMountIsLocal(mounts, "/dev/disk9", "/Volumes/fuse")).toBe(false);
    expect(macosMountIsLocal(mounts, "/dev/disk7", "/Volumes/remote")).toBe(false);
    expect(macosMountIsLocal("", "/dev/disk3s5", "/")).toBe(false);
  });
});

describe("local file system check (XF-LIV-02)", () => {
  const verdict = (config: FaultRuntimeConfig): boolean => {
    let result = false;
    withRuntime(config, (rt) => {
      result = isVerifiedLocalFilesystem(rt.ops, rt.rootDir);
    });
    return result;
  };
  const mountRow = (fstype: string) =>
    fileContent("/proc/self/mountinfo", () => `36 1 0:50 / / rw - ${fstype} src rw\n`);

  it("needs a local magic number and a local type of the same mount on Linux", () => {
    expect(verdict({})).toBe(true);
    expect(verdict({ fsOverrides: mountRow("ext4") })).toBe(true);
    // The magic number of ext4, but the mount that the descriptor names is NFS.
    expect(verdict({ fsOverrides: mountRow("nfs4") })).toBe(false);
    expect(verdict({ fsOverrides: mountRow("fuse.sshfs") })).toBe(false);
    expect(verdict({ fsOverrides: { statfsMagic: () => 0x6969 } })).toBe(false);
    expect(verdict({ fsOverrides: { statfsMagic: () => null } })).toBe(false);
  });

  it("is false on Linux if any of the facts is missing", () => {
    for (const fsOverrides of [
      { open: denied },
      fileContent(/fdinfo/, denied),
      fileContent(/fdinfo/, () => "pos:\t0\nflags:\t0100000\n"),
      fileContent("/proc/self/mountinfo", denied),
      fileContent("/proc/self/mountinfo", () => "37 1 8:1 / / rw - ext4 /dev/sda1 rw\n"),
    ]) {
      expect(verdict({ fsOverrides })).toBe(false);
    }
  });

  it("needs df and mount to agree on macOS, and is false on Windows", () => {
    expect(verdict({ platform: "darwin" })).toBe(true);
    expect(verdict({ platform: "darwin", verifiedLocal: false })).toBe(false);
    expect(verdict({ platform: "darwin", fsOverrides: { execText: () => null } })).toBe(false);
    expect(verdict({ platform: "win32" })).toBe(false);
  });
});

describe("holders of an earlier boot (XF-LIV-02)", () => {
  const token = "20200101T000000Z-000000-1111111111111111";
  const owner = testOwner({ boot_id: TEST_OTHER_BOOT_UUID });

  it("are dead only on a file system that is verified as local", () => {
    withRuntime({}, (rt) => {
      const lockPath = path.join(rt.rootDir, "x.lock");
      rt.ops.fs.mkdir(lockPath, 0o777);
      expect(probeOwnerLiveness(rt.ops, owner, { lockPath, token })).toBe(false);
      expect(probeOwnerLiveness(rt.ops, owner, { token })).toBeNull();
      expect(probeOwnerLiveness(rt.ops, owner, { lockPath })).toBeNull();
    });
    for (const config of [
      { verifiedLocal: false },
      { fsOverrides: fileContent("/proc/self/mountinfo", () => "36 1 0:50 / / rw - nfs4 s rw\n") },
      { bootTimeUtc: null },
    ]) {
      withRuntime(config, (rt) => {
        const lockPath = path.join(rt.rootDir, "x.lock");
        rt.ops.fs.mkdir(lockPath, 0o777);
        expect(probeOwnerLiveness(rt.ops, owner, { lockPath, token })).toBeNull();
      });
    }
  });
});

describe("macOS processes (XF-LIV-06)", () => {
  const base = { platform: "darwin", pidns: null, timens: null } as const;

  it("records the identity that ioreg, sysctl, and ps give", () => {
    withRuntime(base, (rt) => {
      expect(buildOwnerIdentity(rt.ops)).toEqual({
        host: "fault-host.local",
        pid: 4242,
        machine_id: hashMachineId(Buffer.from(TEST_MAC_UUID, "ascii")),
        boot_id: TEST_BOOT_UUID,
        pidns: null,
        timens: null,
        start_ticks: null,
        create_time: TEST_BOOT_TIME_UTC + Number(TEST_SELF_START_TICKS) / 100,
      });
    });
    withRuntime({ ...base, bootId: null, machineIdBytes: null }, (rt) => {
      expect(buildOwnerIdentity(rt.ops)).toMatchObject({
        machine_id: null,
        boot_id: `boot:${TEST_BOOT_TIME_UTC}`,
      });
    });
  });

  it("are dead only if ps or kill proves it", () => {
    const pid = 9999;
    const startTicksOf = () => 1000n;
    const createTime = TEST_BOOT_TIME_UTC + 10;
    const ps =
      (output: string | null, kill0: () => void = () => undefined) =>
      (fs: FsOps): Partial<FsOps> => ({
        kill0,
        execText: (exe, args, env) =>
          exe === "/bin/ps" && args[1] === String(pid) ? output : fs.execText(exe, args, env),
      });
    const fails = (code: string) => (): never => {
      throw makeErrnoError(code, "kill");
    };
    const cases: readonly (readonly [string, FaultRuntimeConfig, boolean | null])[] = [
      ["the same process", { startTicksOf }, true],
      ["a zombie", { fsOverrides: ps(macosPsLine(createTime, "Z")) }, false],
      ["the PID reused later", { fsOverrides: ps(macosPsLine(createTime + 3600)) }, false],
      ["no output of ps, and ESRCH", { fsOverrides: ps(null, fails("ESRCH")) }, false],
      ["no output of ps, and EPERM", { fsOverrides: ps(null, fails("EPERM")) }, true],
      ["no output of ps, and another error", { fsOverrides: ps(null, fails("EIO")) }, null],
      ["no output of ps, and a signal that arrives", { fsOverrides: ps(null) }, true],
      ["strange output of ps, and ESRCH", { fsOverrides: ps("??\n", fails("ESRCH")) }, false],
      ["strange output of ps, and a signal that arrives", { fsOverrides: ps("??\n") }, true],
    ];
    for (const [label, config, expected] of cases) {
      withRuntime({ ...base, ...config }, (rt) => {
        const owner = { ...buildOwnerIdentity(rt.ops), pid, create_time: createTime };
        expect(probeOwnerLiveness(rt.ops, owner), label).toBe(expected);
      });
    }
  });
});

describe("Linux processes (XF-LIV-06)", () => {
  it("are not judged through a /proc that belongs to another PID namespace", () => {
    const reads: string[] = [];
    withRuntime(
      {
        procfsOwn: false,
        fsOverrides: (base) => ({
          readFileBytes(p) {
            reads.push(p);
            return base.readFileBytes(p);
          },
        }),
      },
      (rt) => {
        expect(buildOwnerIdentity(rt.ops)).toMatchObject({ pidns: null, start_ticks: null });
        expect(probeOwnerLiveness(rt.ops, testOwner())).toBeNull();
        expect(reads.filter((p) => p.endsWith("/stat"))).toEqual([]);
      },
    );
  });

  it("are never judged dead by a start time that is not a finite number", () => {
    withRuntime({ pid: 4242, startTicksOf: () => 10n ** 400n }, (rt) => {
      for (const recorded of [
        { start_ticks: 500n, create_time: TEST_BOOT_TIME_UTC + 5 },
        { start_ticks: null, create_time: TEST_BOOT_TIME_UTC + 5 },
      ]) {
        expect(probeOwnerLiveness(rt.ops, testOwner(recorded))).toBe(true);
      }
    });
  });

  it("use the second machine-id file if the first one is unusable", () => {
    const id = "fedcba9876543210fedcba9876543210";
    for (const first of [denied, () => "uninitialized\n", () => `${"0".repeat(32)}\n`]) {
      withRuntime(
        {
          fsOverrides: (base) => ({
            readFileBytes: (p) =>
              p === "/etc/machine-id"
                ? Buffer.from(first())
                : p === "/var/lib/dbus/machine-id"
                  ? Buffer.from(`${id}\n`)
                  : base.readFileBytes(p),
          }),
        },
        (rt) => {
          expect(buildOwnerIdentity(rt.ops)).toMatchObject({
            machine_id: hashMachineId(Buffer.from(id, "ascii")),
            pidns: INITIAL_PIDNS,
          });
        },
      );
    }
  });
});
