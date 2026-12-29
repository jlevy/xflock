import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect } from "vitest";

import {
  type ClockOps,
  type FsOps,
  type ReadRegularFileResult,
  type RuntimeOps,
  type StatInfo,
  createDefaultFsOps,
  makeErrnoError,
  withEintrRetry,
} from "../src/fs.js";
import {
  HELD_DIR_NAME,
  INITIAL_PIDNS,
  MARKER_FILE_NAME,
  type OwnerIdentity,
  type PlatformOs,
  heldDir,
  markerFile,
  newLockToken,
  ownerFilename,
  serializeOwnerRecord,
} from "../src/protocol.js";

/** Create an initialized empty `f02` container (`<lock>/` + `<lock>/.xflock-f02`). */
export function makeContainer(lockPath: string): string {
  fs.mkdirSync(lockPath, { recursive: true });
  fs.writeFileSync(markerFile(lockPath), "");
  return heldDir(lockPath);
}

/**
 * Plant a held `f02` lock (`<lock>/.xflock-f02` + `<lock>/held/owner-<token>.json`) and return
 * its token.
 */
export function plantLock(
  lockPath: string,
  options?: {
    readonly token?: string;
    readonly owner?: Partial<OwnerIdentity>;
    readonly mtimeS?: number;
  },
): string {
  const held = makeContainer(lockPath);
  return writeOwnerFile(held, options);
}

/**
 * What is in `dir`, omitting idle `f02` lock containers (real directories whose sole entry is
 * `.xflock-f02`). Any leftover `held/`, `stage-*`, `retire-*`, `clean-*`, or foreign entry keeps
 * the directory in the returned list so leaks are caught immediately.
 */
export function entriesOf(dir: string): string[] {
  const names = fs.readdirSync(dir).sort();
  return names.filter((name) => {
    const full = path.join(dir, name);
    try {
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        return true;
      }
      const children = fs.readdirSync(full);
      return !(children.length === 1 && children[0] === MARKER_FILE_NAME);
    } catch {
      return true;
    }
  });
}

export interface VirtualClock extends ClockOps {
  readonly sleeps: number[];
  nowEpochMs: number;
  monoMs: number;
  advance(ms: number): void;
}

export function createVirtualClock(
  startNowMs = 1_766_154_600_000,
  startMonoMs = 10_000,
): VirtualClock {
  const sleeps: number[] = [];
  const clock: VirtualClock = {
    sleeps,
    nowEpochMs: startNowMs,
    monoMs: startMonoMs,
    advance(ms: number): void {
      clock.nowEpochMs += ms;
      clock.monoMs += ms;
    },
    nowMs(): number {
      return clock.nowEpochMs;
    },
    monotonicMs(): number {
      return clock.monoMs;
    },
    sleepSync(ms: number): void {
      const clamped = Math.max(0, ms);
      sleeps.push(clamped);
      clock.advance(clamped);
    },
    async sleepAsync(ms: number, signal?: AbortSignal): Promise<void> {
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new DOMException("The operation was aborted.", "AbortError");
      }
      const clamped = Math.max(0, ms);
      sleeps.push(clamped);
      clock.advance(clamped);
      await Promise.resolve();
    },
    pollJitter(): number {
      return 1.0;
    },
  };
  return clock;
}

export interface FaultRuntimeConfig {
  readonly platform?: PlatformOs;
  readonly host?: string;
  readonly machineIdBytes?: Uint8Array | null;
  readonly bootId?: string | null;
  readonly bootTimeUtc?: number | null;
  readonly pid?: number | (() => number);
  readonly verifiedLocal?: boolean;
  readonly linuxSmb?: boolean;
  readonly macosSmb?: boolean;
  readonly pidns?: string | null;
  readonly timens?: string | null;
  readonly procfsOwn?: boolean;
  /** `start` of a running process as in a record, or `null` if no process has that PID. */
  readonly startOf?: (pid: number) => number | null;
  /** Members that replace those of `baseFs`. As a function, it gets `baseFs`. */
  readonly fsOverrides?: Partial<FsOps> | ((baseFs: FsOps) => Partial<FsOps>);
  readonly clock?: VirtualClock;
}

export interface FaultRuntime {
  readonly ops: RuntimeOps;
  readonly clock: VirtualClock;
  /** The real file system with the raw facts of the configured machine, without `fsOverrides`. */
  readonly baseFs: FsOps;
  readonly rootDir: string;
  /** Removes `rootDir`. On Linux SMB, it also fails the test if a call looked into a lock. */
  cleanup(): void;
}

export const TEST_MACHINE_ID_BYTES = Buffer.from("0123456789abcdef0123456789abcdef", "ascii");
export const TEST_MACHINE_ID_HASH = "d37febb2c74b26b885fd490fa98c892c";
export const TEST_BOOT_UUID = "550e8400-e29b-41d4-a716-446655440000";
export const TEST_OTHER_BOOT_UUID = "661f9511-f3ac-52e5-b827-557766551111";
export const TEST_TIMENS = "time:[4026531834]";
export const TEST_MAC_UUID = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9";
export const TEST_BOOT_TIME_UTC = 1_766_150_000;
export const TEST_SELF_START = 50_000;

export function makeTempRoot(prefix = "xflock-fault-"): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/** One line of `/proc/<pid>/stat`. */
export function linuxProcStat(pid: number, start: number, state = "S"): Uint8Array {
  const fields = [state, ...Array<string>(16).fill("0"), "1", "0", String(start), "0"];
  return Buffer.from(`${pid} (node) ${fields.join(" ")}\n`, "utf8");
}

const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");

/** One line of `ps -o state=,lstart=` with `TZ=UTC` and `LC_ALL=C`. */
export function macosPsLine(startMs: number, state = "S"): string {
  const d = new Date(startMs);
  const day = String(d.getUTCDate()).padStart(2, " ");
  const time = d.toISOString().slice(11, 19);
  return `${state}    ${DAYS[d.getUTCDay()]} ${MONTHS[d.getUTCMonth()]} ${day} ${time} ${d.getUTCFullYear()}    \n`;
}

/**
 * `fs.renameSync` as it is on Windows, where libuv calls `MoveFileExW` with
 * `MOVEFILE_REPLACE_EXISTING`: a file or a link to a file at `dst` is replaced, also by a directory.
 * A directory or a link to one is not.
 */
function windowsRename(src: string, dst: string): void {
  fs.lstatSync(src);
  if (fs.lstatSync(dst, { throwIfNoEntry: false }) !== undefined && src !== dst) {
    if (fs.statSync(dst, { throwIfNoEntry: false })?.isDirectory() === true) {
      throw makeErrnoError("EPERM", "operation not permitted, rename", dst);
    }
    fs.unlinkSync(dst);
  }
  fs.renameSync(src, dst);
}

/** What one emulated machine and process look like. */
interface EmulatedMachine {
  readonly rootDir: string;
  readonly platform: PlatformOs;
  readonly hostFs: FsOps;
  readonly clock: ClockOps;
  readonly host: string;
  readonly machineIdBytes: Uint8Array | null;
  readonly bootId: string | null;
  readonly bootTimeUtc: number | null;
  readonly pid: () => number;
  readonly verifiedLocal: boolean;
  readonly linuxSmb: boolean;
  readonly macosSmb: boolean;
  readonly pidns: string | null;
  readonly timens: string | null;
  readonly procfsOwn: boolean;
  readonly startOf: (pid: number) => number | null;
}

/** The answers of the operating system that describe `m`. None of them is a conclusion. */
function rawFacts(m: EmulatedMachine): Partial<FsOps> {
  const { hostFs, platform } = m;
  const statusFd = -9001;
  const procDev = 21;

  /** Content of the emulated `/proc` and `/etc` files, or `undefined` for any other path. */
  const linuxFile = (p: string): string | Uint8Array | null | undefined => {
    switch (p) {
      case "/etc/machine-id":
        return m.machineIdBytes;
      case "/var/lib/dbus/machine-id":
        return null;
      case "/proc/sys/kernel/random/boot_id":
        return m.bootId !== null ? `${m.bootId}\n` : null;
      case "/proc/stat":
        return m.bootTimeUtc !== null ? `cpu  1 2 3 4\nbtime ${m.bootTimeUtc}\n` : null;
      case "/proc/self/mountinfo":
        return "21 36 0:21 / /proc rw,nosuid - proc proc rw\n36 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n";
      default:
    }
    if (p.startsWith("/proc/self/fdinfo/")) {
      return "pos:\t0\nflags:\t0100000\nmnt_id:\t36\n";
    }
    const pid = /^\/proc\/([0-9]+)\/stat$/.exec(p)?.[1];
    if (pid === undefined) {
      return undefined;
    }
    const start = m.startOf(Number(pid));
    return start !== null ? linuxProcStat(Number(pid), start) : null;
  };

  /** Output of the commands that macOS and Windows need, or `null` if the command fails. */
  const execText = (exe: string, args: readonly string[]): string | null => {
    const command = `${path.win32.basename(exe)} ${args.join(" ")}`;
    const machineId = m.machineIdBytes !== null ? Buffer.from(m.machineIdBytes).toString() : null;
    if (platform === "linux") {
      return null;
    }
    if (platform === "win32") {
      return command.startsWith("reg.exe query") && machineId !== null
        ? `\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    ${machineId}\r\n\r\n`
        : null;
    }
    if (command.startsWith("ioreg ")) {
      return machineId !== null
        ? `+-o Root\n    {\n      "IOPlatformUUID" = "${machineId}"\n    }\n`
        : null;
    }
    if (command === "sysctl -n kern.bootsessionuuid") {
      return m.bootId !== null ? `${m.bootId}\n` : null;
    }
    if (command === "sysctl -n kern.boottime") {
      return m.bootTimeUtc !== null ? `{ sec = ${m.bootTimeUtc}, usec = 0 } Fri Dec 19\n` : null;
    }
    if (command.startsWith("ps -p ")) {
      const start = m.startOf(Number(args[1]));
      return start !== null ? macosPsLine(start) : null;
    }
    const device = m.verifiedLocal ? "/dev/disk3s5" : "//user@server/share";
    if (command.startsWith("df -P -l ")) {
      const header = "Filesystem 512-blocks Used Available Capacity Mounted on\n";
      return m.verifiedLocal ? `${header}${device} 100 50 50 50% ${m.rootDir}\n` : header;
    }
    if (command === "mount ") {
      const fstype = m.verifiedLocal
        ? "apfs, local, journaled"
        : m.macosSmb
          ? "smbfs, nodev"
          : "nfs, nodev";
      return `${device} on ${m.rootDir} (${fstype})\n`;
    }
    return null;
  };

  const facts: Partial<FsOps> = {
    platform,
    getCwd: () => m.rootDir,
    statIdentity: (p) => hostFs.statIdentity(p === "." ? m.rootDir : p),
    getPid: () => m.pid(),
    hostname: () => m.host,
    kill0(pid: number): void {
      if (m.startOf(pid) === null) {
        throw makeErrnoError("ESRCH", "kill");
      }
    },
    execText,
    statfsMagic: () => null,
  };
  if (platform !== "linux") {
    return facts;
  }
  return {
    ...facts,
    statfsMagic: () => (m.linuxSmb ? 0xfe534d42 : m.verifiedLocal ? 0xef53 : 0x6969),
    lstat(p: string): StatInfo {
      if (p !== "/proc/sys/kernel/random/boot_id") {
        return hostFs.lstat(p);
      }
      const file = { isDirectory: false, isFile: true, isSymbolicLink: false };
      return patchStat(hostFs.lstat(m.rootDir), { ...file, dev: procDev });
    },
    stat: (p: string): StatInfo =>
      p === "/proc"
        ? patchStat(hostFs.lstat(m.rootDir), { isDirectory: true, dev: procDev })
        : hostFs.stat(p),
    readFileBytes(p: string): Uint8Array {
      const content = linuxFile(p);
      if (content === undefined) {
        return hostFs.readFileBytes(p);
      }
      if (content === null) {
        throw makeErrnoError("ENOENT", "no such file or directory", p);
      }
      return Buffer.from(content);
    },
    open: (p: string, flags: number, mode?: number): number =>
      p === "/proc/self/status" ? statusFd : hostFs.open(p, flags, mode),
    read(fd: number, buffer: Uint8Array, offset: number, length: number): number {
      if (fd !== statusFd) {
        return hostFs.read(fd, buffer, offset, length);
      }
      const nstgid = m.procfsOwn ? String(m.pid()) : `99999\t${m.pid()}`;
      const bytes = Buffer.from(`Name:\tnode\nNStgid:\t${nstgid}\n`, "utf8");
      const n = Math.min(bytes.byteLength, length);
      buffer.set(bytes.subarray(0, n), offset);
      return n;
    },
    close(fd: number): void {
      if (fd !== statusFd) {
        hostFs.close(fd);
      }
    },
    readlink(p: string): string {
      switch (p) {
        case "/proc/self":
          return m.procfsOwn ? String(m.pid()) : "99999";
        case "/proc/self/ns/pid":
          if (m.pidns === null) {
            throw makeErrnoError("ENOENT", "no pidns", p);
          }
          return m.pidns;
        case "/proc/thread-self/ns/time":
        case "/proc/self/ns/time":
          if (m.timens === null || m.timens === "") {
            throw makeErrnoError(m.timens === null ? "EACCES" : "ENOENT", "no timens", p);
          }
          return m.timens;
        default:
          return hostFs.readlink(p);
      }
    },
  };
}

export function createFaultRuntime(config: FaultRuntimeConfig = {}): FaultRuntime {
  const rootDir = makeTempRoot();
  const rawBaseFs = createDefaultFsOps();
  const clock = config.clock ?? createVirtualClock();
  const platform: PlatformOs = config.platform ?? "linux";
  const syntheticODir = platform === "win32" ? 0 : rawBaseFs.osConstants.O_DIRECTORY || 0x10000;
  const virtualDirFds = new Set<number>();
  let nextVirtualDirFd = -10_000;

  // When emulating a POSIX platform (`linux`/`darwin`) on a real Windows host, Windows NTFS
  // cannot `fsync()` directory fds (`EPERM`) and `rename(dir, existingDir)` throws `EPERM`
  // instead of POSIX `EEXIST`. Emulate both cleanly in `hostFs` so mocked POSIX fault tests
  // execute faithfully on Windows CI runners too.
  const hostFs: FsOps =
    process.platform === "win32" && platform !== "win32"
      ? {
          ...rawBaseFs,
          open(targetPath: string, flags: number, mode?: number): number {
            if ((flags & syntheticODir) !== 0) {
              const st = fs.lstatSync(targetPath);
              if (st.isSymbolicLink()) {
                throw makeErrnoError("ELOOP", "open", targetPath);
              }
              if (!st.isDirectory()) {
                throw makeErrnoError("ENOTDIR", "open", targetPath);
              }
              const vfd = nextVirtualDirFd--;
              virtualDirFds.add(vfd);
              return vfd;
            }
            return rawBaseFs.open(targetPath, flags, mode);
          },
          fsync(fd: number): void {
            if (virtualDirFds.has(fd)) {
              return;
            }
            rawBaseFs.fsync(fd);
          },
          close(fd: number): void {
            if (virtualDirFds.delete(fd)) {
              return;
            }
            rawBaseFs.close(fd);
          },
          rename(src: string, dst: string): void {
            let srcIsDir = false;
            try {
              srcIsDir = fs.lstatSync(src).isDirectory();
            } catch {
              // Let rawBaseFs.rename report missing src accurately.
            }
            if (srcIsDir) {
              let dstSt: fs.Stats | null;
              try {
                dstSt = fs.lstatSync(dst);
              } catch {
                dstSt = null;
              }
              if (dstSt !== null) {
                if (!dstSt.isDirectory()) {
                  throw makeErrnoError("ENOTDIR", "rename", dst);
                }
                if (fs.readdirSync(dst).length > 0) {
                  throw makeErrnoError("EEXIST", "rename", dst);
                }
              }
            }
            try {
              rawBaseFs.rename(src, dst);
            } catch (err) {
              const code =
                err !== null && typeof err === "object" && "code" in err
                  ? String((err as { code?: unknown }).code)
                  : "";
              if (code === "EPERM" || code === "EACCES") {
                try {
                  const dstSt = fs.lstatSync(dst);
                  throw makeErrnoError(
                    srcIsDir && !dstSt.isDirectory() ? "ENOTDIR" : "EEXIST",
                    "rename",
                    dst,
                  );
                } catch (statErr) {
                  if (statErr !== err && statErr instanceof Error && "code" in statErr) {
                    const sc = String((statErr as { code?: unknown }).code);
                    if (sc === "ENOTDIR" || sc === "EEXIST") {
                      throw statErr;
                    }
                  }
                  throw err;
                }
              }
              throw err;
            }
          },
        }
      : process.platform !== "win32" && platform === "win32"
        ? { ...rawBaseFs, rename: windowsRename }
        : rawBaseFs;

  const host = config.host ?? "fault-host.local";
  const machineIdBytes =
    config.machineIdBytes === undefined
      ? platform === "darwin"
        ? Buffer.from(TEST_MAC_UUID, "ascii")
        : TEST_MACHINE_ID_BYTES
      : config.machineIdBytes;
  const bootId = config.bootId === undefined ? TEST_BOOT_UUID : config.bootId;
  const bootTimeUtc = config.bootTimeUtc === undefined ? TEST_BOOT_TIME_UTC : config.bootTimeUtc;
  const configPid = config.pid ?? 4242;
  const pid = typeof configPid === "function" ? configPid : () => configPid;
  const linuxSmb = config.linuxSmb ?? false;
  const macosSmb = config.macosSmb ?? false;
  const verifiedLocal = config.verifiedLocal ?? !(linuxSmb || macosSmb);
  const pidns =
    config.pidns === undefined ? (platform === "linux" ? INITIAL_PIDNS : null) : config.pidns;
  const timens =
    config.timens === undefined ? (platform === "linux" ? TEST_TIMENS : null) : config.timens;
  const procfsOwn = config.procfsOwn ?? true;
  const startOf = config.startOf ?? ((p: number) => (p === pid() ? TEST_SELF_START : null));

  const baseFs: FsOps = {
    ...hostFs,
    ...rawFacts({
      rootDir,
      platform,
      hostFs,
      clock,
      host,
      machineIdBytes,
      bootId,
      bootTimeUtc,
      pid,
      verifiedLocal,
      linuxSmb,
      macosSmb,
      pidns,
      timens,
      procfsOwn,
      startOf,
    }),
    osConstants: {
      ...hostFs.osConstants,
      O_DIRECTORY: syntheticODir,
    },
  };
  const overrides =
    typeof config.fsOverrides === "function" ? config.fsOverrides(baseFs) : config.fsOverrides;

  const members = { ...baseFs, ...overrides };
  const looks: string[] = [];
  if (linuxSmb || macosSmb) {
    // On Linux or macOS SMB (Option 3B / XF-INS-05), no call may list `<lock>` or `<lock>/held`,
    // nor open `<lock>` or anything inside `<lock>/held`. Private staging/marker/receipt opens
    // under `<lock>/` are allowed. A `catch` can hide the error, so `cleanup()` fails for each look too.
    const refuseListLock = (p: string): void => {
      if (p.split(/[\\/]/).some((part) => part.endsWith(".lock"))) {
        looks.push(p);
        throw new Error(`a call lists the lock on Linux SMB: ${p}`);
      }
    };
    const refuseOpenHeld = (p: string): void => {
      const parts = p.split(/[\\/]/);
      const lockIdx = parts.findIndex((part) => part.endsWith(".lock"));
      if (lockIdx >= 0 && (lockIdx === parts.length - 1 || parts[lockIdx + 1] === HELD_DIR_NAME)) {
        looks.push(p);
        throw new Error(`a call opens the lock or held/ on Linux SMB: ${p}`);
      }
    };
    const { readdir, scanDir, open } = members;
    members.readdir = (p) => (refuseListLock(p), readdir(p));
    members.scanDir = (p) => (refuseListLock(p), scanDir(p));
    members.open = (p, flags, mode) => (refuseOpenHeld(p), open(p, flags, mode));
  }

  return {
    // Like production. A test that spreads over `ops.fs` replaces wrapped members, so a test that
    // injects `EINTR` must pass its fault through `fsOverrides`.
    ops: { fs: withEintrRetry(members), clock },
    clock,
    baseFs,
    rootDir,
    cleanup(): void {
      fs.rmSync(rootDir, { recursive: true, force: true });
      expect(looks, "calls that looked into the lock").toEqual([]);
    },
  };
}

/** Identity of a process on the emulated machine. No process runs under its default PID. */
export function testOwner(patch: Partial<OwnerIdentity> = {}): OwnerIdentity {
  return {
    host: "fault-host.local",
    pid: 99999,
    machine_id: TEST_MACHINE_ID_HASH,
    boot_id: TEST_BOOT_UUID,
    pidns: INITIAL_PIDNS,
    timens: TEST_TIMENS,
    start: 100,
    ...patch,
  };
}

export function writeOwnerFile(
  lockDir: string,
  options?: {
    readonly token?: string;
    readonly owner?: Partial<OwnerIdentity>;
    readonly mtimeS?: number;
  },
): string {
  const token = options?.token ?? newLockToken();
  fs.mkdirSync(lockDir, { recursive: true });
  const encoded = serializeOwnerRecord({ token, owner: testOwner(options?.owner) });
  const filePath = path.join(lockDir, ownerFilename(token));
  fs.writeFileSync(filePath, encoded);
  if (options?.mtimeS !== undefined) {
    fs.utimesSync(filePath, options.mtimeS, options.mtimeS);
    fs.utimesSync(lockDir, options.mtimeS, options.mtimeS);
  }
  return token;
}

export function patchStat(st: StatInfo, patch: Partial<StatInfo>): StatInfo {
  return { ...st, ...patch };
}

export function okReadResult(data: Uint8Array): ReadRegularFileResult {
  return { status: "ok", data };
}

/**
 * A machine on which the first `count` renames onto `x.lock/held` fail with `code`, before or
 * after they take effect. `state` counts listings of `x.lock/held`.
 */
export function createFailingPublishRuntime(
  code: string,
  count: number,
  applied = false,
  config: FaultRuntimeConfig = {},
): {
  readonly rt: FaultRuntime;
  readonly lockPath: string;
  readonly state: { left: number; lists: number };
} {
  const state = { left: count, lists: 0 };
  const rt = createFaultRuntime({
    ...config,
    fsOverrides: (inner) => {
      const more =
        typeof config.fsOverrides === "function" ? config.fsOverrides(inner) : config.fsOverrides;
      const isHeld = (p: string): boolean =>
        path.basename(p) === HELD_DIR_NAME && path.basename(path.dirname(p)) === "x.lock";
      return {
        ...more,
        rename(src, dst) {
          const fails = isHeld(dst) && state.left > 0;
          if (!fails || applied) {
            inner.rename(src, dst);
          }
          if (fails) {
            state.left -= 1;
            throw makeErrnoError(code, `publish refused with ${code}`, dst);
          }
        },
        readdir(p) {
          state.lists += isHeld(p) ? 1 : 0;
          return (more?.readdir ?? inner.readdir)(p);
        },
      };
    },
  });
  return { rt, lockPath: path.join(rt.rootDir, "x.lock"), state };
}

/** The error that `call` throws. */
export function thrownBy(call: () => unknown): unknown {
  try {
    call();
  } catch (err) {
    return err;
  }
  throw new Error("nothing was thrown");
}
