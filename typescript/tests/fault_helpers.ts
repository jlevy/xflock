import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  type ClockOps,
  type FsOps,
  type PlatformPidInfo,
  type ReadRegularFileResult,
  type RuntimeOps,
  type StatInfo,
  createDefaultFsOps,
  makeErrnoError,
  withEintrRetry,
} from "../src/fs.js";
import {
  INITIAL_PIDNS,
  LOCK_FORMAT_VERSION,
  type OwnerIdentity,
  type PlatformOs,
  newLockToken,
  ownerFilename,
  serializeOwnerRecord,
} from "../src/protocol.js";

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
  readonly pid?: number;
  readonly uid?: number | null;
  readonly verifiedLocal?: boolean;
  readonly linuxSmb?: boolean;
  readonly pidns?: string | null;
  readonly timens?: string | null;
  readonly procfsOwn?: boolean;
  readonly clkTck?: number;
  readonly fsOverrides?: Partial<FsOps>;
  readonly clock?: VirtualClock;
}

export interface FaultRuntime {
  readonly ops: RuntimeOps;
  readonly clock: VirtualClock;
  readonly baseFs: FsOps;
  readonly rootDir: string;
  cleanup(): void;
}

export const TEST_MACHINE_ID_BYTES = Buffer.from("0123456789abcdef0123456789abcdef", "ascii");
export const TEST_MACHINE_ID_HASH = "37c7ebc6409b69a8a2a7a1d716905d57";
export const TEST_BOOT_UUID = "550e8400-e29b-41d4-a716-446655440000";
export const TEST_OTHER_BOOT_UUID = "661f9511-f3ac-52e5-b827-557766551111";
export const TEST_TIMENS = "time:[4026531834]";
export const TEST_SELF_START_TICKS = 50_000n;
export const TEST_SELF_CREATE_TIME = 1_766_154_000.0;

export function makeTempRoot(prefix = "xflock-fault-"): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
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
  // instead of POSIX `EEXIST`. Emulate both cleanly in `baseFs` so mocked POSIX fault tests
  // execute faithfully on Windows CI runners too.
  const baseFs: FsOps =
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
      : rawBaseFs;

  const host = config.host ?? "fault-host.local";
  const machineIdBytes =
    config.machineIdBytes === undefined ? TEST_MACHINE_ID_BYTES : config.machineIdBytes;
  const bootId = config.bootId === undefined ? TEST_BOOT_UUID : config.bootId;
  const bootTimeUtc = config.bootTimeUtc === undefined ? 1_766_150_000.0 : config.bootTimeUtc;
  const pid = config.pid ?? 4242;
  const uid = config.uid === undefined ? 1000 : config.uid;
  const verifiedLocal = config.verifiedLocal ?? !config.linuxSmb;
  const linuxSmb = config.linuxSmb ?? false;
  const pidns =
    config.pidns === undefined ? (platform === "linux" ? INITIAL_PIDNS : null) : config.pidns;
  const timens =
    config.timens === undefined ? (platform === "linux" ? TEST_TIMENS : null) : config.timens;
  const procfsOwn = config.procfsOwn ?? true;
  const clkTck = config.clkTck ?? 100;

  const syntheticFs: FsOps = {
    ...baseFs,
    platform,
    osConstants: {
      ...baseFs.osConstants,
      O_DIRECTORY: syntheticODir,
    },
    getCwd: () => rootDir,
    statIdentity: (p) => baseFs.statIdentity(p === "." ? rootDir : p),
    getPid: () => pid,
    getUid: () => uid,
    hostname: () => host,
    platformMachineId: () => machineIdBytes,
    localBootId: () => bootId,
    getCurrentBootTimeUtc: () => bootTimeUtc,
    linuxClkTck: () => clkTck,
    statfsMagic: () => (linuxSmb ? 0xfe534d42 : platform === "linux" ? 0xef53 : null),
    isVerifiedLocalFilesystem: () => verifiedLocal,
    open(targetPath: string, flags: number, mode?: number): number {
      if (targetPath === "/proc/self/status") {
        return -9001;
      }
      return baseFs.open(targetPath, flags, mode);
    },
    read(fd: number, buffer: Uint8Array, offset: number, length: number): number {
      if (fd === -9001) {
        const text = procfsOwn
          ? `Name:\tnode\nPid:\t${pid}\nNStgid:\t${pid}\n`
          : `Name:\tnode\nPid:\t99999\nNStgid:\t99999\t${pid}\n`;
        const bytes = Buffer.from(text, "utf8");
        const n = Math.min(bytes.byteLength, length);
        buffer.set(bytes.subarray(0, n), offset);
        return n;
      }
      return baseFs.read(fd, buffer, offset, length);
    },
    close(fd: number): void {
      if (fd === -9001) {
        return;
      }
      baseFs.close(fd);
    },
    readlink(targetPath: string): string {
      if (targetPath === "/proc/self") {
        return procfsOwn ? String(pid) : "99999";
      }
      if (targetPath === "/proc/self/ns/pid") {
        if (pidns === null) {
          throw makeErrnoError("ENOENT", "no pidns", targetPath);
        }
        return pidns;
      }
      if (targetPath === "/proc/thread-self/ns/time" || targetPath === "/proc/self/ns/time") {
        if (timens === null) {
          throw makeErrnoError("EACCES", "timens denied", targetPath);
        }
        if (timens === "") {
          throw makeErrnoError("ENOENT", "no timens", targetPath);
        }
        return timens;
      }
      return baseFs.readlink(targetPath);
    },
    platformPidInfo(
      probePid: number,
      _opts: { readonly procfsKnownOwn: boolean; readonly needCreateTime: boolean },
    ): PlatformPidInfo | null {
      if (probePid === pid) {
        return {
          alive: true,
          createTime: TEST_SELF_CREATE_TIME,
          startTicks: platform === "linux" ? TEST_SELF_START_TICKS : null,
        };
      }
      return { alive: false, createTime: null, startTicks: null };
    },
    killZero(probePid: number): "alive" | "dead" | "unknown" {
      return probePid === pid ? "alive" : "dead";
    },
    ...(config.fsOverrides ?? {}),
  };

  return {
    // Like production. A test that spreads over `ops.fs` replaces wrapped members, so a test that
    // injects `EINTR` must pass its fault through `fsOverrides`.
    ops: { fs: withEintrRetry(syntheticFs), clock },
    clock,
    baseFs,
    rootDir,
    cleanup(): void {
      fs.rmSync(rootDir, { recursive: true, force: true });
    },
  };
}

export function writeOwnerFile(
  lockDir: string,
  options?: {
    readonly token?: string;
    readonly format?: string;
    readonly owner?: Partial<OwnerIdentity>;
    readonly lockName?: string;
    readonly mtimeS?: number;
  },
): string {
  const token = options?.token ?? newLockToken();
  fs.mkdirSync(lockDir, { recursive: true });
  const owner: OwnerIdentity = {
    host: "fault-host.local",
    pid: 99999,
    machine_id: TEST_MACHINE_ID_HASH,
    boot_id: TEST_BOOT_UUID,
    pidns: INITIAL_PIDNS,
    timens: TEST_TIMENS,
    start_ticks: 100n,
    create_time: 1_766_150_100.0,
    ...(options?.owner ?? {}),
  };
  const encoded = serializeOwnerRecord({
    format: options?.format ?? LOCK_FORMAT_VERSION,
    lock_name: options?.lockName ?? path.basename(lockDir),
    token,
    owner,
  });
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
