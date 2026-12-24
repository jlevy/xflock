// Port of Python: python/src/xflock/_fs.py
/**
 * Layer 1 (OS/filesystem primitives): narrow `FsOps` / `ClockOps` injection seam,
 * non-blocking regular-file reads, filesystem classification, mountinfo & macOS mount
 * checks, and directory/durability helpers.
 *
 * Imports only `./protocol.js` and Node.js built-ins.
 */

import { execFileSync } from "node:child_process";
import { randomInt } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  EXACT_BOOT_ID_RE,
  LINUX_LOCAL_FS_MAGICS,
  LINUX_SMB_FS_MAGICS,
  MACOS_LOCAL_FS_TYPES,
  MAX_OWNER_BYTES,
  type PlatformOs,
  isLinuxLocalFs,
  mountinfoCoversPath,
  normalizeLinuxMachineId,
  normalizeWindowsMachineId,
  parseLinuxBtime,
  parseLinuxFdinfoMntId,
  parseLinuxMountinfoFstype,
  parseLinuxProcStat,
  winDriveRoot,
} from "./protocol.js";

export const LINUX_MOUNTINFO_PATH = "/proc/self/mountinfo";
export const LINUX_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id";
export const LINUX_PROC_PATH = "/proc";
export const LINUX_MACHINE_ID_PATHS: readonly string[] = [
  "/etc/machine-id",
  "/var/lib/dbus/machine-id",
];

export const NOFOLLOW_CODES: ReadonlySet<string> = new Set(["ELOOP", "EMLINK", "EFTYPE"]);
export const NOFOLLOW_OR_NONREG_CODES: ReadonlySet<string> = new Set([
  "ELOOP",
  "EMLINK",
  "EFTYPE",
  "ENOTDIR",
  "EISDIR",
]);
export const FSYNC_UNSUPPORTED_CODES: ReadonlySet<string> = new Set([
  "EINVAL",
  "ENOTSUP",
  "EOPNOTSUPP",
  "ENOSYS",
]);
export const DIR_OPEN_UNSUPPORTED_CODES: ReadonlySet<string> = new Set([
  "EINVAL",
  "ENOTSUP",
  "EOPNOTSUPP",
  "ENOSYS",
  "EISDIR",
]);
export const WIN_FLUSH_UNSUPPORTED_ERRORS: ReadonlySet<number> = new Set([1, 50]);

export const WIN_RETRY_S = 1.0;
export const WIN_RETRY_MS = 1000;
export const WIN_RETRY_POLL_MS = 10;
export const WIN_ERROR_DIR_NOT_EMPTY = 145;

const MAX_SET_TIMEOUT_MS = 2_147_483_647;
const S_ISVTX = 0o1000;
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

const MONTH_ABBR: Readonly<Record<string, number>> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

const MACOS_PS_LINE_RE =
  /^(\S+)\s+[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+([0-9]{1,2})\s+([0-9]{2}):([0-9]{2}):([0-9]{2})\s+([0-9]{4})$/;
const MACOS_BOOTTIME_RE = /sec\s*=\s*([0-9]+)\s*,\s*usec\s*=\s*([0-9]+)/;
const MACOS_IOPLATFORM_UUID_RE = /"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]+)"/;
const MACOS_MOUNT_LINE_RE = /^(.+) on (.+) \(([^,)]+)(?:,\s*(.*))?\)$/;
const WIN_REG_MACHINE_GUID_RE = /^[ \t]*MachineGuid[ \t]+REG_SZ[ \t]+([^\r\n]+)/im;

export interface StatInfo {
  readonly isDirectory: boolean;
  readonly isFile: boolean;
  readonly isSymbolicLink: boolean;
  readonly isReparsePoint: boolean;
  readonly mode: number;
  readonly size: number;
  readonly dev: number;
  readonly ino: number;
  readonly mtimeMs: number;
  readonly ctimeMs: number;
  readonly uid: number;
  readonly gid: number;
}

export interface ReadRegularFileResult {
  readonly status: "ok" | "invalid" | "oversized";
  readonly data: Uint8Array | null;
}

export interface PlatformPidInfo {
  readonly alive: boolean;
  readonly createTime: number | null;
  readonly startTicks: bigint | null;
}

export interface OsConstants {
  readonly O_RDONLY: number;
  readonly O_WRONLY: number;
  readonly O_CREAT: number;
  readonly O_EXCL: number;
  readonly O_NOFOLLOW: number;
  readonly O_NONBLOCK: number;
  readonly O_DIRECTORY: number;
  readonly W_OK: number;
  readonly X_OK: number;
}

export interface FsOps {
  readonly platform: PlatformOs;
  readonly osConstants: OsConstants;
  lstat(targetPath: string): StatInfo;
  stat(targetPath: string): StatInfo;
  fstat(fd: number): StatInfo;
  mkdir(targetPath: string, mode: number, recursive?: boolean): void;
  rmdir(targetPath: string): void;
  unlink(targetPath: string): void;
  rename(src: string, dst: string): void;
  readdir(targetPath: string): string[];
  scanDir(targetPath: string): Iterable<string>;
  readlink(targetPath: string): string;
  realpath(targetPath: string): string;
  open(targetPath: string, flags: number, mode?: number): number;
  read(fd: number, buffer: Uint8Array, offset: number, length: number): number;
  write(fd: number, buffer: Uint8Array, offset: number, length: number): number;
  fsync(fd: number): void;
  close(fd: number): void;
  lutimes(targetPath: string, atimeS: number, mtimeS: number): void;
  utimes(targetPath: string, atimeS: number, mtimeS: number): void;
  access(targetPath: string, mode: number): void;
  readFileBytes(targetPath: string): Uint8Array;
  statfsMagic(targetPath: string): number | null;
  isVerifiedLocalFilesystem(targetPath: string): boolean;
  readRegularFile?(targetPath: string, maxBytes: number): ReadRegularFileResult;
  flushFileBuffers?(fd: number): boolean;
  listxattr?(targetPath: string): string[];
  getCwd(): string;
  getPid(): number;
  getUid(): number | null;
  hostname(): string;
  platformMachineId(): Uint8Array | null;
  localBootId(): string | null;
  getCurrentBootTimeUtc(): number | null;
  linuxClkTck(): number;
  platformPidInfo(
    pid: number,
    options: { readonly procfsKnownOwn: boolean; readonly needCreateTime: boolean },
  ): PlatformPidInfo | null;
  killZero(pid: number): "alive" | "dead" | "unknown";
}

export interface ClockOps {
  nowMs(): number;
  monotonicMs(): number;
  sleepSync(ms: number): void;
  sleepAsync(ms: number, signal?: AbortSignal): Promise<void>;
  pollJitter(): number;
}

export interface RuntimeOps {
  readonly fs: FsOps;
  readonly clock: ClockOps;
}

// ---- Error Classification Helpers ----

export interface XflockErrnoError extends NodeJS.ErrnoException {
  winerror?: number;
}

export function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

export function isErrnoError(err: unknown): boolean {
  return getErrnoCode(err) !== undefined;
}

export function getWinError(err: unknown): number | undefined {
  if (typeof err === "object" && err !== null && "winerror" in err) {
    const we = (err as { winerror?: unknown }).winerror;
    return typeof we === "number" ? we : undefined;
  }
  return undefined;
}

export function makeErrnoError(
  code: string,
  message: string,
  filePath?: string,
  cause?: unknown,
): XflockErrnoError {
  const err = new Error(message, cause !== undefined ? { cause } : undefined) as XflockErrnoError;
  err.code = code;
  if (filePath !== undefined) {
    err.path = filePath;
  }
  return err;
}

export function isNotFoundError(err: unknown): boolean {
  return getErrnoCode(err) === "ENOENT";
}

export function isExistsError(err: unknown): boolean {
  return getErrnoCode(err) === "EEXIST";
}

export function isNotDirError(err: unknown): boolean {
  return getErrnoCode(err) === "ENOTDIR";
}

export function isPermissionError(err: unknown): boolean {
  const code = getErrnoCode(err);
  return code === "EACCES" || code === "EPERM";
}

export function isWindowsSharingError(err: unknown): boolean {
  const code = getErrnoCode(err);
  // libuv maps Win32 ERROR_SHARING_VIOLATION (32) to EBUSY and ERROR_ACCESS_DENIED (5) to EACCES/EPERM.
  return code === "EACCES" || code === "EPERM" || code === "EBUSY";
}

export function getAbortReason(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  if (reason instanceof Error) {
    return reason;
  }
  if (typeof reason === "string" && reason.length > 0) {
    return new DOMException(reason, "AbortError");
  }
  return new DOMException("The operation was aborted.", "AbortError");
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw getAbortReason(signal);
  }
}

// ---- Platform Detection & Native Helpers ----

export function detectPlatformOs(rawPlatform: NodeJS.Platform = process.platform): PlatformOs {
  if (rawPlatform === "linux") {
    return "linux";
  }
  if (rawPlatform === "darwin") {
    return "darwin";
  }
  if (rawPlatform === "win32") {
    return "win32";
  }
  return "other";
}

function statsToStatInfo(st: fs.Stats): StatInfo {
  // HACK(conformance/fs-policy-matrix.md #4): Pure Node.js `fs.Stats` exposes `isSymbolicLink()`
  // but omits Win32 `dwFileAttributes` / `st_reparse_tag`, so non-symlink Windows reparse points
  // are invisible until an optional `napi-rs` backend is plugged into `FsOps`.
  return {
    isDirectory: st.isDirectory(),
    isFile: st.isFile(),
    isSymbolicLink: st.isSymbolicLink(),
    isReparsePoint: false,
    mode: st.mode,
    size: st.size,
    dev: st.dev,
    ino: st.ino,
    mtimeMs: st.mtimeMs,
    ctimeMs: st.ctimeMs,
    uid: st.uid,
    gid: st.gid,
  };
}

function readExecText(
  exe: string,
  args: readonly string[],
  env?: NodeJS.ProcessEnv,
): string | null {
  try {
    return execFileSync(exe, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
      ...(env !== undefined ? { env } : {}),
    });
  } catch {
    return null;
  }
}

function macosReadPlatformMachineId(): Uint8Array | null {
  const out = readExecText("/usr/sbin/ioreg", [
    "-d2",
    "-c",
    "IOPlatformExpertDevice",
    "-k",
    "IOPlatformUUID",
  ]);
  if (out === null) {
    return null;
  }
  const m = MACOS_IOPLATFORM_UUID_RE.exec(out);
  if (m === null) {
    return null;
  }
  const uuid = m[1]!.trim().toUpperCase();
  if (!EXACT_BOOT_ID_RE.test(uuid) || uuid === "00000000-0000-0000-0000-000000000000") {
    return null;
  }
  return Buffer.from(uuid, "ascii");
}

function macosReadBootId(): string | null {
  const uuid = readExecText("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"])?.trim();
  if (uuid !== undefined && uuid.length > 0) {
    return uuid;
  }
  const bt = macosReadBootTimeUtc();
  if (bt !== null) {
    return `boot:${Math.floor(bt)}`;
  }
  return null;
}

function macosReadBootTimeUtc(): number | null {
  const out = readExecText("/usr/sbin/sysctl", ["-n", "kern.boottime"]);
  if (out === null) {
    return null;
  }
  const m = MACOS_BOOTTIME_RE.exec(out);
  if (m === null) {
    return null;
  }
  const sec = Number(m[1]);
  const usec = Number(m[2]);
  if (sec > 0 && usec >= 0 && usec < 1_000_000) {
    return sec + usec / 1_000_000.0;
  }
  return null;
}

function macosIsVerifiedLocalFs(targetPath: string): boolean {
  let checkPath = targetPath;
  let targetDev: number;
  try {
    targetDev = fs.lstatSync(checkPath).dev;
  } catch {
    checkPath = path.dirname(targetPath);
    try {
      targetDev = fs.lstatSync(checkPath).dev;
    } catch {
      return false;
    }
  }
  // `/bin/df -P -l` restricts output strictly to MNT_LOCAL filesystems.
  const dfOut = readExecText("/bin/df", ["-P", "-l", "--", checkPath]);
  if (dfOut === null) {
    return false;
  }
  const lines = dfOut
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) {
    return false;
  }
  // POSIX `df -P` columns: Filesystem 512-blocks Used Available Capacity Mounted-on (may contain spaces).
  const dataLine = lines[lines.length - 1]!;
  const dfMatch = /^(\S+)\s+\d+\s+\d+\s+\d+\s+\S+\s+(.+)$/.exec(dataLine);
  if (dfMatch === null) {
    return false;
  }
  const dfDev = dfMatch[1]!;
  const dfMountPoint = dfMatch[2]!;
  try {
    if (fs.statSync(dfMountPoint).dev !== targetDev) {
      return false;
    }
  } catch {
    return false;
  }
  const mountOut = readExecText("/sbin/mount", []);
  if (mountOut === null) {
    return false;
  }
  for (const line of mountOut.split("\n")) {
    const mm = MACOS_MOUNT_LINE_RE.exec(line.trim());
    if (mm === null) {
      continue;
    }
    const mDev = mm[1]!;
    const mPoint = mm[2]!;
    const mFstype = mm[3]!.trim().toLowerCase();
    const mFlags = (mm[4] ?? "")
      .split(",")
      .map((f) => f.trim().toLowerCase())
      .filter((f) => f.length > 0);
    if (mPoint === dfMountPoint && mDev === dfDev) {
      return mFlags.includes("local") && MACOS_LOCAL_FS_TYPES.has(mFstype);
    }
  }
  return false;
}

function macosProbePidInfo(pid: number): PlatformPidInfo | null {
  const out = readExecText("/bin/ps", ["-p", String(pid), "-o", "state=,lstart="], {
    ...process.env,
    TZ: "UTC",
    LC_ALL: "C",
  });
  if (out === null) {
    return null;
  }
  const line = out.trim();
  if (line.length === 0) {
    return null;
  }
  const m = MACOS_PS_LINE_RE.exec(line);
  if (m === null) {
    return null;
  }
  const state = m[1]!;
  if (state.startsWith("Z")) {
    return { alive: false, createTime: null, startTicks: null };
  }
  const monthIdx = MONTH_ABBR[m[2]!];
  if (monthIdx === undefined) {
    return { alive: true, createTime: null, startTicks: null };
  }
  const day = Number(m[3]);
  const hh = Number(m[4]);
  const mm = Number(m[5]);
  const ss = Number(m[6]);
  const year = Number(m[7]);
  const utcMs = Date.UTC(year, monthIdx, day, hh, mm, ss);
  if (!Number.isFinite(utcMs) || utcMs <= 0) {
    return { alive: true, createTime: null, startTicks: null };
  }
  return { alive: true, createTime: utcMs / 1000.0, startTicks: null };
}

let cachedWindowsMachineId: Uint8Array | null | undefined;

function windowsReadMachineId(): Uint8Array | null {
  if (cachedWindowsMachineId !== undefined) {
    return cachedWindowsMachineId;
  }
  const rawSysRoot = process.env.SystemRoot;
  const sysRoot =
    typeof rawSysRoot === "string" && rawSysRoot.length > 0 && winDriveRoot(rawSysRoot) !== null
      ? rawSysRoot
      : "C:\\Windows";
  const regExe = path.win32.join(sysRoot, "System32", "reg.exe");
  const out = readExecText(regExe, [
    "query",
    "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
    "/v",
    "MachineGuid",
    "/reg:64",
  ]);
  if (out === null) {
    cachedWindowsMachineId = null;
    return null;
  }
  const m = WIN_REG_MACHINE_GUID_RE.exec(out);
  if (m === null) {
    cachedWindowsMachineId = null;
    return null;
  }
  cachedWindowsMachineId = normalizeWindowsMachineId(m[1]!);
  return cachedWindowsMachineId;
}

let cachedLinuxClkTck: number | undefined;

function readLinuxClkTck(): number {
  if (cachedLinuxClkTck !== undefined) {
    return cachedLinuxClkTck;
  }
  const out =
    readExecText("/usr/bin/getconf", ["CLK_TCK"]) ?? readExecText("/bin/getconf", ["CLK_TCK"]);
  if (out !== null) {
    const val = Number(out.trim());
    if (Number.isInteger(val) && val > 0) {
      cachedLinuxClkTck = val;
      return val;
    }
  }
  cachedLinuxClkTck = 0;
  return 0;
}

function defaultLinuxMountFstype(targetPath: string): string | null {
  // HACK(conformance/fs-policy-matrix.md #10): Node `fs.constants` lacks `O_PATH`;
  // fall back to `O_RDONLY | O_NONBLOCK` to resolve `/proc/self/fdinfo/<fd>` `mnt_id`.
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0);
  let fd: number;
  try {
    fd = fs.openSync(targetPath, flags);
  } catch {
    return null;
  }
  let fdinfoText: string;
  try {
    fdinfoText = fs.readFileSync(`/proc/self/fdinfo/${fd}`).toString("utf8");
  } catch {
    return null;
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error on read-only fdinfo probe
    }
  }
  const mountId = parseLinuxFdinfoMntId(fdinfoText);
  if (mountId === null) {
    return null;
  }
  let mountinfo: string;
  try {
    mountinfo = fs.readFileSync(LINUX_MOUNTINFO_PATH).toString("utf8");
  } catch {
    return null;
  }
  return parseLinuxMountinfoFstype(mountinfo, mountId);
}

function defaultLinuxBootId(): string | null {
  try {
    const st = fs.lstatSync(LINUX_BOOT_ID_PATH);
    if (!st.isFile() || st.isSymbolicLink() || st.dev !== fs.statSync(LINUX_PROC_PATH).dev) {
      return null;
    }
    const mountinfo = fs.readFileSync(LINUX_MOUNTINFO_PATH).toString("latin1");
    if (mountinfoCoversPath(mountinfo, LINUX_BOOT_ID_PATH)) {
      return null;
    }
    const raw = fs.readFileSync(LINUX_BOOT_ID_PATH, "utf8").trim();
    return raw.length > 0 ? raw : null;
  } catch {
    return null;
  }
}

export function createDefaultFsOps(): FsOps {
  const platform = detectPlatformOs();
  let cachedBootId: string | null | undefined;

  const osConstants: OsConstants = {
    O_RDONLY: fs.constants.O_RDONLY,
    O_WRONLY: fs.constants.O_WRONLY,
    O_CREAT: fs.constants.O_CREAT,
    O_EXCL: fs.constants.O_EXCL,
    O_NOFOLLOW: fs.constants.O_NOFOLLOW || 0,
    O_NONBLOCK: fs.constants.O_NONBLOCK || 0,
    O_DIRECTORY: fs.constants.O_DIRECTORY || 0,
    W_OK: fs.constants.W_OK,
    X_OK: fs.constants.X_OK,
  };

  const fsOps: FsOps = {
    platform,
    osConstants,
    lstat(targetPath: string): StatInfo {
      return statsToStatInfo(fs.lstatSync(targetPath));
    },
    stat(targetPath: string): StatInfo {
      return statsToStatInfo(fs.statSync(targetPath));
    },
    fstat(fd: number): StatInfo {
      return statsToStatInfo(fs.fstatSync(fd));
    },
    mkdir(targetPath: string, mode: number, recursive = false): void {
      if (recursive) {
        fs.mkdirSync(targetPath, { mode, recursive: true });
      } else {
        fs.mkdirSync(targetPath, { mode });
      }
    },
    rmdir(targetPath: string): void {
      fs.rmdirSync(targetPath);
    },
    unlink(targetPath: string): void {
      fs.unlinkSync(targetPath);
    },
    rename(src: string, dst: string): void {
      // HACK(conformance/fs-policy-matrix.md #1): On Windows, `fs.renameSync` invokes libuv
      // `uv_fs_rename` -> `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` which opens `src` with
      // `FILE_SHARE_DELETE`, allowing two concurrent cross-process `releaseXflock` calls for
      // the same token on Windows NTFS to both succeed (unlike Win32 `CreateFileW` without
      // `FILE_SHARE_DELETE` + `SetFileInformationByHandle(FileRenameInfo)`). Pure Node relies
      // on upfront type verification and leaves strict Win32 handle-based rename for optional `napi-rs`.
      fs.renameSync(src, dst);
    },
    readdir(targetPath: string): string[] {
      return fs.readdirSync(targetPath);
    },
    *scanDir(targetPath: string): Iterable<string> {
      const dir = fs.opendirSync(targetPath);
      try {
        for (;;) {
          const entry = dir.readSync();
          if (entry === null) {
            break;
          }
          yield entry.name;
        }
      } finally {
        dir.closeSync();
      }
    },
    readlink(targetPath: string): string {
      return fs.readlinkSync(targetPath);
    },
    realpath(targetPath: string): string {
      return fs.realpathSync(targetPath);
    },
    open(targetPath: string, flags: number, mode?: number): number {
      return mode === undefined
        ? fs.openSync(targetPath, flags)
        : fs.openSync(targetPath, flags, mode);
    },
    read(fd: number, buffer: Uint8Array, offset: number, length: number): number {
      return fs.readSync(fd, buffer, offset, length, null);
    },
    write(fd: number, buffer: Uint8Array, offset: number, length: number): number {
      return fs.writeSync(fd, buffer, offset, length, null);
    },
    fsync(fd: number): void {
      // HACK(conformance/fs-policy-matrix.md #7): On macOS, libuv routes `fsyncSync` through
      // `fcntl(F_FULLFSYNC)` (~10-40 ms per call) rather than `fsync(2)`.
      fs.fsyncSync(fd);
    },
    close(fd: number): void {
      fs.closeSync(fd);
    },
    lutimes(targetPath: string, atimeS: number, mtimeS: number): void {
      // HACK(conformance/fs-policy-matrix.md #11): Node `lutimesSync` passes explicit client
      // timestamps rather than `utimensat(..., NULL, AT_SYMLINK_NOFOLLOW)` (`UTIME_NOW`).
      fs.lutimesSync(targetPath, atimeS, mtimeS);
    },
    utimes(targetPath: string, atimeS: number, mtimeS: number): void {
      fs.utimesSync(targetPath, atimeS, mtimeS);
    },
    access(targetPath: string, mode: number): void {
      fs.accessSync(targetPath, mode);
    },
    readFileBytes(targetPath: string): Uint8Array {
      return fs.readFileSync(targetPath);
    },
    statfsMagic(targetPath: string): number | null {
      if (platform !== "linux") {
        return null;
      }
      try {
        const sf = fs.statfsSync(targetPath);
        return sf.type >>> 0;
      } catch {
        return null;
      }
    },
    isVerifiedLocalFilesystem(targetPath: string): boolean {
      if (platform === "linux") {
        const magic = fsOps.statfsMagic(targetPath);
        if (magic === null || !LINUX_LOCAL_FS_MAGICS.has(magic)) {
          return false;
        }
        return isLinuxLocalFs(magic, defaultLinuxMountFstype(targetPath));
      }
      if (platform === "darwin") {
        return macosIsVerifiedLocalFs(targetPath);
      }
      // HACK(conformance/fs-policy-matrix.md #10): Pure Node lacks Win32 `GetDriveTypeW`;
      // fail closed to `false` on Windows (Windows never qualifies for Rule 6.2 anyway).
      return false;
    },
    getCwd(): string {
      return process.cwd();
    },
    getPid(): number {
      return process.pid;
    },
    getUid(): number | null {
      return typeof process.geteuid === "function" ? process.geteuid() : null;
    },
    hostname(): string {
      return os.hostname();
    },
    platformMachineId(): Uint8Array | null {
      if (platform === "linux") {
        for (const p of LINUX_MACHINE_ID_PATHS) {
          try {
            const norm = normalizeLinuxMachineId(fs.readFileSync(p));
            if (norm !== null) {
              return norm;
            }
          } catch {
            // fall through to next candidate path
          }
        }
        return null;
      }
      if (platform === "darwin") {
        return macosReadPlatformMachineId();
      }
      if (platform === "win32") {
        return windowsReadMachineId();
      }
      return null;
    },
    localBootId(): string | null {
      if (cachedBootId !== undefined) {
        return cachedBootId;
      }
      if (platform === "linux") {
        cachedBootId = defaultLinuxBootId();
      } else if (platform === "darwin") {
        cachedBootId = macosReadBootId();
      } else if (platform === "win32") {
        cachedBootId = `boot:${Math.floor(Date.now() / 1000 - os.uptime())}`;
      } else {
        cachedBootId = null;
      }
      return cachedBootId;
    },
    getCurrentBootTimeUtc(): number | null {
      if (platform === "linux") {
        try {
          return parseLinuxBtime(fs.readFileSync("/proc/stat").toString("utf8"));
        } catch {
          return null;
        }
      }
      if (platform === "darwin") {
        return macosReadBootTimeUtc();
      }
      if (platform === "win32") {
        return Date.now() / 1000.0 - os.uptime();
      }
      return null;
    },
    linuxClkTck(): number {
      return platform === "linux" ? readLinuxClkTck() : 0;
    },
    platformPidInfo(
      pid: number,
      options: { readonly procfsKnownOwn: boolean; readonly needCreateTime: boolean },
    ): PlatformPidInfo | null {
      if (platform === "linux") {
        if (!options.procfsKnownOwn) {
          return null;
        }
        let raw: string;
        try {
          raw = fs.readFileSync(`/proc/${pid}/stat`).toString("utf8");
        } catch {
          // Fall through to `killZero` for `/proc` hidepid=2 safety.
          return null;
        }
        if (!options.needCreateTime) {
          return parseLinuxProcStat(raw, 0, null);
        }
        const btime = fsOps.getCurrentBootTimeUtc();
        return parseLinuxProcStat(raw, fsOps.linuxClkTck(), btime);
      }
      if (platform === "darwin") {
        return macosProbePidInfo(pid);
      }
      // HACK(conformance/fs-policy-matrix.md #19): Pure Node lacks Win32 `OpenProcess` /
      // `WaitForSingleObject` / `GetProcessTimes`, and spec `XF-LIV-06` forbids POSIX-emulated
      // `kill(pid, 0)` on Windows. Fail closed to `null` (`unknown`) until optional `napi-rs`.
      return null;
    },
    killZero(pid: number): "alive" | "dead" | "unknown" {
      if (platform !== "linux" && platform !== "darwin") {
        return "unknown";
      }
      try {
        process.kill(pid, 0);
        return "alive";
      } catch (err) {
        const code = getErrnoCode(err);
        if (code === "ESRCH") {
          return "dead";
        }
        if (code === "EPERM") {
          return "alive";
        }
        return "unknown";
      }
    },
  };

  return fsOps;
}

export function createDefaultClockOps(): ClockOps {
  return {
    nowMs(): number {
      return Date.now();
    },
    monotonicMs(): number {
      return performance.now();
    },
    sleepSync(ms: number): void {
      if (ms <= 0) {
        return;
      }
      const target = performance.now() + ms;
      for (;;) {
        const rem = target - performance.now();
        if (rem <= 0) {
          break;
        }
        Atomics.wait(SLEEP_BUFFER, 0, 0, Math.min(Math.ceil(rem), MAX_SET_TIMEOUT_MS));
      }
    },
    async sleepAsync(ms: number, signal?: AbortSignal): Promise<void> {
      throwIfAborted(signal);
      if (ms <= 0) {
        return;
      }
      let remaining = ms;
      while (remaining > 0) {
        throwIfAborted(signal);
        const chunk = Math.min(Math.ceil(remaining), MAX_SET_TIMEOUT_MS);
        const started = performance.now();
        await new Promise<void>((resolve, reject) => {
          const onAbort = (): void => {
            clearTimeout(timer);
            reject(getAbortReason(signal!));
          };
          const timer = setTimeout(() => {
            signal?.removeEventListener("abort", onAbort);
            resolve();
          }, chunk);
          signal?.addEventListener("abort", onAbort, { once: true });
        });
        remaining -= performance.now() - started;
      }
    },
    pollJitter(): number {
      return 0.5 + randomInt(0, 1001) / 1000.0;
    },
  };
}

export function createDefaultRuntimeOps(): RuntimeOps {
  return {
    fs: createDefaultFsOps(),
    clock: createDefaultClockOps(),
  };
}

export const defaultRuntimeOps: RuntimeOps = createDefaultRuntimeOps();

// ---- Layer 1 Operations built on `RuntimeOps` ----

export function isSymlinkOrReparsePoint(st: StatInfo): boolean {
  return st.isSymbolicLink || st.isReparsePoint;
}

/**
 * Read a regular, non-symlink/non-reparse file `<= maxBytes` without blocking on FIFOs.
 */
export function readRegularFile(
  ops: RuntimeOps,
  targetPath: string,
  maxBytes: number = MAX_OWNER_BYTES,
): ReadRegularFileResult {
  if (ops.fs.readRegularFile !== undefined) {
    return ops.fs.readRegularFile(targetPath, maxBytes);
  }
  if (ops.fs.platform === "win32") {
    // HACK(conformance/fs-policy-matrix.md #3): Pure Node lacks Win32 `CreateFileW` with
    // `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`; pre-check `lstat`.
    const rst = ops.fs.lstat(targetPath);
    if (isSymlinkOrReparsePoint(rst) || !rst.isFile) {
      return { status: "invalid", data: null };
    }
    if (rst.size > maxBytes) {
      return { status: "oversized", data: null };
    }
    const fd = ops.fs.open(targetPath, ops.fs.osConstants.O_RDONLY);
    try {
      return readFdBounded(ops, fd, maxBytes);
    } finally {
      ops.fs.close(fd);
    }
  }

  let fd: number;
  try {
    const flags =
      ops.fs.osConstants.O_RDONLY | ops.fs.osConstants.O_NOFOLLOW | ops.fs.osConstants.O_NONBLOCK;
    fd = ops.fs.open(targetPath, flags);
  } catch (err) {
    if (isNotFoundError(err)) {
      throw err;
    }
    const code = getErrnoCode(err);
    if (code !== undefined && NOFOLLOW_OR_NONREG_CODES.has(code)) {
      return { status: "invalid", data: null };
    }
    throw err;
  }

  try {
    const st = ops.fs.fstat(fd);
    if (!st.isFile) {
      return { status: "invalid", data: null };
    }
    if (st.size > maxBytes) {
      return { status: "oversized", data: null };
    }
    return readFdBounded(ops, fd, maxBytes);
  } finally {
    ops.fs.close(fd);
  }
}

function readFdBounded(ops: RuntimeOps, fd: number, maxBytes: number): ReadRegularFileResult {
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total <= maxBytes) {
    const toRead = maxBytes + 1 - total;
    const buf = new Uint8Array(toRead);
    const n = ops.fs.read(fd, buf, 0, toRead);
    if (n <= 0) {
      break;
    }
    chunks.push(buf.subarray(0, n));
    total += n;
  }
  if (total > maxBytes) {
    return { status: "oversized", data: null };
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  return { status: "ok", data: combined };
}

export function linuxStatfsMagic(ops: RuntimeOps, targetPath: string): number | null {
  if (ops.fs.platform !== "linux") {
    return null;
  }
  return ops.fs.statfsMagic(targetPath);
}

export function isLinuxSmbFilesystem(ops: RuntimeOps, targetPath: string): boolean {
  if (ops.fs.platform !== "linux") {
    return false;
  }
  // Check parent first so a local symlink at `targetPath` pointing to SMB is never followed.
  let magic = linuxStatfsMagic(ops, path.dirname(targetPath));
  magic ??= linuxStatfsMagic(ops, targetPath);
  return magic !== null && LINUX_SMB_FS_MAGICS.has(magic);
}

export function isLinuxSmbTransientError(
  ops: RuntimeOps,
  err: unknown,
  targetPath: string,
): boolean {
  return getErrnoCode(err) === "EIO" && isLinuxSmbFilesystem(ops, targetPath);
}

export function isLinuxSmbSillyRename(ops: RuntimeOps, name: string, targetPath: string): boolean {
  return name.startsWith(".__smb") && isLinuxSmbFilesystem(ops, targetPath);
}

export function isVerifiedLocalFilesystem(ops: RuntimeOps, targetPath: string): boolean {
  return ops.fs.isVerifiedLocalFilesystem(targetPath);
}

export function retryWinPermissionSync<T>(
  ops: RuntimeOps,
  op: () => T,
  deadlineMonoMs?: number,
): T {
  let effectiveDeadline = deadlineMonoMs;
  for (;;) {
    try {
      return op();
    } catch (err) {
      if (ops.fs.platform !== "win32" || !isWindowsSharingError(err)) {
        throw err;
      }
      effectiveDeadline ??= ops.clock.monotonicMs() + WIN_RETRY_MS;
      const remaining = effectiveDeadline - ops.clock.monotonicMs();
      if (remaining <= 0) {
        throw err;
      }
      ops.clock.sleepSync(Math.min(WIN_RETRY_POLL_MS, remaining));
    }
  }
}

export async function retryWinPermissionAsync<T>(
  ops: RuntimeOps,
  op: () => T,
  deadlineMonoMs?: number,
  signal?: AbortSignal,
): Promise<T> {
  let effectiveDeadline = deadlineMonoMs;
  for (;;) {
    throwIfAborted(signal);
    try {
      return op();
    } catch (err) {
      if (ops.fs.platform !== "win32" || !isWindowsSharingError(err)) {
        throw err;
      }
      effectiveDeadline ??= ops.clock.monotonicMs() + WIN_RETRY_MS;
      const remaining = effectiveDeadline - ops.clock.monotonicMs();
      if (remaining <= 0) {
        throw err;
      }
      await ops.clock.sleepAsync(Math.min(WIN_RETRY_POLL_MS, remaining), signal);
    }
  }
}

export function touchDirNofollow(ops: RuntimeOps, targetPath: string): boolean {
  try {
    const st = ops.fs.lstat(targetPath);
    if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
      return false;
    }
    const nowS = ops.clock.nowMs() / 1000.0;
    ops.fs.lutimes(targetPath, nowS, nowS);
    return true;
  } catch (err) {
    if (!isErrnoError(err)) {
      throw err;
    }
    const code = getErrnoCode(err);
    if (
      code === "ENOENT" ||
      code === "ENOTDIR" ||
      (code !== undefined && NOFOLLOW_CODES.has(code))
    ) {
      return false;
    }
    try {
      const st = ops.fs.lstat(targetPath);
      return st.isDirectory && !isSymlinkOrReparsePoint(st);
    } catch (lstatErr) {
      if (!isErrnoError(lstatErr)) {
        throw lstatErr;
      }
      return false;
    }
  }
}

export function touchOwnerFileBestEffort(
  ops: RuntimeOps,
  lockDir: string,
  ownerName: string,
): void {
  try {
    const nowS = ops.clock.nowMs() / 1000.0;
    ops.fs.lutimes(path.join(lockDir, ownerName), nowS, nowS);
  } catch (err) {
    if (!isErrnoError(err)) {
      throw err;
    }
    // Best-effort timestamp refresh before retirement.
  }
}

export function revalidateParentDir(ops: RuntimeOps, parent: string): void {
  if (isVerifiedLocalFilesystem(ops, parent)) {
    return;
  }
  if (ops.fs.platform === "linux") {
    try {
      const nowS = ops.clock.nowMs() / 1000.0;
      ops.fs.utimes(parent, nowS, nowS);
    } catch (err) {
      if (!isErrnoError(err)) {
        throw err;
      }
      // Best-effort NFSv4 directory delegation invalidation.
    }
  }
  try {
    ops.fs.readdir(parent);
  } catch (err) {
    if (!isErrnoError(err)) {
      throw err;
    }
    // Best-effort directory revalidation.
  }
}

export function dropStaleDirCache(ops: RuntimeOps, parent: string, ...children: string[]): void {
  if (isVerifiedLocalFilesystem(ops, parent)) {
    return;
  }
  if (ops.fs.platform === "linux") {
    for (const child of children) {
      touchDirNofollow(ops, child);
    }
  }
  revalidateParentDir(ops, parent);
}

export function lstatDirOrRecheckSmbSync(ops: RuntimeOps, targetPath: string): StatInfo {
  for (let attempt = 0; attempt < 4; attempt += 1) {
    let st: StatInfo;
    try {
      st = ops.fs.lstat(targetPath);
    } catch (err) {
      if (isNotDirError(err) && attempt < 3 && isLinuxSmbFilesystem(ops, targetPath)) {
        ops.clock.sleepSync(WIN_RETRY_POLL_MS);
        revalidateParentDir(ops, path.dirname(targetPath));
        continue;
      }
      throw err;
    }
    if (isSymlinkOrReparsePoint(st) || st.isDirectory) {
      return st;
    }
    if (attempt < 3 && isLinuxSmbFilesystem(ops, targetPath)) {
      ops.clock.sleepSync(WIN_RETRY_POLL_MS);
      revalidateParentDir(ops, path.dirname(targetPath));
      continue;
    }
    return st;
  }
  throw new Error("unreachable");
}

export async function lstatDirOrRecheckSmbAsync(
  ops: RuntimeOps,
  targetPath: string,
  signal?: AbortSignal,
): Promise<StatInfo> {
  for (let attempt = 0; attempt < 4; attempt += 1) {
    throwIfAborted(signal);
    let st: StatInfo;
    try {
      st = ops.fs.lstat(targetPath);
    } catch (err) {
      if (isNotDirError(err) && attempt < 3 && isLinuxSmbFilesystem(ops, targetPath)) {
        await ops.clock.sleepAsync(WIN_RETRY_POLL_MS, signal);
        revalidateParentDir(ops, path.dirname(targetPath));
        continue;
      }
      throw err;
    }
    if (isSymlinkOrReparsePoint(st) || st.isDirectory) {
      return st;
    }
    if (attempt < 3 && isLinuxSmbFilesystem(ops, targetPath)) {
      await ops.clock.sleepAsync(WIN_RETRY_POLL_MS, signal);
      revalidateParentDir(ops, path.dirname(targetPath));
      continue;
    }
    return st;
  }
  throw new Error("unreachable");
}

export function requireRealDirSync(ops: RuntimeOps, targetPath: string, message: string): void {
  const st = lstatDirOrRecheckSmbSync(ops, targetPath);
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    throw makeErrnoError("ENOTDIR", message, targetPath);
  }
}

export async function requireRealDirAsync(
  ops: RuntimeOps,
  targetPath: string,
  message: string,
  signal?: AbortSignal,
): Promise<void> {
  const st = await lstatDirOrRecheckSmbAsync(ops, targetPath, signal);
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    throw makeErrnoError("ENOTDIR", message, targetPath);
  }
}

export function fsyncIfSupported(ops: RuntimeOps, fd: number): void {
  if (ops.fs.platform === "win32" && ops.fs.flushFileBuffers !== undefined) {
    if (ops.fs.flushFileBuffers(fd)) {
      return;
    }
  }
  try {
    ops.fs.fsync(fd);
  } catch (err) {
    const code = getErrnoCode(err);
    const we = getWinError(err);
    if (
      (code !== undefined && FSYNC_UNSUPPORTED_CODES.has(code)) ||
      (we !== undefined && WIN_FLUSH_UNSUPPORTED_ERRORS.has(we))
    ) {
      return;
    }
    throw err;
  }
}

export function fsyncDirIfSupported(ops: RuntimeOps, dirPath: string): boolean {
  const oDir = ops.fs.osConstants.O_DIRECTORY;
  if (oDir === 0) {
    return true;
  }
  let dirFd: number;
  try {
    dirFd = ops.fs.open(
      dirPath,
      ops.fs.osConstants.O_RDONLY | oDir | ops.fs.osConstants.O_NOFOLLOW,
    );
  } catch (err) {
    if (isNotFoundError(err)) {
      return false;
    }
    const code = getErrnoCode(err);
    if (code !== undefined && DIR_OPEN_UNSUPPORTED_CODES.has(code)) {
      return true;
    }
    throw err;
  }
  try {
    fsyncIfSupported(ops, dirFd);
  } finally {
    ops.fs.close(dirFd);
  }
  return true;
}

export function parentIsSticky(ops: RuntimeOps, lockPath: string): boolean {
  try {
    return (ops.fs.stat(path.dirname(lockPath)).mode & S_ISVTX) !== 0;
  } catch {
    return false;
  }
}

export function linuxOverflowUid(ops: RuntimeOps): number | null {
  if (ops.fs.platform !== "linux") {
    return null;
  }
  try {
    const text = Buffer.from(ops.fs.readFileBytes("/proc/sys/kernel/overflowuid"))
      .toString("ascii")
      .trim();
    if (/^[0-9]+$/.test(text)) {
      return Number(text);
    }
    return null;
  } catch {
    return null;
  }
}
