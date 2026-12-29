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

import {
  LINUX_FUSE_FS_MAGIC,
  LINUX_LOCAL_FS_MAGICS,
  LINUX_SMB_FS_MAGICS,
  MACOS_MNT_LOCAL,
  MAX_OWNER_BYTES,
  type PlatformOs,
  isLinuxLocalFs,
  isMacosLocalFs,
  joinChildPath,
  parentDirPath,
  parseLinuxFdinfoMntId,
  parseLinuxMountinfoFstype,
} from "./protocol.js";

export const LINUX_MOUNTINFO_PATH = "/proc/self/mountinfo";

export const NOFOLLOW_CODES: ReadonlySet<string> = new Set(["ELOOP", "EMLINK", "EFTYPE"]);
const RECORD_UNREACHABLE_CODES: ReadonlySet<string> = new Set([
  ...NOFOLLOW_CODES,
  "ENOENT",
  "ENOTDIR",
  "ESTALE",
]);
export const NOFOLLOW_OR_NONREG_CODES: ReadonlySet<string> = new Set([
  "ELOOP",
  "EMLINK",
  "EFTYPE",
  "ENOTDIR",
  "EISDIR",
]);
const FSYNC_UNSUPPORTED_CODES: ReadonlySet<string> = new Set([
  "EINVAL",
  "ENOTSUP",
  "EOPNOTSUPP",
  "ENOSYS",
]);
const DIR_OPEN_UNSUPPORTED_CODES: ReadonlySet<string> = new Set([
  "EINVAL",
  "ENOTSUP",
  "EOPNOTSUPP",
  "ENOSYS",
  "EISDIR",
]);
const WIN_FLUSH_UNSUPPORTED_ERRORS: ReadonlySet<number> = new Set([1, 50]);

export const WIN_RETRY_MS = 1000;
export const WIN_RETRY_POLL_MS = 10;
export const WIN_ERROR_DIR_NOT_EMPTY = 145;

const MAX_SET_TIMEOUT_MS = 2_147_483_647;
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

const MACOS_MOUNT_LINE_RE = /^(.+) on (.+) \(([^,)]+)(?:,\s*(.*))?\)$/;

export interface StatInfo {
  readonly isDirectory: boolean;
  readonly isFile: boolean;
  readonly isSymbolicLink: boolean;
  readonly isReparsePoint: boolean;
  readonly mode: number;
  readonly uid: number;
  readonly size: number;
  readonly dev: number;
  readonly mtimeMs: number;
  readonly ctimeMs: number;
}

export interface ReadRegularFileResult {
  readonly status: "ok" | "invalid" | "oversized";
  readonly data: Uint8Array | null;
}

interface OsConstants {
  readonly O_RDONLY: number;
  readonly O_WRONLY: number;
  readonly O_CREAT: number;
  readonly O_EXCL: number;
  readonly O_NOFOLLOW: number;
  readonly O_NONBLOCK: number;
  readonly O_DIRECTORY: number;
}

/**
 * The raw facts and effects of the operating system.
 *
 * No member draws a conclusion, such as "alive", "local file system", or "this boot". A function
 * that takes `ops` does that, so the tests, which replace only raw facts, run it.
 */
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
  readFileBytes(targetPath: string): Uint8Array;
  /** `access(targetPath, W_OK | X_OK)`. Throws its error. */
  accessWx(targetPath: string): void;
  statfsMagic(targetPath: string): number | null;
  getCwd(): string;
  /** `<dev>:<ino>`, exact. Two paths with the same value name the same directory. */
  statIdentity(targetPath: string): string;
  getPid(): number;
  getEuid(): number | null;
  hostname(): string;
  /** `kill(pid, 0)`. Throws its error. */
  kill0(pid: number): void;
  /** Standard output of a command, or `null` if it did not run or did not succeed. */
  execText(exe: string, args: readonly string[], env?: NodeJS.ProcessEnv): string | null;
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

/** The `code` that Node gives to an errno that libuv does not know, such as `ESTALE`. */
const UNNAMED_ERRNO_RE = /^Unknown system error -?(\d+)$/;
const ERRNO_NAMES: ReadonlyMap<number, string> = new Map(
  Object.entries(os.constants.errno).map(([name, errno]) => [errno, name]),
);

/** Return the `code` of an error, with the name of the errno where Node has only its number. */
export function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code !== "string") {
      return undefined;
    }
    const unnamed = UNNAMED_ERRNO_RE.exec(code);
    return unnamed !== null ? (ERRNO_NAMES.get(Number(unnamed[1])) ?? code) : code;
  }
  return undefined;
}

/**
 * Whether `err` reports a failed system call. Node also gives a string `code` to programming errors
 * (`ERR_INVALID_ARG_VALUE`) and to aborts (`ABORT_ERR`), which no cleanup may swallow.
 */
export function isErrnoError(err: unknown): boolean {
  const code = getErrnoCode(err) ?? "";
  return (
    /^E[A-Z0-9]+$/.test(code) ||
    code === "UNKNOWN" ||
    UNNAMED_ERRNO_RE.test(code) ||
    getWinError(err) !== undefined
  );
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

export function isEremoteioError(err: unknown): boolean {
  return getErrnoCode(err) === "EREMOTEIO";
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

// ---- Interrupted System Calls (`EINTR`) ----

/**
 * Apply the `EINTR` rule of `conformance/fs-policy-matrix.md` to every operation of `fsOps`.
 *
 * A call that fails with `EINTR` is issued again at once, unchanged, until it returns anything
 * else. An interrupted call may have taken effect. Its repeat then fails with another error (such
 * as `ENOENT` for `rename`), and that error takes the caller's normal path.
 *
 * `close` is issued once. `EINTR` means that the descriptor is closed, and its number may be in
 * use again.
 *
 * libuv already repeats every request except `read` and `close`.
 */
export function withEintrRetry(fsOps: FsOps): FsOps {
  const wrapped: Record<string, unknown> = { ...fsOps };
  for (const [name, member] of Object.entries(fsOps) as [string, unknown][]) {
    if (typeof member !== "function") {
      continue;
    }
    const call = member as (...args: unknown[]) => unknown;
    wrapped[name] = (...args: unknown[]): unknown => {
      for (;;) {
        try {
          return call(...args);
        } catch (err) {
          if (getErrnoCode(err) !== "EINTR") {
            throw err;
          }
          if (name === "close") {
            return undefined;
          }
        }
      }
    };
  }
  return wrapped as unknown as FsOps;
}

// ---- Platform Detection & Native Helpers ----

function detectPlatformOs(rawPlatform: NodeJS.Platform = process.platform): PlatformOs {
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

/** The same value as `mtimeMs` of `fs.Stats`; that of `fs.BigIntStats` has whole milliseconds. */
export function nsToMs(ns: bigint): number {
  return Number(ns / 1_000_000_000n) * 1000 + Number(ns % 1_000_000_000n) / 1e6;
}

function statsToStatInfo(st: fs.BigIntStats): StatInfo {
  // HACK(conformance/fs-policy-matrix.md #4): Pure Node.js `fs.Stats` exposes `isSymbolicLink()`
  // but omits Win32 `dwFileAttributes` / `st_reparse_tag`, so this pure-Node package does not see
  // Windows reparse points that are not symbolic links.
  return {
    isDirectory: st.isDirectory(),
    isFile: st.isFile(),
    isSymbolicLink: st.isSymbolicLink(),
    isReparsePoint: false,
    mode: Number(st.mode),
    uid: Number(st.uid),
    size: Number(st.size),
    dev: Number(st.dev),
    mtimeMs: nsToMs(st.mtimeNs),
    ctimeMs: nsToMs(st.ctimeNs),
  };
}

/** On 32-bit Linux the type is a signed number, and libuv extends it to 64 bits with its sign. */
export function statfsTypeToMagic(type: bigint): number {
  return Number(BigInt.asUintN(32, type));
}

export function createDefaultFsOps(): FsOps {
  const platform = detectPlatformOs();

  const osConstants: OsConstants = {
    O_RDONLY: fs.constants.O_RDONLY,
    O_WRONLY: fs.constants.O_WRONLY,
    O_CREAT: fs.constants.O_CREAT,
    O_EXCL: fs.constants.O_EXCL,
    O_NOFOLLOW: fs.constants.O_NOFOLLOW || 0,
    O_NONBLOCK: fs.constants.O_NONBLOCK || 0,
    O_DIRECTORY: fs.constants.O_DIRECTORY || 0,
  };

  const fsOps: FsOps = {
    platform,
    osConstants,
    lstat(targetPath: string): StatInfo {
      return statsToStatInfo(fs.lstatSync(targetPath, { bigint: true }));
    },
    stat(targetPath: string): StatInfo {
      return statsToStatInfo(fs.statSync(targetPath, { bigint: true }));
    },
    fstat(fd: number): StatInfo {
      return statsToStatInfo(fs.fstatSync(fd, { bigint: true }));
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
      // Windows pure-Node boundary (see `conformance/fs-policy-matrix.md` and `typescript/README.md`):
      // On Windows, `fs.renameSync` invokes libuv `uv_fs_rename` -> `MoveFileExW` which opens
      // `src` with `FILE_SHARE_DELETE`, so concurrent cross-process `releaseXflock` races for
      // the same token on NTFS cannot guarantee single-winner exclusivity. Pure Node also lacks
      // Win32 reparse-tag inspection and no-follow handle reads. These are limits of this pure-Node
      // package.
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
    readFileBytes(targetPath: string): Uint8Array {
      return fs.readFileSync(targetPath);
    },
    accessWx(targetPath: string): void {
      // HACK(conformance/fs-policy-matrix.md #13): Node `fs.accessSync` calls `access(2)` and
      // checks real UID/GID rather than effective UID/GID (`faccessat(..., AT_EACCESS)`).
      fs.accessSync(targetPath, fs.constants.W_OK | fs.constants.X_OK);
    },
    statfsMagic(targetPath: string): number | null {
      if (platform !== "linux") {
        return null;
      }
      try {
        return statfsTypeToMagic(fs.statfsSync(targetPath, { bigint: true }).type);
      } catch {
        return null;
      }
    },
    getCwd(): string {
      return process.cwd();
    },
    statIdentity(targetPath: string): string {
      const st = fs.statSync(targetPath, { bigint: true });
      return `${st.dev}:${st.ino}`;
    },
    getPid(): number {
      return process.pid;
    },
    getEuid(): number | null {
      return typeof process.geteuid === "function" ? process.geteuid() : null;
    },
    hostname(): string {
      return os.hostname();
    },
    kill0(pid: number): void {
      process.kill(pid, 0);
    },
    execText(exe: string, args: readonly string[], env?: NodeJS.ProcessEnv): string | null {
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
    },
  };

  return withEintrRetry(fsOps);
}

function createDefaultClockOps(): ClockOps {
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
        // Yield a real macrotask turn so scheduled release/abort timers run under contention.
        await new Promise<void>((resolve, reject) => {
          const onAbort = (): void => {
            clearTimeout(timer);
            reject(getAbortReason(signal!));
          };
          const timer = setTimeout(() => {
            signal?.removeEventListener("abort", onAbort);
            resolve();
          }, 0);
          signal?.addEventListener("abort", onAbort, { once: true });
        });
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

function createDefaultRuntimeOps(): RuntimeOps {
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
  const buf = new Uint8Array(maxBytes + 1);
  let total = 0;
  while (total <= maxBytes) {
    const n = ops.fs.read(fd, buf, total, maxBytes + 1 - total);
    if (n <= 0) {
      break;
    }
    total += n;
  }
  if (total > maxBytes) {
    return { status: "oversized", data: null };
  }
  return { status: "ok", data: buf.slice(0, total) };
}

export function readText(
  ops: RuntimeOps,
  targetPath: string,
  encoding: BufferEncoding = "utf8",
): string {
  return Buffer.from(ops.fs.readFileBytes(targetPath)).toString(encoding);
}

function linuxStatfsMagic(ops: RuntimeOps, targetPath: string): number | null {
  if (ops.fs.platform !== "linux") {
    return null;
  }
  return ops.fs.statfsMagic(targetPath);
}

/**
 * Return the working directory that a relative lock path is joined to.
 *
 * Node replaces each byte of its name that is not valid UTF-8, and it caches the name. Such text
 * can name another directory, where a lock would exclude nobody, so check that it names this one.
 */
export function anchoringCwd(ops: RuntimeOps): string {
  let cause: unknown;
  try {
    const cwd = ops.fs.getCwd();
    if (ops.fs.statIdentity(cwd) === ops.fs.statIdentity(".")) {
      return cwd;
    }
  } catch (err) {
    cause = err;
  }
  throw new RangeError(
    "cannot anchor a relative lock path: the working directory cannot be named as text (its path " +
      "is not valid UTF-8, or it was moved or removed); pass an absolute lock path",
    cause !== undefined ? { cause } : undefined,
  );
}

const MACOS_SMB_CACHE_TTL_MS = 10_000;
const MACOS_SMB_CACHE_MAX_ENTRIES = 128;

interface MacosSmbCacheEntry {
  readonly isSmb: boolean;
  readonly monoMs: number;
}

const macosSmbDevCache = new WeakMap<FsOps, Map<number, MacosSmbCacheEntry>>();

function macosMountIsSmb(ops: RuntimeOps, targetPath: string): boolean {
  let targetDev: number | null = null;
  let isSymlink = false;
  try {
    const st = ops.fs.lstat(targetPath);
    isSymlink = isSymlinkOrReparsePoint(st);
    if (!isSymlink && st.isDirectory) {
      targetDev = st.dev;
    }
  } catch (err) {
    if (!isErrnoError(err)) {
      throw err;
    }
  }
  if (targetDev === null) {
    try {
      targetDev = ops.fs.lstat(parentDirPath(targetPath)).dev;
    } catch {
      if (!isSymlink) {
        try {
          targetDev = ops.fs.lstat(targetPath).dev;
        } catch {
          return true;
        }
      } else {
        return true;
      }
    }
  }

  const nowMs = ops.clock.monotonicMs();
  let cache = macosSmbDevCache.get(ops.fs);
  if (cache === undefined) {
    cache = new Map();
    macosSmbDevCache.set(ops.fs, cache);
  }
  const cached = cache.get(targetDev);
  if (cached !== undefined && nowMs - cached.monoMs < MACOS_SMB_CACHE_TTL_MS) {
    return cached.isSmb;
  }

  const mountOut = ops.fs.execText("/sbin/mount", []);
  if (mountOut === null) {
    // Fail closed if `/sbin/mount` cannot run (do not cache transient failure).
    return true;
  }
  let isSmb = false;
  for (const line of mountOut.split("\n")) {
    const m = MACOS_MOUNT_LINE_RE.exec(line.trim());
    if (m?.[3]?.trim().toLowerCase() !== "smbfs") {
      continue;
    }
    try {
      if (ops.fs.stat(m[2]!).dev === targetDev) {
        isSmb = true;
        break;
      }
    } catch {
      // Ignore mounts that vanished or cannot be stat'd.
    }
  }
  if (cache.size >= MACOS_SMB_CACHE_MAX_ENTRIES) {
    cache.clear();
  }
  cache.set(targetDev, { isSmb, monoMs: nowMs });
  return isSmb;
}

export function isLinuxSmbFilesystem(ops: RuntimeOps, targetPath: string): boolean {
  if (ops.fs.platform !== "linux") {
    return false;
  }
  let isSymlink = false;
  try {
    const st = ops.fs.lstat(targetPath);
    isSymlink = isSymlinkOrReparsePoint(st);
    if (!isSymlink && st.isDirectory) {
      const magic = linuxStatfsMagic(ops, targetPath);
      if (magic !== null) {
        return LINUX_SMB_FS_MAGICS.has(magic);
      }
    }
  } catch (err) {
    if (!isErrnoError(err)) {
      throw err;
    }
  }
  // Fallback checks parent first so a local symlink at `targetPath` pointing to SMB is never followed.
  let magic = linuxStatfsMagic(ops, parentDirPath(targetPath));
  if (magic === null && !isSymlink) {
    magic = linuxStatfsMagic(ops, targetPath);
  }
  return magic !== null && LINUX_SMB_FS_MAGICS.has(magic);
}

/**
 * Whether the verified non-symlink lock container `lockPath` (and `<lock>/held`) may be listed,
 * and a record in it opened. Not on a Linux SMB (`cifs`/`smb3`) or macOS SMB (`smbfs`) mount
 * (`XF-INS-05`), and not on Linux or macOS if mount detection fails, as it can on a soft SMB
 * mount while it reconnects.
 */
export function mayLookInto(ops: RuntimeOps, lockPath: string): boolean {
  if (ops.fs.platform === "linux") {
    let magic = linuxStatfsMagic(ops, lockPath);
    magic ??= linuxStatfsMagic(ops, parentDirPath(lockPath));
    return magic !== null && !LINUX_SMB_FS_MAGICS.has(magic);
  }
  if (ops.fs.platform === "darwin") {
    return !macosMountIsSmb(ops, lockPath);
  }
  return true;
}

export function isLinuxFuseMount(ops: RuntimeOps, dir: string): boolean {
  return linuxStatfsMagic(ops, dir) === LINUX_FUSE_FS_MAGIC;
}

export function isLinuxSmbTransientError(
  ops: RuntimeOps,
  err: unknown,
  targetPath: string,
): boolean {
  return getErrnoCode(err) === "EIO" && isLinuxSmbFilesystem(ops, targetPath);
}

/** Return the device and the mount point in the output of `df -P -l -- <path>`. */
export function parseMacosDf(
  dfOut: string,
): { readonly device: string; readonly mountPoint: string } | null {
  const lines = dfOut
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) {
    return null;
  }
  // POSIX `df -P` columns: Filesystem 512-blocks Used Available Capacity Mounted-on (may contain spaces).
  const m = /^(\S+)\s+\d+\s+\d+\s+\d+\s+\S+\s+(.+)$/.exec(lines[lines.length - 1]!);
  return m === null ? null : { device: m[1]!, mountPoint: m[2]! };
}

/** Whether the output of `mount` lists `device` on `mountPoint` as a known local file system. */
export function macosMountIsLocal(mountOut: string, device: string, mountPoint: string): boolean {
  for (const line of mountOut.split("\n")) {
    const m = MACOS_MOUNT_LINE_RE.exec(line.trim());
    if (m?.[1] !== device || m[2] !== mountPoint) {
      continue;
    }
    const flags = (m[4] ?? "").split(",").map((flag) => flag.trim().toLowerCase());
    return isMacosLocalFs(flags.includes("local") ? MACOS_MNT_LOCAL : 0, Buffer.from(m[3]!.trim()));
  }
  return false;
}

function macosIsVerifiedLocalFs(ops: RuntimeOps, targetPath: string): boolean {
  let checkPath = targetPath;
  let targetDev: number;
  try {
    targetDev = ops.fs.lstat(checkPath).dev;
  } catch {
    checkPath = parentDirPath(targetPath);
    try {
      targetDev = ops.fs.lstat(checkPath).dev;
    } catch {
      return false;
    }
  }
  // `/bin/df -P -l` restricts output strictly to MNT_LOCAL filesystems.
  const dfOut = ops.fs.execText("/bin/df", ["-P", "-l", "--", checkPath]);
  const mount = dfOut !== null ? parseMacosDf(dfOut) : null;
  if (mount === null) {
    return false;
  }
  try {
    if (ops.fs.stat(mount.mountPoint).dev !== targetDev) {
      return false;
    }
  } catch {
    return false;
  }
  const mountOut = ops.fs.execText("/sbin/mount", []);
  return mountOut !== null && macosMountIsLocal(mountOut, mount.device, mount.mountPoint);
}

function linuxMountFstype(ops: RuntimeOps, targetPath: string): string | null {
  // HACK(conformance/fs-policy-matrix.md #10): Node `fs.constants` lacks `O_PATH`;
  // fall back to `O_RDONLY | O_NONBLOCK` to resolve `/proc/self/fdinfo/<fd>` `mnt_id`.
  const flags = ops.fs.osConstants.O_RDONLY | ops.fs.osConstants.O_NONBLOCK;
  let fd: number;
  try {
    fd = ops.fs.open(targetPath, flags);
  } catch {
    return null;
  }
  let fdinfoText: string;
  try {
    fdinfoText = readText(ops, `/proc/self/fdinfo/${fd}`);
  } catch {
    return null;
  } finally {
    try {
      ops.fs.close(fd);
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
    mountinfo = readText(ops, LINUX_MOUNTINFO_PATH);
  } catch {
    return null;
  }
  return parseLinuxMountinfoFstype(mountinfo, mountId);
}

export function isVerifiedLocalFilesystem(ops: RuntimeOps, targetPath: string): boolean {
  if (ops.fs.platform === "linux") {
    const magic = ops.fs.statfsMagic(targetPath);
    if (magic === null || !LINUX_LOCAL_FS_MAGICS.has(magic)) {
      return false;
    }
    return isLinuxLocalFs(magic, linuxMountFstype(ops, targetPath));
  }
  if (ops.fs.platform === "darwin") {
    return macosIsVerifiedLocalFs(ops, targetPath);
  }
  // Windows has no boot ID and so no earlier-boot reclaim, and `revalidateParentDir` may list a
  // local directory there.
  return false;
}

/**
 * Sets the timestamp of the directory `targetPath`, and returns whether that worked.
 *
 * After an error, whatever it is, `lstat` could still show the directory from the cache of a
 * network client, so it is not asked. Node can only set a given time, which POSIX allows the owner
 * alone, so this fails for a directory that another user made.
 */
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
    return false;
  }
}

/**
 * Sets the timestamp of `owner-<token>.json`. Returns `false` if the error says that no record can
 * be reached at its path, and `true` after any other error, such as a refusal.
 */
export function touchOwnerFileBestEffort(
  ops: RuntimeOps,
  lockDir: string,
  ownerName: string,
): boolean {
  try {
    const nowS = ops.clock.nowMs() / 1000.0;
    ops.fs.lutimes(joinChildPath(lockDir, ownerName), nowS, nowS);
  } catch (err) {
    if (!isErrnoError(err)) {
      throw err;
    }
    return !RECORD_UNREACHABLE_CODES.has(getErrnoCode(err) ?? "");
  }
  return true;
}

export function revalidateParentDir(ops: RuntimeOps, parent: string, allowUtime = true): void {
  if (isVerifiedLocalFilesystem(ops, parent)) {
    return;
  }
  if (allowUtime && ops.fs.platform === "linux") {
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
  // Never list a directory on Linux SMB or when `statfs` cannot verify the mount (XF-INS-05).
  if (!mayLookInto(ops, parent)) {
    return;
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

/**
 * Rename `src` to `dst`, but refuse with `code` to replace a file or a link on Windows.
 *
 * libuv calls `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` there. It replaces a file or a link to
 * a file, even by a directory, but no directory.
 *
 * Something that another program puts at `dst` between the check and the rename is still replaced.
 * That cannot let in a second holder: a held lock is a directory with an entry, and no system
 * replaces one of those. It can only cost a file or a link that appears at `dst` in that moment.
 */
export function renameNoReplace(
  ops: RuntimeOps,
  src: string,
  dst: string,
  code: "ENOTDIR" | "EEXIST",
): void {
  if (ops.fs.platform === "win32") {
    let st: StatInfo | null = null;
    try {
      st = ops.fs.lstat(dst);
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
    if (st !== null && (isSymlinkOrReparsePoint(st) || !st.isDirectory)) {
      throw makeErrnoError(code, "refusing to replace a file or a link", dst);
    }
  }
  ops.fs.rename(src, dst);
}

export function fsyncIfSupported(ops: RuntimeOps, fd: number): void {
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
