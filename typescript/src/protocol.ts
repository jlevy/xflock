// Port of Python: python/src/xflock/_protocol.py
/**
 * Layer 0 (`xflock` wire protocol): public types/constants, owner record
 * parser, token grammar, path validation, HMAC-SHA256
 * machine-ID derivation, Linux `/proc` & `mountinfo` parsers, local-FS allow-lists,
 * and two-stage lazy pure Rule 6 liveness evaluator.
 *
 * Zero internal `xflock` imports.
 */

import { createHmac, randomBytes } from "node:crypto";

export const DEFAULT_LOCK_TIMEOUT_MS = 30_000;
export const DEFAULT_LOCK_POLL_INTERVAL_MS = 50;
export const LOCK_OWNER_FILE_PREFIX = "owner-";
export const SIDECAR_RETENTION_S = 3600.0;
export const MAX_OWNER_BYTES = 4096;
export const MAX_INSPECT_FOREIGN_ENTRIES = 64;

export const RECORD_FORMAT = "f02";
const RECORD_FORMAT_NUM = 2;
const MIN_RECORD_FORMAT_NUM = 2;
const RECORD_FORMAT_RE = /^f(0[1-9]|[1-9][0-9]{1,3})$/;
export const MARKER_FILE_NAME = ".xflock-f02";
export const HELD_DIR_NAME = "held";
export const UNSUPPORTED_FORMAT_DETAIL = "unsupported lock format";
export const CROSS_USER_HINT =
  "every process sharing a lock must run as the same user, or share a group with " +
  "umask 002 on a setgid, non-sticky parent directory";
export const REFERENCE_URL = "https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md";

const MAX_POSIX_PID = 0x7fff_ffff;
const MAX_PID = 0xffff_ffff;

/** How far two readings of a start time on macOS or Windows may differ. */
const START_TOLERANCE_MS = 1000;
const EARLIER_BOOT_MARGIN_S = 60.0;
export const INITIAL_PIDNS = "pid:[4026531836]";
export const TIMENS_UNSUPPORTED = "";

export const MACHINE_ID_HMAC_MESSAGE = Buffer.from("xflock machine_id", "ascii");
export const MACHINE_ID_HEX_CHARS = 32;

const MAX_TIMEOUT_MS = 86_400_000 * 365 * 100; // 100 years in ms

// One pattern per text field of a record. A value that is unknown is `null`.
const RECORD_TEXT_FIELDS = {
  host: /^[A-Za-z0-9._-]{1,255}$/,
  machine_id: /^[0-9a-f]{32}$/,
  boot_id: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  pidns: /^pid:\[[0-9]{1,10}\]$/,
  timens: /^time:\[[0-9]{1,10}\]$/,
} as const;
// The grammar of a record in every version (`XF-JSN-01`), on its bytes: a flat object whose values
// are strings of printable ASCII without `"` and `\`, integers without a sign, and `null`. A run of
// white space is always followed by a fixed token, so no input makes the match backtrack far.
const WS = String.raw`[ \t\n\r]*`;
const STR = String.raw`"[ !#-\[\]-~]*"`;
const MEMBER = `${STR}${WS}:${WS}(?:${STR}|0|[1-9][0-9]{0,15}|null)${WS}`;
const RECORD_RE = new RegExp(String.raw`^${WS}\{${WS}(?:${MEMBER}(?:,${WS}${MEMBER})*)?\}${WS}$`);
const LOCK_NAME_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$(?<!\.)/;
const WINDOWS_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i;
const GENERATED_TOKEN_PAT = "[0-9]{8}T[0-9]{6}Z-[0-9]{6}-[0-9a-z]{1,24}";
const GENERATED_TOKEN_RE = new RegExp(`^${GENERATED_TOKEN_PAT}$`);
export const OWNER_FILE_RE = new RegExp(`^owner-(${GENERATED_TOKEN_PAT})\\.json$`);
export const STAGE_ENTRY_RE = new RegExp(`^stage-(${GENERATED_TOKEN_PAT})$`);
export const RETIRE_ENTRY_RE = new RegExp(`^retire-(${GENERATED_TOKEN_PAT})\\.json$`);
export const CLEAN_ENTRY_RE = new RegExp(`^clean-(${GENERATED_TOKEN_PAT})$`);
export const INIT_ENTRY_RE = new RegExp(`^\\.init-(${GENERATED_TOKEN_PAT})$`);

const GENERIC_HOST_NAMES: ReadonlySet<string> = new Set([
  "localhost",
  "localhost.localdomain",
  "localhost6",
  "localhost6.localdomain6",
]);
const LINUX_MACHINE_ID_RE = /^[0-9a-f]{32}$/;
// The grammar of `/proc` text is in "Text from `/proc`" in `conformance/fs-policy-matrix.md`.
const PROC_FIELD_RE = /[^ \t\n]+/g;
const PROC_NUMBER_RE = /^(?:0|[1-9][0-9]*)$/;
const MOUNTINFO_OCTAL_RE = /\\([0-7]{3})/g;

export const LINUX_LOCAL_FS_MAGICS: ReadonlySet<number> = new Set([
  0xef53, // ext2 / ext3 / ext4
  0x58465342, // xfs
  0x9123683e, // btrfs
  0x01021994, // tmpfs
  0x2fc12fc1, // zfs
  0xf2f52010, // f2fs
  0xca451a4e, // bcachefs
  0x52654973, // reiserfs
  0x3153464a, // jfs
  0x3434, // nilfs2
  0x42535041, // apfs
]);

const LINUX_LOCAL_FSTYPES: ReadonlySet<string> = new Set([
  "ext2",
  "ext3",
  "ext4",
  "xfs",
  "btrfs",
  "tmpfs",
  "zfs",
  "f2fs",
  "bcachefs",
  "reiserfs",
  "jfs",
  "nilfs2",
  "apfs",
]);

export const LINUX_SMB_FS_MAGICS: ReadonlySet<number> = new Set([
  0x517b, // SMB_SUPER_MAGIC
  0xff534d42, // CIFS_SUPER_MAGIC
  0xfe534d42, // SMB2_SUPER_MAGIC
]);
export const LINUX_FUSE_FS_MAGIC = 0x65735546; // FUSE_SUPER_MAGIC, also of virtiofs

export const MACOS_MNT_LOCAL = 0x0000_1000;
const MACOS_LOCAL_FS_TYPES: ReadonlySet<string> = new Set([
  "apfs",
  "hfs",
  "ufs",
  "msdos",
  "exfat",
  "tmpfs",
]);

export type PlatformOs = "linux" | "darwin" | "win32" | "other";
export type PidIdentityVerdict = "verified" | "unverified" | "dead" | null;
export type LivenessVerdict = "verified" | "unverified" | "dead" | "unknown";
export type LockHolderState = "running" | "contended" | "unknown" | "dead" | "invalid";
export type LockStatus = "unlocked" | "empty" | "locked" | "unlisted" | "contended" | "invalid";
export type LockOwnerLiveness = "running" | "dead" | "unknown";
export type LockInvalidReason =
  | "foreign_entries"
  | "unsupported_format"
  | "unreadable_record"
  | "multiple_owners"
  | "not_a_lock"
  | "legacy_f01_lock";
export type ContainerInvalidReason = "legacy_f01_lock" | "not_a_lock" | "not_empty";

export interface OwnerIdentity {
  readonly host: string | null;
  readonly pid: number;
  readonly machine_id: string | null;
  readonly boot_id: string | null;
  readonly pidns: string | null;
  readonly timens: string | null;
  /** Clock ticks since boot on Linux, milliseconds since 1970 elsewhere. */
  readonly start: number | null;
}

interface OwnerRecord {
  readonly format: string;
  readonly token: string;
  readonly owner: OwnerIdentity;
}

export interface LockOwner {
  readonly format: string;
  readonly token: string;
  readonly host: string | null;
  readonly pid: number;
  readonly machineId: string | null;
  readonly bootId: string | null;
  readonly pidns: string | null;
  readonly timens: string | null;
  readonly start: number | null;
}

export interface LockInfo {
  readonly lockPath: string;
  readonly status: LockStatus;
  readonly holderState: LockOwnerLiveness | null;
  readonly invalidReason: LockInvalidReason | null;
  readonly token: string | null;
  readonly recordToken: string | null;
  readonly owner: LockOwner | null;
  readonly foreignEntries: readonly string[];
  readonly detail: string | null;
}

export function ownerRecordToPublic(rec: OwnerRecord): LockOwner {
  return {
    format: rec.format,
    token: rec.token,
    host: rec.owner.host,
    pid: rec.owner.pid,
    machineId: rec.owner.machine_id,
    bootId: rec.owner.boot_id,
    pidns: rec.owner.pidns,
    timens: rec.owner.timens,
    start: rec.owner.start,
  };
}

/** Compare two strings in Unicode scalar-value (code point) order rather than UTF-16 code units. */
export function compareUnicodeScalar(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const cpA = a.codePointAt(i)!;
    const cpB = b.codePointAt(j)!;
    if (cpA !== cpB) {
      return cpA - cpB;
    }
    i += cpA > 0xffff ? 2 : 1;
    j += cpB > 0xffff ? 2 : 1;
  }
  return a.length - i - (b.length - j);
}

interface ParseOwnerRecordResult {
  readonly info: OwnerRecord | null;
  readonly detail: string;
}

/** `"unlisted"` is a directory on a Linux SMB mount, whose content is not known. */
type LockInspectionKind =
  "absent" | "empty" | "valid" | "unlisted" | "not_a_dir" | "unexpected" | "io_error";

export interface LockInspection {
  readonly kind: LockInspectionKind;
  readonly mtime: number;
  readonly info: OwnerRecord | null;
  readonly ownerFile: string | null;
  readonly detail: string;
}

export function makeLockInspection(
  kind: LockInspectionKind,
  overrides?: Partial<Omit<LockInspection, "kind">>,
): LockInspection {
  return {
    kind,
    mtime: overrides?.mtime ?? 0,
    info: overrides?.info ?? null,
    ownerFile: overrides?.ownerFile ?? null,
    detail: overrides?.detail ?? "",
  };
}

/** The token in the name of the record that was found. */
export function inspectionToken(insp: LockInspection): string | null {
  return OWNER_FILE_RE.exec(insp.ownerFile ?? "")?.[1] ?? null;
}

export function inspectionOwner(insp: LockInspection): OwnerIdentity | null {
  return insp.info?.owner ?? null;
}

/**
 * Base class for `xflock` protocol errors.
 */
export class XfLockError extends Error {
  override readonly name: string = "XfLockError";
  readonly lockPath: string;

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly cause?: unknown;
    },
  ) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    Object.setPrototypeOf(this, new.target.prototype);
    this.lockPath = options.lockPath;
  }
}

/**
 * Raised when a lock cannot be acquired within the requested timeout.
 */
export class LockTimeoutError extends XfLockError {
  override readonly name = "LockTimeoutError";
  /** Always `null` on a Linux SMB mount. */
  readonly holderToken: string | null;
  readonly holderState: LockHolderState;
  /** Parsed owner metadata observed at timeout, or `null` (always `null` on Linux SMB). */
  readonly holderOwner: LockOwner | null;

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly holderToken?: string | null;
      readonly holderState?: LockHolderState;
      readonly holderOwner?: LockOwner | null;
      readonly cause?: unknown;
    },
  ) {
    super(
      message,
      options.cause !== undefined
        ? { lockPath: options.lockPath, cause: options.cause }
        : { lockPath: options.lockPath },
    );
    this.holderToken = options.holderToken ?? null;
    this.holderState = options.holderState ?? "unknown";
    this.holderOwner = options.holderOwner ?? null;
  }
}

/**
 * Raised on normal exit from `withXflock` / `withXflockSync` when the lock was
 * no longer held by this acquisition at release time.
 */
export class LockLostError extends XfLockError {
  override readonly name = "LockLostError";
  readonly token: string;

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly token: string;
      readonly cause?: unknown;
    },
  ) {
    super(
      message,
      options.cause !== undefined
        ? { lockPath: options.lockPath, cause: options.cause }
        : { lockPath: options.lockPath },
    );
    this.token = options.token;
  }
}

/**
 * Raised when an existing directory at `<lock>` is not a valid `f02` lock container
 * (`"legacy_f01_lock"` or `"not_a_lock"`), or when `cleanXflock` refuses a non-empty container
 * (`"not_empty"`).
 */
export class InvalidLockContainerError extends XfLockError {
  override readonly name = "InvalidLockContainerError";
  readonly reason: ContainerInvalidReason;
  readonly recordToken: string | null;
  readonly entries: readonly string[];

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly reason: ContainerInvalidReason;
      readonly recordToken?: string | null;
      readonly entries?: readonly string[];
      readonly cause?: unknown;
    },
  ) {
    super(
      message,
      options.cause !== undefined
        ? { lockPath: options.lockPath, cause: options.cause }
        : { lockPath: options.lockPath },
    );
    this.reason = options.reason;
    this.recordToken = options.recordToken ?? null;
    this.entries = options.entries ?? [];
  }
}

/**
 * Raised when `XfLock.release()` or `XfLock.releaseSync()` is called from a process other than
 * the acquiring process.
 */
export class LockWrongProcessError extends XfLockError {
  override readonly name = "LockWrongProcessError";
  readonly token: string;
  readonly ownerPid: number;
  readonly currentPid: number;

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly token: string;
      readonly ownerPid: number;
      readonly currentPid: number;
    },
  ) {
    super(message, { lockPath: options.lockPath });
    this.token = options.token;
    this.ownerPid = options.ownerPid;
    this.currentPid = options.currentPid;
  }
}

// ---- Escaped Printable Representation for Untrusted Strings in Diagnostics ----

export function reprString(value: string): string {
  let out = "'";
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    if (ch === "'") {
      out += "\\'";
    } else if (ch === "\\") {
      out += "\\\\";
    } else if (ch === "\n") {
      out += "\\n";
    } else if (ch === "\r") {
      out += "\\r";
    } else if (ch === "\t") {
      out += "\\t";
    } else if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
      out += `\\x${cp.toString(16).padStart(2, "0")}`;
    } else if ((cp >= 0xd800 && cp <= 0xdfff) || (cp >= 0x2028 && cp <= 0x202e)) {
      out += `\\u${cp.toString(16).padStart(4, "0")}`;
    } else {
      out += ch;
    }
  }
  out += "'";
  return out;
}

// ---- Naming, Path, and Token Helpers ----

/**
 * Path syntax belongs to the host that runs this code. Never derive it from the text of a path (a
 * backslash is an ordinary character on POSIX) or from `FsOps.platform`, which selects OS policy.
 */
const HOST_WIN = process.platform === "win32";

/**
 * Split a Windows path written with `\` into `[drive, root, rest]`. The drive is `C:`, a share
 * (`\\server\share`), or a device path (`\\?\C:`), as in Python `ntpath.splitroot`.
 */
function winSplitRoot(winPath: string): readonly [string, string, string] {
  if (winPath.startsWith("\\\\")) {
    const start = winPath.slice(0, 8).toUpperCase() === "\\\\?\\UNC\\" ? 8 : 2;
    const server = winPath.indexOf("\\", start);
    const share = server < 0 ? -1 : winPath.indexOf("\\", server + 1);
    return share < 0
      ? [winPath, "", ""]
      : [winPath.slice(0, share), "\\", winPath.slice(share + 1)];
  }
  if (winPath.startsWith("\\")) {
    return ["", "\\", winPath.slice(1)];
  }
  if (winPath[1] === ":") {
    return winPath[2] === "\\"
      ? [winPath.slice(0, 2), "\\", winPath.slice(3)]
      : [winPath.slice(0, 2), "", winPath.slice(2)];
  }
  return ["", "", winPath];
}

/** Split off the part after the last separator. The first part has no separator at its end. */
function splitTail(rest: string, sep: string): readonly [string, string] {
  const cut = rest.lastIndexOf(sep);
  return [rest.slice(0, Math.max(cut, 0)), rest.slice(cut + 1)];
}

/**
 * Split `targetPath` into `[parentDir, baseName]` without lexically collapsing
 * intermediate `..` segments (matching OS kernel traversal and Python `Path` / Rust `PathBuf`).
 */
function splitParentAndBase(
  targetPath: string,
  win: boolean = HOST_WIN,
): readonly [string, string] {
  let prefix: string;
  let rest: string;
  if (win) {
    const [drive, root, tail] = winSplitRoot(targetPath.replaceAll("/", "\\"));
    prefix = drive + root;
    rest = tail.replace(/\\+$/, "");
  } else {
    prefix = targetPath.startsWith("/") ? "/" : "";
    rest = targetPath.slice(prefix.length).replace(/\/+$/, "");
  }
  const [parent, base] = splitTail(rest, win ? "\\" : "/");
  return [prefix + parent || ".", base];
}

export function parentDirPath(targetPath: string, win: boolean = HOST_WIN): string {
  return splitParentAndBase(targetPath, win)[0];
}

export function baseNamePath(targetPath: string, win: boolean = HOST_WIN): string {
  return splitParentAndBase(targetPath, win)[1];
}

/**
 * Join a single child entry onto `parent` without calling `path.join` / `path.normalize`,
 * preserving intermediate `..` segments so symlinked parents resolve identically to `lockPath`.
 */
export function joinChildPath(parent: string, child: string, win: boolean = HOST_WIN): string {
  if (parent.length === 0 || parent === ".") {
    return child;
  }
  const last = parent[parent.length - 1]!;
  if (last === "/" || (win && last === "\\")) {
    return `${parent}${child}`;
  }
  return `${parent}${win ? "\\" : "/"}${child}`;
}

export function ownerFilename(token: string): string {
  return `${LOCK_OWNER_FILE_PREFIX}${token}.json`;
}

export function heldDir(lockPath: string, win: boolean = HOST_WIN): string {
  return joinChildPath(lockPath, HELD_DIR_NAME, win);
}

export function markerFile(lockPath: string, win: boolean = HOST_WIN): string {
  return joinChildPath(lockPath, MARKER_FILE_NAME, win);
}

export function newLockToken(): string {
  const nowMs = Date.now();
  const hrSubMsUsec = Number((process.hrtime.bigint() / 1_000n) % 1_000n);
  const wholeSecMs = Math.floor(nowMs / 1000) * 1000;
  const subSecMs = nowMs - wholeSecMs;
  const usec = Math.min(999_999, Math.max(0, subSecMs * 1000 + hrSubMsUsec));
  const d = new Date(wholeSecMs);
  const yyyy = String(d.getUTCFullYear()).padStart(4, "0");
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mi = String(d.getUTCMinutes()).padStart(2, "0");
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  const usecStr = String(usec).padStart(6, "0");

  // 96 bits (12 bytes) of cryptographic entropy encoded as lowercase base36.
  const randHex = randomBytes(12).toString("hex");
  const b36 = BigInt(`0x${randHex}`).toString(36);
  return `${yyyy}${mm}${dd}T${hh}${mi}${ss}Z-${usecStr}-${b36}`;
}

export function isValidToken(raw: unknown): raw is string {
  return typeof raw === "string" && GENERATED_TOKEN_RE.test(raw);
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    case 2: {
      const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
      return isLeap ? 29 : 28;
    }
    default:
      return 0;
  }
}

export function parseTokenTimestampUtc(token: string): number | null {
  if (!isValidToken(token)) {
    return null;
  }
  const year = Number(token.slice(0, 4));
  const month = Number(token.slice(4, 6));
  const day = Number(token.slice(6, 8));
  const hour = Number(token.slice(9, 11));
  const minute = Number(token.slice(11, 13));
  const second = Number(token.slice(13, 15));
  const usec = Number(token.slice(17, 23));

  if (
    year < 1 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth(year, month) ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59 ||
    usec < 0 ||
    usec > 999_999
  ) {
    return null;
  }
  const d = new Date(0);
  d.setUTCFullYear(year, month - 1, day);
  d.setUTCHours(hour, minute, second, 0);
  const utcMs = d.getTime();
  if (!Number.isFinite(utcMs)) {
    return null;
  }
  return utcMs / 1000.0 + usec / 1_000_000.0;
}

// ---- Bounded Text, Lock Name, and Path Validation ----

/**
 * Return whether `raw` is a valid final lock filename component under `XF-NAM-02`.
 *
 * Validates a single filename component (not a path; `/` and `\` return `false`).
 */
export function isValidLockName(raw: string): boolean {
  if (typeof raw !== "string") {
    return false;
  }
  return LOCK_NAME_RE.test(raw) && !WINDOWS_DEVICE_RE.test(raw);
}

/**
 * An absolute Windows path, written with `\`. A `:` may only follow the letter of the drive: Windows
 * can define a drive such as `1:`, but `node:fs` takes that for a name in the working directory.
 * A path that starts with `\\.\` names a device.
 */
const WIN_PATH_RE = /^(?:(?:\\\\\?\\)?[A-Za-z]:\\|\\\\(?!\\*\.\\))[^:]*$/;

/**
 * Check the final name of `lockPath` and return the path made absolute (XF-NAM-04).
 *
 * Intermediate `..` segments are kept, because the kernel resolves them through symlinks. `cwd`
 * is read only for a path that is not absolute.
 */
export function validateLockPath(
  lockPath: string,
  cwd: string | (() => string) = () => process.cwd(),
  platform: NodeJS.Platform = process.platform,
): string {
  if (typeof lockPath !== "string") {
    throw new TypeError(`lockPath must be a string, got ${typeof lockPath}`);
  }
  const win = platform === "win32";
  const sep = win ? "\\" : "/";
  const trimmed = win
    ? lockPath.replaceAll("/", "\\").replace(/\\+$/, "")
    : lockPath.replace(/\/+$/, "");
  const [drive, root, rest] = win
    ? winSplitRoot(trimmed)
    : ["", trimmed.startsWith("/") ? "/" : "", trimmed];
  const baseName = splitTail(rest, sep)[1];
  if (!isValidLockName(baseName)) {
    throw new RangeError(
      `invalid lock path name: ${reprString(lockPath)} (the final component must be 1 to 128 ` +
        `ASCII letters, digits, '_', '-' or '.', not start with '-', not end with '.', ` +
        `and not be a Windows device name such as NUL)`,
    );
  }
  if (win && (drive === "") !== (root === "")) {
    // Such a path depends on the current drive, or on a working directory that Windows keeps
    // for each drive.
    throw new RangeError(
      `unsupported lock path: ${reprString(lockPath)} (it is relative to a drive: pass an ` +
        `absolute path with a drive, or a path relative to the working directory)`,
    );
  }
  let absolute = trimmed;
  if (root.length === 0) {
    const base = typeof cwd === "function" ? cwd() : cwd;
    absolute = win
      ? `${base.replaceAll("/", "\\").replace(/\\+$/, "")}\\${rest.replace(/^(?:\.\\+)+/, "")}`
      : `${base.replace(/\/+$/, "")}/${rest.replace(/^(?:\.\/+)+/, "")}`;
  }
  // Node.js encodes an unpaired surrogate as U+FFFD, which names another directory.
  if (/\p{Surrogate}/u.test(absolute)) {
    throw new RangeError(
      `unsupported lock path: ${reprString(absolute)} ` +
        `(the name of a parent directory has an unpaired surrogate)`,
    );
  }
  if (win && !WIN_PATH_RE.test(absolute)) {
    throw new RangeError(
      `unsupported lock path: ${reprString(absolute)} ` +
        `(it names a device, or has a ':' that does not follow a drive letter from A to Z)`,
    );
  }
  return absolute;
}

export function validateTiming(timeoutMs: number | null, pollIntervalMs: number): void {
  if (
    timeoutMs !== null &&
    (typeof timeoutMs !== "number" ||
      !Number.isFinite(timeoutMs) ||
      timeoutMs < 0 ||
      timeoutMs > MAX_TIMEOUT_MS)
  ) {
    throw new RangeError(
      `timeoutMs must be null or a finite non-negative number <= ${MAX_TIMEOUT_MS}, got ${String(timeoutMs)}`,
    );
  }
  if (
    typeof pollIntervalMs !== "number" ||
    !Number.isFinite(pollIntervalMs) ||
    pollIntervalMs < 0 ||
    pollIntervalMs > MAX_TIMEOUT_MS
  ) {
    throw new RangeError(
      `pollIntervalMs must be a finite non-negative number <= ${MAX_TIMEOUT_MS}, got ${String(pollIntervalMs)}`,
    );
  }
}

// ---- Owner Record: the Standard JSON Parser, Then One Check per Field ----

function parseRecordFormat(raw: string): number | null {
  const match = RECORD_FORMAT_RE.exec(raw);
  return match === null ? null : Number(match[1]);
}

/**
 * Read an owner record. Anything that is not a record of this version or an older one is
 * unreadable, so the lock counts as held.
 */
export function parseOwnerRecordWithDetail(
  raw: Uint8Array,
  options?: { readonly filename?: string; readonly filenameToken?: string | null },
): ParseOwnerRecordResult {
  const unreadable = {
    info: null,
    detail: `unreadable ${options?.filename ?? "owner record"}`,
  };
  // Each byte is one character, so a byte that is not ASCII cannot match.
  const ascii = Buffer.from(raw).toString("latin1");
  if (raw.byteLength > MAX_OWNER_BYTES || !RECORD_RE.test(ascii)) {
    return unreadable;
  }
  const rec = new Map<string, unknown>(Object.entries(JSON.parse(ascii) as object));
  if (
    [...rec.values()].some((value) => typeof value === "number" && !Number.isSafeInteger(value))
  ) {
    return unreadable;
  }
  const rawFormat = rec.get("xflock");
  if (typeof rawFormat !== "string") {
    return unreadable;
  }
  const ver = parseRecordFormat(rawFormat);
  if (ver === null) {
    return unreadable;
  }
  if (ver < MIN_RECORD_FORMAT_NUM || ver > RECORD_FORMAT_NUM) {
    return { info: null, detail: `${UNSUPPORTED_FORMAT_DETAIL}: ${rawFormat}` };
  }
  const token = rec.get("token");
  const pid = rec.get("pid");
  const start = rec.get("start");
  if (
    !isValidToken(token) ||
    token !== (options?.filenameToken ?? token) ||
    !isIntegerFrom(1, pid) ||
    pid > MAX_PID ||
    !(start === null || isIntegerFrom(0, start))
  ) {
    return unreadable;
  }
  const text: Record<string, string | null> = {};
  for (const [key, pattern] of Object.entries(RECORD_TEXT_FIELDS)) {
    const value = rec.get(key);
    if (value !== null && !(typeof value === "string" && pattern.test(value))) {
      return unreadable;
    }
    text[key] = value;
  }
  const owner = {
    host: text.host!,
    pid,
    machine_id: text.machine_id!,
    boot_id: text.boot_id!,
    pidns: text.pidns!,
    timens: text.timens!,
    start,
  };
  return { info: { format: rawFormat, token, owner }, detail: "" };
}

function isIntegerFrom(min: number, value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= min;
}

export function parseOwnerRecord(
  raw: Uint8Array,
  filenameToken: string | null = null,
): OwnerRecord | null {
  return parseOwnerRecordWithDetail(raw, { filenameToken }).info;
}

/** Write an owner record. A value that does not fit its field is written as `null`. */
export function serializeOwnerRecord({
  token,
  owner,
}: {
  readonly token: string;
  readonly owner: OwnerIdentity;
}): Uint8Array {
  const field = (key: keyof typeof RECORD_TEXT_FIELDS): string | null => {
    const value = owner[key];
    return value !== null && RECORD_TEXT_FIELDS[key].test(value) ? value : null;
  };
  const rec = {
    xflock: RECORD_FORMAT,
    token,
    host: field("host"),
    pid: owner.pid,
    machine_id: field("machine_id"),
    boot_id: field("boot_id"),
    pidns: field("pidns"),
    timens: field("timens"),
    start: isIntegerFrom(0, owner.start) ? owner.start : null,
  };
  return Buffer.from(`${JSON.stringify(rec)}\n`, "ascii");
}

// ---- Pure Machine-ID HMAC, `/proc` & Mountinfo Parsers, and Local-FS Classification ----

export function hashMachineId(platformId: Uint8Array): string {
  return createHmac("sha256", platformId)
    .update(MACHINE_ID_HMAC_MESSAGE)
    .digest("hex")
    .slice(0, MACHINE_ID_HEX_CHARS);
}

function isAsciiWhitespaceByte(b: number): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d || b === 0x0b || b === 0x0c;
}

export function normalizeLinuxMachineId(raw: Uint8Array): Uint8Array | null {
  let start = 0;
  let end = raw.byteLength;
  while (start < end && isAsciiWhitespaceByte(raw[start]!)) {
    start += 1;
  }
  while (end > start && isAsciiWhitespaceByte(raw[end - 1]!)) {
    end -= 1;
  }
  if (end - start !== 32) {
    return null;
  }
  const slice = raw.subarray(start, end);
  let text = "";
  let allZero = true;
  for (const byte of slice) {
    if (byte > 0x7f) {
      return null;
    }
    if (byte !== 0x30) {
      allZero = false;
    }
    text += String.fromCharCode(byte);
  }
  if (allZero || !LINUX_MACHINE_ID_RE.test(text)) {
    return null;
  }
  return Uint8Array.from(slice);
}

export function formatMacosMachineId(uuidBytes: Uint8Array): Uint8Array | null {
  if (uuidBytes.byteLength !== 16) {
    return null;
  }
  let anyNonZero = false;
  for (const b of uuidBytes) {
    if (b !== 0) {
      anyNonZero = true;
      break;
    }
  }
  if (!anyNonZero) {
    return null;
  }
  const h = Buffer.from(uuidBytes).toString("hex").toUpperCase();
  const formatted = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  return Buffer.from(formatted, "ascii");
}

/**
 * Strip trailing NULs and surrounding ASCII whitespace from the Windows `MachineGuid`. Return
 * `null` if nothing is left or if it is not valid Unicode (an unpaired surrogate).
 */
export function normalizeWindowsMachineId(raw: string): Uint8Array | null {
  let end = raw.length;
  while (end > 0 && raw.charCodeAt(end - 1) === 0) {
    end -= 1;
  }
  let start = 0;
  while (start < end && isAsciiWhitespaceByte(raw.charCodeAt(start))) {
    start += 1;
  }
  while (end > start && isAsciiWhitespaceByte(raw.charCodeAt(end - 1))) {
    end -= 1;
  }
  const stripped = raw.slice(start, end);
  // With the `u` flag, a surrogate pair is one code point and only an unpaired one matches.
  if (stripped.length === 0 || /\p{Surrogate}/u.test(stripped)) {
    return null;
  }
  return Buffer.from(stripped, "utf-8");
}

/** Return a boot UUID in the form of a record, or `null` for anything else. */
export function normalizeBootId(raw: string): string | null {
  const value = raw.trim().toLowerCase();
  return RECORD_TEXT_FIELDS.boot_id.test(value) ? value : null;
}

/** Split `/proc` text at spaces, tabs and LF only (`\s` and `trim()` have other separators too). */
function procFields(text: string): string[] {
  return text.match(PROC_FIELD_RE) ?? [];
}

/** Return the number up to 2^53 - 1 that `field` spells as the kernel would, else `null`. */
function procNumber(field: string): number | null {
  const value = PROC_NUMBER_RE.test(field) ? Number(field) : null;
  return Number.isSafeInteger(value) ? value : null;
}

export function nstgidNamesOnly(status: string, pid: number): boolean | null {
  for (const line of status.split("\n")) {
    if (line.startsWith("NStgid:")) {
      const fields = procFields(line);
      return fields.length === 2 && fields[0] === "NStgid:" && fields[1] === String(pid);
    }
  }
  return null;
}

export function parseLinuxBtime(procStat: string): number | null {
  for (const line of procStat.split("\n")) {
    if (line.startsWith("btime ")) {
      const seconds = procFields(line)[1];
      return seconds === undefined ? null : procNumber(seconds);
    }
  }
  return null;
}

/** What the system says about a PID. `start` has the unit of the member in a record. */
export interface PidInfo {
  readonly alive: boolean;
  readonly start: number | null;
}

export function parseLinuxProcStat(raw: string): PidInfo | null {
  const rparen = raw.lastIndexOf(")");
  const fields = procFields(raw.slice(rparen + 1));
  if (rparen < 0 || fields.length < 20) {
    return null;
  }
  const state = fields[0]!;
  let dead = state === "X" || state === "x";
  if (state === "Z") {
    // It describes the leader of the thread group only: other threads can still run.
    const threads = procNumber(fields[17]!);
    if (threads === null) {
      return null;
    }
    dead = threads <= 1;
  }
  return dead ? { alive: false, start: null } : { alive: true, start: procNumber(fields[19]!) };
}

export function unescapeMountinfoPath(raw: string): string {
  return raw.replace(MOUNTINFO_OCTAL_RE, (_m, oct: string) =>
    String.fromCharCode(parseInt(oct, 8)),
  );
}

export function mountinfoCoversPath(mountinfo: string, targetPosix: string): boolean {
  for (const line of mountinfo.split("\n")) {
    if (line.length === 0) {
      continue;
    }
    const fields = line.split(" ");
    if (fields.length < 5) {
      continue;
    }
    const mp = fields[4]!;
    if (mp === targetPosix || unescapeMountinfoPath(mp) === targetPosix) {
      return true;
    }
  }
  return false;
}

export function parseLinuxFdinfoMntId(fdinfo: string): string | null {
  for (const line of fdinfo.split("\n")) {
    const colon = line.indexOf(":");
    if (colon < 0) {
      continue;
    }
    const key = line.slice(0, colon);
    if (key === "mnt_id") {
      const value = line.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, "");
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

/** Split `text` at the first `sep`. The second part is empty if there is none. */
function splitOnce(text: string, sep: string): readonly [string, string] {
  const at = text.indexOf(sep);
  return at < 0 ? [text, ""] : [text.slice(0, at), text.slice(at + sep.length)];
}

export function parseLinuxMountinfoFstype(mountinfo: string, mountId: string): string | null {
  if (mountId.length === 0) {
    return null;
  }
  for (const line of mountinfo.split("\n")) {
    // The first line of the mount decides, also if it is malformed: then the type is unknown.
    const [fields, source] = splitOnce(line, " - ");
    if (splitOnce(fields, " ")[0] === mountId) {
      return splitOnce(source, " ")[0] || null;
    }
  }
  return null;
}

export function isLinuxLocalFs(fsMagic: number | null, fstype: string | null): boolean {
  return (
    fsMagic !== null &&
    fstype !== null &&
    LINUX_LOCAL_FS_MAGICS.has(fsMagic) &&
    LINUX_LOCAL_FSTYPES.has(fstype)
  );
}

export function isMacosLocalFs(fFlags: number, rawFstype: Uint8Array): boolean {
  if ((fFlags & MACOS_MNT_LOCAL) === 0) {
    return false;
  }
  let nulIdx = rawFstype.indexOf(0);
  if (nulIdx < 0) {
    nulIdx = rawFstype.byteLength;
  }
  const fstype = Buffer.from(rawFstype.subarray(0, nulIdx)).toString("latin1").toLowerCase();
  return MACOS_LOCAL_FS_TYPES.has(fstype);
}

// ---- Two-Stage Lazy Pure Rule 6 Liveness Evaluator ----

export interface LocalLivenessScope {
  readonly platform: PlatformOs;
  readonly host: string;
  readonly machineId: string | null;
  readonly pidns: string | null;
  readonly bootId: string | null;
  /** Linux only: `"time:[...]"` | `TIMENS_UNSUPPORTED` (`""`) on ENOENT | `null` on error/EACCES. */
  readonly timens: string | null;
}

/** Rule 6 without system calls: which question the caller must ask about a readable `owner`. */
export function evaluateLivenessScope(
  owner: OwnerIdentity,
  local: LocalLivenessScope,
  tokenUtc: number | null = null,
): "unknown" | "need_earlier_boot_check" | "need_pid_probe" {
  const linux = local.platform === "linux";
  const windows = local.platform === "win32";
  if (
    owner.host !== local.host ||
    owner.machine_id !== local.machineId ||
    owner.pidns !== local.pidns ||
    (linux && local.pidns === null) ||
    (windows && local.machineId === null)
  ) {
    return "unknown";
  }
  if (windows) {
    return "need_pid_probe";
  }
  if (owner.boot_id === null || local.bootId === null) {
    return "unknown";
  }
  if (owner.boot_id !== local.bootId) {
    const proofIsPossible =
      local.machineId !== null &&
      !GENERIC_HOST_NAMES.has(local.host.toLowerCase()) &&
      (!linux || local.pidns === INITIAL_PIDNS) &&
      tokenUtc !== null;
    return proofIsPossible ? "need_earlier_boot_check" : "unknown";
  }
  if (linux && (local.timens === null || owner.timens !== (local.timens || null))) {
    return "unknown";
  }
  return owner.pid <= MAX_POSIX_PID ? "need_pid_probe" : "unknown";
}

export function evaluateEarlierBoot(params: {
  readonly isVerifiedLocalFs: boolean;
  readonly bootTimeUtc: number | null;
  readonly tokenUtc: number | null;
}): "dead" | "unknown" {
  const { isVerifiedLocalFs, bootTimeUtc, tokenUtc } = params;
  if (!isVerifiedLocalFs || bootTimeUtc === null || tokenUtc === null) {
    return "unknown";
  }
  return tokenUtc < bootTimeUtc - EARLIER_BOOT_MARGIN_S ? "dead" : "unknown";
}

/** Compare the start time of a live process with the recorded one. */
export function evaluatePidProbe(
  platform: PlatformOs,
  state: "alive" | "dead" | "unknown",
  actualStart: number | null,
  expectedStart: number | null,
): PidIdentityVerdict {
  if (state !== "alive") {
    return state === "dead" ? "dead" : null;
  }
  if (expectedStart === null || actualStart === null) {
    return "unverified";
  }
  const tolerance = platform === "linux" ? 0 : START_TOLERANCE_MS;
  if (Math.abs(expectedStart - actualStart) <= tolerance) {
    return "verified";
  }
  return expectedStart < actualStart ? "dead" : null;
}
