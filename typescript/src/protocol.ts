// Port of Python: python/src/xflock/_protocol.py
/**
 * Layer 0 (`xflock/v1.0` wire protocol): public types/constants, strict RFC 8259
 * `bigint` JSON parser, token grammar, bounded text/path validation, HMAC-SHA256
 * machine-ID derivation, Linux `/proc` & `mountinfo` parsers, local-FS allow-lists,
 * and two-stage lazy pure Rule 6 liveness evaluator.
 *
 * Zero internal `xflock` imports.
 */

import { createHmac, randomBytes } from "node:crypto";

export const DEFAULT_LOCK_TIMEOUT_MS = 30_000;
export const DEFAULT_LOCK_POLL_INTERVAL_MS = 50;
export const LOCK_OWNER_FILE_PREFIX = "owner-";
export const LOCK_FORMAT_VERSION = "xflock/v1.0";
export const SIDECAR_RETENTION_S = 300.0;
export const MAX_OWNER_BYTES = 4096;

const RECORD_VERSION = 1;
const LOCKTMP_SUFFIX = ".locktmp";
export const UNSUPPORTED_FORMAT_DETAIL = "unsupported lock format";
export const CROSS_USER_HINT =
  "every process sharing a lock must run as the same user, or share a group with " +
  "umask 002 on a setgid, non-sticky parent directory";
export const REFERENCE_URL = "https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md";

const MAX_POSIX_PID = 0x7fff_ffff;
const MAX_WIN_PID = 0xffff_ffff;
const MAX_START_TICKS = 0xffff_ffff_ffff_ffffn;

const CREATE_TIME_TOLERANCE_S = 1.0;
const BOOT_FALLBACK_TOLERANCE_S = 5;
const EARLIER_BOOT_MARGIN_S = 60.0;
const BOOT_PREFIX = "boot:";
export const INITIAL_PIDNS = "pid:[4026531836]";
export const TIMENS_UNSUPPORTED = "";

export const MACHINE_ID_HMAC_MESSAGE = Buffer.from("xflock/v1.0 machine_id", "ascii");
export const MACHINE_ID_HEX_CHARS = 32;

const MAX_TIMEOUT_MS = 86_400_000 * 365 * 100; // 100 years in ms

// One pattern per text field of a record. A value that is unknown is `null`.
const HOST_RE = /^[A-Za-z0-9._-]{1,255}$/;
const RECORD_TEXT_FIELDS = {
  host: HOST_RE,
  machine_id: /^[0-9a-f]{32}$/,
  boot_id: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  pidns: /^pid:\[[0-9]{1,10}\]$/,
  timens: /^time:\[[0-9]{1,10}\]$/,
} as const;
const LOCK_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$(?<!\.)/;
const WINDOWS_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i;
const GENERATED_TOKEN_PAT = "[0-9]{8}T[0-9]{6}Z-[0-9]{6}-[0-9a-z]{1,24}";
const GENERATED_TOKEN_RE = new RegExp(`^${GENERATED_TOKEN_PAT}$`);
export const OWNER_FILE_RE = new RegExp(`^owner-(${GENERATED_TOKEN_PAT})\\.json$`);
export const STAGE_ENTRY_RE = new RegExp(`^stage-(${GENERATED_TOKEN_PAT})$`);
export const RETIRE_ENTRY_RE = new RegExp(`^retire-(${GENERATED_TOKEN_PAT})\\.json$`);
export const CLEAN_ENTRY_RE = new RegExp(`^clean-(${GENERATED_TOKEN_PAT})$`);

export const EXACT_BOOT_ID_RE =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const GENERIC_HOST_NAMES: ReadonlySet<string> = new Set([
  "localhost",
  "localhost.localdomain",
  "localhost6",
  "localhost6.localdomain6",
  "(none)",
]);
const LINUX_MACHINE_ID_RE = /^[0-9a-f]{32}$/;
// The grammar of `/proc` text is in "Text from `/proc`" in `conformance/fs-policy-matrix.md`.
const PROC_FIELD_RE = /[^ \t\n]+/g;
const PROC_NUMBER_RE = /^(?:0|[1-9][0-9]{0,19})$/;
// 15 digits at most, so that every implementation can hold the value in a native integer.
const BOOT_SECONDS_RE = /^(?:0|[1-9][0-9]{0,14})$/;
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
export type LockHolderState = "running" | "contended" | "unknown" | "dead" | "invalid";

export interface OwnerIdentity {
  readonly host: string | null;
  readonly pid: number;
  readonly machine_id: string | null;
  readonly boot_id: string | null;
  readonly pidns: string | null;
  readonly timens: string | null;
  readonly start_ticks: bigint | null;
  readonly create_time: number | null;
}

interface OwnerRecord {
  readonly token: string;
  readonly owner: OwnerIdentity;
}

interface ParseOwnerRecordResult {
  readonly info: OwnerRecord | null;
  readonly detail: string;
}

type LockInspectionKind =
  "absent" | "empty" | "valid" | "unread" | "not_a_dir" | "unexpected" | "io_error";

export interface LockInspection {
  readonly kind: LockInspectionKind;
  readonly dev: number;
  readonly ino: bigint;
  readonly mtime: number;
  readonly info: OwnerRecord | null;
  readonly ownerFile: string | null;
  readonly detail: string;
  readonly uid: number;
  readonly gid: number;
}

export function makeLockInspection(
  kind: LockInspectionKind,
  overrides?: Partial<Omit<LockInspection, "kind">>,
): LockInspection {
  return {
    kind,
    dev: overrides?.dev ?? 0,
    ino: overrides?.ino ?? 0n,
    mtime: overrides?.mtime ?? 0,
    info: overrides?.info ?? null,
    ownerFile: overrides?.ownerFile ?? null,
    detail: overrides?.detail ?? "",
    uid: overrides?.uid ?? -1,
    gid: overrides?.gid ?? -1,
  };
}

export function inspectionToken(insp: LockInspection): string | null {
  return insp.info?.token ?? null;
}

export function inspectionOwner(insp: LockInspection): OwnerIdentity | null {
  return insp.info?.owner ?? null;
}

/**
 * Raised when a lock cannot be acquired within the requested timeout.
 */
export class LockTimeoutError extends Error {
  override readonly name = "LockTimeoutError";
  readonly lockPath: string;
  readonly holderToken: string | null;
  readonly holderState: LockHolderState;

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly holderToken?: string | null;
      readonly holderState?: LockHolderState;
    },
  ) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
    this.lockPath = options.lockPath;
    this.holderToken = options.holderToken ?? null;
    this.holderState = options.holderState ?? "unknown";
  }
}

/**
 * Raised on normal exit from `withXflock` / `withXflockSync` when the lock was
 * no longer held by this acquisition at release time.
 */
export class LockLostError extends Error {
  override readonly name = "LockLostError";
  readonly lockPath: string;
  readonly token: string;

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly token: string;
    },
  ) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
    this.lockPath = options.lockPath;
    this.token = options.token;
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

export function locktmpDir(lockPath: string, win: boolean = HOST_WIN): string {
  const [parent, base] = splitParentAndBase(lockPath, win);
  return joinChildPath(parent, `.${base}${LOCKTMP_SUFFIX}`, win);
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

/** Whether `raw` is a node name that a record can hold. */
export function isHost(raw: unknown): raw is string {
  return typeof raw === "string" && HOST_RE.test(raw);
}

/** A small alphabet that means the same name on every system and server (`XF-NAM-02`). */
export function isValidLockName(raw: string): boolean {
  return LOCK_NAME_RE.test(raw) && !WINDOWS_DEVICE_RE.test(raw);
}

/**
 * An absolute Windows path, written with `\`. A `:` may only follow the letter of the drive: Windows
 * can define a drive such as `1:`, but `node:fs` takes that for a name in the working directory.
 * A path that starts with `\\.\` names a device.
 */
const WIN_PATH_RE = /^(?:(?:\\\\\?\\)?[A-Za-z]:\\|\\\\(?!\\*\.\\))[^:]*$/;

/** Anchor a Windows path that has no drive, or no root, to the working directory. */
function anchorWinPath(
  lockPath: string,
  [drive, root, rest]: readonly [string, string, string],
  cwd: string,
): string {
  const base = cwd.replaceAll("/", "\\");
  if (!WIN_PATH_RE.test(base)) {
    throw new RangeError(
      `unsupported lock path: ${reprString(lockPath)} (the working directory ${reprString(base)} ` +
        `is not an absolute path on a share or on a drive with a letter from A to Z)`,
    );
  }
  const [cwdDrive, , cwdRest] = winSplitRoot(base.replace(/\\+$/, ""));
  if (root.length > 0) {
    return `${cwdDrive}\\${rest}`;
  }
  if (drive.length > 0 && drive.toUpperCase() !== cwdDrive.toUpperCase()) {
    throw new RangeError(
      `unsupported cross-drive relative lock path: ${reprString(lockPath)} ` +
        `(specify an absolute path such as ${drive.toUpperCase()}\\...)`,
    );
  }
  const relative = rest.replace(/^(?:\.\\+)+/, "");
  return cwdRest.length > 0 ? `${cwdDrive}\\${cwdRest}\\${relative}` : `${cwdDrive}\\${relative}`;
}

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
        `ASCII letters, digits, '_', '-' or '.', not start with '-' or '.', not end with '.', ` +
        `and not be a Windows device name such as NUL)`,
    );
  }
  // A path without a drive is checked as one on `C:`.
  if (win && !WIN_PATH_RE.test(`${drive || "C:"}\\${rest}`)) {
    throw new RangeError(
      `unsupported lock path: ${reprString(lockPath)} ` +
        `(it names a device, or has a ':' that does not follow a drive letter from A to Z)`,
    );
  }
  let absolute = trimmed;
  if (root.length === 0 || (win && drive.length === 0)) {
    const base = typeof cwd === "function" ? cwd() : cwd;
    absolute = win
      ? anchorWinPath(lockPath, [drive, root, rest], base)
      : `${base.replace(/\/+$/, "")}/${rest.replace(/^(?:\.\/+)+/, "")}`;
  }
  // Node.js encodes an unpaired surrogate as U+FFFD, which names another directory.
  if (/\p{Surrogate}/u.test(absolute)) {
    throw new RangeError(
      `unsupported lock path: ${reprString(absolute)} ` +
        `(the name of a parent directory has an unpaired surrogate)`,
    );
  }
  return absolute;
}

export function validateTiming(timeoutMs: number, pollIntervalMs: number): void {
  if (
    typeof timeoutMs !== "number" ||
    !Number.isFinite(timeoutMs) ||
    timeoutMs < 0 ||
    timeoutMs > MAX_TIMEOUT_MS
  ) {
    throw new RangeError(
      `timeoutMs must be a finite non-negative number <= ${MAX_TIMEOUT_MS}, got ${String(timeoutMs)}`,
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

export function isValidCreateTime(raw: unknown): raw is number {
  return typeof raw === "number" && Number.isFinite(raw) && raw > 0;
}

// ---- Owner Record: the Standard JSON Parser, Then One Check per Field ----

/**
 * Read an owner record. Anything that is not a record of this version or an older one is
 * unreadable, so the lock counts as held. `start` is the holder's start time in the unit of
 * this system: clock ticks since boot on Linux, milliseconds since 1970 elsewhere.
 */
export function parseOwnerRecordWithDetail(
  raw: Uint8Array,
  options?: {
    readonly filename?: string;
    readonly filenameToken?: string | null;
    readonly platform?: string;
  },
): ParseOwnerRecordResult {
  const filename = options?.filename ?? "owner record";
  const filenameToken = options?.filenameToken ?? null;
  const bad = (detail: string): ParseOwnerRecordResult => ({ info: null, detail });

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw).toString("utf8"));
  } catch {
    return bad(`invalid ${filename}`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return bad(`invalid ${filename}`);
  }
  const rec = parsed as Record<string, unknown>;
  const version = rec.xflock;
  if (!Number.isSafeInteger(version) || (version as number) < 1) {
    return bad(`invalid ${filename}`);
  }
  if ((version as number) > RECORD_VERSION) {
    return bad(`${UNSUPPORTED_FORMAT_DETAIL}: record version ${version as number}`);
  }
  const token = rec.token;
  if (!isValidToken(token)) {
    return bad(`invalid token in ${filename}`);
  }
  if (filenameToken !== null && token !== filenameToken) {
    return bad(`token mismatch in ${filename}`);
  }
  const text: Record<string, string | null> = {};
  for (const [key, pattern] of Object.entries(RECORD_TEXT_FIELDS)) {
    const value = Object.hasOwn(rec, key) ? rec[key] : undefined;
    if (value !== null && !(typeof value === "string" && pattern.test(value))) {
      return bad(`invalid owner in ${filename}`);
    }
    text[key] = value;
  }
  const pid = rec.pid;
  const start = Object.hasOwn(rec, "start") ? rec.start : undefined;
  if (!Number.isSafeInteger(pid) || (pid as number) < 1 || (pid as number) > MAX_WIN_PID) {
    return bad(`invalid owner in ${filename}`);
  }
  if (start !== null && !(Number.isSafeInteger(start) && (start as number) >= 0)) {
    return bad(`invalid owner in ${filename}`);
  }
  const linux = (options?.platform ?? process.platform) === "linux";
  const owner: OwnerIdentity = {
    host: text.host!,
    pid: pid as number,
    machine_id: text.machine_id!,
    boot_id: text.boot_id!,
    pidns: text.pidns!,
    timens: text.timens!,
    start_ticks: linux && start !== null ? BigInt(start as number) : null,
    create_time: linux || start === null ? null : (start as number) / 1000,
  };
  return { info: { token, owner }, detail: "" };
}

export function parseOwnerRecord(
  raw: Uint8Array,
  filenameToken: string | null = null,
): OwnerRecord | null {
  return parseOwnerRecordWithDetail(raw, { filenameToken }).info;
}

/** Write an owner record. A value that does not fit its field is written as `null`. */
export function serializeOwnerRecord(
  record: OwnerRecord,
  platform: string = process.platform,
): Uint8Array {
  const o = record.owner;
  const field = (key: keyof typeof RECORD_TEXT_FIELDS): string | null => {
    const raw = o[key];
    const value = key === "boot_id" && raw !== null ? raw.toLowerCase() : raw;
    return value !== null && RECORD_TEXT_FIELDS[key].test(value) ? value : null;
  };
  let start: number | null;
  if (platform === "linux") {
    start = o.start_ticks === null ? null : Number(o.start_ticks);
  } else {
    start = isValidCreateTime(o.create_time) ? Math.round(o.create_time * 1000) : null;
  }
  const rec = {
    xflock: RECORD_VERSION,
    token: record.token,
    host: field("host"),
    pid: o.pid,
    machine_id: field("machine_id"),
    boot_id: field("boot_id"),
    pidns: field("pidns"),
    timens: field("timens"),
    start: start !== null && Number.isSafeInteger(start) && start >= 0 ? start : null,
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

export function isExactBootIdForOs(value: string, platform: PlatformOs): boolean {
  if (platform === "linux" || platform === "darwin") {
    return EXACT_BOOT_ID_RE.test(value);
  }
  return false;
}

function parseBootSeconds(digits: string): number | null {
  return BOOT_SECONDS_RE.test(digits) ? Number(digits) : null;
}

/** Return `<seconds>` of a grammatical `boot:<seconds>` value, else `null`. */
function bootFallbackSeconds(bootId: string): number | null {
  return bootId.startsWith(BOOT_PREFIX) ? parseBootSeconds(bootId.slice(BOOT_PREFIX.length)) : null;
}

/**
 * Compare two boot IDs: identical strings, exact UUIDs ignoring case, or two `boot:<seconds>`
 * values within 5 s.
 */
export function bootIdsMatch(recorded: string | null, current: string | null): boolean {
  if (recorded === null || current === null) {
    return false;
  }
  if (recorded === current) {
    return true;
  }
  if (EXACT_BOOT_ID_RE.test(recorded) && EXACT_BOOT_ID_RE.test(current)) {
    return recorded.toLowerCase() === current.toLowerCase();
  }
  const recordedS = bootFallbackSeconds(recorded);
  const currentS = bootFallbackSeconds(current);
  return (
    recordedS !== null &&
    currentS !== null &&
    Math.abs(recordedS - currentS) <= BOOT_FALLBACK_TOLERANCE_S
  );
}

/** Split `/proc` text at spaces, tabs and LF only (`\s` and `trim()` have other separators too). */
function procFields(text: string): string[] {
  return text.match(PROC_FIELD_RE) ?? [];
}

/** Return the number that `field` spells as the kernel would, else `null`. */
function procNumber(field: string): bigint | null {
  const value = PROC_NUMBER_RE.test(field) ? BigInt(field) : null;
  return value === null || value > MAX_START_TICKS ? null : value;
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
      return seconds === undefined ? null : parseBootSeconds(seconds);
    }
  }
  return null;
}

interface ParsedLinuxProcStat {
  readonly alive: boolean;
  readonly createTime: number | null;
  readonly startTicks: bigint | null;
}

export function parseLinuxProcStat(
  raw: string,
  clkTck: number,
  bootTimeS: number | null,
): ParsedLinuxProcStat | null {
  const rparen = raw.lastIndexOf(")");
  const fields = procFields(raw.slice(rparen + 1));
  if (rparen < 0 || fields.length < 20) {
    return null;
  }
  const state = fields[0]!;
  if (state === "X" || state === "x") {
    return { alive: false, createTime: null, startTicks: null };
  }
  if (state === "Z") {
    const threads = procNumber(fields[17]!);
    if (threads === null) {
      return null;
    }
    if (threads <= 1n) {
      return { alive: false, createTime: null, startTicks: null };
    }
  }
  // A start time later than the recorded one proves that the PID was reused. A value that no record
  // can hold must not take part in that comparison: it would prove a live holder dead.
  const ticks = procNumber(fields[19]!);
  const ct =
    ticks !== null && bootTimeS !== null && clkTck > 0 ? bootTimeS + Number(ticks) / clkTck : null;
  return { alive: true, createTime: ct, startTicks: ticks };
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
  readonly pidns?: string | null;
  readonly bootId?: string | null;
  /** Linux only: `"time:[...]"` | `TIMENS_UNSUPPORTED` (`""`) on ENOENT | `null` on error/EACCES. */
  readonly timens?: string | null;
}

interface LivenessScopeDecision {
  readonly action: "unknown" | "need_earlier_boot_check" | "need_pid_probe";
  readonly needCreateTime: boolean;
}

export interface PidProbeOutcome {
  readonly state: "alive" | "dead" | "unknown";
  readonly actualCreateTime?: number | null;
  readonly actualStartTicks?: bigint | null;
}

export function isValidPidForOs(pid: unknown, platform: PlatformOs): pid is number {
  if (typeof pid !== "number" || !Number.isInteger(pid)) {
    return false;
  }
  const maxPid = platform === "win32" ? MAX_WIN_PID : MAX_POSIX_PID;
  return pid > 0 && pid <= maxPid;
}

export function needCreateTimeForProbe(
  platform: PlatformOs,
  options: {
    readonly expectedStartTicks: bigint | null;
    readonly expectedCreateTime: number | null;
  },
): boolean {
  return (
    platform !== "linux" ||
    (options.expectedStartTicks === null && options.expectedCreateTime !== null)
  );
}

function earlierBootPreconditionsMet(params: {
  readonly platform: PlatformOs;
  readonly host: string;
  readonly machineId: string | null;
  readonly pidns: string | null;
  readonly recordedBootId: string;
  readonly currentBootId: string;
  readonly tokenUtc: number | null;
}): boolean {
  if (
    !isHost(params.host) ||
    params.machineId === null ||
    GENERIC_HOST_NAMES.has(params.host.toLowerCase())
  ) {
    return false;
  }
  if (params.platform === "linux" && params.pidns !== INITIAL_PIDNS) {
    return false;
  }
  if (!(
    isExactBootIdForOs(params.recordedBootId, params.platform) &&
    isExactBootIdForOs(params.currentBootId, params.platform)
  )) {
    return false;
  }
  if (params.recordedBootId.toLowerCase() === params.currentBootId.toLowerCase()) {
    return false;
  }
  return params.tokenUtc !== null && Number.isFinite(params.tokenUtc);
}

export function evaluateLivenessScope(
  owner: OwnerIdentity,
  local: LocalLivenessScope,
  tokenUtc: number | null = null,
): LivenessScopeDecision {
  if (!isHost(local.host)) {
    return { action: "unknown", needCreateTime: false };
  }
  if (owner.host !== local.host || owner.machine_id !== local.machineId) {
    return { action: "unknown", needCreateTime: false };
  }
  const linux = local.platform === "linux";
  const localPidns = local.pidns ?? null;
  const recPidns = owner.pidns;
  if (linux) {
    if (recPidns === null || localPidns === null || recPidns !== localPidns) {
      return { action: "unknown", needCreateTime: false };
    }
  } else if (recPidns !== localPidns) {
    return { action: "unknown", needCreateTime: false };
  }

  if (local.platform === "win32") {
    if (local.machineId === null || !isValidPidForOs(owner.pid, local.platform)) {
      return { action: "unknown", needCreateTime: false };
    }
    return { action: "need_pid_probe", needCreateTime: true };
  }

  const localBoot = local.bootId ?? null;
  const recBoot = owner.boot_id;
  if (localBoot === null || recBoot === null) {
    return { action: "unknown", needCreateTime: false };
  }
  if (!bootIdsMatch(recBoot, localBoot)) {
    if (
      earlierBootPreconditionsMet({
        platform: local.platform,
        host: owner.host,
        machineId: local.machineId,
        pidns: localPidns,
        recordedBootId: recBoot,
        currentBootId: localBoot,
        tokenUtc,
      })
    ) {
      return { action: "need_earlier_boot_check", needCreateTime: false };
    }
    return { action: "unknown", needCreateTime: false };
  }

  if (linux) {
    const localTimens = local.timens ?? null;
    if (localTimens === null) {
      return { action: "unknown", needCreateTime: false };
    }
    const expectedTimens = localTimens === TIMENS_UNSUPPORTED ? null : localTimens;
    if (owner.timens !== expectedTimens) {
      return { action: "unknown", needCreateTime: false };
    }
  }

  if (!isValidPidForOs(owner.pid, local.platform)) {
    return { action: "unknown", needCreateTime: false };
  }
  return {
    action: "need_pid_probe",
    needCreateTime: needCreateTimeForProbe(local.platform, {
      expectedStartTicks: owner.start_ticks,
      expectedCreateTime: owner.create_time,
    }),
  };
}

export function evaluateEarlierBoot(params: {
  readonly isVerifiedLocalFs: boolean;
  readonly bootTimeUtc: number | null;
  readonly tokenUtc: number | null;
}): "dead" | "unknown" {
  if (
    !params.isVerifiedLocalFs ||
    params.bootTimeUtc === null ||
    params.tokenUtc === null ||
    !(Number.isFinite(params.bootTimeUtc) && Number.isFinite(params.tokenUtc))
  ) {
    return "unknown";
  }
  return params.tokenUtc < params.bootTimeUtc - EARLIER_BOOT_MARGIN_S ? "dead" : "unknown";
}

export function evaluatePidProbe(
  platform: PlatformOs,
  outcome: PidProbeOutcome,
  options?: {
    readonly expectedCreateTime?: number | null;
    readonly expectedStartTicks?: bigint | null;
  },
): PidIdentityVerdict {
  if (outcome.state === "unknown") {
    return null;
  }
  if (outcome.state === "dead") {
    return "dead";
  }
  const expectedTicks = options?.expectedStartTicks ?? null;
  const actualTicks = outcome.actualStartTicks ?? null;
  if (expectedTicks !== null && actualTicks !== null) {
    if (expectedTicks === actualTicks) {
      return "verified";
    }
    return expectedTicks < actualTicks ? "dead" : null;
  }
  const expectedCt = options?.expectedCreateTime ?? null;
  const actualCt = outcome.actualCreateTime ?? null;
  if (expectedCt !== null && actualCt !== null) {
    if (!(Number.isFinite(expectedCt) && Number.isFinite(actualCt))) {
      return null;
    }
    if (Math.abs(expectedCt - actualCt) <= CREATE_TIME_TOLERANCE_S) {
      return "verified";
    }
    if (platform === "linux") {
      // On Linux `actual_ct = btime + start_ticks / CLK_TCK`, and `/proc/stat` `btime`
      // shifts with forward NTP/wall-clock steps. Without `start_ticks`, a `create_time`
      // mismatch can never prove a live Linux process dead; fail closed (`null` / unknown).
      return null;
    }
    if (expectedCt < actualCt - CREATE_TIME_TOLERANCE_S) {
      return "dead";
    }
    return null;
  }
  return "unverified";
}
