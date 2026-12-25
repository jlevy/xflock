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
export const MAX_OWNER_BYTES = 65_536;

const LOCK_FORMAT_MAJOR = 1;
const MAX_TEXT_FIELD_CHARS = 255;
export const UNKNOWN_HOST_FALLBACK = "(none)";
const LOCKTMP_SUFFIX = ".locktmp";
export const UNSUPPORTED_FORMAT_DETAIL = "unsupported lock format";
export const CROSS_USER_HINT =
  "every process sharing a lock must run as the same user, or share a group with " +
  "umask 002 on a setgid, non-sticky parent directory";
export const REFERENCE_URL = "https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md";

const MAX_POSIX_PID = 0x7fff_ffff;
const MAX_WIN_PID = 0xffff_ffff;
const MAX_WIN_PID_BIGINT = 0xffff_ffffn;
const MAX_START_TICKS = 0xffff_ffff_ffff_ffffn;

const CREATE_TIME_TOLERANCE_S = 1.0;
const BOOT_FALLBACK_TOLERANCE_S = 5;
const EARLIER_BOOT_MARGIN_S = 60.0;
const BOOT_PREFIX = "boot:";
export const INITIAL_PIDNS = "pid:[4026531836]";
export const TIMENS_UNSUPPORTED = "";

export const MACHINE_ID_HMAC_MESSAGE = Buffer.from("xflock/v1.0 machine_id", "ascii");
export const MACHINE_ID_HEX_CHARS = 32;

const MAX_JSON_DEPTH = 128;
const MAX_TIMEOUT_MS = 86_400_000 * 365 * 100; // 100 years in ms

const LOCK_FORMAT_RE = /^xflock\/v([1-9][0-9]{0,8})\.([0-9]{1,9})$/;
const WINDOWS_RESERVED_CHAR_RE = /[:<>"|?*]/;
const WINDOWS_RESERVED_NAME_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *(?:\.|$)/i;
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
const WIN_DRIVE_FIXED = 3;

export type PlatformOs = "linux" | "darwin" | "win32" | "other";
export type PidIdentityVerdict = "verified" | "unverified" | "dead" | null;
export type LockHolderState = "running" | "contended" | "unknown" | "dead" | "invalid";

export interface OwnerIdentity {
  readonly host: string;
  readonly pid: number;
  readonly machine_id: string | null;
  readonly boot_id: string | null;
  readonly pidns: string | null;
  readonly timens: string | null;
  readonly start_ticks: bigint | null;
  readonly create_time: number | null;
}

export interface OwnerRecord {
  readonly format: string;
  readonly token: string;
  readonly lock_name?: string;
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
    } else if (isForbiddenTextCodePoint(cp)) {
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

function parseFormatVersion(raw: unknown): readonly [number, number] | null {
  if (typeof raw !== "string") {
    return null;
  }
  const m = LOCK_FORMAT_RE.exec(raw);
  if (m === null) {
    return null;
  }
  const major = Number(m[1]);
  const minor = Number(m[2]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor)) {
    return null;
  }
  return [major, minor];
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

function isForbiddenTextCodePoint(cp: number): boolean {
  return (
    cp <= 0x1f ||
    (cp >= 0x7f && cp <= 0x9f) ||
    (cp >= 0xd800 && cp <= 0xdfff) ||
    cp === 0x061c ||
    cp === 0x200e ||
    cp === 0x200f ||
    cp === 0x2028 ||
    cp === 0x2029 ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069)
  );
}

/**
 * Bounded text (`XF-NAM-01`): at most 255 Unicode scalar values (code points, never UTF-16
 * code units) with none of the fixed forbidden control, surrogate, separator, or bidi code points.
 */
export function isTextField(raw: unknown, allowEmpty: boolean): raw is string {
  if (typeof raw !== "string") {
    return false;
  }
  let cpCount = 0;
  for (const ch of raw) {
    cpCount += 1;
    if (cpCount > MAX_TEXT_FIELD_CHARS) {
      return false;
    }
    const cp = ch.codePointAt(0)!;
    if (isForbiddenTextCodePoint(cp)) {
      return false;
    }
  }
  return allowEmpty || cpCount > 0;
}

export function optionalTextOrNone(raw: string | null | undefined): string | null {
  return raw !== null && raw !== undefined && isTextField(raw, false) ? raw : null;
}

function foldLocktmpCase(value: string): string {
  let out = "";
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0x41 && cp <= 0x5a) {
      out += String.fromCharCode(cp + 32);
    } else if (cp === 0x212a) {
      out += "k";
    } else {
      out += ch;
    }
  }
  return out;
}

export function isValidLockName(raw: unknown): raw is string {
  if (!isTextField(raw, false)) {
    return false;
  }
  if (raw === "." || raw === ".." || raw.includes("/") || raw.includes("\\")) {
    return false;
  }
  if (raw.endsWith(".") || raw.endsWith(" ")) {
    return false;
  }
  if (WINDOWS_RESERVED_CHAR_RE.test(raw)) {
    return false;
  }
  if (WINDOWS_RESERVED_NAME_RE.test(raw)) {
    return false;
  }
  return !(raw.startsWith(".") && foldLocktmpCase(raw).endsWith(LOCKTMP_SUFFIX));
}

/**
 * Whether `drive` is one such as `1:`. Windows can define those, but `node:fs` takes only a letter
 * for a drive, so it would look for such a path below the working directory.
 */
function isUnopenableDrive(drive: string): boolean {
  return drive[1] === ":" && !/^[A-Za-z]/.test(drive);
}

/** Split the working directory into its drive or share and the path below that. */
function winWorkingDir(cwd: string): readonly [string, string] {
  const [drive, root, rest] = winSplitRoot(cwd.replaceAll("/", "\\"));
  // A bare share (`\\server\share`) is its own root. `C:` alone names no directory.
  if (
    drive.length === 0 ||
    (root.length === 0 && !drive.startsWith("\\\\")) ||
    isUnopenableDrive(drive)
  ) {
    throw new RangeError(
      `cannot anchor a relative lock path to the working directory ${reprString(cwd)}: ` +
        `it has no drive letter or share; pass an absolute lock path`,
    );
  }
  return [drive, rest.replace(/\\+$/, "")];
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
  if (baseName.length === 0 || baseName === "." || baseName === "..") {
    throw new RangeError(`invalid lock path name: ${reprString(lockPath)}`);
  }
  if (!isValidLockName(baseName)) {
    throw new RangeError(
      `invalid lock path name: ${reprString(lockPath)} (the final component must be at most ` +
        `${MAX_TEXT_FIELD_CHARS} characters with no control, line or paragraph separator, or ` +
        `bidirectional formatting characters, none of / \\ : < > " | ? *, no trailing '.' or ' ', ` +
        `no Windows reserved device name, and must not match the reserved ` +
        `'.<name>${LOCKTMP_SUFFIX}' administration-directory pattern in any letter case)`,
    );
  }
  if (isUnopenableDrive(drive)) {
    throw new RangeError(
      `unsupported lock path: ${reprString(lockPath)} ` +
        `(Node.js can open only a drive whose name is a letter)`,
    );
  }
  // Node.js encodes an unpaired surrogate as U+FFFD, which names another directory.
  if (/\p{Surrogate}/u.test(lockPath)) {
    throw new RangeError(
      `unsupported lock path: ${reprString(lockPath)} ` +
        `(the name of a parent directory has an unpaired surrogate)`,
    );
  }
  if (root.length > 0 && (!win || drive.length > 0)) {
    return trimmed;
  }

  const base = typeof cwd === "function" ? cwd() : cwd;
  if (!win) {
    return `${base.replace(/\/+$/, "")}/${rest.replace(/^(?:\.\/+)+/, "")}`;
  }
  const [cwdDrive, cwdRest] = winWorkingDir(base);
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

// ---- Zero-Dependency Strict RFC 8259 JSON Parser with Exact `bigint` Integers ----

type JsonValue =
  | { readonly kind: "null" }
  | { readonly kind: "boolean"; readonly value: boolean }
  | { readonly kind: "string"; readonly value: string }
  | {
      readonly kind: "int";
      readonly raw: string;
      readonly bigintValue: bigint | null;
      readonly numberValue: number;
    }
  | { readonly kind: "float"; readonly raw: string; readonly numberValue: number }
  | { readonly kind: "array"; readonly items: JsonValue[] }
  | { readonly kind: "object"; readonly entries: Map<string, JsonValue> };

class JsonParseError extends Error {}

const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class StrictRfc8259Parser {
  private readonly src: string;
  private pos = 0;

  constructor(src: string) {
    this.src = src;
  }

  parseRoot(): JsonValue {
    this.skipWs();
    const val = this.parseValue(0);
    this.skipWs();
    if (this.pos !== this.src.length) {
      throw new JsonParseError("trailing characters after JSON value");
    }
    return val;
  }

  private skipWs(): void {
    while (this.pos < this.src.length) {
      const code = this.src.charCodeAt(this.pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number): JsonValue {
    if (depth > MAX_JSON_DEPTH) {
      throw new JsonParseError("JSON nesting depth exceeded");
    }
    if (this.pos >= this.src.length) {
      throw new JsonParseError("unexpected end of JSON input");
    }
    const ch = this.src.charCodeAt(this.pos);
    if (ch === 0x7b) {
      return this.parseObject(depth + 1);
    }
    if (ch === 0x5b) {
      return this.parseArray(depth + 1);
    }
    if (ch === 0x22) {
      return { kind: "string", value: this.parseString() };
    }
    if (ch === 0x74) {
      this.expectLiteral("true");
      return { kind: "boolean", value: true };
    }
    if (ch === 0x66) {
      this.expectLiteral("false");
      return { kind: "boolean", value: false };
    }
    if (ch === 0x6e) {
      this.expectLiteral("null");
      return { kind: "null" };
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return this.parseNumber();
    }
    throw new JsonParseError(`unexpected token at position ${this.pos}`);
  }

  private expectLiteral(lit: string): void {
    if (!this.src.startsWith(lit, this.pos)) {
      throw new JsonParseError(`expected ${lit} at position ${this.pos}`);
    }
    this.pos += lit.length;
  }

  private parseObject(depth: number): JsonValue {
    if (depth > MAX_JSON_DEPTH) {
      throw new JsonParseError("JSON nesting depth exceeded");
    }
    this.pos += 1; // '{'
    const entries = new Map<string, JsonValue>();
    this.skipWs();
    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x7d) {
      this.pos += 1;
      return { kind: "object", entries };
    }
    for (;;) {
      this.skipWs();
      if (this.pos >= this.src.length || this.src.charCodeAt(this.pos) !== 0x22) {
        throw new JsonParseError(`expected string key at position ${this.pos}`);
      }
      const key = this.parseString();
      // Resolving a repeated name by position would let two readers see different values.
      if (entries.has(key)) {
        throw new JsonParseError("duplicate JSON member name");
      }
      this.skipWs();
      if (this.pos >= this.src.length || this.src.charCodeAt(this.pos) !== 0x3a) {
        throw new JsonParseError(`expected ':' at position ${this.pos}`);
      }
      this.pos += 1;
      this.skipWs();
      const val = this.parseValue(depth);
      entries.set(key, val);
      this.skipWs();
      if (this.pos >= this.src.length) {
        throw new JsonParseError("unterminated JSON object");
      }
      const sep = this.src.charCodeAt(this.pos);
      if (sep === 0x7d) {
        this.pos += 1;
        return { kind: "object", entries };
      }
      if (sep === 0x2c) {
        this.pos += 1;
        continue;
      }
      throw new JsonParseError(`expected ',' or '}' at position ${this.pos}`);
    }
  }

  private parseArray(depth: number): JsonValue {
    if (depth > MAX_JSON_DEPTH) {
      throw new JsonParseError("JSON nesting depth exceeded");
    }
    this.pos += 1; // '['
    const items: JsonValue[] = [];
    this.skipWs();
    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x5d) {
      this.pos += 1;
      return { kind: "array", items };
    }
    for (;;) {
      this.skipWs();
      items.push(this.parseValue(depth));
      this.skipWs();
      if (this.pos >= this.src.length) {
        throw new JsonParseError("unterminated JSON array");
      }
      const sep = this.src.charCodeAt(this.pos);
      if (sep === 0x5d) {
        this.pos += 1;
        return { kind: "array", items };
      }
      if (sep === 0x2c) {
        this.pos += 1;
        continue;
      }
      throw new JsonParseError(`expected ',' or ']' at position ${this.pos}`);
    }
  }

  private parseString(): string {
    this.pos += 1; // '"'
    let out = "";
    let chunkStart = this.pos;
    while (this.pos < this.src.length) {
      const code = this.src.charCodeAt(this.pos);
      if (code === 0x22) {
        out += this.src.slice(chunkStart, this.pos);
        this.pos += 1;
        return out;
      }
      if (code < 0x20) {
        throw new JsonParseError(`unescaped control character at position ${this.pos}`);
      }
      if (code === 0x5c) {
        out += this.src.slice(chunkStart, this.pos);
        this.pos += 1;
        if (this.pos >= this.src.length) {
          throw new JsonParseError("unterminated escape sequence");
        }
        const esc = this.src.charCodeAt(this.pos);
        this.pos += 1;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            if (this.pos + 4 > this.src.length) {
              throw new JsonParseError("incomplete \\uXXXX escape");
            }
            const hex = this.src.slice(this.pos, this.pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new JsonParseError(`invalid \\uXXXX escape: ${hex}`);
            }
            out += String.fromCharCode(parseInt(hex, 16));
            this.pos += 4;
            break;
          }
          default:
            throw new JsonParseError(`invalid escape sequence at position ${this.pos - 1}`);
        }
        chunkStart = this.pos;
        continue;
      }
      this.pos += 1;
    }
    throw new JsonParseError("unterminated JSON string");
  }

  private parseNumber(): JsonValue {
    const start = this.pos;
    let isFloat = false;
    if (this.src.charCodeAt(this.pos) === 0x2d) {
      this.pos += 1;
    }
    if (this.pos >= this.src.length) {
      throw new JsonParseError("incomplete JSON number");
    }
    const firstDigit = this.src.charCodeAt(this.pos);
    if (firstDigit === 0x30) {
      this.pos += 1;
      if (
        this.pos < this.src.length &&
        this.src.charCodeAt(this.pos) >= 0x30 &&
        this.src.charCodeAt(this.pos) <= 0x39
      ) {
        throw new JsonParseError("leading zero in JSON number");
      }
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      this.pos += 1;
      while (
        this.pos < this.src.length &&
        this.src.charCodeAt(this.pos) >= 0x30 &&
        this.src.charCodeAt(this.pos) <= 0x39
      ) {
        this.pos += 1;
      }
    } else {
      throw new JsonParseError("expected digit in JSON number");
    }

    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x2e) {
      isFloat = true;
      this.pos += 1;
      const fracStart = this.pos;
      while (
        this.pos < this.src.length &&
        this.src.charCodeAt(this.pos) >= 0x30 &&
        this.src.charCodeAt(this.pos) <= 0x39
      ) {
        this.pos += 1;
      }
      if (this.pos === fracStart) {
        throw new JsonParseError("expected digit after decimal point");
      }
    }

    if (
      this.pos < this.src.length &&
      (this.src.charCodeAt(this.pos) === 0x65 || this.src.charCodeAt(this.pos) === 0x45)
    ) {
      isFloat = true;
      this.pos += 1;
      if (
        this.pos < this.src.length &&
        (this.src.charCodeAt(this.pos) === 0x2b || this.src.charCodeAt(this.pos) === 0x2d)
      ) {
        this.pos += 1;
      }
      const expStart = this.pos;
      while (
        this.pos < this.src.length &&
        this.src.charCodeAt(this.pos) >= 0x30 &&
        this.src.charCodeAt(this.pos) <= 0x39
      ) {
        this.pos += 1;
      }
      if (this.pos === expStart) {
        throw new JsonParseError("expected digit in exponent");
      }
    }

    const raw = this.src.slice(start, this.pos);
    if (isFloat) {
      return { kind: "float", raw, numberValue: Number(raw) };
    }
    const bigintValue = raw.length <= 25 ? BigInt(raw) : null;
    return { kind: "int", raw, bigintValue, numberValue: Number(raw) };
  }
}

function validateJsonOwner(val: JsonValue | undefined): OwnerIdentity | null {
  if (val?.kind !== "object") {
    return null;
  }
  const map = val.entries;

  const rawHost = map.get("host");
  if (rawHost?.kind !== "string" || !isTextField(rawHost.value, false)) {
    return null;
  }

  const rawPid = map.get("pid");
  if (
    rawPid?.kind !== "int" ||
    rawPid.bigintValue === null ||
    rawPid.bigintValue < 1n ||
    rawPid.bigintValue > MAX_WIN_PID_BIGINT
  ) {
    return null;
  }

  const readOptText = (key: string): { ok: true; value: string | null } | { ok: false } => {
    const v = map.get(key);
    if (v === undefined || v.kind === "null") {
      return { ok: true, value: null };
    }
    if (v.kind === "string" && isTextField(v.value, false)) {
      return { ok: true, value: v.value };
    }
    return { ok: false };
  };

  const machineId = readOptText("machine_id");
  const bootId = readOptText("boot_id");
  const pidns = readOptText("pidns");
  const timens = readOptText("timens");
  if (!machineId.ok || !bootId.ok || !pidns.ok || !timens.ok) {
    return null;
  }

  let createTime: number | null = null;
  const rawCt = map.get("create_time");
  if (rawCt !== undefined && rawCt.kind !== "null") {
    if (rawCt.kind !== "int" && rawCt.kind !== "float") {
      return null;
    }
    if (!isValidCreateTime(rawCt.numberValue)) {
      return null;
    }
    createTime = rawCt.numberValue;
  }

  let startTicks: bigint | null = null;
  const rawTicks = map.get("start_ticks");
  if (rawTicks !== undefined && rawTicks.kind !== "null") {
    if (
      rawTicks.kind !== "int" ||
      rawTicks.bigintValue === null ||
      rawTicks.bigintValue < 0n ||
      rawTicks.bigintValue > MAX_START_TICKS
    ) {
      return null;
    }
    startTicks = rawTicks.bigintValue;
  }

  return {
    host: rawHost.value,
    pid: Number(rawPid.bigintValue),
    machine_id: machineId.value,
    boot_id: bootId.value,
    pidns: pidns.value,
    timens: timens.value,
    start_ticks: startTicks,
    create_time: createTime,
  };
}

export function parseOwnerRecordWithDetail(
  raw: Uint8Array,
  options?: {
    readonly filename?: string;
    readonly filenameToken?: string | null;
  },
): ParseOwnerRecordResult {
  const filename = options?.filename ?? "owner record";
  const filenameToken = options?.filenameToken ?? null;

  if (raw.byteLength > MAX_OWNER_BYTES) {
    return { info: null, detail: `${filename} exceeds max size` };
  }

  let decodedText: string;
  try {
    decodedText = STRICT_UTF8_DECODER.decode(raw);
  } catch {
    return { info: null, detail: `invalid ${filename}` };
  }

  let root: JsonValue;
  try {
    root = new StrictRfc8259Parser(decodedText).parseRoot();
  } catch {
    return { info: null, detail: `invalid ${filename}` };
  }

  if (root.kind !== "object") {
    return { info: null, detail: `invalid ${filename}` };
  }
  const map = root.entries;

  const rawFmt = map.get("format");
  const parsedFmt = rawFmt?.kind === "string" ? parseFormatVersion(rawFmt.value) : null;
  if (parsedFmt === null) {
    if (rawFmt?.kind === "string" && rawFmt.value.length > 0) {
      const cps = Array.from(rawFmt.value);
      const shown = cps.length <= 64 ? rawFmt.value : `${cps.slice(0, 61).join("")}...`;
      return { info: null, detail: `${UNSUPPORTED_FORMAT_DETAIL} ${reprString(shown)}` };
    }
    return { info: null, detail: `missing or invalid lock format in ${filename}` };
  }
  if (parsedFmt[0] !== LOCK_FORMAT_MAJOR) {
    const fmtStr = rawFmt?.kind === "string" ? rawFmt.value : "";
    return { info: null, detail: `${UNSUPPORTED_FORMAT_DETAIL} ${reprString(fmtStr)}` };
  }

  const rawTok = map.get("token");
  if (rawTok?.kind !== "string" || !isValidToken(rawTok.value)) {
    return { info: null, detail: `invalid token in ${filename}` };
  }
  if (filenameToken !== null && rawTok.value !== filenameToken) {
    return { info: null, detail: `token mismatch in ${filename}` };
  }

  const owner = validateJsonOwner(map.get("owner"));
  if (owner === null) {
    return { info: null, detail: `invalid owner in ${filename}` };
  }

  const rawLockName = map.get("lock_name");
  const info: OwnerRecord =
    rawLockName?.kind === "string"
      ? {
          format: rawFmt?.kind === "string" ? rawFmt.value : LOCK_FORMAT_VERSION,
          token: rawTok.value,
          lock_name: rawLockName.value,
          owner,
        }
      : {
          format: rawFmt?.kind === "string" ? rawFmt.value : LOCK_FORMAT_VERSION,
          token: rawTok.value,
          owner,
        };

  return { info, detail: "" };
}

export function parseOwnerRecord(
  raw: Uint8Array,
  filenameToken: string | null = null,
): OwnerRecord | null {
  return parseOwnerRecordWithDetail(raw, { filenameToken }).info;
}

/**
 * Deterministic UTF-8 owner-record JSON serializer with sorted keys and exact
 * `bigint` integer serialization (never loses precision for `u64 > 2^53 - 1`).
 */
export function serializeOwnerRecord(record: OwnerRecord): Uint8Array {
  const o = record.owner;
  const ctJson =
    o.create_time !== null && Number.isFinite(o.create_time) ? String(o.create_time) : "null";
  const ticksJson = o.start_ticks !== null ? o.start_ticks.toString() : "null";
  const pidJson = Math.trunc(o.pid).toString();
  const ownerJson =
    "{" +
    `"boot_id":${JSON.stringify(o.boot_id)},` +
    `"create_time":${ctJson},` +
    `"host":${JSON.stringify(o.host)},` +
    `"machine_id":${JSON.stringify(o.machine_id)},` +
    `"pid":${pidJson},` +
    `"pidns":${JSON.stringify(o.pidns)},` +
    `"start_ticks":${ticksJson},` +
    `"timens":${JSON.stringify(o.timens)}` +
    "}";

  const parts: string[] = [`"format":${JSON.stringify(record.format)}`];
  if (record.lock_name !== undefined) {
    parts.push(`"lock_name":${JSON.stringify(record.lock_name)}`);
  }
  parts.push(`"owner":${ownerJson}`);
  parts.push(`"token":${JSON.stringify(record.token)}`);
  return Buffer.from(`{${parts.join(",")}}`, "utf-8");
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

export function winDriveRoot(rawPath: string): string | null {
  const upper = rawPath.toUpperCase();
  if (
    upper.startsWith("\\\\?\\UNC\\") ||
    upper.startsWith("\\\\.\\UNC\\") ||
    upper.startsWith("//?/UNC/") ||
    upper.startsWith("//./UNC/")
  ) {
    return null;
  }
  let raw = rawPath;
  if (
    raw.startsWith("\\\\?\\") ||
    raw.startsWith("\\\\.\\") ||
    raw.startsWith("//?/") ||
    raw.startsWith("//./")
  ) {
    raw = raw.slice(4);
  }
  if (raw.startsWith("\\\\") || raw.startsWith("//")) {
    return null;
  }
  if (raw.length >= 2) {
    const c0 = raw.charCodeAt(0);
    const isAsciiAlpha = (c0 >= 0x41 && c0 <= 0x5a) || (c0 >= 0x61 && c0 <= 0x7a);
    if (isAsciiAlpha && raw[1] === ":") {
      if (raw.length === 2 || raw[2] === "\\" || raw[2] === "/") {
        return `${raw[0]!.toUpperCase()}:\\`;
      }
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

/**
 * The rule for Windows, for the shared vectors only. Pure Node cannot ask for the drive type, so
 * `isVerifiedLocalFilesystem` is always `false` there.
 */
export function isWindowsLocalFs(driveRoot: string | null, driveType: number | null): boolean {
  return driveRoot !== null && driveType === WIN_DRIVE_FIXED;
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
    !isTextField(params.host, false) ||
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
  if (!isTextField(local.host, false)) {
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
