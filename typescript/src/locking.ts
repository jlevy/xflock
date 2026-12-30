// Port of Python: python/src/xflock/locking.py
/**
 * Layer 3 (`xflock` core protocol): staging, inspection, unified token-named
 * retirement, dead-owner reclaim, bounded detach-first sidecar pruning, `XfLock`
 * handle, and sync + async public APIs sharing one generator-based step machine.
 *
 * Imports only `./protocol.js`, `./fs.js`, `./liveness.js`, and Node.js built-ins.
 */

import {
  FSYNC_UNSUPPORTED_CODES,
  NOFOLLOW_CODES,
  NOFOLLOW_OR_NONREG_CODES,
  OWNER_LOST_CODES,
  type RuntimeOps,
  type StatInfo,
  WIN_ERROR_DIR_NOT_EMPTY,
  WIN_RETRY_MS,
  WIN_RETRY_POLL_MS,
  type XflockErrnoError,
  anchoringCwd,
  defaultRuntimeOps,
  dropStaleDirCache,
  fsyncDirIfSupported,
  fsyncIfSupported,
  getAbortReason,
  getErrnoCode,
  getWinError,
  isEremoteioError,
  isErrnoError,
  isExistsError,
  isLinuxFuseMount,
  isLinuxSmbFilesystem,
  isLinuxSmbTransientError,
  isNotDirError,
  isNotFoundError,
  isPermissionError,
  isSymlinkOrReparsePoint,
  isVerifiedLocalFilesystem,
  isWindowsSharingError,
  makeErrnoError,
  mayLookInto,
  readRegularFile,
  renameNoReplace,
  revalidateParentDir,
  throwIfAborted,
  touchDirNofollow,
  touchOwnerFileBestEffort,
} from "./fs.js";
import { buildOwnerIdentity, probeOwnerLivenessVerdict } from "./liveness.js";
import {
  CLEAN_ENTRY_RE,
  CROSS_USER_HINT,
  DEFAULT_LOCK_POLL_INTERVAL_MS,
  DEFAULT_LOCK_TIMEOUT_MS,
  HELD_DIR_NAME,
  INIT_ENTRY_RE,
  InvalidLockContainerError,
  type LivenessVerdict,
  type LockHolderState,
  type LockInfo,
  type LockInspection,
  type LockInvalidReason,
  LockLostError,
  type LockOwnerLiveness,
  LockTimeoutError,
  LockWrongProcessError,
  MARKER_FILE_NAME,
  MAX_INSPECT_FOREIGN_ENTRIES,
  MAX_OWNER_BYTES,
  OWNER_FILE_RE,
  REFERENCE_URL,
  RETIRE_ENTRY_RE,
  SIDECAR_RETENTION_S,
  STAGE_ENTRY_RE,
  UNSUPPORTED_FORMAT_DETAIL,
  XfLockError,
  baseNamePath,
  compareUnicodeScalar,
  heldDir,
  inspectionOwner,
  inspectionToken,
  isValidToken,
  joinChildPath,
  makeLockInspection,
  markerFile,
  newLockToken,
  ownerFilename,
  ownerRecordToPublic,
  parentDirPath,
  parseOwnerRecord,
  parseOwnerRecordWithDetail,
  reprString,
  serializeOwnerRecord,
  validateLockPath,
  validateTiming,
} from "./protocol.js";

// ---- Protocol Timing & Retry Constants ----

/** The errors that mean "there is no such path". Any other one leaves open what is there. */
const PATH_ABSENT_CODES: ReadonlySet<string> = new Set(["ENOENT", "ENOTDIR", "EBADF", "ELOOP"]);
const MAX_PRUNE_CANDIDATES_PER_ACQUIRE = 64;
const MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER = 4;
const MAX_PRUNE_SCAN_MULTIPLIER = 16;
const MAX_LAST_PRUNE_ENTRIES = 4096;
const LOCK_DIR_MODE = 0o775;
const PRIVATE_LOCK_DIR_MODE = 0o700;
const OWNER_FILE_MODE = 0o664;
const PRIVATE_OWNER_FILE_MODE = 0o600;

function modesForPrivate(isPrivate: boolean): readonly [number, number] {
  return isPrivate
    ? [PRIVATE_LOCK_DIR_MODE, PRIVATE_OWNER_FILE_MODE]
    : [LOCK_DIR_MODE, OWNER_FILE_MODE];
}
/** How often a waiter refreshes its stage, and how often one process prunes the entries of a lock. */
const SIDECAR_INTERVAL_MS = (SIDECAR_RETENTION_S / 4.0) * 1000.0;
// Default `cifs.ko` `actimeo` is 1 s; heavy SMB contention can hit 2–3 consecutive stale
// `S_IFREG`/`ENOTDIR` windows (~2.0–3.2 s) before revalidation clears, so wait up to 4 s.
const SMB_NOT_A_DIR_RECHECK_MS = 4000.0;
const LOSS_RECHECKS = 2;
const MACOS_PROBE_INTERVAL_MS = 1000.0;
const SMB_LEAKED_HANDLE_WAIT_MS = 60_000.0;
const WIN_DELETE_PENDING_MS = 50.0;
const INSPECT_TRANSITION_RETRIES = 4;
const ROLLBACK_ATTEMPTS = 3;
const ROLLBACK_POLL_MS = 10.0;
const MAX_EREMOTEIO_RETRIES = 3;
const POSIX_STICKY_WORLD_MODE = 0o1002; // S_ISVTX | S_IWOTH

const SPACE_EXHAUSTED_CODES: ReadonlySet<string> = new Set(["ENOSPC", "EDQUOT"]);
const EMPTY_NAMES: ReadonlySet<string> = new Set();
const STICKY_OWNERSHIP_FLAG = Symbol("xflock.stickyOwnership");

// ---- Public Option Types ----

export interface LockOptions {
  /**
   * Max wait in ms, `0` for try-lock, or `null` to wait indefinitely.
   *
   * Async `acquireXflock` / `withXflock` honor `signal` during waits; synchronous
   * `acquireXflockSync` / `withXflockSync` block the JS thread with `Atomics.wait`, so external
   * timers and `AbortSignal.timeout()` cannot fire during waits (use the async API for externally
   * cancellable indefinite waits).
   */
  readonly timeoutMs?: number | null;
  /** Mean contention poll sleep in ms (consider `250`–`1000` for long-wait NFS locks). */
  readonly pollIntervalMs?: number;
  /** Has no effect on a Linux SMB mount, where no lock is reclaimed. */
  readonly reclaimDead?: boolean;
  readonly makeParents?: boolean;
  readonly fsync?: boolean;
  /**
   * When `true`, create newly created directories (`0o700`) and protocol files (`0o600`) with
   * owner-only POSIX modes (masked by `umask`; no-op on Windows). Pre-existing directories are
   * never `chmod`ed.
   */
  readonly private?: boolean;
  readonly signal?: AbortSignal;
  /**
   * Optional callback invoked at most once with a `LockInfo` snapshot right before the first
   * contention sleep (never invoked on immediate acquisition, immediate reclaim, or `timeoutMs: 0`).
   * Built from the waiter's lightweight contention inspection without extra disk I/O; call
   * `inspectXflock()` when you need the full invalid-container breakdown (`foreignEntries`,
   * `recordToken` on unreadable records).
   */
  readonly onContention?: (info: LockInfo) => void;
}

export interface ReleaseOptions {
  readonly token: string;
}

export interface HandleReleaseOptions {
  /**
   * Called if the lock was released (`owner-<token>.json` retired) but foreign entries inside
   * `<lock>/held/` prevented removing `<lock>/held/`. When provided, the error is passed to
   * this callback instead of being thrown and `release()` / `releaseSync()` returns `true`.
   */
  readonly onForeignEntries?: (err: ForeignEntriesLeftoverError) => void;
}

export interface WithLockOptions extends LockOptions {
  /**
   * Called on normal exit when the lock was released but foreign entries prevented removing
   * `<lock>/held/`. When omitted, `ForeignEntriesLeftoverError` is thrown. When the callback
   * body itself throws, the body error still wins with the leftover note attached.
   */
  readonly onForeignEntries?: (err: ForeignEntriesLeftoverError) => void;
}

// ---- Per-RuntimeOps State Caches (Isolated per Mock Runtime) ----

interface RuntimeState {
  readonly releaseQueues: Map<string, Promise<void>>;
  readonly lastPruneMono: Map<string, number>;
}

const RUNTIME_STATES = new WeakMap<RuntimeOps, RuntimeState>();

function getRuntimeState(ops: RuntimeOps): RuntimeState {
  let st = RUNTIME_STATES.get(ops);
  if (st === undefined) {
    st = {
      releaseQueues: new Map(),
      lastPruneMono: new Map(),
    };
    RUNTIME_STATES.set(ops, st);
  }
  return st;
}

export function clearRuntimeState(ops: RuntimeOps = defaultRuntimeOps): void {
  const st = RUNTIME_STATES.get(ops);
  if (st !== undefined) {
    st.lastPruneMono.clear();
  }
}

// ---- Shared Sync / Async Step-Machine Runner ----

interface SleepEffect {
  readonly sleepMs: number;
  /** The sleep of a cleanup, which an abort must not cut short. */
  readonly uninterruptible?: true;
}

export type StepGen<T> = Generator<SleepEffect, T, void>;

/** What a runner throws into the steps on an abort. It never reaches a caller. */
class GeneratorAbort {
  readonly reason: unknown;

  constructor(reason: unknown) {
    this.reason = reason;
  }
}

/** Run the steps of a cleanup to their end, whatever the caller's signal does. */
function* uninterruptible<T>(inner: StepGen<T>): StepGen<T> {
  let step = inner.next();
  while (!step.done) {
    yield { sleepMs: step.value.sleepMs, uninterruptible: true };
    step = inner.next();
  }
  return step.value;
}

function advance<T>(gen: StepGen<T>, abort: GeneratorAbort | null): IteratorResult<SleepEffect, T> {
  try {
    return abort === null ? gen.next() : gen.throw(abort);
  } catch (err) {
    throw err instanceof GeneratorAbort ? err.reason : err;
  }
}

/**
 * Run the steps of `gen`, and sleep between them.
 *
 * An abort of `signal` is thrown into the steps at most once, and only at a sleep that a caller may
 * interrupt. The steps then clean up and end with an error. If they return a value in spite of the
 * abort, for example a lock that they hold by then, the caller gets it.
 */
export function runSync<T>(gen: StepGen<T>, ops: RuntimeOps, signal?: AbortSignal): T {
  let pending = signal;
  let step = advance(gen, null);
  while (!step.done) {
    const interruptedBy = step.value.uninterruptible ? undefined : pending;
    if (!interruptedBy?.aborted) {
      ops.clock.sleepSync(step.value.sleepMs);
    }
    let abort: GeneratorAbort | null = null;
    if (interruptedBy?.aborted) {
      abort = new GeneratorAbort(getAbortReason(interruptedBy));
      pending = undefined;
    }
    step = advance(gen, abort);
  }
  return step.value;
}

/** `runSync` with sleeps that do not block the thread. */
export async function runAsync<T>(
  gen: StepGen<T>,
  ops: RuntimeOps,
  signal?: AbortSignal,
): Promise<T> {
  let pending = signal;
  let step = advance(gen, null);
  while (!step.done) {
    let abort: GeneratorAbort | null = null;
    if (step.value.uninterruptible || pending === undefined) {
      await ops.clock.sleepAsync(step.value.sleepMs);
    } else {
      try {
        throwIfAborted(pending);
        await ops.clock.sleepAsync(step.value.sleepMs, pending);
      } catch (reason) {
        abort = new GeneratorAbort(reason);
        pending = undefined;
      }
    }
    step = advance(gen, abort);
  }
  return step.value;
}

function canonicalReleaseKey(ops: RuntimeOps, lockPath: string): string {
  const parent = parentDirPath(lockPath);
  let resolvedParent = parent;
  try {
    resolvedParent = ops.fs.realpath(parent);
  } catch {
    // Parent may not exist yet or may be transiently unavailable.
  }
  const combined = joinChildPath(resolvedParent, baseNamePath(lockPath));
  return ops.fs.platform === "win32" ? combined.toLowerCase() : combined;
}

async function serializeInProcessReleaseAsync<T>(
  ops: RuntimeOps,
  lockPath: string,
  fn: () => Promise<T>,
): Promise<T> {
  const state = getRuntimeState(ops);
  const key = canonicalReleaseKey(ops, lockPath);
  const prev = state.releaseQueues.get(key) ?? Promise.resolve();
  let releaseTurn!: () => void;
  const mine = new Promise<void>((resolve) => {
    releaseTurn = resolve;
  });
  const tail = prev.then(() => mine);
  state.releaseQueues.set(key, tail);
  await prev;
  try {
    return await fn();
  } finally {
    releaseTurn();
    if (state.releaseQueues.get(key) === tail) {
      state.releaseQueues.delete(key);
    }
  }
}

// ---- Error Helpers ----

/**
 * Thrown when a release retired the owner record, but entries that `xflock` did not create kept it
 * from removing the `<lock>/held` directory.
 *
 * The lock is released, and so is the handle. Nobody can acquire the lock until the listed entries
 * are gone, and `xflock` never deletes them itself.
 */
export class ForeignEntriesLeftoverError extends XfLockError implements XflockErrnoError {
  override readonly name = "ForeignEntriesLeftoverError";
  readonly code: string;
  /** Same as `lockPath`, under the name that Node.js file-system errors use. */
  readonly path: string;
  /** The token whose owner record was retired. */
  readonly token: string;
  /** The names left inside `<lock>/held`, sorted in Unicode scalar order. */
  readonly entries: readonly string[];

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly token: string;
      readonly entries: readonly string[];
      readonly code: string;
      readonly cause?: unknown;
    },
  ) {
    super(
      message,
      options.cause !== undefined
        ? { lockPath: options.lockPath, cause: options.cause }
        : { lockPath: options.lockPath },
    );
    this.code = options.code;
    this.path = options.lockPath;
    this.token = options.token;
    this.entries = options.entries;
  }
}

class StageVanishedError extends Error {
  readonly error: unknown;

  constructor(error: unknown) {
    super(error instanceof Error ? error.message : String(error));
    this.error = error;
  }
}

/** Append `note` to the message of `err`. Return false if `err` has no message or is frozen. */
function addErrorNote(err: unknown, note: string): boolean {
  if (typeof err !== "object" || err === null || !("message" in err)) {
    return false;
  }
  const { message } = err;
  if (typeof message !== "string") {
    return false;
  }
  // Not an assignment, because the message of a `DOMException`, such as the default reason of an
  // abort, is only a getter.
  return (
    message.includes(note) ||
    Reflect.defineProperty(err, "message", {
      value: `${message}\n${note}`,
      writable: true,
      configurable: true,
    })
  );
}

/**
 * Return the error to throw for `err` after a release that failed with `releaseErr`.
 *
 * That is `err` with `note`. If `err` cannot carry the note, it is `releaseErr` with `err` as its
 * `cause`, so that the caller always learns what became of the lock.
 */
function withReleaseNote(err: unknown, note: string, releaseErr: unknown): unknown {
  if (addErrorNote(err, note)) {
    return err;
  }
  const thrown = toError(releaseErr);
  Object.defineProperty(thrown, "cause", { value: err, writable: true, configurable: true });
  return thrown;
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) {
    return err.message;
  }
  return typeof err === "string" ? err : "unknown error";
}

function rethrowIfNonFsError(err: unknown): void {
  if (err instanceof GeneratorAbort || !isErrnoError(err)) {
    throw err;
  }
}

function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(errorMessage(err));
}

function withCrossUserHint(err: unknown, action: string): XflockErrnoError {
  const code = getErrnoCode(err) ?? "EACCES";
  const baseMsg = errorMessage(err);
  let filePath: string | undefined;
  if (typeof err === "object" && err !== null && "path" in err) {
    const rawPath = (err as { path?: unknown }).path;
    if (typeof rawPath === "string" && rawPath.length > 0) {
      filePath = rawPath;
    }
  }
  return makeErrnoError(code, `${baseMsg} (${action}; ${CROSS_USER_HINT})`, filePath, err);
}

function isTransientDenial(err: unknown): boolean {
  const code = getErrnoCode(err);
  return code === "EACCES" || code === "EPERM" || code === "EBUSY";
}

function isMissingError(err: unknown): boolean {
  return isNotFoundError(err) || getErrnoCode(err) === "ESTALE";
}

function isNotEmptyError(err: unknown): boolean {
  const code = getErrnoCode(err);
  return code === "ENOTEMPTY" || code === "EEXIST" || getWinError(err) === WIN_ERROR_DIR_NOT_EMPTY;
}

function isParentDir(ops: RuntimeOps, lockPath: string): boolean {
  try {
    return ops.fs.stat(parentDirPath(lockPath)).isDirectory;
  } catch (err) {
    if (PATH_ABSENT_CODES.has(getErrnoCode(err) ?? "")) {
      return false;
    }
    throw err;
  }
}

function isPathDir(ops: RuntimeOps, targetPath: string): boolean {
  try {
    return ops.fs.stat(targetPath).isDirectory;
  } catch (err) {
    if (PATH_ABSENT_CODES.has(getErrnoCode(err) ?? "")) {
      return false;
    }
    throw err;
  }
}

function isStickyOwnershipError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    STICKY_OWNERSHIP_FLAG in err &&
    (err as Record<symbol, unknown>)[STICKY_OWNERSHIP_FLAG] === true
  );
}

function checkStickyParentOwnership(ops: RuntimeOps, lockPath: string, lockSt: StatInfo): void {
  if (ops.fs.platform === "win32") {
    return;
  }
  const euid = ops.fs.getEuid();
  if (euid === null) {
    return;
  }
  const parent = parentDirPath(lockPath);
  let pst: StatInfo;
  try {
    // Follow symlinks on `<parent>` (e.g. macOS `/tmp` -> `/private/tmp`) per XF-PUB-08.
    pst = ops.fs.stat(parent);
  } catch (err) {
    rethrowIfNonFsError(err);
    if (isNotFoundError(err)) {
      return;
    }
    throw err;
  }
  if (
    (pst.mode & POSIX_STICKY_WORLD_MODE) === POSIX_STICKY_WORLD_MODE &&
    lockSt.uid !== euid &&
    lockSt.uid !== pst.uid
  ) {
    const err = makeErrnoError(
      "EACCES",
      `refusing lock container ${lockPath} owned by uid ${lockSt.uid} inside sticky ` +
        `world-writable directory ${parent} (expected uid ${euid} or ${pst.uid})`,
      lockPath,
    );
    (err as unknown as Record<symbol, unknown>)[STICKY_OWNERSHIP_FLAG] = true;
    throw err;
  }
}

function refuseFuseMount(ops: RuntimeOps, dir: string): void {
  if (isLinuxFuseMount(ops, dir)) {
    throw makeErrnoError(
      "ENOTSUP",
      "this directory is on a FUSE mount, and xflock does not support FUSE file systems",
      dir,
    );
  }
}

function isDirWritable(ops: RuntimeOps, targetPath: string): boolean {
  try {
    ops.fs.accessWx(targetPath);
    return true;
  } catch {
    return false;
  }
}

// ---- Generator Primitives ----

/** Waits a moment if `err` is a Windows sharing error and time is left. Otherwise throws it. */
function* waitOutWinPermissionGen(
  ops: RuntimeOps,
  err: unknown,
  deadlineMonoMs: number,
): StepGen<void> {
  const remaining = deadlineMonoMs - ops.clock.monotonicMs();
  if (ops.fs.platform !== "win32" || !isWindowsSharingError(err) || remaining <= 0) {
    throw err;
  }
  yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
}

function* retryWinPermissionGen<T>(
  ops: RuntimeOps,
  op: () => T,
  deadlineMonoMs?: number,
): StepGen<T> {
  let effectiveDeadline = deadlineMonoMs;
  for (;;) {
    try {
      return op();
    } catch (err) {
      effectiveDeadline ??= ops.clock.monotonicMs() + WIN_RETRY_MS;
      yield* waitOutWinPermissionGen(ops, err, effectiveDeadline);
    }
  }
}

/**
 * `lstat` of a directory or link. Throws `ENOTDIR` for anything else.
 *
 * If Samba gives a new directory the inode number of a deleted file, `cifs.ko` can show the
 * attributes of that file, or `ENOTDIR`, until they expire (`actimeo`, 1 s by default). So a Linux
 * SMB mount must say so for `SMB_NOT_A_DIR_RECHECK_MS`. If the deadline comes first, the answer may
 * still be wrong, and this throws `EIO` instead.
 */
function* lstatDirOrRecheckSmbGen(
  ops: RuntimeOps,
  targetPath: string,
  deadlineMonoMs = Infinity,
  readOnly = false,
): StepGen<StatInfo> {
  const giveUp = ops.clock.monotonicMs() + SMB_NOT_A_DIR_RECHECK_MS;
  for (;;) {
    try {
      const st = ops.fs.lstat(targetPath);
      if (isSymlinkOrReparsePoint(st) || st.isDirectory) {
        return st;
      }
    } catch (err) {
      if (!isNotDirError(err)) {
        throw err;
      }
    }
    const remaining = Math.min(giveUp, deadlineMonoMs) - ops.clock.monotonicMs();
    if (!isLinuxSmbFilesystem(ops, targetPath) || (remaining <= 0 && giveUp <= deadlineMonoMs)) {
      throw makeErrnoError("ENOTDIR", `not a directory: ${targetPath}`, targetPath);
    }
    if (remaining <= 0) {
      const detail =
        `not a directory, but an SMB mount can say so wrongly for up to ` +
        `${SMB_NOT_A_DIR_RECHECK_MS / 1000.0} s, and the timeout ended before that: ${targetPath}`;
      throw makeErrnoError("EIO", detail, targetPath);
    }
    yield { sleepMs: Math.min(5 * WIN_RETRY_POLL_MS, remaining) };
    revalidateParentDir(ops, parentDirPath(targetPath), !readOnly);
  }
}

/**
 * `lstat` of a regular file (or symlink/non-regular returned to caller for refusal), rechecking
 * transient Linux SMB `ENOTDIR` on the parent path up to `SMB_NOT_A_DIR_RECHECK_MS`.
 */
function* lstatRegularOrRecheckSmbGen(
  ops: RuntimeOps,
  targetPath: string,
  deadlineMonoMs = Infinity,
  readOnly = false,
): StepGen<StatInfo> {
  const giveUp = ops.clock.monotonicMs() + SMB_NOT_A_DIR_RECHECK_MS;
  for (;;) {
    try {
      return ops.fs.lstat(targetPath);
    } catch (err) {
      if (!isNotDirError(err)) {
        throw err;
      }
      const parent = parentDirPath(targetPath);
      const remaining = Math.min(giveUp, deadlineMonoMs) - ops.clock.monotonicMs();
      if (!isLinuxSmbFilesystem(ops, parent) || (remaining <= 0 && giveUp <= deadlineMonoMs)) {
        throw err;
      }
      if (remaining <= 0) {
        const detail =
          `not a directory while checking ${baseNamePath(targetPath)}, but an SMB mount can say ` +
          `so wrongly for up to ${SMB_NOT_A_DIR_RECHECK_MS / 1000.0} s, and the timeout ended first`;
        throw makeErrnoError("EIO", detail, targetPath, err);
      }
      yield { sleepMs: Math.min(5 * WIN_RETRY_POLL_MS, remaining) };
      revalidateParentDir(ops, parent, !readOnly);
    }
  }
}

function createEmptyExclusiveFile(
  ops: RuntimeOps,
  targetPath: string,
  fileMode: number = OWNER_FILE_MODE,
): void {
  const flags =
    ops.fs.osConstants.O_WRONLY |
    ops.fs.osConstants.O_CREAT |
    ops.fs.osConstants.O_EXCL |
    ops.fs.osConstants.O_NOFOLLOW;
  const fd = ops.fs.open(targetPath, flags, fileMode);
  ops.fs.close(fd);
}

// ---- `f02` Container (`<lock>/` + `<lock>/.xflock-f02`) and Directory Helpers ----

function* lstatRegularWithDeletePendingGen(
  ops: RuntimeOps,
  targetPath: string,
  deadlineMonoMs = Infinity,
  readOnly = false,
): StepGen<StatInfo> {
  const giveUpAt = ops.clock.monotonicMs() + WIN_DELETE_PENDING_MS;
  for (;;) {
    try {
      return yield* lstatRegularOrRecheckSmbGen(ops, targetPath, deadlineMonoMs, readOnly);
    } catch (err) {
      yield* waitOutWinPermissionGen(ops, err, giveUpAt);
    }
  }
}

function* checkMarkerRegularGen(
  ops: RuntimeOps,
  lockPath: string,
  deadlineMonoMs = Infinity,
  readOnly = false,
): StepGen<boolean> {
  const marker = markerFile(lockPath);
  let mst: StatInfo;
  try {
    mst = yield* lstatRegularWithDeletePendingGen(ops, marker, deadlineMonoMs, readOnly);
  } catch (err) {
    if (isNotFoundError(err)) {
      return false;
    }
    if (NOFOLLOW_CODES.has(getErrnoCode(err) ?? "")) {
      throw new InvalidLockContainerError(
        `invalid lock container ${lockPath}: ${MARKER_FILE_NAME} is a symlink`,
        { lockPath, reason: "not_a_lock", entries: [MARKER_FILE_NAME], cause: err },
      );
    }
    throw err;
  }
  if (isSymlinkOrReparsePoint(mst) || !mst.isFile) {
    throw new InvalidLockContainerError(
      `invalid lock container ${lockPath}: ${MARKER_FILE_NAME} is not a regular file`,
      { lockPath, reason: "not_a_lock", entries: [MARKER_FILE_NAME] },
    );
  }
  if (mst.size !== 0) {
    throw new InvalidLockContainerError(
      `invalid lock container ${lockPath}: ${MARKER_FILE_NAME} is not empty (expected 0-byte marker)`,
      { lockPath, reason: "not_a_lock", entries: [MARKER_FILE_NAME] },
    );
  }
  return true;
}

/**
 * On Linux SMB (where `<lock>/` cannot be listed under `XF-INS-05`), detect legacy `f01` sibling
 * sidecar directories (`<parent>/.<name>.locktmp`, plus `<parent>/<name>.locktmp` for dotfile
 * lock names) via `lstat` only before fast-initializing `.xflock-f02`.
 *
 * Skips any `.locktmp` directory that is itself an initialized `f02` container (carrying a valid
 * 0-byte `.xflock-f02` marker) so legitimate `f02` lock names ending in `.locktmp` coexist
 * without false positives.
 */
function checkLinuxSmbLegacyF01Sidecar(ops: RuntimeOps, lockPath: string): void {
  const name = baseNamePath(lockPath);
  const parent = parentDirPath(lockPath);
  const candidates = [`.${name}.locktmp`];
  if (name.startsWith(".")) {
    candidates.push(`${name}.locktmp`);
  }
  for (const candName of candidates) {
    const cand = joinChildPath(parent, candName);
    let cst: StatInfo;
    try {
      cst = ops.fs.lstat(cand);
    } catch (err) {
      if (isNotFoundError(err) || isNotDirError(err)) {
        continue;
      }
      throw err;
    }
    if (isSymlinkOrReparsePoint(cst) || !cst.isDirectory) {
      continue;
    }
    let isF02Container = false;
    try {
      const cmst = ops.fs.lstat(markerFile(cand));
      if (!isSymlinkOrReparsePoint(cmst) && cmst.isFile && cmst.size === 0) {
        isF02Container = true;
      }
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
    if (isF02Container) {
      continue;
    }
    throw new InvalidLockContainerError(
      `refusing to initialize lock ${lockPath} on Linux SMB because legacy xflock f01 sidecar ` +
        `directory ${reprString(candName)} exists in ${parent}: xflock f02 cannot share a lock ` +
        `with v0.1/v0.2 callers; stop every f01 caller on this lock, release any legacy lock ` +
        `with v0.2 (or remove the stopped legacy lock and ${reprString(candName)}), upgrade to ` +
        `xflock f02, and retry`,
      { lockPath, reason: "legacy_f01_lock", entries: [candName] },
    );
  }
}

function* verifyExistingContainerGen(
  ops: RuntimeOps,
  lockPath: string,
  deadlineMonoMs = Infinity,
): StepGen<StatInfo> {
  let st: StatInfo;
  try {
    st = yield* lstatDirWithDeletePendingGen(ops, lockPath, deadlineMonoMs);
  } catch (err) {
    if (NOFOLLOW_CODES.has(getErrnoCode(err) ?? "")) {
      throw makeErrnoError("ENOTDIR", `lock path is a symlink: ${lockPath}`, lockPath, err);
    }
    throw err;
  }
  if (isSymlinkOrReparsePoint(st)) {
    throw makeErrnoError(
      "ENOTDIR",
      `lock path is a symlink or reparse point: ${lockPath}`,
      lockPath,
    );
  }
  refuseFuseMount(ops, lockPath);
  checkStickyParentOwnership(ops, lockPath, st);
  return st;
}

function verifiedRegularOwnerToken(
  ops: RuntimeOps,
  directory: string,
  ownerMatches: readonly (readonly [string, string])[],
  allowRetry: boolean,
): { readonly retry: true } | { readonly retry: false; readonly token: string | null } {
  if (ownerMatches.length !== 1) {
    return { retry: false, token: null };
  }
  const [ownerName, ownerTok] = ownerMatches[0]!;
  let ost: StatInfo;
  try {
    ost = ops.fs.lstat(joinChildPath(directory, ownerName));
  } catch (err) {
    rethrowIfNonFsError(err);
    if (isMissingError(err)) {
      return allowRetry ? { retry: true } : { retry: false, token: null };
    }
    throw err;
  }
  return { retry: false, token: !isSymlinkOrReparsePoint(ost) && ost.isFile ? ownerTok : null };
}

function* inspectInitEntriesGen(
  ops: RuntimeOps,
  lockPath: string,
  entries: readonly string[],
  deadlineMonoMs: number,
): StepGen<"marker_ready" | "retry" | "clean"> {
  if (entries.includes(MARKER_FILE_NAME)) {
    return (yield* checkMarkerRegularGen(ops, lockPath, deadlineMonoMs, false))
      ? "marker_ready"
      : "retry";
  }

  const ownerMatches: (readonly [string, string])[] = [];
  const foreign: string[] = [];
  for (const name of entries) {
    const mOwner = OWNER_FILE_RE.exec(name);
    if (mOwner?.[1] !== undefined) {
      ownerMatches.push([name, mOwner[1]]);
      continue;
    }
    if (!INIT_ENTRY_RE.test(name)) {
      foreign.push(name);
      continue;
    }
    let ist: StatInfo;
    try {
      ist = ops.fs.lstat(joinChildPath(lockPath, name));
    } catch (err) {
      if (isMissingError(err)) {
        return "retry";
      }
      throw err;
    }
    if (isSymlinkOrReparsePoint(ist) || !ist.isFile || ist.size !== 0) {
      foreign.push(name);
    }
  }

  if (ownerMatches.length > 0) {
    const ownerNames = ownerMatches.map(([n]) => n).sort(compareUnicodeScalar);
    const verified = verifiedRegularOwnerToken(ops, lockPath, ownerMatches, true);
    if (verified.retry) {
      return "retry";
    }
    const recToken = verified.token;
    const allShown = [...entries].sort(compareUnicodeScalar).slice(0, MAX_INSPECT_FOREIGN_ENTRIES);
    throw new InvalidLockContainerError(
      `lock ${lockPath} uses legacy xflock f01 format (${ownerNames[0]}): xflock f02 ` +
        `cannot share a lock with v0.1/v0.2 callers; stop every f01 caller on this lock, ` +
        `release the legacy lock with v0.2 (or remove the stopped legacy lock and its sibling ` +
        `.locktmp directory), upgrade to xflock f02, and retry`,
      { lockPath, reason: "legacy_f01_lock", recordToken: recToken, entries: allShown },
    );
  }

  if (foreign.length > 0) {
    const shown = [...foreign].sort(compareUnicodeScalar).slice(0, MAX_INSPECT_FOREIGN_ENTRIES);
    let listed = shown
      .slice(0, 10)
      .map((n) => reprString(n))
      .join(", ");
    if (shown.length > 10) {
      listed += ` (+${shown.length - 10} more)`;
    }
    throw new InvalidLockContainerError(
      `refusing to initialize non-empty directory ${lockPath} as an xflock f02 lock container: ` +
        `unexpected entries remain (${listed})`,
      { lockPath, reason: "not_a_lock", entries: shown },
    );
  }

  return "clean";
}

function renameInitToMarker(ops: RuntimeOps, initPath: string, marker: string): void {
  if (ops.fs.platform === "win32") {
    let st: StatInfo | null = null;
    try {
      st = ops.fs.lstat(marker);
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
    if (st !== null) {
      throw makeErrnoError("EEXIST", `marker already exists: ${marker}`, marker);
    }
  }
  ops.fs.rename(initPath, marker);
}

/**
 * Verify or initialize `<lock>/` and `<lock>/.xflock-f02` (`XF-LAY-05`, `XF-LAY-06`,
 * `XF-NAM-05`, `XF-PUB-08`).
 *
 * Hot path runs `lstat(<lock>)`, Linux `XF-NAM-05` on `<lock>`, POSIX `XF-PUB-08` sticky-parent
 * check, and `lstat(<lock>/.xflock-f02)` with zero `readdir`, `open`, or `read` calls.
 */
function* checkMarkerOrRefreshGen(
  ops: RuntimeOps,
  lockPath: string,
  parentDir: string,
  deadlineMonoMs: number,
): StepGen<"ready" | "absent" | { readonly stale: unknown }> {
  try {
    return (yield* checkMarkerRegularGen(ops, lockPath, deadlineMonoMs, false))
      ? "ready"
      : "absent";
  } catch (err) {
    if (getErrnoCode(err) === "ESTALE") {
      dropStaleDirCache(ops, parentDir, lockPath);
      return { stale: err };
    }
    throw err;
  }
}

function* inspectInitEntriesOrRefreshGen(
  ops: RuntimeOps,
  lockPath: string,
  parentDir: string,
  entries: readonly string[],
  deadlineMonoMs: number,
): StepGen<"marker_ready" | "retry" | "clean"> {
  try {
    return yield* inspectInitEntriesGen(ops, lockPath, entries, deadlineMonoMs);
  } catch (err) {
    if (getErrnoCode(err) === "ESTALE") {
      dropStaleDirCache(ops, parentDir, lockPath);
      return "retry";
    }
    throw err;
  }
}

function* ensureContainerDirGen(
  ops: RuntimeOps,
  lockPath: string,
  makeParents: boolean,
  isPrivate = false,
  deadlineMonoMs = Infinity,
): StepGen<void> {
  const [dirMode, fileMode] = modesForPrivate(isPrivate);
  const parentDir = parentDirPath(lockPath);
  const marker = markerFile(lockPath);
  let lastStale: unknown = null;
  let verified = false;
  let createdContainer = false;

  for (let preAttempt = 0; preAttempt < INSPECT_TRANSITION_RETRIES; preAttempt += 1) {
    try {
      yield* verifyExistingContainerGen(ops, lockPath, deadlineMonoMs);
    } catch (err) {
      if (getErrnoCode(err) === "ESTALE") {
        createdContainer = false;
        lastStale = err;
        dropStaleDirCache(ops, parentDir, lockPath);
        continue;
      }
      const isNotFound = isNotFoundError(err);
      const mayBeParentErr =
        isNotFound ||
        isNotDirError(err) ||
        (isErrnoError(err) &&
          !isStickyOwnershipError(err) &&
          getErrnoCode(err) !== "ENOTSUP" &&
          !isLinuxSmbTransientError(ops, err, lockPath));
      if (!mayBeParentErr) {
        throw err;
      }
      if (!isParentDir(ops, lockPath)) {
        if (!makeParents) {
          throw makeErrnoError(
            "ENOENT",
            "lock parent directory does not exist (pass makeParents: true to create it)",
            parentDir,
          );
        }
        let existing = lockPath;
        while (!isParentDir(ops, existing) && parentDirPath(existing) !== existing) {
          existing = parentDirPath(existing);
        }
        refuseFuseMount(ops, parentDirPath(existing));
        ops.fs.mkdir(parentDir, dirMode, true);
      } else if (!isNotFound) {
        throw err;
      }
      refuseFuseMount(ops, parentDir);
      try {
        yield* retryWinPermissionGen(
          ops,
          () => {
            ops.fs.mkdir(lockPath, dirMode);
          },
          Math.min(deadlineMonoMs, ops.clock.monotonicMs() + WIN_RETRY_MS),
        );
        createdContainer = true;
      } catch (mkErr) {
        if (!isExistsError(mkErr)) {
          throw mkErr;
        }
        createdContainer = false;
        revalidateParentDir(ops, parentDir);
      }
      try {
        yield* verifyExistingContainerGen(ops, lockPath, deadlineMonoMs);
      } catch (postErr) {
        if (isMissingError(postErr)) {
          createdContainer = false;
          lastStale = postErr;
          dropStaleDirCache(ops, parentDir, lockPath);
          continue;
        }
        throw postErr;
      }
    }

    const markerState = yield* checkMarkerOrRefreshGen(ops, lockPath, parentDir, deadlineMonoMs);
    if (markerState === "ready") {
      return;
    }
    if (markerState !== "absent") {
      createdContainer = false;
      lastStale = markerState.stale;
      continue;
    }
    verified = true;
    break;
  }

  if (!verified) {
    throw new StageVanishedError(
      lastStale ??
        makeErrnoError("ENOENT", `container vanished during init: ${lockPath}`, lockPath),
    );
  }

  // Linux SMB fast-init (Option 3B / XF-INS-05) and unknown-mount fail-closed gate:
  // never list `<lock>/` when `mayLookInto` is false.
  if (!mayLookInto(ops, lockPath)) {
    if (isLinuxSmbFilesystem(ops, lockPath)) {
      try {
        checkLinuxSmbLegacyF01Sidecar(ops, lockPath);
      } catch (err) {
        if (createdContainer) {
          try {
            ops.fs.rmdir(lockPath);
          } catch {
            // Best-effort cleanup of the newly created container directory.
          }
        }
        throw err;
      }
    } else if (!createdContainer) {
      throw makeErrnoError(
        "EIO",
        `cannot verify filesystem type of existing lock container ${lockPath} ` +
          `(statfs unavailable); refusing to list or initialize it without risking a ` +
          `Linux SMB kernel hang (XF-INS-05)`,
        lockPath,
      );
    }
    try {
      yield* retryWinPermissionGen(
        ops,
        () => {
          createEmptyExclusiveFile(ops, marker, fileMode);
        },
        Math.min(deadlineMonoMs, ops.clock.monotonicMs() + WIN_RETRY_MS),
      );
    } catch (err) {
      if (isMissingError(err) || (isNotDirError(err) && isLinuxSmbFilesystem(ops, lockPath))) {
        dropStaleDirCache(ops, parentDir, lockPath);
        throw new StageVanishedError(err);
      }
      if (!isExistsError(err)) {
        throw err;
      }
    }
    const fastState = yield* checkMarkerOrRefreshGen(ops, lockPath, parentDir, deadlineMonoMs);
    if (fastState === "ready") {
      return;
    }
    throw new StageVanishedError(
      fastState === "absent"
        ? makeErrnoError("ENOENT", `marker vanished during init: ${marker}`, marker)
        : fastState.stale,
    );
  }

  // All other filesystems: race-free 5-step `.init-<token>` initialization.
  for (let attempt = 0; attempt < INSPECT_TRANSITION_RETRIES; attempt += 1) {
    let entries: string[];
    try {
      entries = yield* retryDeletePendingGen(ops, () => ops.fs.readdir(lockPath));
    } catch (err) {
      if (isMissingError(err)) {
        dropStaleDirCache(ops, parentDir, lockPath);
        continue;
      }
      throw err;
    }
    const verdict = yield* inspectInitEntriesOrRefreshGen(
      ops,
      lockPath,
      parentDir,
      entries,
      deadlineMonoMs,
    );
    if (verdict === "marker_ready") {
      return;
    }
    if (verdict === "retry") {
      continue;
    }

    const initPath = joinChildPath(lockPath, `.init-${newLockToken()}`);
    const winDl = Math.min(deadlineMonoMs, ops.clock.monotonicMs() + WIN_RETRY_MS);
    try {
      yield* retryWinPermissionGen(
        ops,
        () => {
          createEmptyExclusiveFile(ops, initPath, fileMode);
        },
        winDl,
      );
    } catch (err) {
      if (isExistsError(err)) {
        continue;
      }
      if (isMissingError(err) || (isNotDirError(err) && isLinuxSmbFilesystem(ops, lockPath))) {
        dropStaleDirCache(ops, parentDir, lockPath);
        continue;
      }
      throw err;
    }

    let renamed = false;
    try {
      let entries2: string[];
      try {
        entries2 = yield* retryDeletePendingGen(ops, () => ops.fs.readdir(lockPath));
      } catch (err) {
        if (isMissingError(err)) {
          dropStaleDirCache(ops, parentDir, lockPath);
          continue;
        }
        throw err;
      }
      const verdict2 = yield* inspectInitEntriesOrRefreshGen(
        ops,
        lockPath,
        parentDir,
        entries2,
        deadlineMonoMs,
      );
      if (verdict2 === "marker_ready") {
        return;
      }
      if (verdict2 === "retry") {
        continue;
      }
      const renameDl = Math.min(deadlineMonoMs, ops.clock.monotonicMs() + WIN_RETRY_MS);
      try {
        yield* retryWinPermissionGen(
          ops,
          () => {
            renameInitToMarker(ops, initPath, marker);
          },
          renameDl,
        );
        renamed = true;
      } catch (err) {
        if (isExistsError(err) || isMissingError(err)) {
          if (isMissingError(err)) {
            dropStaleDirCache(ops, parentDir, lockPath);
          }
          if (
            (yield* checkMarkerOrRefreshGen(ops, lockPath, parentDir, deadlineMonoMs)) === "ready"
          ) {
            return;
          }
          continue;
        }
        throw err;
      }
      if ((yield* checkMarkerOrRefreshGen(ops, lockPath, parentDir, deadlineMonoMs)) === "ready") {
        return;
      }
    } finally {
      if (!renamed) {
        try {
          ops.fs.unlink(initPath);
        } catch {
          // Best-effort init file cleanup.
        }
      }
    }
  }

  const finalState = yield* checkMarkerOrRefreshGen(ops, lockPath, parentDir, deadlineMonoMs);
  if (finalState === "ready") {
    return;
  }
  throw new StageVanishedError(
    finalState === "absent"
      ? makeErrnoError("ENOENT", `marker not ready after init: ${marker}`, marker)
      : finalState.stale,
  );
}

function tryRmdirEmptyLock(ops: RuntimeOps, targetPath: string): boolean {
  let st: StatInfo;
  try {
    st = ops.fs.lstat(targetPath);
  } catch (err) {
    return isNotFoundError(err);
  }
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    return false;
  }
  try {
    ops.fs.rmdir(targetPath);
    return true;
  } catch (err) {
    return isNotFoundError(err);
  }
}

function* probeFsNowGen(
  ops: RuntimeOps,
  lockPath: string,
  fileMode: number = OWNER_FILE_MODE,
): StepGen<number> {
  const probe = joinChildPath(lockPath, `retire-${newLockToken()}.json`);
  try {
    yield* retryWinPermissionGen(ops, () => {
      createEmptyExclusiveFile(ops, probe, fileMode);
    });
    return ops.fs.lstat(probe).mtimeMs / 1000.0;
  } catch (err) {
    rethrowIfNonFsError(err);
    return ops.clock.nowMs() / 1000.0;
  } finally {
    try {
      ops.fs.unlink(probe);
    } catch {
      // Best-effort removal of the probe.
    }
  }
}

function* removeFlatDirGen(
  ops: RuntimeOps,
  detached: string,
  expectedOwnerFile: string,
): StepGen<void> {
  let st: StatInfo;
  try {
    st = ops.fs.lstat(detached);
  } catch (err) {
    if (isNotFoundError(err)) {
      return;
    }
    throw err;
  }
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    throw makeErrnoError("ENOTDIR", `refusing to remove non-directory: ${detached}`, detached);
  }
  const filePath = joinChildPath(detached, expectedOwnerFile);
  try {
    const fst = ops.fs.lstat(filePath);
    if (isSymlinkOrReparsePoint(fst) || !fst.isFile) {
      throw makeErrnoError(
        "EIO",
        `refusing to remove non-regular ${reprString(expectedOwnerFile)} in ${detached}`,
        filePath,
      );
    }
    yield* retryWinPermissionGen(ops, () => {
      ops.fs.unlink(filePath);
    });
  } catch (err) {
    if (!isNotFoundError(err)) {
      throw err;
    }
  }
  try {
    yield* retryWinPermissionGen(ops, () => {
      ops.fs.rmdir(detached);
    });
  } catch (err) {
    if (!isNotFoundError(err)) {
      throw err;
    }
  }
}

// ---- Sidecar Pruning (Rule 5: `stage-<tok>/`, `retire-<id>.json`, `clean-<id>/`) ----

type SidecarVerdict = "empty" | "abandoned" | "valid" | "skip";

function verifySidecarDir(
  ops: RuntimeOps,
  dirPath: string,
  kind: "stage" | "clean",
  suffixToken: string | null,
): { readonly verdict: SidecarVerdict; readonly ownerEntry: string | null } {
  let st: StatInfo;
  try {
    st = ops.fs.lstat(dirPath);
  } catch {
    return { verdict: "skip", ownerEntry: null };
  }
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    return { verdict: "skip", ownerEntry: null };
  }
  let entries: string[];
  try {
    entries = ops.fs.readdir(dirPath);
  } catch {
    return { verdict: "skip", ownerEntry: null };
  }
  if (entries.length === 0) {
    return { verdict: "empty", ownerEntry: null };
  }
  if (entries.length !== 1) {
    return { verdict: "skip", ownerEntry: null };
  }
  const entry = entries[0]!;
  const m = OWNER_FILE_RE.exec(entry);
  if (m === null) {
    return { verdict: "skip", ownerEntry: null };
  }
  const fileToken = m[1]!;
  if (kind === "stage" && (suffixToken === null || fileToken !== suffixToken)) {
    return { verdict: "skip", ownerEntry: null };
  }
  if (kind === "clean" && suffixToken !== null && fileToken !== suffixToken) {
    return { verdict: "skip", ownerEntry: null };
  }
  let raw: Uint8Array;
  try {
    const res = readRegularFile(ops, joinChildPath(dirPath, entry), MAX_OWNER_BYTES);
    if (res.status !== "ok" || res.data === null) {
      return { verdict: "skip", ownerEntry: null };
    }
    raw = res.data;
  } catch {
    return { verdict: "skip", ownerEntry: null };
  }
  if (raw.byteLength === 0) {
    return { verdict: "abandoned", ownerEntry: entry };
  }
  if (parseOwnerRecord(raw, fileToken) === null) {
    return { verdict: "skip", ownerEntry: null };
  }
  return { verdict: "valid", ownerEntry: entry };
}

function* removeVerifiedCleanupDirGen(
  ops: RuntimeOps,
  cleanupPath: string,
  suffixToken: string | null,
): StepGen<boolean> {
  const { verdict, ownerEntry } = verifySidecarDir(ops, cleanupPath, "clean", suffixToken);
  if (verdict === "skip") {
    return false;
  }
  if ((verdict === "valid" || verdict === "abandoned") && ownerEntry !== null) {
    const filePath = joinChildPath(cleanupPath, ownerEntry);
    try {
      const fst = ops.fs.lstat(filePath);
      if (isSymlinkOrReparsePoint(fst) || !fst.isFile) {
        return false;
      }
      yield* retryWinPermissionGen(ops, () => {
        ops.fs.unlink(filePath);
      });
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
  }
  try {
    yield* retryWinPermissionGen(ops, () => {
      ops.fs.rmdir(cleanupPath);
    });
  } catch (err) {
    if (!isNotFoundError(err)) {
      throw err;
    }
  }
  return true;
}

function* pruneVerifiedSidecarDirGen(
  ops: RuntimeOps,
  locktmp: string,
  entryPath: string,
  kind: "stage" | "clean",
  suffixToken: string | null,
  nowS: number,
): StepGen<boolean> {
  let st: StatInfo;
  try {
    st = ops.fs.lstat(entryPath);
  } catch (err) {
    if (isNotFoundError(err)) {
      return false;
    }
    throw err;
  }
  if (
    isSymlinkOrReparsePoint(st) ||
    !st.isDirectory ||
    nowS - st.mtimeMs / 1000.0 <= SIDECAR_RETENTION_S
  ) {
    return false;
  }
  const { verdict } = verifySidecarDir(ops, entryPath, kind, suffixToken);
  if (verdict === "skip") {
    return false;
  }
  if (verdict === "empty") {
    try {
      yield* retryWinPermissionGen(ops, () => {
        ops.fs.rmdir(entryPath);
      });
      return true;
    } catch (err) {
      if (isNotFoundError(err)) {
        return false;
      }
      throw err;
    }
  }
  if (kind === "clean") {
    return yield* removeVerifiedCleanupDirGen(ops, entryPath, null);
  }
  // Detach expired `stage-<token>/` into `clean-<id>/` BEFORE unlinking `owner-<token>.json`.
  const cleanupPath = joinChildPath(locktmp, `clean-${newLockToken()}`);
  try {
    yield* retryWinPermissionGen(ops, () => {
      renameNoReplace(ops, entryPath, cleanupPath, "EEXIST");
    });
  } catch (err) {
    if (isNotFoundError(err)) {
      return false;
    }
    throw err;
  }
  yield* removeVerifiedCleanupDirGen(ops, cleanupPath, suffixToken);
  return true;
}

export function retireReceiptAgeS(ops: RuntimeOps, st: StatInfo, nowS: number): number {
  const mtimeS = st.mtimeMs / 1000.0;
  const ctimeS = st.ctimeMs / 1000.0;
  const ref = ops.fs.platform === "win32" ? mtimeS : Math.max(mtimeS, ctimeS);
  return nowS - ref;
}

function* pruneVerifiedRetireFileGen(
  ops: RuntimeOps,
  locktmp: string,
  name: string,
  nowS: number,
): StepGen<boolean> {
  const filePath = joinChildPath(locktmp, name);
  let st: StatInfo;
  try {
    st = ops.fs.lstat(filePath);
  } catch (err) {
    rethrowIfNonFsError(err);
    return false;
  }
  if (
    isSymlinkOrReparsePoint(st) ||
    !st.isFile ||
    st.size > MAX_OWNER_BYTES ||
    retireReceiptAgeS(ops, st, nowS) <= SIDECAR_RETENTION_S
  ) {
    return false;
  }
  let res;
  try {
    res = readRegularFile(ops, filePath, MAX_OWNER_BYTES);
  } catch (err) {
    rethrowIfNonFsError(err);
    return false;
  }
  if (res.status !== "ok" || res.data === null) {
    return false;
  }
  if (res.data.byteLength > 0 && parseOwnerRecord(res.data) === null) {
    return false;
  }
  try {
    yield* retryWinPermissionGen(ops, () => {
      ops.fs.unlink(filePath);
    });
    return true;
  } catch (err) {
    if (isNotFoundError(err)) {
      return false;
    }
    throw err;
  }
}

function* pruneVerifiedInitFileGen(
  ops: RuntimeOps,
  container: string,
  name: string,
  nowS: number,
): StepGen<boolean> {
  const filePath = joinChildPath(container, name);
  let st: StatInfo;
  try {
    st = ops.fs.lstat(filePath);
  } catch (err) {
    rethrowIfNonFsError(err);
    return false;
  }
  if (
    isSymlinkOrReparsePoint(st) ||
    !st.isFile ||
    st.size !== 0 ||
    nowS - st.mtimeMs / 1000.0 <= SIDECAR_RETENTION_S
  ) {
    return false;
  }
  try {
    yield* retryWinPermissionGen(ops, () => {
      ops.fs.unlink(filePath);
    });
    return true;
  } catch (err) {
    if (isNotFoundError(err)) {
      return false;
    }
    throw err;
  }
}

/** Yield at most `limit` names, and read no more than that. */
function* takeNames(names: Iterable<string>, limit: number | null): Iterable<string> {
  let taken = 0;
  for (const name of names) {
    yield name;
    taken += 1;
    if (taken === limit) {
      return;
    }
  }
}

function* pruneExpiredSidecarsGen(
  ops: RuntimeOps,
  lockPath: string,
  options?: {
    readonly nowS?: number | null;
    readonly excludeNames?: ReadonlySet<string>;
    readonly maxEntries?: number | null;
    readonly fileMode?: number;
  },
): StepGen<boolean> {
  // Option 3B / XF-PRN-04: never scan `<lock>/` on Linux SMB.
  if (!mayLookInto(ops, lockPath)) {
    return false;
  }
  const container = lockPath;
  let stLt: StatInfo;
  try {
    stLt = ops.fs.lstat(container);
  } catch (err) {
    rethrowIfNonFsError(err);
    return false;
  }
  if (isSymlinkOrReparsePoint(stLt) || !stLt.isDirectory) {
    return false;
  }

  const excludeNames = options?.excludeNames ?? EMPTY_NAMES;
  const maxEntries =
    options?.maxEntries === undefined ? MAX_PRUNE_CANDIDATES_PER_ACQUIRE : options.maxEntries;
  const maxExpiredAttempts =
    maxEntries === null ? null : maxEntries * MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER;
  const maxScanned =
    maxEntries === null ? null : Math.max(1024, maxEntries * MAX_PRUNE_SCAN_MULTIPLIER);
  const fileMode = options?.fileMode ?? OWNER_FILE_MODE;

  let prunedAny = false;
  let prunedCount = 0;
  let expiredAttempts = 0;
  let resolvedNow: number | null = options?.nowS ?? null;

  try {
    for (const name of takeNames(ops.fs.scanDir(container), maxScanned)) {
      if (maxEntries !== null && prunedCount >= maxEntries) {
        break;
      }
      if (maxExpiredAttempts !== null && expiredAttempts >= maxExpiredAttempts) {
        break;
      }
      if (excludeNames.has(name)) {
        continue;
      }
      const mStage = STAGE_ENTRY_RE.exec(name);
      const mRetire = mStage === null ? RETIRE_ENTRY_RE.exec(name) : null;
      const mClean = mStage === null && mRetire === null ? CLEAN_ENTRY_RE.exec(name) : null;
      const mInit =
        mStage === null && mRetire === null && mClean === null ? INIT_ENTRY_RE.exec(name) : null;
      if (mStage === null && mRetire === null && mClean === null && mInit === null) {
        continue;
      }
      const entryPath = joinChildPath(container, name);
      let est: StatInfo;
      try {
        est = ops.fs.lstat(entryPath);
      } catch (err) {
        rethrowIfNonFsError(err);
        continue;
      }
      if (isSymlinkOrReparsePoint(est)) {
        continue;
      }
      if (est.isDirectory && (mStage !== null || mClean !== null)) {
        resolvedNow ??= yield* probeFsNowGen(ops, lockPath, fileMode);
        if (resolvedNow - est.mtimeMs / 1000.0 <= SIDECAR_RETENTION_S) {
          continue;
        }
        expiredAttempts += 1;
        const kind = mStage !== null ? "stage" : "clean";
        const suffixTok = mStage !== null ? mStage[1]! : null;
        try {
          const didPrune = yield* pruneVerifiedSidecarDirGen(
            ops,
            container,
            entryPath,
            kind,
            suffixTok,
            resolvedNow,
          );
          if (didPrune) {
            prunedAny = true;
            prunedCount += 1;
          }
        } catch (err) {
          rethrowIfNonFsError(err);
        }
      } else if (mRetire !== null && est.isFile) {
        resolvedNow ??= yield* probeFsNowGen(ops, lockPath, fileMode);
        if (retireReceiptAgeS(ops, est, resolvedNow) <= SIDECAR_RETENTION_S) {
          continue;
        }
        expiredAttempts += 1;
        try {
          const didPrune = yield* pruneVerifiedRetireFileGen(ops, container, name, resolvedNow);
          if (didPrune) {
            prunedAny = true;
            prunedCount += 1;
          }
        } catch (err) {
          rethrowIfNonFsError(err);
        }
      } else if (mInit !== null && est.isFile && est.size === 0) {
        resolvedNow ??= yield* probeFsNowGen(ops, lockPath, fileMode);
        if (resolvedNow - est.mtimeMs / 1000.0 <= SIDECAR_RETENTION_S) {
          continue;
        }
        expiredAttempts += 1;
        try {
          const didPrune = yield* pruneVerifiedInitFileGen(ops, container, name, resolvedNow);
          if (didPrune) {
            prunedAny = true;
            prunedCount += 1;
          }
        } catch (err) {
          rethrowIfNonFsError(err);
        }
      }
    }
  } catch (err) {
    rethrowIfNonFsError(err);
    return prunedAny;
  }

  return prunedAny;
}

export function pruneExpiredSidecarsSync(
  lockPath: string,
  options?: {
    readonly nowS?: number | null;
    readonly excludeNames?: ReadonlySet<string>;
    readonly maxEntries?: number | null;
    readonly ops?: RuntimeOps;
  },
): boolean {
  const ops = options?.ops ?? defaultRuntimeOps;
  return runSync(pruneExpiredSidecarsGen(ops, lockPath, options), ops);
}

function* maybePruneExpiredSidecarsGen(ops: RuntimeOps, state: AcquireState): StepGen<boolean> {
  if (state.timeoutMs === 0 || !mayLookInto(ops, state.path)) {
    return false;
  }
  const rState = getRuntimeState(ops);
  const key =
    (ops.fs.platform === "win32" ? state.path.toLowerCase() : state.path) + `#${ops.fs.getPid()}`;
  const nowMono = ops.clock.monotonicMs();
  const last = rState.lastPruneMono.get(key);
  if (last !== undefined && nowMono - last < SIDECAR_INTERVAL_MS) {
    return false;
  }
  if (rState.lastPruneMono.size >= MAX_LAST_PRUNE_ENTRIES) {
    rState.lastPruneMono.clear();
  }
  rState.lastPruneMono.set(key, nowMono);

  // Pass `nowS: null` so `pruneExpiredSidecarsGen` lazily probes the filesystem server clock
  // via `probeFsNowGen` only when candidate entries exist (xf-tsl3). Pure-Node `lutimesSync`
  // writes the local client clock onto `<lock>/held/owner-<tok>.json` during commit, so
  // reading that file's mtime would re-introduce client wall-clock skew.
  const [, fileMode] = modesForPrivate(state.isPrivate);
  try {
    return yield* pruneExpiredSidecarsGen(ops, state.path, { nowS: null, fileMode });
  } catch (err) {
    if (rState.lastPruneMono.get(key) === nowMono) {
      rState.lastPruneMono.delete(key);
    }
    throw err;
  }
}

// ---- Staging & Optional Durability (Rule 3.2) ----

function* prepareStageDirGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  fsync: boolean,
  makeParents: boolean,
  isPrivate: boolean,
  deadlineMonoMs: number,
  containerVerified: boolean,
): StepGen<string> {
  const [dirMode, fileMode] = modesForPrivate(isPrivate);
  const encoded = serializeOwnerRecord({ token, owner: buildOwnerIdentity(ops) });
  const ownerName = ownerFilename(token);
  const candidate = joinChildPath(lockPath, `stage-${token}`);
  let stageDir: string | null = null;
  let fd = -1;

  try {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        if (attempt > 0 || !containerVerified) {
          yield* ensureContainerDirGen(ops, lockPath, makeParents, isPrivate, deadlineMonoMs);
        }
        yield* retryWinPermissionGen(ops, () => {
          ops.fs.mkdir(candidate, dirMode);
        });
        break;
      } catch (err) {
        if (isExistsError(err)) {
          // Retransmitted NFS MKDIR whose first reply was lost; clean empty dir & restage.
          try {
            ops.fs.rmdir(candidate);
          } catch {
            // Ignore cleanup failure on retransmitted MKDIR.
          }
          throw new StageVanishedError(err);
        }
        if (!isMissingError(err) && !isLinuxSmbTransientError(ops, err, lockPath)) {
          throw err;
        }
        // Someone deleted `<lock>`, or this client has an old view of it.
        dropStaleDirCache(ops, parentDirPath(lockPath), lockPath);
        if (attempt > 0) {
          throw new StageVanishedError(err);
        }
      }
    }
    stageDir = candidate;
    const flags =
      ops.fs.osConstants.O_WRONLY |
      ops.fs.osConstants.O_CREAT |
      ops.fs.osConstants.O_EXCL |
      ops.fs.osConstants.O_NOFOLLOW;
    try {
      fd = ops.fs.open(joinChildPath(stageDir, ownerName), flags, fileMode);
    } catch (err) {
      if (isNotFoundError(err) || isExistsError(err)) {
        throw new StageVanishedError(err);
      }
      throw err;
    }
    let written = 0;
    while (written < encoded.byteLength) {
      const n = ops.fs.write(fd, encoded, written, encoded.byteLength - written);
      if (n <= 0) {
        throw makeErrnoError("EIO", "short write while staging lock owner record", stageDir);
      }
      written += n;
    }
    if (fsync) {
      fsyncIfSupported(ops, fd);
    }
    // Detach fd before close() so NFS close-time flush errors are never double-closed.
    const fdToClose = fd;
    fd = -1;
    ops.fs.close(fdToClose);

    if (fsync && !fsyncDirIfSupported(ops, stageDir)) {
      throw new StageVanishedError(
        makeErrnoError("ENOENT", `stage directory vanished before fsync: ${stageDir}`, stageDir),
      );
    }
    return stageDir;
  } catch (err) {
    if (fd >= 0) {
      try {
        ops.fs.close(fd);
      } catch {
        // Best-effort close on error.
      }
    }
    if (stageDir !== null) {
      try {
        yield* uninterruptible(removeFlatDirGen(ops, stageDir, ownerName));
      } catch (cleanupErr) {
        rethrowIfNonFsError(cleanupErr);
      }
    }
    throw err;
  }
}

// ---- Lock Path Inspection (Rule 2) ----

/** The `lstat` of a real directory at `<lock>`, or the inspection that says what is there. */
type StatOrInspection =
  | { readonly st: StatInfo; readonly insp: null }
  | { readonly st: null; readonly insp: LockInspection };

function* lstatDirWithDeletePendingGen(
  ops: RuntimeOps,
  lockPath: string,
  deadlineMonoMs?: number,
  readOnly = false,
): StepGen<StatInfo> {
  const giveUpAt = ops.clock.monotonicMs() + WIN_DELETE_PENDING_MS;
  for (;;) {
    try {
      return yield* lstatDirOrRecheckSmbGen(ops, lockPath, deadlineMonoMs, readOnly);
    } catch (err) {
      yield* waitOutWinPermissionGen(ops, err, giveUpAt);
    }
  }
}

/**
 * `lstat` of `lockPath` if it is a real directory, otherwise the inspection that says what it is
 * (`"absent"`, `"not_a_dir"`, or `"io_error"`). Lists nothing.
 */
function* lstatLockDirGen(
  ops: RuntimeOps,
  lockPath: string,
  raiseOnError: boolean,
  deadlineMonoMs?: number,
): StepGen<StatOrInspection> {
  const other = (kind: LockInspection["kind"], detail = ""): StatOrInspection => ({
    st: null,
    insp: makeLockInspection(kind, { detail }),
  });
  let st: StatInfo;
  try {
    st = yield* lstatDirWithDeletePendingGen(ops, lockPath, deadlineMonoMs);
  } catch (err) {
    rethrowIfNonFsError(err);
    if (isNotFoundError(err)) {
      return other("absent");
    }
    if (isNotDirError(err)) {
      return other("not_a_dir", "lock path is not a directory");
    }
    const code = getErrnoCode(err);
    if (code !== undefined && NOFOLLOW_CODES.has(code)) {
      return other("not_a_dir", "lock path is a symlink");
    }
    if (raiseOnError) {
      throw err;
    }
    return code === "ESTALE" ? other("absent") : other("io_error", errorMessage(err));
  }
  if (isSymlinkOrReparsePoint(st)) {
    return other("not_a_dir", "lock path is a symlink or reparse point");
  }
  return { st, insp: null };
}

function* retryDeletePendingGen<T>(ops: RuntimeOps, op: () => T): StepGen<T> {
  return yield* retryWinPermissionGen(ops, op, ops.clock.monotonicMs() + WIN_DELETE_PENDING_MS);
}

/**
 * Whether `lstat` shows real non-symlink directories at `<lock>` and `<lock>/held` and a regular
 * non-symlink file `ownerName` inside `<lock>/held`. The name carries the token, so nothing needs
 * to be listed or read to know the holder.
 */
function isRecordInPlace(ops: RuntimeOps, lockPath: string, ownerName: string): boolean {
  try {
    const container = ops.fs.lstat(lockPath);
    if (isSymlinkOrReparsePoint(container) || !container.isDirectory) {
      return false;
    }
    const held = heldDir(lockPath);
    const dir = ops.fs.lstat(held);
    if (isSymlinkOrReparsePoint(dir) || !dir.isDirectory) {
      return false;
    }
    const record = ops.fs.lstat(joinChildPath(held, ownerName));
    return record.isFile && !isSymlinkOrReparsePoint(record);
  } catch (err) {
    rethrowIfNonFsError(err);
    return false;
  }
}

/**
 * Inspects `<lock>/held`. `deadlineMonoMs` limits the recheck of a path that is not a directory
 * (Linux SMB).
 *
 * `tokens` are those whose records the caller looks for. Their names are enough, so these records
 * are not opened, and may be damaged. A release sets `raiseOnError`: it gets an I/O error as such,
 * and `"absent"` if only the record of another holder is there.
 */
export function* inspectLockPathGen(
  ops: RuntimeOps,
  lockPath: string,
  options?: {
    readonly raiseOnError?: boolean;
    readonly tokens?: readonly string[];
    readonly deadlineMonoMs?: number;
  },
): StepGen<LockInspection> {
  const raiseOnError = options?.raiseOnError ?? false;
  const wanted = (options?.tokens ?? []).map(ownerFilename);
  const held = heldDir(lockPath);

  // Verify `<lock>` container itself is not a symlink or non-directory.
  const containerGot = yield* lstatLockDirGen(ops, lockPath, raiseOnError, options?.deadlineMonoMs);
  if (containerGot.st === null) {
    return containerGot.insp;
  }

  const got = yield* lstatLockDirGen(ops, held, raiseOnError, options?.deadlineMonoMs);
  if (got.st === null) {
    return got.insp;
  }
  const mtime = got.st.mtimeMs / 1000.0;
  const bad = (detail: string): LockInspection =>
    makeLockInspection("unexpected", { mtime, detail });

  /** What an error from inside `<lock>/held` means, which may be gone by now. */
  function* failedGen(err: unknown): StepGen<LockInspection> {
    rethrowIfNonFsError(err);
    const now = yield* lstatLockDirGen(ops, held, raiseOnError, options?.deadlineMonoMs);
    if (now.st === null) {
      return now.insp;
    }
    if (raiseOnError) {
      throw err;
    }
    return makeLockInspection("io_error", { mtime, detail: errorMessage(err) });
  }

  if (!mayLookInto(ops, lockPath)) {
    // If one process lists `<lock>/held`, or opens a record in it, while others publish or release,
    // the kernel of this client can block them all for good (XF-INS-05). So only look for records
    // whose names are known. `lstat` can still show one that is gone, while setting its timestamp
    // asks the server.
    for (const entry of wanted) {
      try {
        const { isFile } = ops.fs.lstat(joinChildPath(held, entry));
        if (isFile && touchOwnerFileBestEffort(ops, held, entry)) {
          return makeLockInspection("valid", { mtime, ownerFile: entry });
        }
      } catch (err) {
        if (!isMissingError(err)) {
          return yield* failedGen(err);
        }
      }
    }
    return makeLockInspection("unlisted", { mtime });
  }

  for (let attempt = 1; ; attempt += 1) {
    let names: string[];
    try {
      names = yield* retryDeletePendingGen(ops, () => ops.fs.readdir(held));
    } catch (err) {
      if (isNotFoundError(err)) {
        return makeLockInspection("absent");
      }
      if (getErrnoCode(err) === "ESTALE" && attempt < INSPECT_TRANSITION_RETRIES) {
        continue; // Another directory is there now.
      }
      return yield* failedGen(err);
    }
    // A holder may release its lock although foreign entries are in it.
    const known = names.find((name) => wanted.includes(name));
    const entry = known ?? names[0];
    if (entry === undefined) {
      return makeLockInspection("empty", { mtime });
    }
    if (known === undefined) {
      if (raiseOnError && wanted.length > 0 && names.some((name) => OWNER_FILE_RE.test(name))) {
        return makeLockInspection("absent");
      }
      if (names.length > 1) {
        return bad(`lock directory contains ${names.length} entries`);
      }
    }
    const filenameToken = OWNER_FILE_RE.exec(entry)?.[1];
    if (filenameToken === undefined) {
      return bad(`unexpected entry ${reprString(entry)} in lock directory`);
    }

    let raw: Uint8Array;
    try {
      const recordPath = joinChildPath(held, entry);
      if (known !== undefined) {
        const st = yield* retryDeletePendingGen(ops, () => ops.fs.lstat(recordPath));
        return st.isFile && !isSymlinkOrReparsePoint(st)
          ? makeLockInspection("valid", { mtime, ownerFile: entry })
          : bad(`unreadable ${entry}`);
      }
      const read = yield* retryDeletePendingGen(ops, () =>
        readRegularFile(ops, recordPath, MAX_OWNER_BYTES),
      );
      // What is no regular file, or too large, is as unreadable as an empty file.
      raw = read.data ?? new Uint8Array();
    } catch (err) {
      if (isMissingError(err)) {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue; // The listing is out of date.
        }
        if (tryRmdirEmptyLock(ops, held)) {
          return makeLockInspection("absent");
        }
      } else if (NOFOLLOW_OR_NONREG_CODES.has(getErrnoCode(err) ?? "")) {
        return bad(`unreadable ${entry}`);
      }
      return yield* failedGen(err);
    }
    const { info, detail } = parseOwnerRecordWithDetail(raw, { filename: entry, filenameToken });
    return info === null
      ? bad(detail)
      : makeLockInspection("valid", { mtime, info, ownerFile: entry });
  }
}

// ---- Cross-User Helpers & Timeout Diagnostics ----

type TimeoutVerdict =
  "self" | "running" | "unverified" | "unknown" | "dead" | "contended" | "invalid" | "io_error";

const HOLDER_STATES: Readonly<Record<TimeoutVerdict, LockHolderState>> = {
  self: "running",
  running: "running",
  unverified: "unknown",
  unknown: "unknown",
  dead: "dead",
  contended: "contended",
  invalid: "invalid",
  io_error: "unknown",
};

function judgeHolderAtTimeout(
  ops: RuntimeOps,
  insp: LockInspection,
  lockPath: string,
): TimeoutVerdict {
  if (insp.kind === "io_error") {
    return "io_error";
  }
  if (insp.kind === "unexpected" || insp.kind === "not_a_dir") {
    return "invalid";
  }
  const tok = inspectionToken(insp);
  if (insp.kind !== "valid" || tok === null) {
    return "contended";
  }
  const owner = inspectionOwner(insp);
  if (owner === null) {
    return "unknown";
  }
  const verdict = probeOwnerLivenessVerdict(ops, owner, { lockPath, token: tok });
  if (verdict === "verified") {
    return owner.pid === ops.fs.getPid() ? "self" : "running";
  }
  if (verdict === "dead") {
    return "dead";
  }
  return verdict === "unverified" ? "unverified" : "unknown";
}

function formatTimeoutMessage(params: {
  readonly ops: RuntimeOps;
  readonly lockPath: string;
  readonly timeoutMs: number | null;
  readonly insp: LockInspection;
  readonly nowS: number;
  readonly verdict: TimeoutVerdict;
  readonly reclaimDead: boolean;
  readonly lastDenied: unknown;
  readonly stageError: unknown;
}): string {
  const { ops, lockPath, timeoutMs, insp, nowS, verdict } = params;
  const timeoutText = timeoutMs === null ? "no timeout" : `${timeoutMs / 1000.0}s`;
  let detail: string;
  let action: string;
  const tok = inspectionToken(insp);

  if (verdict === "io_error") {
    detail = `could not inspect lock path: ${insp.detail || "I/O error"}`;
    action =
      "the holder state is unknown because reading the lock path failed (do not delete " +
      "the lock without verifying no process holds it): check filesystem health, " +
      "permissions, or open-file limits, then retry";
  } else if (verdict === "invalid") {
    detail = insp.detail || "unexpected lock path state";
    if (detail.startsWith(`${UNSUPPORTED_FORMAT_DETAIL}: f01`)) {
      action =
        "an older xflock f01 record occupies this lock: stop every f01 caller, " +
        "release or clear the legacy lock, upgrade to xflock f02, and retry";
    } else if (detail.startsWith(UNSUPPORTED_FORMAT_DETAIL)) {
      action =
        "a newer version of xflock holds this lock: do not remove it; upgrade " +
        "xflock in this program";
    } else {
      action =
        `this is not a valid xflock lock: check that this is the path ` +
        `you meant to lock, and look at what it contains before you change anything, ` +
        `because it may be other data or a lock in use ` +
        `(see Operator Recovery in ${REFERENCE_URL})`;
    }
  } else if (verdict !== "contended" && tok !== null) {
    const owner = inspectionOwner(insp);
    const shownHost = owner?.host ?? "?";
    const shownPid = owner !== null ? String(owner.pid) : "?";
    const ageS = Math.max(0.0, nowS - insp.mtime).toFixed(1);
    detail = `held by pid=${shownPid} host=${reprString(shownHost)} token=${tok} age=${ageS}s`;
    const releaseCall = `releaseXflock(${reprString(lockPath)}, { token: ${reprString(tok)} })`;
    if (verdict === "self") {
      action =
        "this process holds the lock, and the lock is not reentrant: acquiring it " +
        "again cannot succeed until this process releases it";
    } else if (verdict === "running") {
      action =
        "the holder is running on this machine (a live process has its PID and start " +
        "time), so the lock is in use: wait for it, or pass a longer timeout";
    } else if (verdict === "dead" && !params.reclaimDead) {
      action =
        `the holder is not running, but its lock was not reclaimed (reclaimDead=false): ` +
        `once you have confirmed that, release the lock with ${releaseCall}`;
    } else if (verdict === "dead") {
      action =
        `the holder is not running, but its lock was not reclaimed before the timeout ` +
        `(${CROSS_USER_HINT}): ` +
        `retry, or once you have confirmed that, release the lock with ${releaseCall}`;
    } else if (verdict === "unverified") {
      const whose = owner !== null && owner.pid === ops.fs.getPid() ? " (this process)" : "";
      action =
        `a process with the holder's PID${whose} exists on this machine, but its start ` +
        `time could not be checked against the record, so this process cannot prove ` +
        `that the holder has exited: if the holder is no longer running, ` +
        `release the lock with ${releaseCall}`;
    } else {
      action =
        `this process cannot prove that the holder has exited (it may run on ` +
        `another host, in another container or PID namespace, or in an earlier ` +
        `boot): if that process is no longer running, release the lock with ${releaseCall}`;
    }
  } else if (params.stageError !== null && params.stageError !== undefined) {
    const errText = errorMessage(params.stageError);
    detail = `could not prepare the lock in ${lockPath}: ${errText}`;
    action =
      "something may have removed that directory, or this machine " +
      "may see an outdated copy of it on a network drive: retry, or pass a longer timeout";
  } else {
    detail = "contended by another process";
    action = "retry, or pass a longer timeout";
    if (insp.kind === "unlisted") {
      action +=
        `; xflock does not look for the holder on a Linux SMB mount, but the lock ` +
        `directory shows it (see Operator Recovery in ${REFERENCE_URL})`;
    }
  }

  let message = `could not acquire lock ${lockPath} within ${timeoutText} (${detail}); ${action}`;
  if (params.lastDenied !== null && params.lastDenied !== undefined) {
    message += `; the last attempt to publish the lock was refused with ${errorMessage(params.lastDenied)}`;
  }
  return message;
}

// ---- Unified Retirement Protocol (Rule 4) ----

function checkReleaseInspection(lockPath: string, insp: LockInspection, token: string): boolean {
  if (insp.kind === "absent" || insp.kind === "empty" || insp.kind === "unlisted") {
    return false;
  }
  if (insp.kind === "not_a_dir") {
    throw makeErrnoError(
      "ENOTDIR",
      `refusing to release lock path ${lockPath}: ${insp.detail}`,
      lockPath,
    );
  }
  if (insp.kind === "unexpected" || insp.kind === "io_error") {
    throw makeErrnoError(
      "EIO",
      `refusing to release lock path ${lockPath}: ${insp.detail}`,
      lockPath,
    );
  }
  return inspectionToken(insp) === token;
}

function* verifyRetireReceiptGen(
  ops: RuntimeOps,
  locktmp: string,
  retireName: string,
  token: string,
): StepGen<boolean> {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    let stLt: StatInfo;
    try {
      stLt = yield* lstatDirOrRecheckSmbGen(ops, locktmp);
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isLinuxSmbTransientError(ops, err, locktmp) && attempt < 2) {
        revalidateParentDir(ops, parentDirPath(locktmp));
        yield { sleepMs: WIN_RETRY_POLL_MS };
        continue;
      }
      return false;
    }
    if (isSymlinkOrReparsePoint(stLt)) {
      return false;
    }
    let res;
    try {
      res = readRegularFile(ops, joinChildPath(locktmp, retireName), MAX_OWNER_BYTES);
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isLinuxSmbTransientError(ops, err, locktmp) && attempt < 2) {
        revalidateParentDir(ops, locktmp);
        yield { sleepMs: WIN_RETRY_POLL_MS };
        continue;
      }
      return false;
    }
    if (res.status !== "ok" || res.data === null) {
      return false;
    }
    const info = parseOwnerRecord(res.data);
    return info !== null && info.token === token;
  }
  return false;
}

function* unlinkRetireReceiptGen(
  ops: RuntimeOps,
  locktmp: string,
  retireName: string,
): StepGen<void> {
  try {
    yield* retryWinPermissionGen(ops, () => {
      ops.fs.unlink(joinChildPath(locktmp, retireName));
    });
  } catch (err) {
    rethrowIfNonFsError(err);
    // Best-effort receipt unlink.
  }
}

function* finalizeLockDirAfterRetireGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  ownerName: string,
  effectiveDeadlineMs: number,
): StepGen<void> {
  const held = heldDir(lockPath);
  try {
    if (ops.fs.platform === "win32") {
      yield* retryWinPermissionGen(
        ops,
        () => {
          ops.fs.rmdir(held);
        },
        Math.min(effectiveDeadlineMs, ops.clock.monotonicMs() + 100),
      );
    } else {
      ops.fs.rmdir(held);
    }
    return;
  } catch (err) {
    rethrowIfNonFsError(err);
    if (isNotFoundError(err)) {
      return;
    }
    if (!isNotEmptyError(err) || !mayLookInto(ops, lockPath)) {
      return;
    }
    let entries: string[];
    try {
      entries = ops.fs.readdir(held);
    } catch {
      return;
    }
    if (entries.length === 0) {
      try {
        ops.fs.rmdir(held);
      } catch {
        // Ignore transient rmdir race.
      }
      return;
    }
    if (entries.some((name) => OWNER_FILE_RE.test(name))) {
      // A successor legitimately acquired `<lock>/held` right after our retirement.
      return;
    }
    const shown = [...entries].sort(compareUnicodeScalar);
    let listed = shown
      .slice(0, 10)
      .map((n) => reprString(n))
      .join(", ");
    if (shown.length > 10) {
      listed += ` (+${shown.length - 10} more)`;
    }
    throw new ForeignEntriesLeftoverError(
      `released lock ${lockPath} (retired ${ownerName}), but could not remove ${held} ` +
        `because unexpected foreign entries remain: ${listed}`,
      { lockPath, token, entries: shown, code: getErrnoCode(err) ?? "ENOTEMPTY", cause: err },
    );
  }
}

function* retireLockGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  retryDeadlineMs: number | null = null,
  attemptId: string | null = null,
): StepGen<boolean> {
  const nowMono = ops.clock.monotonicMs();
  const cap = nowMono + WIN_RETRY_MS;
  let effectiveDeadline = retryDeadlineMs === null ? cap : Math.min(cap, retryDeadlineMs);
  const ownerName = ownerFilename(token);
  const persistedAttemptId = attemptId !== null;
  const resolvedAttemptId = attemptId ?? newLockToken();
  const retireName = `retire-${resolvedAttemptId}.json`;
  const container = lockPath;
  const held = heldDir(lockPath);
  let missingRetries = 0;
  let eremoteioRetries = 0;
  let smbRenameEioRetries = 0;
  let renameTried = false; // It may have run on the server even if it reported an error.
  let inPlace = false;
  let touched = false;
  let lossRechecks = 0;
  let lookFirst = false; // Inspect `<lock>/held` although `lstat` shows the record in place.

  const confirmLoss = (absent: boolean): boolean => {
    if (lossRechecks >= LOSS_RECHECKS) {
      return true;
    }
    lossRechecks += 1;
    if (absent) {
      revalidateParentDir(ops, parentDirPath(lockPath));
    }
    dropStaleDirCache(ops, container, held);
    return false;
  };

  /** Whether a retire rename of this release (or an earlier retry) ran on the server. */
  function* hasReceiptGen(): StepGen<boolean> {
    if (!(renameTried || persistedAttemptId)) {
      return false;
    }
    revalidateParentDir(ops, container);
    return yield* verifyRetireReceiptGen(ops, container, retireName, token);
  }

  for (;;) {
    if (lookFirst || !isRecordInPlace(ops, lockPath, ownerName)) {
      lookFirst = false;
      let insp: LockInspection;
      try {
        insp = yield* inspectLockPathGen(ops, lockPath, { raiseOnError: true, tokens: [token] });
      } catch (err) {
        const remaining = effectiveDeadline - ops.clock.monotonicMs();
        if (remaining > 0 && isLinuxSmbTransientError(ops, err, lockPath)) {
          revalidateParentDir(ops, container);
          yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
        } else {
          yield* waitOutWinPermissionGen(ops, err, effectiveDeadline);
        }
        continue;
      }
      if (persistedAttemptId && insp.kind === "unexpected" && (yield* hasReceiptGen())) {
        break;
      }
      if (!checkReleaseInspection(lockPath, insp, token)) {
        if (yield* hasReceiptGen()) {
          break;
        }
        if (!confirmLoss(insp.kind === "absent")) {
          continue;
        }
        return false;
      }
    }

    if (!touched) {
      touchOwnerFileBestEffort(ops, held, ownerName);
      touched = true;
    }
    try {
      if (inPlace) {
        yield* retryWinPermissionGen(
          ops,
          () => {
            ops.fs.unlink(joinChildPath(held, ownerName));
          },
          effectiveDeadline,
        );
      } else {
        renameTried = true;
        renameNoReplace(
          ops,
          joinChildPath(held, ownerName),
          joinChildPath(container, retireName),
          "EEXIST",
        );
      }
    } catch (err) {
      // No errno proves that the rename did not run, but this attempt's receipt proves that it
      // did, so look for that before anything else. A failed rename also makes an NFS client
      // cache our owner file as missing, so refresh `<lock>/held` as well as `<lock>` first.
      dropStaleDirCache(ops, container, held);
      if (isMissingError(err)) {
        revalidateParentDir(ops, parentDirPath(lockPath));
      }
      if (renameTried && (yield* verifyRetireReceiptGen(ops, container, retireName, token))) {
        break;
      }
      if (SPACE_EXHAUSTED_CODES.has(getErrnoCode(err) ?? "") && !inPlace) {
        inPlace = true;
        continue;
      }
      if (
        ops.fs.platform === "linux" &&
        isEremoteioError(err) &&
        eremoteioRetries < MAX_EREMOTEIO_RETRIES
      ) {
        // Linux NFSv4 can return EREMOTEIO after a slow RPC when another killed process
        // mismatched an XDR reply (xf-t0vl). Retry up to a small bounded count even if the
        // slow RPC already outlasted the 1 s local retry cap, honoring an explicit caller
        // retryDeadlineMs when provided.
        if (retryDeadlineMs !== null && ops.clock.monotonicMs() >= retryDeadlineMs) {
          throw err;
        }
        eremoteioRetries += 1;
        let pause = WIN_RETRY_POLL_MS * eremoteioRetries;
        if (retryDeadlineMs !== null) {
          pause = Math.min(pause, Math.max(0, retryDeadlineMs - ops.clock.monotonicMs()));
        }
        yield { sleepMs: pause };
        continue;
      }
      const isSmbEio = isLinuxSmbTransientError(ops, err, lockPath);
      const isSmbEnotdir = isNotDirError(err) && isLinuxSmbFilesystem(ops, lockPath);
      if (isTransientDenial(err) || isSmbEio || isSmbEnotdir) {
        if (isSmbEio || isSmbEnotdir) {
          revalidateParentDir(ops, container);
          if (yield* verifyRetireReceiptGen(ops, container, retireName, token)) {
            break;
          }
        }
        if (isSmbEio) {
          // Do not unlink the record in place here. If a handle to it leaked, the delete stays
          // pending inside `<lock>/held` and nobody can remove that directory. The rename works
          // once the server gives up on the handle, so keep trying.
          if (smbRenameEioRetries === 0) {
            effectiveDeadline = nowMono + SMB_LEAKED_HANDLE_WAIT_MS;
            if (retryDeadlineMs !== null) {
              effectiveDeadline = Math.min(effectiveDeadline, retryDeadlineMs);
            }
          }
          smbRenameEioRetries += 1;
          revalidateParentDir(ops, container);
        } else if (isSmbEnotdir) {
          revalidateParentDir(ops, container);
        }
        const remaining = effectiveDeadline - ops.clock.monotonicMs();
        if (remaining <= 0) {
          throw err;
        }
        const pause = WIN_RETRY_POLL_MS * Math.min(Math.max(smbRenameEioRetries, 1), 25);
        yield { sleepMs: Math.min(pause, remaining) };
        continue;
      }
      // macOS answers EINVAL when two processes rename the same record at once.
      if (
        isMissingError(err) ||
        getErrnoCode(err) === "EINVAL" ||
        (ops.fs.platform === "win32" && isExistsError(err))
      ) {
        // The record is gone, or the view of this client is old. `lstat` can answer from that view,
        // so inspect `<lock>/held` before the next attempt.
        missingRetries += 1;
        if (missingRetries > LOSS_RECHECKS && ops.clock.monotonicMs() >= effectiveDeadline) {
          throw err;
        }
        lookFirst = true;
        yield { sleepMs: WIN_RETRY_POLL_MS };
        continue;
      }
      throw err;
    }
    break;
  }

  let leftoverError: ForeignEntriesLeftoverError | null = null;
  try {
    yield* finalizeLockDirAfterRetireGen(ops, lockPath, token, ownerName, effectiveDeadline);
  } catch (err) {
    if (err instanceof ForeignEntriesLeftoverError) {
      leftoverError = err;
    } else {
      throw err;
    }
  }

  yield* unlinkRetireReceiptGen(ops, container, retireName);
  if (leftoverError !== null) {
    throw leftoverError;
  }
  return true;
}

function* releaseCheckedGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  retryDeadlineMs: number | null = null,
  attemptId: string | null = null,
): StepGen<boolean> {
  try {
    return yield* retireLockGen(ops, lockPath, token, retryDeadlineMs, attemptId);
  } catch (err) {
    if (isPermissionError(err) && ops.fs.platform !== "win32") {
      throw withCrossUserHint(err, `cannot release lock ${lockPath}`);
    }
    throw err;
  }
}

/**
 * Retires the record of a verified dead holder. Returns whether that record is gone, no matter which
 * waiter retired it.
 */
function* reclaimDeadLockGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  deadlineMonoMs: number,
): StepGen<boolean> {
  try {
    yield* retireLockGen(ops, lockPath, token, deadlineMonoMs);
    return true;
  } catch (err) {
    if (err instanceof ForeignEntriesLeftoverError) {
      return false;
    }
    rethrowIfNonFsError(err);
    return false;
  }
}

// ---- Acquisition Helpers ----

interface AcquireState {
  readonly path: string;
  readonly timeoutMs: number | null;
  readonly pollIntervalMs: number;
  readonly reclaimDead: boolean;
  readonly makeParents: boolean;
  readonly fsync: boolean;
  readonly isPrivate: boolean;
  readonly onContention: ((info: LockInfo) => unknown) | undefined;
  readonly deadlineMonoMs: number;
  contentionNotified: boolean;
  containerVerified: boolean;
  token: string;
  stageDir: string | null;
  stageConsumed: boolean;
  /** False means that a failed acquire asks its stage directory whether the rename ran. */
  renameAttempted: boolean;
  readonly unsettledTokens: string[];
  postDeadlineReclaimRetries: number;
  postDeadlineEmptyRetries: number;
  lastRefreshMonoMs: number;
  lastDenied: unknown;
  stageError: unknown;
  retriedAfterAbsent: boolean;
  retriedAfterEmpty: boolean;
  restageRetries: number;
  probedToken: string | null;
  probedMonoMs: number;
  /** What the failed acquisition throws. */
  error: unknown;
}

function* stageForAcquireGen(
  ops: RuntimeOps,
  state: AcquireState,
): StepGen<{ readonly token: string; readonly stageDir: string } | null> {
  const stageToken = newLockToken();
  const verified = state.containerVerified;
  state.containerVerified = false;
  try {
    const stageDir = yield* prepareStageDirGen(
      ops,
      state.path,
      stageToken,
      state.fsync,
      state.makeParents,
      state.isPrivate,
      state.deadlineMonoMs,
      verified,
    );
    state.stageError = null;
    return { token: stageToken, stageDir };
  } catch (err) {
    if (err instanceof StageVanishedError) {
      if (!isParentDir(ops, state.path)) {
        throw err.error;
      }
      state.stageError = err.error;
      return null;
    }
    if (isStickyOwnershipError(err)) {
      throw err;
    }
    if (isPermissionError(err) && ops.fs.platform !== "win32") {
      throw withCrossUserHint(err, `cannot stage lock ${state.path}`);
    }
    throw err;
  }
}

function abandonVanishedStage(state: AcquireState): void {
  state.unsettledTokens.push(state.token);
  state.renameAttempted = false;
  state.stageDir = null;
}

function* ensureFreshStageGen(ops: RuntimeOps, state: AcquireState): StepGen<boolean> {
  if (state.stageDir === null) {
    const staged = yield* stageForAcquireGen(ops, state);
    if (staged === null) {
      return false;
    }
    state.token = staged.token;
    state.stageDir = staged.stageDir;
    state.lastRefreshMonoMs = ops.clock.monotonicMs();
    return true;
  }
  if (ops.clock.monotonicMs() - state.lastRefreshMonoMs >= SIDECAR_INTERVAL_MS) {
    if (!touchDirNofollow(ops, state.stageDir)) {
      abandonVanishedStage(state);
      return false;
    }
    state.lastRefreshMonoMs = ops.clock.monotonicMs();
  }
  return true;
}

function buildTimeoutError(
  ops: RuntimeOps,
  state: AcquireState,
  insp: LockInspection,
): LockTimeoutError {
  const verdict = judgeHolderAtTimeout(ops, insp, state.path);
  const tok = inspectionToken(insp);
  const msg = formatTimeoutMessage({
    ops,
    lockPath: state.path,
    timeoutMs: state.timeoutMs,
    insp,
    nowS: ops.clock.nowMs() / 1000.0,
    verdict,
    reclaimDead: state.reclaimDead,
    lastDenied: state.lastDenied,
    stageError: state.stageError,
  });
  return new LockTimeoutError(msg, {
    lockPath: state.path,
    holderToken: insp.kind === "valid" ? tok : null,
    holderState: HOLDER_STATES[verdict],
    holderOwner:
      insp.kind === "valid" && insp.info !== null ? ownerRecordToPublic(insp.info) : null,
  });
}

function contentionLockInfo(
  ops: RuntimeOps,
  state: AcquireState,
  insp: LockInspection,
  livenessVerdict: LivenessVerdict | null,
): LockInfo {
  const tok = inspectionToken(insp);
  if (insp.kind === "valid") {
    if (insp.info !== null) {
      const verdict =
        livenessVerdict ??
        probeOwnerLivenessVerdict(ops, insp.info.owner, { lockPath: state.path, token: tok });
      const holderState: LockOwnerLiveness =
        verdict === "verified" ? "running" : verdict === "dead" ? "dead" : "unknown";
      return {
        lockPath: state.path,
        status: "locked",
        holderState,
        invalidReason: null,
        token: tok,
        recordToken: tok,
        owner: ownerRecordToPublic(insp.info),
        foreignEntries: [],
        detail: null,
      };
    }
    return {
      lockPath: state.path,
      status: "locked",
      holderState: null,
      invalidReason: null,
      token: null,
      recordToken: tok,
      owner: null,
      foreignEntries: [],
      detail: null,
    };
  }
  if (insp.kind === "unlisted") {
    return {
      lockPath: state.path,
      status: "unlisted",
      holderState: null,
      invalidReason: null,
      token: null,
      recordToken: null,
      owner: null,
      foreignEntries: [],
      detail: "cannot list lock directory on this mount (XF-INS-05)",
    };
  }
  if (insp.kind === "empty") {
    return {
      lockPath: state.path,
      status: "empty",
      holderState: null,
      invalidReason: null,
      token: null,
      recordToken: null,
      owner: null,
      foreignEntries: [],
      detail: null,
    };
  }
  if (insp.kind === "unexpected") {
    const detail = insp.detail || "unexpected lock path state";
    const invalidReason: LockInvalidReason = detail.startsWith(UNSUPPORTED_FORMAT_DETAIL)
      ? "unsupported_format"
      : detail.startsWith("unreadable ")
        ? "unreadable_record"
        : "not_a_lock";
    return {
      lockPath: state.path,
      status: "invalid",
      holderState: null,
      invalidReason,
      token: null,
      recordToken: null,
      owner: null,
      foreignEntries: [],
      detail,
    };
  }
  return {
    lockPath: state.path,
    status: "contended",
    holderState: null,
    invalidReason: null,
    token: null,
    recordToken: null,
    owner: null,
    foreignEntries: [],
    detail: insp.detail || "lock contended concurrently during acquisition",
  };
}

function* finishAcquisitionGen(ops: RuntimeOps, state: AcquireState): StepGen<XfLock> {
  state.stageConsumed = true;
  const lease = createXfLock(state.path, state.token, ops);
  touchDirNofollow(ops, heldDir(state.path));
  yield* maybePruneExpiredSidecarsGen(ops, state);
  return lease;
}

/**
 * Release `token`. If that keeps failing, make `state.error` say so, and return false. If foreign
 * entries keep `<lock>`, `state.error` names them.
 */
function* rollbackTokenGen(
  ops: RuntimeOps,
  state: AcquireState,
  token: string,
  giveUpAtMs: number,
): StepGen<boolean> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < ROLLBACK_ATTEMPTS; attempt += 1) {
    try {
      return yield* releaseCheckedGen(ops, state.path, token, giveUpAtMs);
    } catch (releaseErr) {
      if (releaseErr instanceof ForeignEntriesLeftoverError) {
        state.error = withReleaseNote(state.error, releaseErr.message, releaseErr);
        return true;
      }
      rethrowIfNonFsError(releaseErr);
      lastErr = releaseErr;
      if (attempt + 1 < ROLLBACK_ATTEMPTS) {
        yield { sleepMs: ROLLBACK_POLL_MS };
      }
    }
  }
  const note =
    `lock ${state.path} may still hold this process's record (token=${token}): ` +
    `other processes wait until this process exits, or until ` +
    `releaseXflock(${reprString(state.path)}, { token: ${reprString(token)} }) releases it`;
  addErrorNote(lastErr, note);
  state.error = withReleaseNote(state.error, note, lastErr);
  return false;
}

function* findUnsettledTokenGen(ops: RuntimeOps, state: AcquireState): StepGen<string | null> {
  if (state.unsettledTokens.length === 0) {
    return null;
  }
  const held = heldDir(state.path);
  let ambiguous = false;
  for (let attempt = 0; attempt < 1 + LOSS_RECHECKS; attempt += 1) {
    if (attempt > 0) {
      dropStaleDirCache(ops, state.path, held);
    }
    ambiguous = false;
    let containerSt: StatInfo;
    try {
      containerSt = ops.fs.lstat(state.path);
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isNotFoundError(err)) {
        continue;
      }
      if (!isNotDirError(err) || isLinuxSmbFilesystem(ops, state.path)) {
        ambiguous = true;
      }
      continue;
    }
    if (isSymlinkOrReparsePoint(containerSt)) {
      continue;
    }
    if (!containerSt.isDirectory) {
      if (isLinuxSmbFilesystem(ops, state.path)) {
        ambiguous = true;
      }
      continue;
    }
    let dirSt: StatInfo;
    try {
      dirSt = ops.fs.lstat(held);
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isNotFoundError(err)) {
        continue;
      }
      if (!isNotDirError(err) || isLinuxSmbFilesystem(ops, state.path)) {
        ambiguous = true;
      }
      continue;
    }
    if (isSymlinkOrReparsePoint(dirSt)) {
      continue;
    }
    if (!dirSt.isDirectory) {
      if (isLinuxSmbFilesystem(ops, state.path)) {
        ambiguous = true;
      }
      continue;
    }
    for (let i = state.unsettledTokens.length - 1; i >= 0; i -= 1) {
      const tok = state.unsettledTokens[i]!;
      try {
        const recSt = ops.fs.lstat(joinChildPath(held, ownerFilename(tok)));
        if (recSt.isFile && !isSymlinkOrReparsePoint(recSt)) {
          return tok;
        }
      } catch (err) {
        rethrowIfNonFsError(err);
        if (!isNotFoundError(err)) {
          ambiguous = true;
        }
      }
    }
  }
  if (!ambiguous) {
    return null;
  }
  const insp = yield* inspectLockPathGen(ops, state.path, { tokens: state.unsettledTokens });
  const tok = inspectionToken(insp);
  if (tok !== null && state.unsettledTokens.includes(tok)) {
    return tok;
  }
  return insp.kind !== "unexpected" && insp.kind !== "io_error"
    ? null
    : state.unsettledTokens[state.unsettledTokens.length - 1]!;
}

/**
 * Whether `stage-<token>` is still in `<lock>/`, which proves that no rename has published it.
 *
 * Both calls set a timestamp, so that a network client asks the server instead of its cache: the
 * change to `<lock>/` makes an NFS client look the stage up again, and an SMB client sends the
 * change to the stage by path. If one of them fails, nothing is proven.
 */
function isStageStillStaged(ops: RuntimeOps, state: AcquireState): boolean {
  return (
    state.stageDir !== null &&
    touchDirNofollow(ops, state.path) &&
    touchDirNofollow(ops, state.stageDir)
  );
}

function* rollbackFailedAcquireGen(ops: RuntimeOps, state: AcquireState): StepGen<void> {
  const giveUpAt = ops.clock.monotonicMs() + SMB_LEAKED_HANDLE_WAIT_MS;
  // A publish rename can run and still report contention or a denial, and the inspection that
  // follows can fail. Only a stage that is still in place proves that it did not run.
  if (
    state.token !== "" &&
    (state.renameAttempted || (state.stageDir !== null && !isStageStillStaged(ops, state)))
  ) {
    if (yield* rollbackTokenGen(ops, state, state.token, giveUpAt)) {
      return;
    }
  }
  const unsettled = yield* findUnsettledTokenGen(ops, state);
  if (unsettled !== null) {
    yield* rollbackTokenGen(ops, state, unsettled, giveUpAt);
  }
}

function* inspectAsWaiterGen(ops: RuntimeOps, state: AcquireState): StepGen<LockInspection> {
  const { unsettledTokens: tokens, deadlineMonoMs } = state;
  return yield* inspectLockPathGen(ops, state.path, { tokens, deadlineMonoMs });
}

function* isOwnCommittedInspectionGen(
  ops: RuntimeOps,
  state: AcquireState,
  insp: LockInspection,
): StepGen<boolean> {
  const tok = inspectionToken(insp);
  if (insp.kind !== "valid" || tok === null) {
    return false;
  }
  if (tok === state.token) {
    state.renameAttempted = true;
    return true;
  }
  const idx = state.unsettledTokens.indexOf(tok);
  if (idx < 0) {
    return false;
  }
  if (state.stageDir !== null) {
    try {
      yield* removeFlatDirGen(ops, state.stageDir, ownerFilename(state.token));
    } catch (err) {
      rethrowIfNonFsError(err);
      // Best-effort cleanup of superseded stage dir.
    }
  }
  state.unsettledTokens.splice(idx, 1);
  state.token = tok;
  state.renameAttempted = true;
  return true;
}

type CommitOutcome = "committed" | "contended" | "restage";

/**
 * Runs one atomic same-directory `rename(stageDir, <lock>/held)` and classifies its outcome.
 *
 * Whatever error it reports, this call does not hold the lock while its stage is in place, and it
 * waits until the deadline of the caller. (If the rename ran after all, the next attempt finds the
 * stage gone.) Fails at once if waiting cannot help: `<lock>` is missing, this user may not write
 * `<lock>`, or the disk is full.
 */
function tryCommitStage(ops: RuntimeOps, state: AcquireState): CommitOutcome {
  const held = heldDir(state.path);
  const ownerName = ownerFilename(state.token);
  state.renameAttempted = true;
  try {
    renameNoReplace(ops, state.stageDir!, held, "ENOTDIR");
  } catch (err) {
    rethrowIfNonFsError(err);
    if (!isNotFoundError(err) || isStageStillStaged(ops, state)) {
      state.renameAttempted = false;
      if (SPACE_EXHAUSTED_CODES.has(getErrnoCode(err) ?? "")) {
        throw err;
      }
      const isDenied = isPermissionError(err) && ops.fs.platform !== "win32";
      const shown = isDenied ? withCrossUserHint(err, `cannot publish lock ${state.path}`) : err;
      if (isDenied && !isDirWritable(ops, state.path)) {
        throw shown;
      }
      // The usual answers while somebody holds the lock are not worth a word.
      state.lastDenied = isNotEmptyError(err) ? null : shown;
      return "contended";
    }
    // The stage is gone. A pruner took it, or the rename ran and its reply was lost.
    dropStaleDirCache(ops, state.path, held);
    if (!isPathDir(ops, state.path)) {
      throw err; // The rename may have run, so the cleanup checks.
    }
    if (!isRecordInPlace(ops, state.path, ownerName)) {
      abandonVanishedStage(state);
      return "restage";
    }
  }
  // A server can hold this rename back while a holder prunes the stage and releases. Samba then
  // moves the emptied directory to `<lock>/held` and reports success. Setting the timestamp of the
  // record asks the server instead of a cache.
  if (!touchOwnerFileBestEffort(ops, held, ownerName)) {
    tryRmdirEmptyLock(ops, held);
    abandonVanishedStage(state);
    return "restage";
  }
  return "committed";
}

/**
 * Whether this poll probes the process that holds the lock.
 *
 * On macOS a probe starts subprocesses. Probe a new holder at once, and then again after each
 * second. To skip a probe only delays a reclaim. Probe at the deadline too: a waiter with less than
 * a second left would otherwise time out on a holder that died while it waited.
 */
function isHolderProbeDue(ops: RuntimeOps, state: AcquireState, token: string | null): boolean {
  if (ops.fs.platform !== "darwin") {
    return true;
  }
  const now = ops.clock.monotonicMs();
  const dueMonoMs = Math.min(state.probedMonoMs + MACOS_PROBE_INTERVAL_MS, state.deadlineMonoMs);
  if (token === state.probedToken && now < dueMonoMs) {
    return false;
  }
  state.probedToken = token;
  state.probedMonoMs = now;
  return true;
}

type ContentionAction = "committed" | "retry_now" | "sleep";

function* handleContentionGen(
  ops: RuntimeOps,
  state: AcquireState,
): StepGen<{
  readonly action: ContentionAction;
  readonly insp: LockInspection;
  readonly verdict: LivenessVerdict | null;
}> {
  const held = heldDir(state.path);
  state.restageRetries = 0;

  const insp = yield* inspectAsWaiterGen(ops, state);
  if (yield* isOwnCommittedInspectionGen(ops, state, insp)) {
    return { action: "committed", insp, verdict: null };
  }

  if (insp.kind === "not_a_dir") {
    throw makeErrnoError("ENOTDIR", `${insp.detail}: ${state.path}`, state.path);
  }

  if (insp.kind === "absent") {
    state.retriedAfterEmpty = false;
    if (ops.clock.monotonicMs() >= state.deadlineMonoMs) {
      throw buildTimeoutError(ops, state, insp);
    }
    if (!state.retriedAfterAbsent) {
      state.retriedAfterAbsent = true;
      return { action: "retry_now", insp, verdict: null };
    }
    revalidateParentDir(ops, parentDirPath(state.path));
    dropStaleDirCache(ops, state.path, held);
    return { action: "sleep", insp, verdict: null };
  }

  state.retriedAfterAbsent = false;

  if (insp.kind === "empty") {
    const removed = tryRmdirEmptyLock(ops, held);
    if (!removed) {
      state.retriedAfterEmpty = false;
      dropStaleDirCache(ops, state.path, held);
      return { action: "sleep", insp, verdict: null };
    }
    if (ops.clock.monotonicMs() < state.deadlineMonoMs) {
      if (!state.retriedAfterEmpty) {
        state.retriedAfterEmpty = true;
        return { action: "retry_now", insp, verdict: null };
      }
      return { action: "sleep", insp, verdict: null };
    }
    if (state.postDeadlineEmptyRetries < 1) {
      state.postDeadlineEmptyRetries += 1;
      return { action: "retry_now", insp, verdict: null };
    }
    return { action: "sleep", insp, verdict: null };
  }

  state.retriedAfterEmpty = false;

  if (insp.kind === "io_error") {
    dropStaleDirCache(ops, state.path, held);
    return { action: "sleep", insp, verdict: null };
  }

  if (insp.kind === "unexpected") {
    return { action: "sleep", insp, verdict: null };
  }

  const owner = inspectionOwner(insp);
  const holderToken = inspectionToken(insp);
  let verdict: LivenessVerdict | null = null;
  if (
    state.reclaimDead &&
    owner !== null &&
    holderToken !== null &&
    isHolderProbeDue(ops, state, holderToken)
  ) {
    verdict = probeOwnerLivenessVerdict(ops, owner, { lockPath: state.path, token: holderToken });
    if (
      verdict === "dead" &&
      (yield* reclaimDeadLockGen(ops, state.path, holderToken, state.deadlineMonoMs))
    ) {
      if (ops.clock.monotonicMs() < state.deadlineMonoMs) {
        return { action: "retry_now", insp, verdict };
      }
      if (state.postDeadlineReclaimRetries < 1) {
        state.postDeadlineReclaimRetries += 1;
        return { action: "retry_now", insp, verdict };
      }
    }
  }

  return { action: "sleep", insp, verdict };
}

function* acquireXflockGen(
  ops: RuntimeOps,
  lockPath: string,
  options?: LockOptions,
): StepGen<XfLock> {
  const timeoutMs = options?.timeoutMs === undefined ? DEFAULT_LOCK_TIMEOUT_MS : options.timeoutMs;
  const pollIntervalMs = options?.pollIntervalMs ?? DEFAULT_LOCK_POLL_INTERVAL_MS;
  const reclaimDead = options?.reclaimDead ?? true;
  const makeParents = options?.makeParents ?? false;
  const fsync = options?.fsync ?? true;
  const isPrivate = options?.private ?? false;
  const onContention = options?.onContention;

  const validatedPath = validateLockPath(lockPath, () => anchoringCwd(ops));
  validateTiming(timeoutMs, pollIntervalMs);
  if (onContention !== undefined && typeof onContention !== "function") {
    throw new TypeError(`onContention must be a function or undefined, got ${typeof onContention}`);
  }
  if (isAsyncFunction(onContention)) {
    throw new TypeError("onContention must be synchronous and does not accept async callbacks");
  }

  const nowMono = ops.clock.monotonicMs();
  const state: AcquireState = {
    path: validatedPath,
    timeoutMs,
    pollIntervalMs,
    reclaimDead,
    makeParents,
    fsync,
    isPrivate,
    onContention,
    deadlineMonoMs: timeoutMs === null ? Infinity : nowMono + timeoutMs,
    contentionNotified: false,
    containerVerified: false,
    token: "",
    stageDir: null,
    stageConsumed: false,
    renameAttempted: false,
    unsettledTokens: [],
    postDeadlineReclaimRetries: 0,
    postDeadlineEmptyRetries: 0,
    lastRefreshMonoMs: nowMono,
    lastDenied: null,
    stageError: null,
    retriedAfterAbsent: false,
    retriedAfterEmpty: false,
    restageRetries: 0,
    probedToken: null,
    probedMonoMs: 0,
    error: undefined,
  };

  for (;;) {
    try {
      yield* ensureContainerDirGen(
        ops,
        validatedPath,
        makeParents,
        isPrivate,
        state.deadlineMonoMs,
      );
      state.containerVerified = true;
      break;
    } catch (err) {
      if (err instanceof StageVanishedError) {
        if (!isParentDir(ops, validatedPath)) {
          throw err.error;
        }
        state.stageError = err.error;
        break;
      } else if (isStickyOwnershipError(err)) {
        throw err;
      } else if (isPermissionError(err) && ops.fs.platform !== "win32") {
        throw withCrossUserHint(err, `cannot initialize lock ${validatedPath}`);
      } else if (isLinuxSmbTransientError(ops, err, validatedPath)) {
        const remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
        if (remaining <= 0) {
          throw buildTimeoutError(
            ops,
            state,
            makeLockInspection("io_error", { detail: errorMessage(err) }),
          );
        }
        dropStaleDirCache(ops, parentDirPath(validatedPath), validatedPath);
        yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
        continue;
      } else {
        throw err;
      }
    }
  }

  try {
    for (;;) {
      const outcome = (yield* ensureFreshStageGen(ops, state))
        ? tryCommitStage(ops, state)
        : "restage";
      if (outcome === "committed") {
        return yield* finishAcquisitionGen(ops, state);
      }
      if (outcome === "restage") {
        const remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
        if (remaining <= 0) {
          const insp = yield* inspectAsWaiterGen(ops, state);
          if (yield* isOwnCommittedInspectionGen(ops, state, insp)) {
            return yield* finishAcquisitionGen(ops, state);
          }
          throw buildTimeoutError(ops, state, insp);
        }
        // The first restage does not wait, but here an abort that came during the cleanup of the
        // vanished stage takes effect, before the next stage is published.
        yield { sleepMs: state.restageRetries > 0 ? Math.min(WIN_RETRY_POLL_MS, remaining) : 0 };
        state.restageRetries += 1;
        continue;
      }

      const contention = yield* handleContentionGen(ops, state);
      if (contention.action === "committed") {
        return yield* finishAcquisitionGen(ops, state);
      }
      if (contention.action === "retry_now") {
        continue;
      }
      let remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
      if (remaining <= 0) {
        throw buildTimeoutError(ops, state, contention.insp);
      }
      if (state.onContention !== undefined && !state.contentionNotified) {
        state.contentionNotified = true;
        const cbResult = state.onContention(
          contentionLockInfo(ops, state, contention.insp, contention.verdict),
        );
        if (isPromiseLike(cbResult)) {
          // Suppress unhandledRejection so a rejected async/thenable callback does not crash Node
          // while rollback runs and this call throws TypeError.
          try {
            void (cbResult as PromiseLike<unknown>).then(undefined, () => undefined);
          } catch {
            // Hostile custom thenable whose `.then` threw synchronously: still throw TypeError.
          }
          throw new TypeError(
            "onContention must be synchronous and must not return a Promise or thenable",
          );
        }
        throwIfAborted(options?.signal);
        remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
        if (remaining <= 0) {
          const freshInsp = yield* inspectAsWaiterGen(ops, state);
          if (yield* isOwnCommittedInspectionGen(ops, state, freshInsp)) {
            return yield* finishAcquisitionGen(ops, state);
          }
          throw buildTimeoutError(ops, state, freshInsp);
        }
      }
      const delayMs = Math.min(state.pollIntervalMs * ops.clock.pollJitter(), remaining);
      yield { sleepMs: Math.max(0, delayMs) };
    }
  } catch (exc) {
    state.error = exc instanceof GeneratorAbort ? exc.reason : exc;
    yield* uninterruptible(rollbackFailedAcquireGen(ops, state));
    throw state.error;
  } finally {
    if (!state.stageConsumed && state.stageDir !== null) {
      try {
        yield* uninterruptible(removeFlatDirGen(ops, state.stageDir, ownerFilename(state.token)));
      } catch (cleanupErr) {
        // The error that ended the acquisition matters more than one of this cleanup.
        rethrowIfNonFsError(cleanupErr);
      }
    }
  }
}

// ---- Public `XfLock` Handle ----

// Node 20.0.0–20.3.1 predates native `Symbol.dispose` / `Symbol.asyncDispose`; fall back to
// well-known registry symbols so `class XfLock` never defines a literal `"undefined"` method.
const DISPOSE_SYMBOL: typeof Symbol.dispose =
  typeof Symbol.dispose === "symbol"
    ? Symbol.dispose
    : (Symbol.for("Symbol.dispose") as typeof Symbol.dispose);
const ASYNC_DISPOSE_SYMBOL: typeof Symbol.asyncDispose =
  typeof Symbol.asyncDispose === "symbol"
    ? Symbol.asyncDispose
    : (Symbol.for("Symbol.asyncDispose") as typeof Symbol.asyncDispose);

const XFLOCK_INTERNAL = Symbol("xflock.internal");

interface XfLockInternals {
  readonly ops: RuntimeOps;
  readonly ownerPid: number;
  released: boolean;
  inflightRelease: Promise<boolean> | null;
  retireAttemptId: string | null;
}

const xflockInternals = new WeakMap<XfLock, XfLockInternals>();

function getXfLockInternals(lease: XfLock): XfLockInternals {
  const internal = xflockInternals.get(lease);
  if (internal === undefined) {
    throw new TypeError("invalid XfLock handle");
  }
  return internal;
}

function createXfLock(lockPath: string, token: string, ops: RuntimeOps): XfLock {
  const lease = new XfLock(XFLOCK_INTERNAL, lockPath, token);
  xflockInternals.set(lease, {
    ops,
    ownerPid: ops.fs.getPid(),
    released: false,
    inflightRelease: null,
    retireAttemptId: null,
  });
  return lease;
}

function* runOwnerCheckGen<T>(
  ops: RuntimeOps,
  op: () => T,
  lostLabel: string,
  dl: number,
  options?: {
    readonly allowUnsupported?: () => boolean;
    readonly allowPermissionSkip?: boolean;
    readonly allowNonOwnerEperm?: () => boolean;
  },
): StepGen<
  { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: string }
> {
  try {
    const value = yield* retryWinPermissionGen(ops, op, dl);
    return { ok: true, value };
  } catch (err) {
    rethrowIfNonFsError(err);
    const code = getErrnoCode(err) ?? "";
    if (OWNER_LOST_CODES.has(code)) {
      return { ok: false, reason: `${lostLabel} (${errorMessage(err)})` };
    }
    if (
      (FSYNC_UNSUPPORTED_CODES.has(code) && options?.allowUnsupported?.() === true) ||
      (options?.allowPermissionSkip === true && (code === "EACCES" || code === "EPERM")) ||
      (code === "EPERM" && options?.allowNonOwnerEperm?.() === true)
    ) {
      return { ok: true, value: undefined as T };
    }
    throw err;
  }
}

function isNonOwnerPosixUid(ops: RuntimeOps, st: StatInfo): boolean {
  if (ops.fs.platform === "win32") {
    return false;
  }
  const euid = ops.fs.getEuid();
  return euid !== null && st.uid !== euid;
}

function* lstatOwnerCheckGen(
  ops: RuntimeOps,
  targetPath: string,
  kind: "dir" | "reg",
  lostLabel: string,
  dl: number,
): StepGen<
  { readonly ok: true; readonly value: StatInfo } | { readonly ok: false; readonly reason: string }
> {
  try {
    const value =
      ops.fs.platform === "win32"
        ? yield* retryWinPermissionGen(ops, () => ops.fs.lstat(targetPath), dl)
        : kind === "dir"
          ? yield* lstatDirOrRecheckSmbGen(ops, targetPath)
          : yield* lstatRegularOrRecheckSmbGen(ops, targetPath);
    return { ok: true, value };
  } catch (err) {
    rethrowIfNonFsError(err);
    const code = getErrnoCode(err) ?? "";
    if (OWNER_LOST_CODES.has(code)) {
      return { ok: false, reason: `${lostLabel} (${errorMessage(err)})` };
    }
    throw err;
  }
}

function* assertOwnerFileLiveGen(
  ops: RuntimeOps,
  lockPath: string,
  ownerName: string,
): StepGen<string | null> {
  const held = heldDir(lockPath);
  const ownerPath = joinChildPath(held, ownerName);
  const nowS = ops.clock.nowMs() / 1000.0;
  const dl = ops.clock.monotonicMs() + WIN_DELETE_PENDING_MS;
  // Evaluate `isVerifiedLocalFilesystem` lazily (memoized once per call) ONLY when timestamp
  // revalidation fails with an unsupported errno or non-owner EPERM, avoiding macOS `df`/`mount`
  // subprocess spawns and Linux `/proc/self/mountinfo` reads on the happy path.
  let verifiedLocalCache: boolean | undefined;
  const isLocal = (): boolean => {
    verifiedLocalCache ??= isVerifiedLocalFilesystem(ops, lockPath);
    return verifiedLocalCache;
  };

  for (const [dirPath, label] of [
    [lockPath, "lock container"],
    [held, "lock held directory"],
  ] as const) {
    const res = yield* lstatOwnerCheckGen(ops, dirPath, "dir", `${label} unreachable`, dl);
    if (!res.ok) {
      return res.reason;
    }
    if (isSymlinkOrReparsePoint(res.value) || !res.value.isDirectory) {
      return `${label} is not a real directory`;
    }
  }

  // Windows (pure Node) and Linux SMB (XF-INS-05: never open `owner-<token>.json` in `held/`).
  if (ops.fs.platform === "win32" || !mayLookInto(ops, lockPath)) {
    const ost = yield* lstatOwnerCheckGen(ops, ownerPath, "reg", "owner record unreachable", dl);
    if (!ost.ok) {
      return ost.reason;
    }
    if (isSymlinkOrReparsePoint(ost.value) || !ost.value.isFile) {
      return "owner record is not a regular file";
    }
    const touched = yield* runOwnerCheckGen(
      ops,
      () => {
        if (ops.fs.platform === "win32") {
          ops.fs.utimes(ownerPath, nowS, nowS);
        } else {
          ops.fs.lutimes(ownerPath, nowS, nowS);
        }
      },
      "owner record vanished",
      dl,
      {
        allowUnsupported: isLocal,
        allowNonOwnerEperm: () => isNonOwnerPosixUid(ops, ost.value) && isLocal(),
      },
    );
    return touched.ok ? null : touched.reason;
  }

  // Server-authoritative SETATTR on `<lock>/held` invalidates stale NFSv3/v4 dcache entries.
  // Skip EACCES/EPERM (e.g. another user took over `<lock>/held` under 0o755, or `<lock>/held`
  // is read-only) so `open(ownerPath)` still runs and classifies a missing owner file as lost.
  // Suppress unsupported-utime errors only on verified local filesystems.
  const heldTouch = yield* runOwnerCheckGen(
    ops,
    () => {
      ops.fs.lutimes(held, nowS, nowS);
    },
    "lock held directory vanished",
    dl,
    { allowUnsupported: isLocal, allowPermissionSkip: true },
  );
  if (!heldTouch.ok) {
    return heldTouch.reason;
  }

  let fd = -1;
  try {
    const flags =
      ops.fs.osConstants.O_RDONLY | ops.fs.osConstants.O_NOFOLLOW | ops.fs.osConstants.O_NONBLOCK;
    try {
      fd = yield* retryWinPermissionGen(ops, () => ops.fs.open(ownerPath, flags), dl);
    } catch (err) {
      rethrowIfNonFsError(err);
      const code = getErrnoCode(err) ?? "";
      if (OWNER_LOST_CODES.has(code)) {
        return `owner record unreachable (${errorMessage(err)})`;
      }
      // Distinguish another user's private (0o700) `<lock>/held/` takeover from operational EACCES.
      if (code === "EACCES") {
        const hst = yield* lstatOwnerCheckGen(
          ops,
          held,
          "dir",
          "lock held directory unreachable",
          dl,
        );
        if (!hst.ok) {
          return hst.reason;
        }
        if (
          !isSymlinkOrReparsePoint(hst.value) &&
          hst.value.isDirectory &&
          isNonOwnerPosixUid(ops, hst.value) &&
          (hst.value.mode & 0o700) !== 0
        ) {
          return "lock held directory is owned by another user";
        }
      }
      // macOS/BSD `open(2)` returns EOPNOTSUPP on a Unix domain socket (Linux returns ENXIO).
      if (code === "EOPNOTSUPP") {
        const ost = yield* lstatOwnerCheckGen(
          ops,
          ownerPath,
          "reg",
          "owner record unreachable",
          dl,
        );
        if (!ost.ok) {
          return ost.reason;
        }
        if (isSymlinkOrReparsePoint(ost.value) || !ost.value.isFile) {
          return "owner record is not a regular file";
        }
      }
      throw err;
    }

    const fst = yield* runOwnerCheckGen(ops, () => ops.fs.fstat(fd), "owner record vanished", dl);
    if (!fst.ok) {
      return fst.reason;
    }
    if (!fst.value.isFile) {
      return "owner record is not a regular file";
    }

    const touched = yield* runOwnerCheckGen(
      ops,
      () => {
        if (ops.fs.futimes !== undefined) {
          ops.fs.futimes(fd, nowS, nowS);
        } else {
          ops.fs.lutimes(ownerPath, nowS, nowS);
        }
      },
      "owner record vanished on server",
      dl,
      {
        allowUnsupported: isLocal,
        allowNonOwnerEperm: () => isNonOwnerPosixUid(ops, fst.value) && isLocal(),
      },
    );
    if (!touched.ok) {
      return touched.reason;
    }

    const lst = yield* runOwnerCheckGen(
      ops,
      () => ops.fs.lstat(ownerPath),
      "owner record was retired or removed",
      dl,
    );
    if (!lst.ok) {
      return lst.reason;
    }
    if (
      isSymlinkOrReparsePoint(lst.value) ||
      !lst.value.isFile ||
      lst.value.dev !== fst.value.dev ||
      (lst.value.ino !== undefined &&
        fst.value.ino !== undefined &&
        lst.value.ino !== fst.value.ino)
    ) {
      return "owner record was replaced or retired";
    }
    return null;
  } finally {
    if (fd >= 0) {
      try {
        ops.fs.close(fd);
      } catch {
        // Ignore close error on read-only verification fd.
      }
    }
  }
}

export class XfLock implements Disposable, AsyncDisposable {
  readonly lockPath: string;
  readonly token: string;

  /** @internal */
  constructor(guard: symbol, lockPath: string, token: string) {
    if (guard !== XFLOCK_INTERNAL) {
      throw new TypeError(
        "XfLock cannot be constructed directly; use acquireXflock or acquireXflockSync",
      );
    }
    this.lockPath = lockPath;
    this.token = token;
  }

  /** `true` once this handle has released its acquisition. */
  get released(): boolean {
    return getXfLockInternals(this).released;
  }

  /** `true` iff the current process is the process that acquired this handle. */
  isAcquiringProcess(): boolean {
    const internal = getXfLockInternals(this);
    return internal.ops.fs.getPid() === internal.ownerPid;
  }

  private *assertOwnedGen(internal: XfLockInternals): StepGen<void> {
    if (!this.isAcquiringProcess()) {
      throw new LockLostError(
        `lock ${this.lockPath} is not owned by pid ${internal.ops.fs.getPid()} ` +
          `(acquired by pid ${internal.ownerPid}; token=${this.token})`,
        { lockPath: this.lockPath, token: this.token },
      );
    }
    if (internal.released) {
      throw new LockLostError(
        `lock ${this.lockPath} was already released by this handle (token=${this.token})`,
        { lockPath: this.lockPath, token: this.token },
      );
    }
    const reason = yield* assertOwnerFileLiveGen(
      internal.ops,
      this.lockPath,
      ownerFilename(this.token),
    );
    if (reason !== null) {
      throw new LockLostError(
        `lock ${this.lockPath} is no longer owned by this acquisition ` +
          `(token=${this.token}): ${reason}`,
        { lockPath: this.lockPath, token: this.token },
      );
    }
  }

  /**
   * Verify asynchronously with the server that this process still owns the lock right now
   * (point-in-time pre-publish ownership check, not a storage-enforced fencing token), throwing
   * `LockLostError` if lost or replaced.
   */
  async assertOwned(): Promise<void> {
    const internal = getXfLockInternals(this);
    await runAsync(this.assertOwnedGen(internal), internal.ops);
  }

  /**
   * Verify synchronously with the server that this process still owns the lock right now
   * (point-in-time pre-publish ownership check, not a storage-enforced fencing token), throwing
   * `LockLostError` if lost or replaced.
   */
  assertOwnedSync(): void {
    const internal = getXfLockInternals(this);
    runSync(this.assertOwnedGen(internal), internal.ops);
  }

  private assertOwningProcess(internal: XfLockInternals): void {
    const curPid = internal.ops.fs.getPid();
    if (curPid !== internal.ownerPid) {
      throw new LockWrongProcessError(
        `refusing to release lock ${this.lockPath} from pid ${curPid}: it was acquired by ` +
          `pid ${internal.ownerPid} (use releaseXflock(lockPath, { token }) for a deliberate ` +
          `cross-process release)`,
        {
          lockPath: this.lockPath,
          token: this.token,
          ownerPid: internal.ownerPid,
          currentPid: curPid,
        },
      );
    }
  }

  /**
   * Release this acquisition asynchronously if `lockPath` still holds it.
   */
  async release(options?: HandleReleaseOptions): Promise<boolean> {
    const internal = getXfLockInternals(this);
    this.assertOwningProcess(internal);
    if (internal.inflightRelease !== null) {
      await internal.inflightRelease.catch(() => false);
    }
    if (internal.released) {
      return false;
    }
    const onForeignEntries = options?.onForeignEntries;
    const run = serializeInProcessReleaseAsync(internal.ops, this.lockPath, async () => {
      if (internal.released) {
        return false;
      }
      internal.retireAttemptId ??= newLockToken();
      try {
        const released = await runAsync(
          releaseCheckedGen(
            internal.ops,
            this.lockPath,
            this.token,
            null,
            internal.retireAttemptId,
          ),
          internal.ops,
        );
        if (released) {
          internal.released = true;
        }
        return released;
      } catch (err) {
        if (err instanceof ForeignEntriesLeftoverError) {
          internal.released = true;
          if (onForeignEntries !== undefined) {
            onForeignEntries(err);
            return true;
          }
        }
        throw err;
      }
    });
    internal.inflightRelease = run;
    try {
      return await run;
    } finally {
      if (internal.inflightRelease === run) {
        internal.inflightRelease = null;
      }
    }
  }

  /**
   * Release this acquisition synchronously if `lockPath` still holds it.
   */
  releaseSync(options?: HandleReleaseOptions): boolean {
    const internal = getXfLockInternals(this);
    this.assertOwningProcess(internal);
    if (internal.released) {
      return false;
    }
    const onForeignEntries = options?.onForeignEntries;
    internal.retireAttemptId ??= newLockToken();
    try {
      const released = runSync(
        releaseCheckedGen(internal.ops, this.lockPath, this.token, null, internal.retireAttemptId),
        internal.ops,
      );
      if (released) {
        internal.released = true;
      }
      return released;
    } catch (err) {
      if (err instanceof ForeignEntriesLeftoverError) {
        internal.released = true;
        if (onForeignEntries !== undefined) {
          onForeignEntries(err);
          return true;
        }
      }
      throw err;
    }
  }

  /**
   * End of a `using` scope: release, or throw `LockLostError` if the lock was no longer held. Does
   * nothing if this handle has already released the lock, or in another process.
   */
  [DISPOSE_SYMBOL](): void {
    endScopeSync(this);
  }

  /** End of an `await using` scope. Same rules as `Symbol.dispose`. */
  async [ASYNC_DISPOSE_SYMBOL](): Promise<void> {
    await endScopeAsync(this);
  }
}

/** @internal */
export async function releaseForContextExitAsync(
  lease: XfLock,
  options?: HandleReleaseOptions,
): Promise<boolean> {
  const internal = getXfLockInternals(lease);
  if (internal.ops.fs.getPid() !== internal.ownerPid) {
    return true;
  }
  if (internal.inflightRelease !== null) {
    await internal.inflightRelease.catch(() => false);
  }
  if (internal.released) {
    return true;
  }
  const released = await lease.release(options);
  return released || internal.released;
}

/** @internal */
export function releaseForContextExitSync(lease: XfLock, options?: HandleReleaseOptions): boolean {
  const internal = getXfLockInternals(lease);
  if (internal.ops.fs.getPid() !== internal.ownerPid) {
    return true;
  }
  if (internal.released) {
    return true;
  }
  const released = lease.releaseSync(options);
  return released || internal.released;
}

/** Name the lock and the token on the error of a scope's only release attempt. */
function noteFailedRelease(err: unknown, lease: XfLock): void {
  if (err instanceof ForeignEntriesLeftoverError) {
    return; // The lock is released, and the message already names the lock and the token.
  }
  addErrorNote(
    err,
    `failed to release lock ${lease.lockPath} (token=${lease.token}); if the lock remains held, ` +
      `release it with ` +
      `releaseXflock(${reprString(lease.lockPath)}, { token: ${reprString(lease.token)} })`,
  );
}

function throwIfLost(lease: XfLock, released: boolean): void {
  if (!released) {
    throw new LockLostError(
      `lock ${lease.lockPath} was no longer held by this acquisition at release ` +
        `(token=${lease.token}): another process released or reclaimed it, or it was ` +
        `removed by hand, so the critical section may not have been exclusive`,
      { lockPath: lease.lockPath, token: lease.token },
    );
  }
}

/** Release at the end of a scope whose body succeeded. A failure or a lost lock throws. */
async function endScopeAsync(lease: XfLock, options?: HandleReleaseOptions): Promise<void> {
  let released: boolean;
  try {
    released = await releaseForContextExitAsync(lease, options);
  } catch (err) {
    noteFailedRelease(err, lease);
    throw err;
  }
  throwIfLost(lease, released);
}

/** Synchronous `endScopeAsync`. */
function endScopeSync(lease: XfLock, options?: HandleReleaseOptions): void {
  let released: boolean;
  try {
    released = releaseForContextExitSync(lease, options);
  } catch (err) {
    noteFailedRelease(err, lease);
    throw err;
  }
  throwIfLost(lease, released);
}

/** Return what a scope throws if its body threw `bodyErr` and its end threw `releaseErr`. */
function errorOfBodyAndRelease(bodyErr: unknown, releaseErr: unknown): unknown {
  const outcome =
    releaseErr instanceof ForeignEntriesLeftoverError
      ? "the lock was released after the error above, but its directory remains"
      : "releasing the lock after the error above did not succeed";
  return withReleaseNote(bodyErr, `${outcome}: ${errorMessage(releaseErr)}`, releaseErr);
}

// ---- Public Entry Points (plus Internal `ops`-injectable Variants for Tier 3 Faults) ----

type SyncCallback<T> = (lock: XfLock) => T extends PromiseLike<unknown> ? never : T;

function isAsyncFunction(fn: unknown): boolean {
  return Object.prototype.toString.call(fn) === "[object AsyncFunction]";
}

function isPromiseLike(value: unknown): boolean {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

export async function acquireXflockWithOps(
  lockPath: string,
  options: LockOptions | undefined,
  ops: RuntimeOps,
): Promise<XfLock> {
  throwIfAborted(options?.signal);
  return await runAsync(acquireXflockGen(ops, lockPath, options), ops, options?.signal);
}

export function acquireXflockSyncWithOps(
  lockPath: string,
  options: LockOptions | undefined,
  ops: RuntimeOps,
): XfLock {
  throwIfAborted(options?.signal);
  return runSync(acquireXflockGen(ops, lockPath, options), ops, options?.signal);
}

/**
 * On a `releaseXflock` miss (`false`), check via `lstat` only (zero `readdir`, safe on Linux SMB)
 * whether `<lock>/owner-<token>.json` is a legacy `f01` lock without `.xflock-f02`.
 */
function throwIfLegacyF01ReleaseTarget(ops: RuntimeOps, lockPath: string, token: string): void {
  try {
    ops.fs.lstat(markerFile(lockPath));
    return;
  } catch (err) {
    rethrowIfNonFsError(err);
    if (!isNotFoundError(err)) {
      return;
    }
  }
  const ownerName = ownerFilename(token);
  let ost: StatInfo;
  try {
    ost = ops.fs.lstat(joinChildPath(lockPath, ownerName));
  } catch (err) {
    rethrowIfNonFsError(err);
    return;
  }
  if (!isSymlinkOrReparsePoint(ost) && ost.isFile) {
    throw new InvalidLockContainerError(
      `cannot release legacy xflock f01 lock ${lockPath} with xflock f02 (${ownerName}): ` +
        `stop every v0.1/v0.2 (f01) caller on this lock, release the legacy lock with v0.2 ` +
        `(or remove the stopped legacy lock and its sibling .locktmp directory), upgrade to ` +
        `xflock f02, and retry`,
      { lockPath, reason: "legacy_f01_lock", recordToken: token, entries: [ownerName] },
    );
  }
}

export async function releaseXflockWithOps(
  lockPath: string,
  options: ReleaseOptions,
  ops: RuntimeOps,
): Promise<boolean> {
  const token = options.token;
  const validatedPath = validateLockPath(lockPath, () => anchoringCwd(ops));
  if (!isValidToken(token)) {
    throw new RangeError(`invalid lock token: ${reprString(String(token))}`);
  }
  return await serializeInProcessReleaseAsync(ops, validatedPath, async () => {
    const released = await runAsync(releaseCheckedGen(ops, validatedPath, token), ops);
    if (!released) {
      throwIfLegacyF01ReleaseTarget(ops, validatedPath, token);
    }
    return released;
  });
}

export function releaseXflockSyncWithOps(
  lockPath: string,
  options: ReleaseOptions,
  ops: RuntimeOps,
): boolean {
  const token = options.token;
  const validatedPath = validateLockPath(lockPath, () => anchoringCwd(ops));
  if (!isValidToken(token)) {
    throw new RangeError(`invalid lock token: ${reprString(String(token))}`);
  }
  const released = runSync(releaseCheckedGen(ops, validatedPath, token), ops);
  if (!released) {
    throwIfLegacyF01ReleaseTarget(ops, validatedPath, token);
  }
  return released;
}

function inspectUnlockedInfo(ops: RuntimeOps, lockPath: string): LockInfo {
  const win = ops.fs.platform === "win32";
  let detail: string | null = null;
  try {
    ops.fs.lstat(parentDirPath(lockPath, win));
  } catch (err) {
    if (isNotFoundError(err)) {
      detail = "parent directory does not exist";
    }
  }
  return {
    lockPath,
    status: "unlocked",
    holderState: null,
    invalidReason: null,
    token: null,
    recordToken: null,
    owner: null,
    foreignEntries: [],
    detail,
  };
}

function inspectAfterChurn(ops: RuntimeOps, lockPath: string): LockInfo {
  try {
    ops.fs.lstat(lockPath);
  } catch (err) {
    if (isNotFoundError(err)) {
      return inspectUnlockedInfo(ops, lockPath);
    }
  }
  try {
    ops.fs.lstat(heldDir(lockPath));
  } catch (err) {
    if (isNotFoundError(err)) {
      return {
        lockPath,
        status: "unlocked",
        holderState: null,
        invalidReason: null,
        token: null,
        recordToken: null,
        owner: null,
        foreignEntries: [],
        detail: null,
      };
    }
  }
  return {
    lockPath,
    status: "contended",
    holderState: null,
    invalidReason: null,
    token: null,
    recordToken: null,
    owner: null,
    foreignEntries: [],
    detail: "lock changed concurrently during inspection",
  };
}

function inspectUnmarkedContainer(
  ops: RuntimeOps,
  path: string,
  entries: readonly string[],
): LockInfo | "retry" {
  if (entries.includes(MARKER_FILE_NAME)) {
    return "retry";
  }
  if (entries.length === 0) {
    return {
      lockPath: path,
      status: "unlocked",
      holderState: null,
      invalidReason: null,
      token: null,
      recordToken: null,
      owner: null,
      foreignEntries: [],
      detail: null,
    };
  }

  const ownerMatches: (readonly [string, string])[] = [];
  const rawForeign: string[] = [];
  for (const name of entries) {
    const mOwner = OWNER_FILE_RE.exec(name);
    if (mOwner?.[1] !== undefined) {
      ownerMatches.push([name, mOwner[1]]);
      continue;
    }
    if (!INIT_ENTRY_RE.test(name)) {
      rawForeign.push(name);
      continue;
    }
    let ist: StatInfo;
    try {
      ist = ops.fs.lstat(joinChildPath(path, name));
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isMissingError(err)) {
        return "retry";
      }
      throw err;
    }
    if (isSymlinkOrReparsePoint(ist) || !ist.isFile || ist.size !== 0) {
      rawForeign.push(name);
    }
  }

  const foreignAll = [...rawForeign].sort(compareUnicodeScalar);
  const foreignCapped = foreignAll.slice(0, MAX_INSPECT_FOREIGN_ENTRIES);
  const truncatedNote =
    foreignAll.length > foreignCapped.length
      ? ` (showing ${foreignCapped.length} of ${foreignAll.length} foreign entries)`
      : "";

  if (ownerMatches.length > 0) {
    const ownerNames = ownerMatches.map(([n]) => n).sort(compareUnicodeScalar);
    const verified = verifiedRegularOwnerToken(ops, path, ownerMatches, true);
    if (verified.retry) {
      return "retry";
    }
    const recToken = verified.token;
    return {
      lockPath: path,
      status: "invalid",
      holderState: null,
      invalidReason: "legacy_f01_lock",
      token: null,
      recordToken: recToken,
      owner: null,
      foreignEntries: foreignCapped,
      detail:
        `legacy xflock f01 lock directory (${ownerNames[0]} without ${MARKER_FILE_NAME} marker): ` +
        `xflock f02 cannot share a lock with v0.1/v0.2 callers; stop f01 callers, release or ` +
        `clear the legacy lock, and upgrade${truncatedNote}`,
    };
  }

  if (foreignAll.length > 0) {
    const noun = foreignAll.length === 1 ? "entry" : "entries";
    return {
      lockPath: path,
      status: "invalid",
      holderState: null,
      invalidReason: "not_a_lock",
      token: null,
      recordToken: null,
      owner: null,
      foreignEntries: foreignCapped,
      detail:
        `lock directory contains ${foreignAll.length} non-owner ${noun} ` +
        `without ${MARKER_FILE_NAME} marker${truncatedNote}`,
    };
  }

  return {
    lockPath: path,
    status: "unlocked",
    holderState: null,
    invalidReason: null,
    token: null,
    recordToken: null,
    owner: null,
    foreignEntries: [],
    detail: null,
  };
}

function* inspectXflockGen(ops: RuntimeOps, lockPath: string): StepGen<LockInfo> {
  const path = validateLockPath(lockPath, () => anchoringCwd(ops));
  const held = heldDir(path);

  for (let attempt = 1; attempt <= INSPECT_TRANSITION_RETRIES; attempt += 1) {
    let st: StatInfo;
    try {
      st = yield* lstatDirWithDeletePendingGen(ops, path, Infinity, true);
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isNotFoundError(err)) {
        return inspectUnlockedInfo(ops, path);
      }
      if (isNotDirError(err)) {
        throw err;
      }
      if (NOFOLLOW_CODES.has(getErrnoCode(err) ?? "")) {
        throw makeErrnoError("ENOTDIR", `lock path is a symlink: ${path}`, path, err);
      }
      if (getErrnoCode(err) === "ESTALE") {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        return inspectAfterChurn(ops, path);
      }
      throw err;
    }

    if (isSymlinkOrReparsePoint(st)) {
      throw makeErrnoError("ENOTDIR", `lock path is a symlink or reparse point: ${path}`, path);
    }

    // Check `<lock>/.xflock-f02` marker first (pure `lstat`, safe on Linux SMB).
    let markerOk: boolean;
    try {
      markerOk = yield* checkMarkerRegularGen(ops, path, Infinity, true);
    } catch (err) {
      if (err instanceof InvalidLockContainerError) {
        return {
          lockPath: path,
          status: "invalid",
          holderState: null,
          invalidReason: "not_a_lock",
          token: null,
          recordToken: null,
          owner: null,
          foreignEntries: [MARKER_FILE_NAME],
          detail: err.message,
        };
      }
      rethrowIfNonFsError(err);
      if (getErrnoCode(err) === "ESTALE") {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        return inspectAfterChurn(ops, path);
      }
      throw err;
    }

    if (!markerOk) {
      if (!mayLookInto(ops, path)) {
        return {
          lockPath: path,
          status: "unlisted",
          holderState: null,
          invalidReason: null,
          token: null,
          recordToken: null,
          owner: null,
          foreignEntries: [],
          detail: "cannot list lock directory on this mount (XF-INS-05)",
        };
      }
      let containerEntries: string[];
      try {
        containerEntries = yield* retryDeletePendingGen(ops, () => ops.fs.readdir(path));
      } catch (err) {
        rethrowIfNonFsError(err);
        if (isNotFoundError(err)) {
          return inspectUnlockedInfo(ops, path);
        }
        if (getErrnoCode(err) === "ESTALE") {
          if (attempt < INSPECT_TRANSITION_RETRIES) {
            continue;
          }
          return inspectAfterChurn(ops, path);
        }
        throw err;
      }
      const res = inspectUnmarkedContainer(ops, path, containerEntries);
      if (res === "retry") {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        return inspectAfterChurn(ops, path);
      }
      return res;
    }

    // Marker is verified: now inspect `<lock>/held`.
    let hst: StatInfo;
    try {
      hst = yield* lstatDirWithDeletePendingGen(ops, held, Infinity, true);
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isNotFoundError(err)) {
        return {
          lockPath: path,
          status: "unlocked",
          holderState: null,
          invalidReason: null,
          token: null,
          recordToken: null,
          owner: null,
          foreignEntries: [],
          detail: null,
        };
      }
      if (isNotDirError(err) || NOFOLLOW_CODES.has(getErrnoCode(err) ?? "")) {
        return {
          lockPath: path,
          status: "invalid",
          holderState: null,
          invalidReason: "not_a_lock",
          token: null,
          recordToken: null,
          owner: null,
          foreignEntries: [HELD_DIR_NAME],
          detail: `${HELD_DIR_NAME} is not a directory`,
        };
      }
      if (getErrnoCode(err) === "ESTALE") {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        return inspectAfterChurn(ops, path);
      }
      throw err;
    }

    if (isSymlinkOrReparsePoint(hst)) {
      return {
        lockPath: path,
        status: "invalid",
        holderState: null,
        invalidReason: "not_a_lock",
        token: null,
        recordToken: null,
        owner: null,
        foreignEntries: [HELD_DIR_NAME],
        detail: `${HELD_DIR_NAME} is a symlink or reparse point`,
      };
    }

    if (!mayLookInto(ops, path)) {
      return {
        lockPath: path,
        status: "unlisted",
        holderState: null,
        invalidReason: null,
        token: null,
        recordToken: null,
        owner: null,
        foreignEntries: [],
        detail: "cannot list lock directory on this mount (XF-INS-05)",
      };
    }

    let entries: string[];
    try {
      entries = yield* retryDeletePendingGen(ops, () => ops.fs.readdir(held));
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isNotFoundError(err)) {
        return {
          lockPath: path,
          status: "unlocked",
          holderState: null,
          invalidReason: null,
          token: null,
          recordToken: null,
          owner: null,
          foreignEntries: [],
          detail: null,
        };
      }
      if (getErrnoCode(err) === "ESTALE") {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        return inspectAfterChurn(ops, path);
      }
      throw err;
    }

    if (entries.length === 0) {
      return {
        lockPath: path,
        status: "empty",
        holderState: null,
        invalidReason: null,
        token: null,
        recordToken: null,
        owner: null,
        foreignEntries: [],
        detail: null,
      };
    }

    const ownerMatches: (readonly [string, string])[] = [];
    const foreignAll: string[] = [];
    for (const name of entries) {
      const m = OWNER_FILE_RE.exec(name);
      if (m?.[1] !== undefined) {
        ownerMatches.push([name, m[1]]);
      } else {
        foreignAll.push(name);
      }
    }
    foreignAll.sort(compareUnicodeScalar);
    const foreignCapped = foreignAll.slice(0, MAX_INSPECT_FOREIGN_ENTRIES);
    const truncatedNote =
      foreignAll.length > foreignCapped.length
        ? ` (showing ${foreignCapped.length} of ${foreignAll.length} foreign entries)`
        : "";

    if (ownerMatches.length === 0) {
      const noun = foreignAll.length === 1 ? "entry" : "entries";
      return {
        lockPath: path,
        status: "invalid",
        holderState: null,
        invalidReason: "not_a_lock",
        token: null,
        recordToken: null,
        owner: null,
        foreignEntries: foreignCapped,
        detail:
          `lock directory contains ${foreignAll.length} non-owner ${noun} ` +
          `with no owner record${truncatedNote}`,
      };
    }

    if (ownerMatches.length > 1) {
      const extra =
        foreignAll.length > 0
          ? ` and ${foreignAll.length} foreign ${foreignAll.length === 1 ? "entry" : "entries"}`
          : "";
      return {
        lockPath: path,
        status: "invalid",
        holderState: null,
        invalidReason: "multiple_owners",
        token: null,
        recordToken: null,
        owner: null,
        foreignEntries: foreignCapped,
        detail: `lock directory contains ${ownerMatches.length} owner records${extra}${truncatedNote}`,
      };
    }

    const [entryName, entryToken] = ownerMatches[0]!;
    let isRegular: boolean;
    let raw: Uint8Array;
    try {
      const readRes = yield* retryDeletePendingGen(ops, () =>
        readRegularFile(ops, joinChildPath(held, entryName), MAX_OWNER_BYTES),
      );
      if (readRes.status === "ok") {
        isRegular = true;
        raw = readRes.data ?? new Uint8Array(0);
      } else if (readRes.status === "oversized") {
        isRegular = true;
        raw = new Uint8Array(0);
      } else {
        isRegular = false;
        raw = new Uint8Array(0);
      }
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isMissingError(err)) {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        return inspectAfterChurn(ops, path);
      }
      if (NOFOLLOW_OR_NONREG_CODES.has(getErrnoCode(err) ?? "")) {
        isRegular = false;
        raw = new Uint8Array(0);
      } else {
        throw err;
      }
    }

    const recordToken = isRegular ? entryToken : null;
    const aside = foreignAll.length > 0 ? " alongside foreign entries" : "";
    const parsed = parseOwnerRecordWithDetail(raw, {
      filename: entryName,
      filenameToken: entryToken,
    });
    if (parsed.info === null) {
      const reason: LockInvalidReason = parsed.detail.startsWith(UNSUPPORTED_FORMAT_DETAIL)
        ? "unsupported_format"
        : "unreadable_record";
      return {
        lockPath: path,
        status: "invalid",
        holderState: null,
        invalidReason: reason,
        token: null,
        recordToken,
        owner: null,
        foreignEntries: foreignCapped,
        detail: `${parsed.detail}${aside}${truncatedNote}`,
      };
    }

    const verdict = probeOwnerLivenessVerdict(ops, parsed.info.owner, {
      lockPath: path,
      token: entryToken,
    });
    let livenessState: LockOwnerLiveness;
    if (verdict === "dead") {
      if (!isRecordInPlace(ops, path, entryName)) {
        if (attempt < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        return inspectAfterChurn(ops, path);
      }
      livenessState = "dead";
    } else if (verdict === "verified") {
      livenessState = "running";
    } else {
      livenessState = "unknown";
    }

    const publicOwner = ownerRecordToPublic(parsed.info);
    if (foreignAll.length > 0) {
      const noun = foreignAll.length === 1 ? "entry" : "entries";
      return {
        lockPath: path,
        status: "invalid",
        holderState: livenessState,
        invalidReason: "foreign_entries",
        token: entryToken,
        recordToken: entryToken,
        owner: publicOwner,
        foreignEntries: foreignCapped,
        detail:
          `lock directory contains ${foreignAll.length} foreign ${noun} ` +
          `alongside owner record${truncatedNote}`,
      };
    }

    return {
      lockPath: path,
      status: "locked",
      holderState: livenessState,
      invalidReason: null,
      token: entryToken,
      recordToken: entryToken,
      owner: publicOwner,
      foreignEntries: [],
      detail: null,
    };
  }

  return inspectAfterChurn(ops, path);
}

function* cleanXflockGen(ops: RuntimeOps, lockPath: string): StepGen<boolean> {
  const path = validateLockPath(lockPath, () => anchoringCwd(ops));
  try {
    let st: StatInfo;
    try {
      st = yield* lstatDirWithDeletePendingGen(ops, path);
    } catch (err) {
      if (isNotFoundError(err)) {
        return false;
      }
      if (NOFOLLOW_CODES.has(getErrnoCode(err) ?? "")) {
        throw makeErrnoError("ENOTDIR", `lock path is a symlink: ${path}`, path, err);
      }
      throw err;
    }
    if (isSymlinkOrReparsePoint(st)) {
      throw makeErrnoError("ENOTDIR", `lock path is a symlink or reparse point: ${path}`, path);
    }

    if (!(yield* checkMarkerRegularGen(ops, path, Infinity, false))) {
      let entries: string[];
      try {
        entries = yield* retryDeletePendingGen(ops, () => ops.fs.readdir(path));
      } catch (err) {
        if (isNotFoundError(err)) {
          return false;
        }
        throw err;
      }
      const ownerMatches: (readonly [string, string])[] = [];
      for (const name of entries) {
        const m = OWNER_FILE_RE.exec(name);
        if (m?.[1] !== undefined) {
          ownerMatches.push([name, m[1]]);
        }
      }
      const shown = [...entries].sort(compareUnicodeScalar).slice(0, MAX_INSPECT_FOREIGN_ENTRIES);
      if (ownerMatches.length > 0) {
        const verified = verifiedRegularOwnerToken(ops, path, ownerMatches, false);
        throw new InvalidLockContainerError(
          `cannot clean ${path}: directory uses legacy xflock f01 format ` +
            `(missing ${MARKER_FILE_NAME} marker)`,
          {
            lockPath: path,
            reason: "legacy_f01_lock",
            recordToken: verified.retry ? null : verified.token,
            entries: shown,
          },
        );
      }
      throw new InvalidLockContainerError(
        `cannot clean ${path}: directory is not a verified xflock f02 container ` +
          `(missing ${MARKER_FILE_NAME} marker)`,
        { lockPath: path, reason: "not_a_lock", entries: shown },
      );
    }

    let entries: string[];
    try {
      entries = yield* retryDeletePendingGen(ops, () => ops.fs.readdir(path));
    } catch (err) {
      if (isNotFoundError(err)) {
        return false;
      }
      throw err;
    }
    if (entries.length !== 1 || entries[0] !== MARKER_FILE_NAME) {
      if (!entries.includes(MARKER_FILE_NAME)) {
        throw new InvalidLockContainerError(
          `cannot clean ${path}: missing ${MARKER_FILE_NAME} marker`,
          {
            lockPath: path,
            reason: "not_a_lock",
            entries: [...entries].sort(compareUnicodeScalar).slice(0, MAX_INSPECT_FOREIGN_ENTRIES),
          },
        );
      }
      const others = entries.filter((name) => name !== MARKER_FILE_NAME).sort(compareUnicodeScalar);
      const capped = others.slice(0, MAX_INSPECT_FOREIGN_ENTRIES);
      let listed = capped
        .slice(0, 10)
        .map((n) => reprString(n))
        .join(", ");
      if (others.length > 10) {
        listed += ` (+${others.length - 10} more)`;
      }
      throw new InvalidLockContainerError(
        `cannot clean lock container ${path}: directory contains entries other than ` +
          `${MARKER_FILE_NAME} (${listed})`,
        { lockPath: path, reason: "not_empty", entries: capped },
      );
    }

    try {
      yield* retryWinPermissionGen(ops, () => {
        ops.fs.unlink(markerFile(path));
      });
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
    try {
      yield* retryWinPermissionGen(ops, () => {
        ops.fs.rmdir(path);
      });
    } catch (err) {
      if (!isNotFoundError(err)) {
        // Best-effort restore `.xflock-f02` so a failed rmdir never strands an unmarked container.
        try {
          createEmptyExclusiveFile(ops, markerFile(path));
        } catch (restoreErr) {
          rethrowIfNonFsError(restoreErr);
        }
        if (isNotEmptyError(err)) {
          let rem: string[] = [];
          try {
            rem = ops.fs
              .readdir(path)
              .filter((name) => name !== MARKER_FILE_NAME)
              .sort(compareUnicodeScalar)
              .slice(0, MAX_INSPECT_FOREIGN_ENTRIES);
          } catch (listErr) {
            rethrowIfNonFsError(listErr);
          }
          throw new InvalidLockContainerError(
            `cannot clean lock container ${path}: directory became non-empty during cleanup`,
            { lockPath: path, reason: "not_empty", entries: rem, cause: err },
          );
        }
        throw err;
      }
    }
    return true;
  } catch (err) {
    if (isPermissionError(err) && ops.fs.platform !== "win32") {
      throw withCrossUserHint(err, `cannot clean lock ${path}`);
    }
    throw err;
  }
}

export async function cleanXflockWithOps(lockPath: string, ops: RuntimeOps): Promise<boolean> {
  return await runAsync(cleanXflockGen(ops, lockPath), ops);
}

export function cleanXflockSyncWithOps(lockPath: string, ops: RuntimeOps): boolean {
  return runSync(cleanXflockGen(ops, lockPath), ops);
}

/**
 * Offline cleanup of an unused `f02` lock container at `lockPath`.
 *
 * Call only when no process is acquiring, holding, or releasing `lockPath`. Because cleanup
 * intentionally lists `lockPath`, on Linux SMB (`cifs`/`smb3`) mounts (`XF-INS-05`) run it
 * strictly offline after every contender has stopped. Verifies that `lockPath` is a real
 * non-symlink directory whose sole entry is the 0-byte `<lock>/.xflock-f02` marker before
 * unlinking the marker and calling non-recursive `rmdir`. If `rmdir` fails (for example, a
 * concurrent caller raced into the container), best-effort recreates `.xflock-f02` and throws
 * `InvalidLockContainerError` (`reason: "not_empty"`) on `ENOTEMPTY`.
 */
export async function cleanXflock(lockPath: string): Promise<boolean> {
  return await cleanXflockWithOps(lockPath, defaultRuntimeOps);
}

/** Synchronous counterpart of `cleanXflock`. */
export function cleanXflockSync(lockPath: string): boolean {
  return cleanXflockSyncWithOps(lockPath, defaultRuntimeOps);
}

export async function inspectXflockWithOps(lockPath: string, ops: RuntimeOps): Promise<LockInfo> {
  return await runAsync(inspectXflockGen(ops, lockPath), ops);
}

export function inspectXflockSyncWithOps(lockPath: string, ops: RuntimeOps): LockInfo {
  return runSync(inspectXflockGen(ops, lockPath), ops);
}

/**
 * Inspect `lockPath` strictly read-only without mutating the filesystem.
 *
 * Pure-Node Windows caveats: `fs.Stats` lacks Win32 reparse-point attributes, regular-file
 * reads fall back to check-then-open, and Windows PID liveness reports `"unknown"`. On
 * remote NFS mounts, a read-only snapshot without timestamp refresh can reflect a stale
 * client cache view.
 */
export async function inspectXflock(lockPath: string): Promise<LockInfo> {
  return await inspectXflockWithOps(lockPath, defaultRuntimeOps);
}

/** Synchronous counterpart of `inspectXflock`. */
export function inspectXflockSync(lockPath: string): LockInfo {
  return inspectXflockSyncWithOps(lockPath, defaultRuntimeOps);
}

export async function acquireXflock(lockPath: string, options?: LockOptions): Promise<XfLock> {
  return await acquireXflockWithOps(lockPath, options, defaultRuntimeOps);
}

export function acquireXflockSync(lockPath: string, options?: LockOptions): XfLock {
  return acquireXflockSyncWithOps(lockPath, options, defaultRuntimeOps);
}

export async function releaseXflock(lockPath: string, options: ReleaseOptions): Promise<boolean> {
  return await releaseXflockWithOps(lockPath, options, defaultRuntimeOps);
}

export function releaseXflockSync(lockPath: string, options: ReleaseOptions): boolean {
  return releaseXflockSyncWithOps(lockPath, options, defaultRuntimeOps);
}

export async function withXflockWithOps<T>(
  lockPath: string,
  options: WithLockOptions | undefined,
  fn: (lock: XfLock) => Promise<T> | T,
  ops: RuntimeOps,
): Promise<T> {
  const lease = await acquireXflockWithOps(lockPath, options, ops);
  let result: T;
  try {
    result = await fn(lease);
  } catch (bodyErr) {
    try {
      await endScopeAsync(lease);
    } catch (releaseErr) {
      throw errorOfBodyAndRelease(bodyErr, releaseErr);
    }
    throw bodyErr;
  }
  await endScopeAsync(
    lease,
    options?.onForeignEntries !== undefined
      ? { onForeignEntries: options.onForeignEntries }
      : undefined,
  );
  return result;
}

export function withXflockSyncWithOps<T>(
  lockPath: string,
  options: WithLockOptions | undefined,
  fn: SyncCallback<T>,
  ops: RuntimeOps,
): T {
  if (isAsyncFunction(fn)) {
    throw new TypeError(
      "withXflockSync does not accept async callbacks (lock would release before awaited work completes); use withXflock instead",
    );
  }
  const lease = acquireXflockSyncWithOps(lockPath, options, ops);
  let result: T;
  try {
    result = fn(lease);
    if (isPromiseLike(result)) {
      throw new TypeError(
        "withXflockSync callback returned a Promise or thenable (lock would release before async work completes); use withXflock instead",
      );
    }
  } catch (bodyErr) {
    try {
      endScopeSync(lease);
    } catch (releaseErr) {
      throw errorOfBodyAndRelease(bodyErr, releaseErr);
    }
    throw bodyErr;
  }
  endScopeSync(
    lease,
    options?.onForeignEntries !== undefined
      ? { onForeignEntries: options.onForeignEntries }
      : undefined,
  );
  return result;
}

export async function withXflock<T>(
  lockPath: string,
  fn: (lock: XfLock) => Promise<T> | T,
): Promise<T>;
export async function withXflock<T>(
  lockPath: string,
  options: WithLockOptions | undefined,
  fn: (lock: XfLock) => Promise<T> | T,
): Promise<T>;
export async function withXflock<T>(
  lockPath: string,
  optionsOrFn: WithLockOptions | ((lock: XfLock) => Promise<T> | T) | undefined,
  maybeFn?: (lock: XfLock) => Promise<T> | T,
): Promise<T> {
  if (typeof optionsOrFn === "function") {
    return await withXflockWithOps(lockPath, undefined, optionsOrFn, defaultRuntimeOps);
  }
  if (typeof maybeFn !== "function") {
    throw new TypeError("withXflock requires a callback function");
  }
  return await withXflockWithOps(lockPath, optionsOrFn, maybeFn, defaultRuntimeOps);
}

export function withXflockSync<T>(lockPath: string, fn: SyncCallback<T>): T;
export function withXflockSync<T>(
  lockPath: string,
  options: WithLockOptions | undefined,
  fn: SyncCallback<T>,
): T;
export function withXflockSync<T>(
  lockPath: string,
  optionsOrFn: WithLockOptions | SyncCallback<T> | undefined,
  maybeFn?: SyncCallback<T>,
): T {
  if (typeof optionsOrFn === "function") {
    return withXflockSyncWithOps(lockPath, undefined, optionsOrFn, defaultRuntimeOps);
  }
  if (typeof maybeFn !== "function") {
    throw new TypeError("withXflockSync requires a callback function");
  }
  return withXflockSyncWithOps(lockPath, optionsOrFn, maybeFn, defaultRuntimeOps);
}
