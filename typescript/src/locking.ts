// Port of Python: python/src/xflock/locking.py
/**
 * Layer 3 (`xflock/v1.0` core protocol): staging, inspection, unified token-named
 * retirement, dead-owner reclaim, bounded detach-first sidecar pruning, `XfLock`
 * handle, and sync + async public APIs sharing one generator-based step machine.
 *
 * Imports only `./protocol.js`, `./fs.js`, `./liveness.js`, and Node.js built-ins.
 */

import {
  NOFOLLOW_CODES,
  NOFOLLOW_OR_NONREG_CODES,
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
  isErrnoError,
  isExistsError,
  isLinuxSmbFilesystem,
  isLinuxSmbSillyRename,
  isLinuxSmbTransientError,
  isNotDirError,
  isNotFoundError,
  isPermissionError,
  isSymlinkOrReparsePoint,
  isWindowsSharingError,
  linuxOverflowUid,
  makeErrnoError,
  parentIsSticky,
  readRegularFile,
  renameNoReplace,
  revalidateParentDir,
  throwIfAborted,
  touchDirNofollow,
  touchOwnerFileBestEffort,
} from "./fs.js";
import { buildOwnerIdentity, pidIdentity, probeOwnerLiveness } from "./liveness.js";
import {
  CLEAN_ENTRY_RE,
  CROSS_USER_HINT,
  DEFAULT_LOCK_POLL_INTERVAL_MS,
  DEFAULT_LOCK_TIMEOUT_MS,
  LOCK_FORMAT_VERSION,
  type LockHolderState,
  type LockInspection,
  LockLostError,
  LockTimeoutError,
  MAX_OWNER_BYTES,
  OWNER_FILE_RE,
  REFERENCE_URL,
  RETIRE_ENTRY_RE,
  SIDECAR_RETENTION_S,
  STAGE_ENTRY_RE,
  UNSUPPORTED_FORMAT_DETAIL,
  baseNamePath,
  inspectionOwner,
  inspectionToken,
  isValidToken,
  joinChildPath,
  locktmpDir,
  makeLockInspection,
  newLockToken,
  ownerFilename,
  parentDirPath,
  parseOwnerRecord,
  parseOwnerRecordWithDetail,
  reprString,
  serializeOwnerRecord,
  validateLockPath,
  validateTiming,
} from "./protocol.js";

// ---- Protocol Timing & Retry Constants ----

const LOCKTMP_RACE_RETRIES = 64;
/** The errors that mean "there is no such path". Any other one leaves open what is there. */
const PATH_ABSENT_CODES: ReadonlySet<string> = new Set(["ENOENT", "ENOTDIR", "EBADF", "ELOOP"]);
const LOCKTMP_RACE_CODES: ReadonlySet<string> = new Set(["ENOENT", "EINVAL", "ESTALE"]);
const MAX_PRUNE_CANDIDATES_PER_ACQUIRE = 64;
const MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER = 4;
const MAX_PRUNE_SCAN_MULTIPLIER = 16;
const MAX_LAST_PRUNE_ENTRIES = 4096;
const LOCK_DIR_MODE = 0o775;
const OWNER_FILE_MODE = 0o664;
const STAGE_REFRESH_INTERVAL_MS = (SIDECAR_RETENTION_S / 4.0) * 1000.0;
const SMB_NOT_A_DIR_RECHECK_MS = 2000.0;
const LOSS_RECHECKS = 2;
const SMB_DENIED_GRACE_MS = 2000.0;
const SMB_READ_DELAY_MS = 2000.0;
const MACOS_PROBE_INTERVAL_MS = 1000.0;
const SMB_MAX_REMEMBERED_RECORDS = 256;
const SMB_PHANTOM_AFTER_RETRIES = 4;
const SMB_LEAKED_HANDLE_WAIT_MS = 60_000.0;
const WIN_DELETE_PENDING_RETRIES = 5;
const INSPECT_TRANSITION_RETRIES = 4;
const RECONCILE_ATTEMPTS = 3;
const RECONCILE_POLL_MS = 10.0;

const ACL_XATTR_NAMES: ReadonlySet<string> = new Set([
  "system.posix_acl_access",
  "system.posix_acl_default",
  "system.nfs4_acl",
]);
const SPACE_EXHAUSTED_CODES: ReadonlySet<string> = new Set(["ENOSPC", "EDQUOT"]);
const LOCKTMP_FALLBACK_CODES: ReadonlySet<string> = new Set([
  "ENOSPC",
  "EDQUOT",
  "EACCES",
  "EPERM",
]);
const EMPTY_NAMES: ReadonlySet<string> = new Set();

// ---- Public Option Types ----

export interface LockOptions {
  readonly timeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly reclaimDead?: boolean;
  readonly makeParents?: boolean;
  readonly fsync?: boolean;
  readonly signal?: AbortSignal;
}

export interface ReleaseOptions {
  readonly token: string;
}

// ---- Per-RuntimeOps State Caches (Isolated per Mock Runtime) ----

interface RuntimeState {
  readonly releaseQueues: Map<string, Promise<void>>;
  readonly lastPruneMono: Map<string, number>;
  readonly smbRecords: Map<string, Uint8Array>;
}

const RUNTIME_STATES = new WeakMap<RuntimeOps, RuntimeState>();

function getRuntimeState(ops: RuntimeOps): RuntimeState {
  let st = RUNTIME_STATES.get(ops);
  if (st === undefined) {
    st = {
      releaseQueues: new Map(),
      lastPruneMono: new Map(),
      smbRecords: new Map(),
    };
    RUNTIME_STATES.set(ops, st);
  }
  return st;
}

export function clearRuntimeState(ops: RuntimeOps = defaultRuntimeOps): void {
  const st = RUNTIME_STATES.get(ops);
  if (st !== undefined) {
    st.lastPruneMono.clear();
    st.smbRecords.clear();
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
 * from removing the `<lock>` directory.
 *
 * The lock is released, and so is the handle. Nobody can acquire the lock until the listed entries
 * are gone, and `xflock` never deletes them itself.
 */
export class ForeignEntriesLeftoverError extends Error implements XflockErrnoError {
  override readonly name = "ForeignEntriesLeftoverError";
  readonly code: string;
  /** Same as `lockPath`, under the name that Node.js file-system errors use. */
  readonly path: string;
  readonly lockPath: string;
  /** The names left inside `lockPath`, sorted. */
  readonly entries: readonly string[];

  constructor(
    message: string,
    options: {
      readonly lockPath: string;
      readonly entries: readonly string[];
      readonly code: string;
      readonly cause?: unknown;
    },
  ) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    Object.setPrototypeOf(this, new.target.prototype);
    this.code = options.code;
    this.path = options.lockPath;
    this.lockPath = options.lockPath;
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

function isLocktmpRaceError(err: unknown): boolean {
  const code = getErrnoCode(err);
  return code !== undefined && LOCKTMP_RACE_CODES.has(code);
}

/** Whether the parent of `lockPath` is a directory. Throws if that cannot be found out. */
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

function isPathExisting(ops: RuntimeOps, targetPath: string): boolean {
  try {
    ops.fs.lstat(targetPath);
    return true;
  } catch {
    return false;
  }
}

function isPathSymlink(ops: RuntimeOps, targetPath: string): boolean {
  try {
    return isSymlinkOrReparsePoint(ops.fs.lstat(targetPath));
  } catch {
    return false;
  }
}

// ---- Generator Primitives ----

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
      if (ops.fs.platform !== "win32" || !isWindowsSharingError(err)) {
        throw err;
      }
      effectiveDeadline ??= ops.clock.monotonicMs() + WIN_RETRY_MS;
      const remaining = effectiveDeadline - ops.clock.monotonicMs();
      if (remaining <= 0) {
        throw err;
      }
      yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
    }
  }
}

function* lstatDirOrRecheckSmbGen(ops: RuntimeOps, targetPath: string): StepGen<StatInfo> {
  for (let attempt = 0; attempt < 4; attempt += 1) {
    let st: StatInfo;
    try {
      st = ops.fs.lstat(targetPath);
    } catch (err) {
      if (isNotDirError(err) && attempt < 3 && isLinuxSmbFilesystem(ops, targetPath)) {
        yield { sleepMs: WIN_RETRY_POLL_MS };
        revalidateParentDir(ops, parentDirPath(targetPath));
        continue;
      }
      throw err;
    }
    if (isSymlinkOrReparsePoint(st) || st.isDirectory) {
      return st;
    }
    if (attempt < 3 && isLinuxSmbFilesystem(ops, targetPath)) {
      yield { sleepMs: WIN_RETRY_POLL_MS };
      revalidateParentDir(ops, parentDirPath(targetPath));
      continue;
    }
    return st;
  }
  throw new Error("unreachable");
}

function* requireRealDirGen(ops: RuntimeOps, targetPath: string, message: string): StepGen<void> {
  const st = yield* lstatDirOrRecheckSmbGen(ops, targetPath);
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    throw makeErrnoError("ENOTDIR", message, targetPath);
  }
}

function* locktmpRetryBackoffGen(attempt: number): StepGen<void> {
  if (attempt < 4) {
    return;
  }
  if (attempt < 16) {
    yield { sleepMs: 1 };
  } else if (attempt < 32) {
    yield { sleepMs: 10 };
  } else {
    yield { sleepMs: 100 };
  }
}

function mayRetryLocktmp(ops: RuntimeOps, attempt: number, deadlineMonoMs: number | null): boolean {
  if (attempt + 1 >= LOCKTMP_RACE_RETRIES) {
    return false;
  }
  return attempt < 4 || deadlineMonoMs === null || ops.clock.monotonicMs() < deadlineMonoMs;
}

// ---- Ephemeral `.<name>.locktmp/` and Directory Helpers ----

function* ensureLocktmpDirGen(
  ops: RuntimeOps,
  lockPath: string,
  deadlineMonoMs: number | null = null,
): StepGen<string> {
  const locktmp = locktmpDir(lockPath);
  for (let attempt = 0; attempt < LOCKTMP_RACE_RETRIES; attempt += 1) {
    try {
      yield* retryWinPermissionGen(ops, () => {
        ops.fs.mkdir(locktmp, LOCK_DIR_MODE);
      });
      return locktmp;
    } catch (err) {
      if (isExistsError(err)) {
        let st: StatInfo;
        try {
          st = yield* retryWinPermissionGen(ops, () => {
            // Note: inline single attempt; if ENOTDIR on SMB we run lstatDirOrRecheckSmbGen below.
            return ops.fs.lstat(locktmp);
          });
        } catch (lstatErr) {
          if (isNotDirError(lstatErr) && isLinuxSmbFilesystem(ops, locktmp)) {
            try {
              st = yield* lstatDirOrRecheckSmbGen(ops, locktmp);
            } catch (recheckErr) {
              if (
                (isLocktmpRaceError(recheckErr) ||
                  isLinuxSmbTransientError(ops, recheckErr, lockPath)) &&
                mayRetryLocktmp(ops, attempt, deadlineMonoMs) &&
                isParentDir(ops, lockPath)
              ) {
                revalidateParentDir(ops, parentDirPath(lockPath));
                yield* locktmpRetryBackoffGen(attempt);
                continue;
              }
              throw recheckErr;
            }
          } else if (
            (isLocktmpRaceError(lstatErr) || isLinuxSmbTransientError(ops, lstatErr, lockPath)) &&
            mayRetryLocktmp(ops, attempt, deadlineMonoMs) &&
            isParentDir(ops, lockPath)
          ) {
            if (getErrnoCode(lstatErr) === "ESTALE") {
              try {
                ops.fs.rmdir(locktmp);
              } catch {
                // Force wire revalidation of a stuck stale NFSv4 positive dentry.
              }
            }
            revalidateParentDir(ops, parentDirPath(lockPath));
            yield* locktmpRetryBackoffGen(attempt);
            continue;
          } else {
            throw lstatErr;
          }
        }
        if (!isSymlinkOrReparsePoint(st) && !st.isDirectory && isLinuxSmbFilesystem(ops, locktmp)) {
          st = yield* lstatDirOrRecheckSmbGen(ops, locktmp);
        }
        if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
          throw makeErrnoError(
            "ENOTDIR",
            `lock administration path is not a directory: ${locktmp}`,
            locktmp,
          );
        }
        return locktmp;
      }
      if (
        isLinuxSmbTransientError(ops, err, lockPath) &&
        mayRetryLocktmp(ops, attempt, deadlineMonoMs) &&
        isParentDir(ops, lockPath)
      ) {
        revalidateParentDir(ops, parentDirPath(lockPath));
        yield* locktmpRetryBackoffGen(attempt);
        continue;
      }
      throw err;
    }
  }
  throw new Error("unreachable");
}

function replacePhantomLocktmp(ops: RuntimeOps, lockPath: string): boolean {
  if (!isLinuxSmbFilesystem(ops, lockPath)) {
    return false;
  }
  const locktmp = locktmpDir(lockPath);
  try {
    const st = ops.fs.lstat(locktmp);
    if (!st.isDirectory || isSymlinkOrReparsePoint(st)) {
      return false;
    }
    const nowS = ops.clock.nowMs() / 1000.0;
    ops.fs.lutimes(locktmp, nowS, nowS);
    return false;
  } catch (err) {
    if (!isNotFoundError(err)) {
      return false;
    }
  }
  const fresh = joinChildPath(parentDirPath(locktmp), `.locktmp-${newLockToken()}`);
  try {
    ops.fs.mkdir(fresh, LOCK_DIR_MODE);
    try {
      ops.fs.rename(fresh, locktmp);
      return true;
    } catch {
      ops.fs.rmdir(fresh);
    }
  } catch {
    // Best-effort phantom replacement.
  }
  return false;
}

function tryRemoveEmptyLocktmp(ops: RuntimeOps, lockPath: string): void {
  const locktmp = locktmpDir(lockPath);
  let st: StatInfo;
  try {
    st = ops.fs.lstat(locktmp);
  } catch (err) {
    rethrowIfNonFsError(err);
    return;
  }
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    return;
  }
  try {
    ops.fs.rmdir(locktmp);
  } catch (err) {
    rethrowIfNonFsError(err);
  }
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

function* probeFsNowGen(ops: RuntimeOps, lockPath: string): StepGen<number> {
  let probe: string | null = null;
  const candidate = joinChildPath(locktmpDir(lockPath), `retire-${newLockToken()}.json`);
  const flags =
    ops.fs.osConstants.O_WRONLY |
    ops.fs.osConstants.O_CREAT |
    ops.fs.osConstants.O_EXCL |
    ops.fs.osConstants.O_NOFOLLOW;
  try {
    for (let attempt = 0; attempt < LOCKTMP_RACE_RETRIES; attempt += 1) {
      try {
        yield* ensureLocktmpDirGen(ops, lockPath);
        yield* retryWinPermissionGen(ops, () => {
          const fd = ops.fs.open(candidate, flags, OWNER_FILE_MODE);
          ops.fs.close(fd);
        });
        probe = candidate;
        return ops.fs.lstat(candidate).mtimeMs / 1000.0;
      } catch (err) {
        rethrowIfNonFsError(err);
        if (
          isLocktmpRaceError(err) &&
          attempt + 1 < LOCKTMP_RACE_RETRIES &&
          isParentDir(ops, lockPath)
        ) {
          dropStaleDirCache(ops, parentDirPath(lockPath), locktmpDir(lockPath));
          yield* locktmpRetryBackoffGen(attempt);
          continue;
        }
        return ops.clock.nowMs() / 1000.0;
      }
    }
    return ops.clock.nowMs() / 1000.0;
  } catch (err) {
    rethrowIfNonFsError(err);
    return ops.clock.nowMs() / 1000.0;
  } finally {
    if (probe !== null) {
      try {
        ops.fs.unlink(probe);
      } catch {
        // Ignore best-effort probe unlink error.
      }
    }
    tryRemoveEmptyLocktmp(ops, lockPath);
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
  let live: StatInfo;
  try {
    const res = readRegularFile(ops, joinChildPath(dirPath, entry), MAX_OWNER_BYTES);
    if (res.status !== "ok" || res.data === null) {
      return { verdict: "skip", ownerEntry: null };
    }
    raw = res.data;
    live = ops.fs.lstat(dirPath);
  } catch {
    return { verdict: "skip", ownerEntry: null };
  }
  if (
    isSymlinkOrReparsePoint(live) ||
    !live.isDirectory ||
    (st.ino !== 0 && (live.dev !== st.dev || live.ino !== st.ino))
  ) {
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
  retentionS: number,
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
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory || nowS - st.mtimeMs / 1000.0 <= retentionS) {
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
  retentionS: number,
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
    retireReceiptAgeS(ops, st, nowS) <= retentionS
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
  let cur: StatInfo;
  try {
    cur = ops.fs.lstat(filePath);
  } catch (err) {
    rethrowIfNonFsError(err);
    return false;
  }
  if (
    isSymlinkOrReparsePoint(cur) ||
    !cur.isFile ||
    (st.ino !== 0 && (cur.dev !== st.dev || cur.ino !== st.ino)) ||
    retireReceiptAgeS(ops, cur, nowS) <= retentionS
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
  retentionS: number,
  options?: {
    readonly nowS?: number | null;
    readonly excludeNames?: ReadonlySet<string>;
    readonly maxEntries?: number | null;
  },
): StepGen<boolean> {
  const locktmp = locktmpDir(lockPath);
  let stLt: StatInfo;
  try {
    stLt = ops.fs.lstat(locktmp);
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

  let prunedAny = false;
  let prunedCount = 0;
  let expiredAttempts = 0;
  let resolvedNow: number | null = options?.nowS ?? null;

  try {
    for (const name of takeNames(ops.fs.scanDir(locktmp), maxScanned)) {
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
      if (mStage === null && mRetire === null && mClean === null) {
        continue;
      }
      const entryPath = joinChildPath(locktmp, name);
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
        resolvedNow ??= yield* probeFsNowGen(ops, lockPath);
        if (resolvedNow - est.mtimeMs / 1000.0 <= retentionS) {
          continue;
        }
        expiredAttempts += 1;
        const kind = mStage !== null ? "stage" : "clean";
        const suffixTok = mStage !== null ? mStage[1]! : null;
        try {
          const didPrune = yield* pruneVerifiedSidecarDirGen(
            ops,
            locktmp,
            entryPath,
            kind,
            suffixTok,
            retentionS,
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
        resolvedNow ??= yield* probeFsNowGen(ops, lockPath);
        if (retireReceiptAgeS(ops, est, resolvedNow) <= retentionS) {
          continue;
        }
        expiredAttempts += 1;
        try {
          const didPrune = yield* pruneVerifiedRetireFileGen(
            ops,
            locktmp,
            name,
            retentionS,
            resolvedNow,
          );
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

  tryRemoveEmptyLocktmp(ops, lockPath);
  return prunedAny;
}

export function pruneExpiredSidecarsSync(
  lockPath: string,
  retentionS: number,
  options?: {
    readonly nowS?: number | null;
    readonly excludeNames?: ReadonlySet<string>;
    readonly maxEntries?: number | null;
    readonly ops?: RuntimeOps;
  },
): boolean {
  const ops = options?.ops ?? defaultRuntimeOps;
  return runSync(pruneExpiredSidecarsGen(ops, lockPath, retentionS, options), ops);
}

function* maybePruneExpiredSidecarsGen(ops: RuntimeOps, state: AcquireState): StepGen<boolean> {
  if (state.timeoutMs === 0) {
    return false;
  }
  const rState = getRuntimeState(ops);
  const intervalMs = (state.retentionS / 4.0) * 1000.0;
  const key =
    (ops.fs.platform === "win32" ? state.path.toLowerCase() : state.path) + `#${ops.fs.getPid()}`;
  const nowMono = ops.clock.monotonicMs();
  const last = rState.lastPruneMono.get(key);
  if (last !== undefined && nowMono - last < intervalMs) {
    return false;
  }
  if (rState.lastPruneMono.size >= MAX_LAST_PRUNE_ENTRIES) {
    rState.lastPruneMono.clear();
  }
  rState.lastPruneMono.set(key, nowMono);

  let nowS: number | null;
  try {
    nowS = ops.fs.lstat(state.path).mtimeMs / 1000.0;
  } catch (err) {
    rethrowIfNonFsError(err);
    nowS = null;
  }
  try {
    return yield* pruneExpiredSidecarsGen(ops, state.path, state.retentionS, { nowS });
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
  deadlineMonoMs: number | null,
): StepGen<{ readonly stageDir: string; readonly stageStat: StatInfo }> {
  const encoded = serializeOwnerRecord({
    format: LOCK_FORMAT_VERSION,
    lock_name: baseNamePath(lockPath),
    token,
    owner: buildOwnerIdentity(ops),
  });
  const ownerName = ownerFilename(token);
  const candidate = joinChildPath(locktmpDir(lockPath), `stage-${token}`);
  let stageDir: string | null = null;
  let fd = -1;
  let replacedPhantom = false;

  try {
    for (let attempt = 0; attempt < LOCKTMP_RACE_RETRIES; attempt += 1) {
      try {
        yield* ensureLocktmpDirGen(ops, lockPath, deadlineMonoMs);
      } catch (err) {
        if (isLocktmpRaceError(err) && isParentDir(ops, lockPath)) {
          throw new StageVanishedError(err);
        }
        throw err;
      }
      try {
        yield* retryWinPermissionGen(ops, () => {
          ops.fs.mkdir(candidate, LOCK_DIR_MODE);
        });
        stageDir = candidate;
        break;
      } catch (err) {
        if (isExistsError(err)) {
          try {
            ops.fs.rmdir(candidate);
          } catch {
            // Ignore cleanup failure on retransmitted MKDIR.
          }
          throw new StageVanishedError(err);
        }
        if (
          (isLocktmpRaceError(err) || isLinuxSmbTransientError(ops, err, lockPath)) &&
          mayRetryLocktmp(ops, attempt, deadlineMonoMs) &&
          isParentDir(ops, lockPath)
        ) {
          dropStaleDirCache(ops, parentDirPath(lockPath), locktmpDir(lockPath));
          if (attempt >= SMB_PHANTOM_AFTER_RETRIES) {
            replacePhantomLocktmp(ops, lockPath);
          }
          yield* locktmpRetryBackoffGen(attempt);
          continue;
        }
        if (isNotFoundError(err) || getErrnoCode(err) === "ESTALE") {
          if (
            !replacedPhantom &&
            attempt + 1 < LOCKTMP_RACE_RETRIES &&
            replacePhantomLocktmp(ops, lockPath)
          ) {
            replacedPhantom = true;
            continue;
          }
          throw new StageVanishedError(err);
        }
        throw err;
      }
    }
    if (stageDir === null) {
      throw new StageVanishedError(
        makeErrnoError("ENOENT", `could not create ${candidate}`, candidate),
      );
    }
    const flags =
      ops.fs.osConstants.O_WRONLY |
      ops.fs.osConstants.O_CREAT |
      ops.fs.osConstants.O_EXCL |
      ops.fs.osConstants.O_NOFOLLOW;
    try {
      fd = ops.fs.open(joinChildPath(stageDir, ownerName), flags, OWNER_FILE_MODE);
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
    let stageStat: StatInfo;
    try {
      stageStat = ops.fs.lstat(stageDir);
    } catch (err) {
      if (isNotFoundError(err)) {
        throw new StageVanishedError(err);
      }
      throw err;
    }
    return { stageDir, stageStat };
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
    tryRemoveEmptyLocktmp(ops, lockPath);
    throw err;
  }
}

// ---- Lock Path Inspection (Rule 2) ----

function smbRecordKey(lockPath: string, token: string): string {
  return `${lockPath}\0${token}`;
}

function rememberSmbRecord(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  raw: Uint8Array,
): void {
  const rState = getRuntimeState(ops);
  const key = smbRecordKey(lockPath, token);
  if (!rState.smbRecords.has(key) && isLinuxSmbFilesystem(ops, lockPath)) {
    if (rState.smbRecords.size >= SMB_MAX_REMEMBERED_RECORDS) {
      rState.smbRecords.clear();
    }
    rState.smbRecords.set(key, raw);
  }
}

export function* inspectLockPathGen(
  ops: RuntimeOps,
  lockPath: string,
  options?: {
    readonly raiseOnError?: boolean;
    readonly targetToken?: string | null;
    readonly deferRead?: (token: string) => boolean;
  },
): StepGen<LockInspection> {
  const raiseOnError = options?.raiseOnError ?? false;
  const targetToken = options?.targetToken ?? null;
  const deferRead = options?.deferRead;
  const rState = getRuntimeState(ops);

  let st: StatInfo | null = null;
  for (let dpAttempt = 0; dpAttempt < WIN_DELETE_PENDING_RETRIES; dpAttempt += 1) {
    try {
      st = yield* lstatDirOrRecheckSmbGen(ops, lockPath);
      break;
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isNotFoundError(err)) {
        return makeLockInspection("absent");
      }
      if (isNotDirError(err)) {
        return makeLockInspection("not_a_dir", { detail: "lock path is not a directory" });
      }
      if (isWindowsSharingError(err) && ops.fs.platform === "win32") {
        if (dpAttempt + 1 < WIN_DELETE_PENDING_RETRIES) {
          yield { sleepMs: WIN_RETRY_POLL_MS };
          continue;
        }
        if (raiseOnError) {
          throw err;
        }
        return makeLockInspection("io_error", {
          detail: err instanceof Error ? err.message : String(err),
        });
      }
      const code = getErrnoCode(err);
      if (code !== undefined && NOFOLLOW_CODES.has(code)) {
        return makeLockInspection("not_a_dir", { detail: "lock path is a symlink" });
      }
      if (raiseOnError) {
        throw err;
      }
      if (code === "ESTALE") {
        return makeLockInspection("absent");
      }
      return makeLockInspection("io_error", {
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }
  if (st === null) {
    return makeLockInspection("io_error", { detail: "could not stat lock path" });
  }
  let dirSt: StatInfo = st;

  if (isSymlinkOrReparsePoint(dirSt)) {
    return makeLockInspection("not_a_dir", {
      detail: "lock path is a symlink or reparse point",
    });
  }
  if (!dirSt.isDirectory) {
    return makeLockInspection("not_a_dir", { detail: "lock path is not a directory" });
  }

  function* lstatLiveDirGen(): StepGen<StatInfo | null> {
    let live: StatInfo;
    try {
      live = yield* lstatDirOrRecheckSmbGen(ops, lockPath);
    } catch (err) {
      rethrowIfNonFsError(err);
      if (isNotFoundError(err) || isNotDirError(err)) {
        return null;
      }
      if (raiseOnError) {
        throw err;
      }
      return null;
    }
    if (isSymlinkOrReparsePoint(live) || !live.isDirectory) {
      return null;
    }
    return live;
  }

  function* stillSameDirGen(): StepGen<boolean> {
    const live = yield* lstatLiveDirGen();
    if (live === null) {
      return false;
    }
    return dirSt.ino === 0 || (live.dev === dirSt.dev && live.ino === dirSt.ino);
  }

  const makeBad = (detail: string): LockInspection =>
    makeLockInspection("unexpected", {
      dev: dirSt.dev,
      ino: dirSt.ino,
      mtime: dirSt.mtimeMs / 1000.0,
      detail,
      uid: dirSt.uid,
      gid: dirSt.gid,
    });

  const makeIoErr = (detail: string): LockInspection =>
    makeLockInspection("io_error", {
      dev: dirSt.dev,
      ino: dirSt.ino,
      mtime: dirSt.mtimeMs / 1000.0,
      detail,
      uid: dirSt.uid,
      gid: dirSt.gid,
    });

  let lastDetail = "";
  for (let attempt = 0; attempt < INSPECT_TRANSITION_RETRIES; attempt += 1) {
    let entries: string[] | null = null;
    for (let dpAttempt = 0; dpAttempt < WIN_DELETE_PENDING_RETRIES; dpAttempt += 1) {
      try {
        entries = ops.fs.readdir(lockPath);
        break;
      } catch (err) {
        rethrowIfNonFsError(err);
        if (isNotFoundError(err)) {
          return makeLockInspection("absent");
        }
        if (isWindowsSharingError(err) && ops.fs.platform === "win32") {
          if (dpAttempt + 1 < WIN_DELETE_PENDING_RETRIES) {
            yield { sleepMs: WIN_RETRY_POLL_MS };
            if (!(yield* stillSameDirGen())) {
              return makeLockInspection("absent");
            }
            continue;
          }
          if (!(yield* stillSameDirGen())) {
            return makeLockInspection("absent");
          }
          if (raiseOnError) {
            throw err;
          }
          return makeIoErr(err instanceof Error ? err.message : String(err));
        }
        if (!(yield* stillSameDirGen())) {
          return makeLockInspection("absent");
        }
        if (raiseOnError) {
          throw err;
        }
        if (getErrnoCode(err) === "ESTALE") {
          return makeLockInspection("absent");
        }
        return makeIoErr(err instanceof Error ? err.message : String(err));
      }
    }
    if (entries === null) {
      return makeIoErr("could not list lock directory");
    }

    const liveDir = yield* lstatLiveDirGen();
    if (liveDir === null) {
      return makeLockInspection("absent");
    }
    dirSt = liveDir;

    const visibleEntries = entries.filter((name) => !isLinuxSmbSillyRename(ops, name, lockPath));
    if (visibleEntries.length === 0) {
      return makeLockInspection("empty", {
        dev: dirSt.dev,
        ino: dirSt.ino,
        mtime: dirSt.mtimeMs / 1000.0,
        uid: dirSt.uid,
        gid: dirSt.gid,
      });
    }

    let entry: string;
    if (visibleEntries.length > 1) {
      if (targetToken !== null) {
        const targetName = ownerFilename(targetToken);
        if (visibleEntries.includes(targetName)) {
          entry = targetName;
        } else {
          if (visibleEntries.some((n) => OWNER_FILE_RE.test(n))) {
            return makeLockInspection("absent");
          }
          return makeBad(`lock directory contains ${visibleEntries.length} entries`);
        }
      } else {
        return makeBad(`lock directory contains ${visibleEntries.length} entries`);
      }
    } else {
      entry = visibleEntries[0]!;
    }

    const m = OWNER_FILE_RE.exec(entry);
    if (m === null) {
      return makeBad(`unexpected entry ${reprString(entry)} in lock directory`);
    }
    const filenameToken = m[1]!;
    const recPath = joinChildPath(lockPath, entry);

    let raw: Uint8Array | null = null;
    let readError: unknown = null;
    let badResult: LockInspection | null = null;
    const remembered = rState.smbRecords.get(smbRecordKey(lockPath, filenameToken));
    if (remembered !== undefined) {
      raw = remembered;
    } else if (deferRead?.(filenameToken)) {
      return makeLockInspection("unread", {
        dev: dirSt.dev,
        ino: dirSt.ino,
        mtime: dirSt.mtimeMs / 1000.0,
        ownerFile: entry,
        detail: "record not read yet",
        uid: dirSt.uid,
        gid: dirSt.gid,
      });
    }

    for (let dpAttempt = 0; dpAttempt < WIN_DELETE_PENDING_RETRIES; dpAttempt += 1) {
      if (raw !== null) {
        break;
      }
      try {
        const res = readRegularFile(ops, recPath, MAX_OWNER_BYTES);
        if (res.status === "invalid") {
          if (!(yield* stillSameDirGen())) {
            return makeLockInspection("absent");
          }
          badResult = makeBad(`invalid ${entry}`);
          break;
        }
        if (res.status === "oversized") {
          if (!(yield* stillSameDirGen())) {
            return makeLockInspection("absent");
          }
          badResult = makeBad(`${entry} exceeds max size`);
          break;
        }
        raw = res.data;
        break;
      } catch (err) {
        rethrowIfNonFsError(err);
        if (isWindowsSharingError(err) && ops.fs.platform === "win32") {
          if (dpAttempt + 1 < WIN_DELETE_PENDING_RETRIES) {
            yield { sleepMs: WIN_RETRY_POLL_MS };
            if (!(yield* stillSameDirGen())) {
              return makeLockInspection("absent");
            }
            continue;
          }
        }
        readError = err;
        break;
      }
    }

    if (badResult !== null) {
      return badResult;
    }
    if (readError !== null && isNotFoundError(readError)) {
      if (!(yield* stillSameDirGen())) {
        return makeLockInspection("absent");
      }
      lastDetail = errorMessage(readError);
      if (attempt + 1 < INSPECT_TRANSITION_RETRIES) {
        continue;
      }
      if (tryRmdirEmptyLock(ops, lockPath) || !(yield* stillSameDirGen())) {
        return makeLockInspection("absent");
      }
      return makeIoErr(`missing ${entry}`);
    }
    if (readError !== null) {
      if (!(yield* stillSameDirGen())) {
        return makeLockInspection("absent");
      }
      const errCode = getErrnoCode(readError);
      if (errCode === "ESTALE") {
        lastDetail = errorMessage(readError);
        if (raiseOnError) {
          let stillListed: boolean;
          try {
            stillListed = ops.fs.readdir(lockPath).includes(entry);
          } catch {
            stillListed = false;
          }
          if (stillListed) {
            if (tryRmdirEmptyLock(ops, lockPath) || !(yield* stillSameDirGen())) {
              return makeLockInspection("absent");
            }
            throw toError(readError);
          }
        }
        if (attempt + 1 < INSPECT_TRANSITION_RETRIES) {
          continue;
        }
        if (tryRmdirEmptyLock(ops, lockPath) || !(yield* stillSameDirGen())) {
          return makeLockInspection("absent");
        }
        if (raiseOnError) {
          throw toError(readError);
        }
        return makeIoErr(lastDetail);
      }
      if (errCode !== undefined && NOFOLLOW_OR_NONREG_CODES.has(errCode)) {
        return makeBad(`invalid ${entry}`);
      }
      if (raiseOnError) {
        throw toError(readError);
      }
      return makeIoErr(errorMessage(readError));
    }

    if (raw === null) {
      return makeIoErr(`could not read ${entry}`);
    }
    if (raw.byteLength > MAX_OWNER_BYTES) {
      if (!(yield* stillSameDirGen())) {
        return makeLockInspection("absent");
      }
      return makeBad(`${entry} exceeds max size`);
    }
    const { info, detail: parseDetail } = parseOwnerRecordWithDetail(raw, {
      filename: entry,
      filenameToken,
    });
    const liveAfter = yield* lstatLiveDirGen();
    if (liveAfter === null) {
      return makeLockInspection("absent");
    }
    if (info === null) {
      if (
        dirSt.ino !== 0 &&
        (liveAfter.dev !== dirSt.dev || liveAfter.ino !== dirSt.ino) &&
        attempt + 1 < INSPECT_TRANSITION_RETRIES
      ) {
        dirSt = liveAfter;
        continue;
      }
      return makeBad(parseDetail);
    }
    dirSt = liveAfter;
    if (deferRead !== undefined || targetToken !== null) {
      rememberSmbRecord(ops, lockPath, filenameToken, raw);
    }
    return makeLockInspection("valid", {
      dev: dirSt.dev,
      ino: dirSt.ino,
      mtime: dirSt.mtimeMs / 1000.0,
      info,
      ownerFile: entry,
      uid: dirSt.uid,
      gid: dirSt.gid,
    });
  }

  return makeIoErr(lastDetail || "lock directory changed repeatedly during inspection");
}

// ---- Cross-User Helpers & Timeout Diagnostics ----

function isOtherUsersLock(insp: LockInspection, ownUid: number | null): boolean {
  return ownUid !== null && insp.uid >= 0 && insp.uid !== ownUid;
}

function locktmpShutsOutHolder(ops: RuntimeOps, lockPath: string, insp: LockInspection): boolean {
  if (insp.uid === 0) {
    return false;
  }
  const locktmp = locktmpDir(lockPath);
  let st: StatInfo;
  try {
    st = ops.fs.lstat(locktmp);
  } catch {
    return false;
  }
  if (st.uid === insp.uid) {
    return false;
  }
  const groupWx = 0o030;
  if ((st.mode & groupWx) === groupWx && insp.gid >= 0 && st.gid === insp.gid) {
    return false;
  }
  const otherWx = 0o003;
  if ((st.mode & otherWx) === otherWx) {
    return false;
  }
  // HACK(conformance/fs-policy-matrix.md #12): Pure Node lacks `llistxattr`, so this pure-Node
  // package does not see ACLs. Only fault tests supply `FsOps.listxattr`.
  if (ops.fs.listxattr !== undefined) {
    try {
      const xattrs = ops.fs.listxattr(locktmp);
      if (xattrs.some((attr) => ACL_XATTR_NAMES.has(attr))) {
        return false;
      }
    } catch {
      // Fall through conservatively.
    }
  }
  return true;
}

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
  const liveness = probeOwnerLiveness(ops, owner, { lockPath, token: tok });
  if (liveness === null) {
    return "unknown";
  }
  if (!liveness) {
    return "dead";
  }
  const identity = pidIdentity(ops, owner.pid, {
    expectedCreateTime: owner.create_time,
    expectedStartTicks: owner.start_ticks,
  });
  if (identity === "verified") {
    return owner.pid === ops.fs.getPid() ? "self" : "running";
  }
  if (identity === "dead") {
    return "dead";
  }
  return identity === "unverified" ? "unverified" : "unknown";
}

function formatTimeoutMessage(params: {
  readonly ops: RuntimeOps;
  readonly lockPath: string;
  readonly timeoutMs: number;
  readonly insp: LockInspection;
  readonly nowS: number;
  readonly verdict: TimeoutVerdict;
  readonly reclaimDead: boolean;
  readonly reclaimDenied: boolean;
  readonly lastDenied: unknown;
  readonly stageError: unknown;
}): string {
  const { ops, lockPath, timeoutMs, insp, nowS, verdict } = params;
  const timeoutS = timeoutMs / 1000.0;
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
    if (detail.startsWith(UNSUPPORTED_FORMAT_DETAIL)) {
      action =
        "a newer version of xflock may hold this lock: do not remove it; use the same " +
        "version in every process that shares the lock";
    } else {
      action =
        `this is not a valid ${LOCK_FORMAT_VERSION} lock: check that this is the path ` +
        `you meant to lock, and look at what it contains before you change anything, ` +
        `because it may be other data or a lock in use ` +
        `(see Operator Recovery in ${REFERENCE_URL})`;
    }
  } else if (verdict !== "contended" && tok !== null) {
    const owner = inspectionOwner(insp);
    const shownHost = owner !== null ? owner.host : "?";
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
    } else if (verdict === "dead" && params.reclaimDenied) {
      action =
        `the holder is not running, but this process may not reclaim its lock ` +
        `(permission denied; ${CROSS_USER_HINT}): once you have confirmed that, ` +
        `release the lock as a user who may replace it, with ${releaseCall}`;
    } else if (verdict === "dead") {
      action =
        `the holder is not running, but its lock was not reclaimed before the timeout: ` +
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
    detail = `could not prepare the lock in ${locktmpDir(lockPath)}: ${errText}`;
    action =
      "other processes may be removing that directory at the same time, or this machine " +
      "may see an outdated copy of it on a network drive: retry, or pass a longer timeout";
  } else {
    detail = "contended by another process";
    action = "retry, or pass a longer timeout";
  }

  let message = `could not acquire lock ${lockPath} within ${timeoutS}s (${detail}); ${action}`;
  if (params.lastDenied !== null && params.lastDenied !== undefined) {
    const deniedText = errorMessage(params.lastDenied);
    if (ops.fs.platform === "win32" && isWindowsSharingError(params.lastDenied)) {
      message += `; transient permission error: ${deniedText}`;
    } else {
      message +=
        `; the last attempt to publish the lock was refused with ${deniedText}, which ` +
        `was treated as contention because the lock belongs to this user`;
    }
  }
  return message;
}

// ---- Unified Retirement Protocol (Rule 4) ----

function checkReleaseInspection(lockPath: string, insp: LockInspection, token: string): boolean {
  if (insp.kind === "absent" || insp.kind === "empty") {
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
    if (isSymlinkOrReparsePoint(stLt) || !stLt.isDirectory) {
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
  ownerName: string,
  effectiveDeadlineMs: number,
): StepGen<void> {
  let st: StatInfo;
  try {
    st = ops.fs.lstat(lockPath);
  } catch {
    return;
  }
  if (isSymlinkOrReparsePoint(st) || !st.isDirectory) {
    return;
  }
  try {
    if (ops.fs.platform === "win32") {
      yield* retryWinPermissionGen(
        ops,
        () => {
          ops.fs.rmdir(lockPath);
        },
        Math.min(effectiveDeadlineMs, ops.clock.monotonicMs() + 100),
      );
    } else {
      ops.fs.rmdir(lockPath);
    }
    return;
  } catch (err) {
    rethrowIfNonFsError(err);
    if (isNotFoundError(err)) {
      return;
    }
    const code = getErrnoCode(err);
    const isNotEmpty =
      code === "ENOTEMPTY" || code === "EEXIST" || getWinError(err) === WIN_ERROR_DIR_NOT_EMPTY;
    if (!isNotEmpty) {
      return;
    }
    let entries: string[];
    try {
      entries = ops.fs.readdir(lockPath);
    } catch {
      return;
    }
    if (entries.length === 0) {
      try {
        ops.fs.rmdir(lockPath);
      } catch {
        // Ignore transient rmdir race.
      }
      return;
    }
    const foreign = entries.filter((name) => !isLinuxSmbSillyRename(ops, name, lockPath));
    if (foreign.length === 0) {
      for (let i = 0; i < 5; i += 1) {
        const remaining = effectiveDeadlineMs - ops.clock.monotonicMs();
        if (remaining <= 0) {
          return;
        }
        yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
        try {
          ops.fs.rmdir(lockPath);
          return;
        } catch (retryErr) {
          if (isNotFoundError(retryErr)) {
            return;
          }
        }
      }
      return;
    }
    if (foreign.some((name) => OWNER_FILE_RE.test(name))) {
      // A successor legitimately acquired `<lock>` right after our retirement.
      return;
    }
    const shown = [...foreign].sort();
    let listed = shown
      .slice(0, 10)
      .map((n) => reprString(n))
      .join(", ");
    if (shown.length > 10) {
      listed += ` (+${shown.length - 10} more)`;
    }
    throw new ForeignEntriesLeftoverError(
      `released lock ${lockPath} (retired ${ownerName}), but could not remove ${lockPath} ` +
        `because unexpected foreign entries remain: ${listed}`,
      { lockPath, entries: shown, code: code ?? "ENOTEMPTY", cause: err },
    );
  }
}

function* retireViaDirectUnlinkGen(
  ops: RuntimeOps,
  lockPath: string,
  ownerName: string,
  effectiveDeadlineMs: number,
  hasReceiptGen: () => StepGen<boolean>,
): StepGen<boolean> {
  const target = joinChildPath(lockPath, ownerName);
  let smbUnlinkEioAttempted = false;
  let absenceRechecks = 0;
  for (;;) {
    let unlinkStarted = false;
    try {
      yield* requireRealDirGen(
        ops,
        lockPath,
        `refusing to release lock path ${lockPath}: not a directory`,
      );
      unlinkStarted = true;
      yield* retryWinPermissionGen(
        ops,
        () => {
          ops.fs.unlink(target);
        },
        effectiveDeadlineMs,
      );
      break;
    } catch (err) {
      if (isNotFoundError(err)) {
        if (smbUnlinkEioAttempted) {
          break;
        }
        if (yield* hasReceiptGen()) {
          break;
        }
        if (absenceRechecks < LOSS_RECHECKS) {
          absenceRechecks += 1;
          dropStaleDirCache(ops, parentDirPath(lockPath), lockPath);
          continue;
        }
        return false;
      }
      const isSmbEio = isLinuxSmbTransientError(ops, err, lockPath);
      const isSmbEnotdir =
        unlinkStarted && isNotDirError(err) && isLinuxSmbFilesystem(ops, lockPath);
      if (isSmbEio || isSmbEnotdir) {
        if (unlinkStarted && isSmbEio) {
          smbUnlinkEioAttempted = true;
        }
        const remaining = effectiveDeadlineMs - ops.clock.monotonicMs();
        if (remaining > 0) {
          revalidateParentDir(ops, parentDirPath(lockPath));
          yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
          continue;
        }
        if (smbUnlinkEioAttempted) {
          revalidateParentDir(ops, lockPath);
          try {
            ops.fs.lstat(target);
          } catch (lstatErr) {
            if (isNotFoundError(lstatErr)) {
              break;
            }
          }
        }
      }
      throw err;
    }
  }
  yield* finalizeLockDirAfterRetireGen(ops, lockPath, ownerName, effectiveDeadlineMs);
  tryRemoveEmptyLocktmp(ops, lockPath);
  return true;
}

function canAccessLocktmpWX(ops: RuntimeOps, locktmp: string): boolean {
  try {
    ops.fs.access(locktmp, ops.fs.osConstants.W_OK | ops.fs.osConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function* retireLockGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  retryDeadlineMs: number | null = null,
): StepGen<boolean> {
  const nowMono = ops.clock.monotonicMs();
  const cap = nowMono + WIN_RETRY_MS;
  let effectiveDeadline = retryDeadlineMs === null ? cap : Math.min(cap, retryDeadlineMs);
  const ownerName = ownerFilename(token);
  const attemptId = newLockToken();
  const retireName = `retire-${attemptId}.json`;
  let locktmp = locktmpDir(lockPath);
  let vanishRetries = 0;
  let smbRenameEioRetries = 0;
  let renameTried = false;
  let touched = false;
  let lossRechecks = 0;
  const rState = getRuntimeState(ops);

  const confirmLoss = (): boolean => {
    if (lossRechecks >= LOSS_RECHECKS) {
      return true;
    }
    lossRechecks += 1;
    dropStaleDirCache(ops, parentDirPath(lockPath), lockPath);
    return false;
  };

  function* hasReceiptGen(): StepGen<boolean> {
    if (!renameTried) {
      return false;
    }
    revalidateParentDir(ops, locktmp);
    return yield* verifyRetireReceiptGen(ops, locktmp, retireName, token);
  }

  function* releaseInPlaceGen(): StepGen<boolean> {
    const released = yield* retireViaDirectUnlinkGen(
      ops,
      lockPath,
      ownerName,
      effectiveDeadline,
      hasReceiptGen,
    );
    if (released && renameTried) {
      yield* unlinkRetireReceiptGen(ops, locktmp, retireName);
    }
    return released;
  }

  try {
    for (;;) {
      let insp: LockInspection;
      try {
        // Inspect with Windows sharing retry around the inspection step.
        insp = yield* inspectLockPathGen(ops, lockPath, {
          raiseOnError: true,
          targetToken: token,
        });
      } catch (err) {
        if (
          ops.fs.platform === "win32" &&
          isWindowsSharingError(err) &&
          ops.clock.monotonicMs() < effectiveDeadline
        ) {
          yield {
            sleepMs: Math.min(
              WIN_RETRY_POLL_MS,
              Math.max(0, effectiveDeadline - ops.clock.monotonicMs()),
            ),
          };
          continue;
        }
        if (isLinuxSmbTransientError(ops, err, lockPath)) {
          const remaining = effectiveDeadline - ops.clock.monotonicMs();
          if (remaining > 0) {
            revalidateParentDir(ops, parentDirPath(lockPath));
            yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
            continue;
          }
        }
        throw err;
      }

      if (!checkReleaseInspection(lockPath, insp, token)) {
        if (yield* hasReceiptGen()) {
          break;
        }
        if (!confirmLoss()) {
          continue;
        }
        return false;
      }

      if (!touched) {
        touchOwnerFileBestEffort(ops, lockPath, ownerName);
        touched = true;
      }
      try {
        yield* requireRealDirGen(
          ops,
          lockPath,
          `refusing to release lock path ${lockPath}: not a directory`,
        );
      } catch (err) {
        if (isNotFoundError(err)) {
          if (yield* hasReceiptGen()) {
            break;
          }
          if (!confirmLoss()) {
            continue;
          }
          return false;
        }
        if (
          ops.fs.platform === "win32" &&
          isWindowsSharingError(err) &&
          ops.clock.monotonicMs() < effectiveDeadline
        ) {
          yield {
            sleepMs: Math.min(
              WIN_RETRY_POLL_MS,
              Math.max(0, effectiveDeadline - ops.clock.monotonicMs()),
            ),
          };
          continue;
        }
        if (isLinuxSmbTransientError(ops, err, lockPath)) {
          const remaining = effectiveDeadline - ops.clock.monotonicMs();
          if (remaining > 0) {
            revalidateParentDir(ops, parentDirPath(lockPath));
            yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
            continue;
          }
        }
        throw err;
      }

      try {
        locktmp = yield* ensureLocktmpDirGen(ops, lockPath);
      } catch (err) {
        const code = getErrnoCode(err);
        if ((code !== undefined && SPACE_EXHAUSTED_CODES.has(code)) || code === "ESTALE") {
          return yield* releaseInPlaceGen();
        }
        const isSmbEio = isLinuxSmbTransientError(ops, err, lockPath);
        if ((isTransientDenial(err) || isSmbEio) && ops.clock.monotonicMs() < effectiveDeadline) {
          if (isSmbEio) {
            revalidateParentDir(ops, parentDirPath(lockPath));
          } else {
            tryRemoveEmptyLocktmp(ops, lockPath);
          }
          yield {
            sleepMs: Math.min(
              WIN_RETRY_POLL_MS,
              Math.max(0, effectiveDeadline - ops.clock.monotonicMs()),
            ),
          };
          continue;
        }
        if (code !== undefined && LOCKTMP_FALLBACK_CODES.has(code)) {
          return yield* releaseInPlaceGen();
        }
        throw err;
      }

      try {
        renameTried = true;
        renameNoReplace(
          ops,
          joinChildPath(lockPath, ownerName),
          joinChildPath(locktmp, retireName),
          "EEXIST",
        );
      } catch (err) {
        // No errno proves that the rename did not run, but this attempt's receipt proves that it
        // did, so look for that before anything else. A failed rename also makes an NFS client
        // cache our owner file as missing, so refresh `<lock>` as well as `.locktmp` first.
        dropStaleDirCache(ops, parentDirPath(lockPath), locktmp, lockPath);
        if (yield* verifyRetireReceiptGen(ops, locktmp, retireName, token)) {
          break;
        }
        const code = getErrnoCode(err);
        if (code !== undefined && SPACE_EXHAUSTED_CODES.has(code)) {
          return yield* releaseInPlaceGen();
        }
        const isSmbEio = isLinuxSmbTransientError(ops, err, lockPath);
        const isSmbEnotdir = isNotDirError(err) && isLinuxSmbFilesystem(ops, lockPath);
        if (isTransientDenial(err) || isSmbEio || isSmbEnotdir) {
          if (isSmbEio || isSmbEnotdir) {
            revalidateParentDir(ops, locktmp);
            if (yield* verifyRetireReceiptGen(ops, locktmp, retireName, token)) {
              break;
            }
          }
          if (isSmbEio) {
            if (smbRenameEioRetries === 0) {
              effectiveDeadline = nowMono + SMB_LEAKED_HANDLE_WAIT_MS;
              if (retryDeadlineMs !== null) {
                effectiveDeadline = Math.min(effectiveDeadline, retryDeadlineMs);
              }
            }
            smbRenameEioRetries += 1;
            revalidateParentDir(ops, parentDirPath(lockPath));
          } else if (isSmbEnotdir) {
            revalidateParentDir(ops, parentDirPath(lockPath));
          } else {
            tryRemoveEmptyLocktmp(ops, lockPath);
          }
          if (
            ops.fs.platform !== "win32" &&
            code !== undefined &&
            LOCKTMP_FALLBACK_CODES.has(code) &&
            isPathExisting(ops, locktmp) &&
            !canAccessLocktmpWX(ops, locktmp)
          ) {
            return yield* releaseInPlaceGen();
          }
          const remaining = effectiveDeadline - ops.clock.monotonicMs();
          if (remaining <= 0) {
            throw err;
          }
          const pause = WIN_RETRY_POLL_MS * Math.min(Math.max(smbRenameEioRetries, 1), 25);
          yield { sleepMs: Math.min(pause, remaining) };
          continue;
        }
        if (isLocktmpRaceError(err) || (ops.fs.platform === "win32" && isExistsError(err))) {
          // Without a receipt, re-inspect `<lock>`.
          if (vanishRetries === 0) {
            rState.smbRecords.delete(smbRecordKey(lockPath, token));
          }
          const fresh = yield* inspectLockPathGen(ops, lockPath, {
            raiseOnError: true,
            targetToken: token,
          });
          if (checkReleaseInspection(lockPath, fresh, token)) {
            vanishRetries += 1;
            revalidateParentDir(ops, parentDirPath(lockPath));
            if (
              vanishRetries >= LOCKTMP_RACE_RETRIES &&
              ops.clock.monotonicMs() >= effectiveDeadline
            ) {
              throw makeErrnoError(
                "ENOENT",
                `lock administration directory ${locktmp} vanished during release; ` +
                  `lock ${lockPath} is still held (retry the release)`,
                locktmp,
                err,
              );
            }
            if (vanishRetries > SMB_PHANTOM_AFTER_RETRIES) {
              replacePhantomLocktmp(ops, lockPath);
            }
            yield* locktmpRetryBackoffGen(vanishRetries - 1);
            continue;
          }
          if (!confirmLoss()) {
            continue;
          }
          return false;
        }
        throw err;
      }
      break;
    }

    let leftoverError: ForeignEntriesLeftoverError | null = null;
    try {
      yield* finalizeLockDirAfterRetireGen(ops, lockPath, ownerName, effectiveDeadline);
    } catch (err) {
      if (err instanceof ForeignEntriesLeftoverError) {
        leftoverError = err;
      } else {
        throw err;
      }
    }

    yield* unlinkRetireReceiptGen(ops, locktmp, retireName);
    tryRemoveEmptyLocktmp(ops, lockPath);
    if (leftoverError !== null) {
      throw leftoverError;
    }
    return true;
  } finally {
    tryRemoveEmptyLocktmp(ops, lockPath);
  }
}

function* releaseCheckedGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  retryDeadlineMs: number | null = null,
): StepGen<boolean> {
  try {
    return yield* retireLockGen(ops, lockPath, token, retryDeadlineMs);
  } catch (err) {
    if (isPermissionError(err) && ops.fs.platform !== "win32") {
      throw withCrossUserHint(err, `cannot release lock ${lockPath}`);
    }
    throw err;
  }
}

function* reclaimDeadLockGen(
  ops: RuntimeOps,
  lockPath: string,
  inspection: LockInspection,
  ownUid: number | null,
  deadlineMonoMs: number | null,
): StepGen<"reclaimed" | "failed" | "denied"> {
  const tok = inspectionToken(inspection);
  if (tok === null) {
    return "failed";
  }
  if (
    ops.fs.platform !== "win32" &&
    ownUid !== 0 &&
    parentIsSticky(ops, lockPath) &&
    (isOtherUsersLock(inspection, ownUid) || (ownUid !== null && ownUid === linuxOverflowUid(ops)))
  ) {
    return "denied";
  }
  let retired: boolean;
  try {
    retired = yield* retireLockGen(ops, lockPath, tok, deadlineMonoMs);
  } catch (err) {
    rethrowIfNonFsError(err);
    if (
      ops.fs.platform !== "win32" &&
      isTransientDenial(err) &&
      isOtherUsersLock(inspection, ownUid)
    ) {
      return "denied";
    }
    return "failed";
  }
  if (retired) {
    return "reclaimed";
  }
  const cur = yield* inspectLockPathGen(ops, lockPath);
  return cur.kind === "absent" || cur.kind === "empty" ? "reclaimed" : "failed";
}

// ---- Acquisition Helpers ----

function* reconcileLostRenameGen(
  ops: RuntimeOps,
  lockPath: string,
  token: string,
  stageStat: StatInfo,
): StepGen<LockInspection | null> {
  let insp = makeLockInspection("absent");
  for (let attempt = 0; attempt < RECONCILE_ATTEMPTS; attempt += 1) {
    revalidateParentDir(ops, parentDirPath(lockPath));
    insp = yield* inspectLockPathGen(ops, lockPath, { raiseOnError: true });
    const sameInode =
      stageStat.ino !== 0 &&
      insp.ino !== 0 &&
      insp.dev === stageStat.dev &&
      insp.ino === stageStat.ino;
    if (insp.kind === "valid") {
      return inspectionToken(insp) === token ? insp : null;
    }
    if ((insp.kind !== "unexpected" && insp.kind !== "io_error") || !sameInode) {
      return null;
    }
    if (attempt + 1 < RECONCILE_ATTEMPTS) {
      yield { sleepMs: RECONCILE_POLL_MS };
    }
  }
  throw makeErrnoError(
    "EIO",
    `could not confirm whether lock ${lockPath} was acquired: the lock path holds the staged ` +
      `directory, but ${insp.detail || "its record is unreadable"}`,
    lockPath,
  );
}

interface AcquireState {
  readonly path: string;
  readonly timeoutMs: number;
  readonly pollIntervalMs: number;
  readonly reclaimDead: boolean;
  readonly fsync: boolean;
  readonly retentionS: number;
  readonly deadlineMonoMs: number;
  token: string;
  stageDir: string | null;
  stageStat: StatInfo | null;
  stageConsumed: boolean;
  /** False means that a failed acquire asks its stage directory whether the rename ran. */
  renameAttempted: boolean;
  readonly unsettledTokens: string[];
  postDeadlineReclaimRetries: number;
  postDeadlineEmptyRetries: number;
  lastRefreshMonoMs: number;
  lastDenied: unknown;
  stageError: unknown;
  deniedWhileAbsent: boolean;
  smbDeniedSinceMonoMs: number | null;
  retriedAfterAbsent: boolean;
  retriedAfterEmpty: boolean;
  renameEnoentRetries: number;
  restageRetries: number;
  reclaimDeniedToken: string | null;
  onLinuxSmb: boolean | null;
  smbHolder: string | null;
  smbHolderSeenMonoMs: number;
  probedToken: string | null;
  probedMonoMs: number;
  /** What the failed acquisition throws. */
  error: unknown;
}

function* stageForAcquireGen(
  ops: RuntimeOps,
  state: AcquireState,
): StepGen<{
  readonly token: string;
  readonly stageDir: string;
  readonly stageStat: StatInfo;
} | null> {
  const stageToken = newLockToken();
  try {
    const { stageDir, stageStat } = yield* prepareStageDirGen(
      ops,
      state.path,
      stageToken,
      state.fsync,
      state.deadlineMonoMs,
    );
    state.stageError = null;
    return { token: stageToken, stageDir, stageStat };
  } catch (err) {
    if (err instanceof StageVanishedError) {
      if (!isParentDir(ops, state.path)) {
        throw err.error;
      }
      state.stageError = err.error;
      return null;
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
  state.stageStat = null;
}

function* ensureFreshStageGen(ops: RuntimeOps, state: AcquireState): StepGen<boolean> {
  if (state.stageDir === null || state.stageStat === null) {
    const staged = yield* stageForAcquireGen(ops, state);
    if (staged === null) {
      return false;
    }
    state.token = staged.token;
    state.stageDir = staged.stageDir;
    state.stageStat = staged.stageStat;
    state.lastRefreshMonoMs = ops.clock.monotonicMs();
    return true;
  }
  if (ops.clock.monotonicMs() - state.lastRefreshMonoMs >= STAGE_REFRESH_INTERVAL_MS) {
    if (!touchDirNofollow(ops, state.stageDir)) {
      abandonVanishedStage(state);
      return false;
    }
    state.lastRefreshMonoMs = ops.clock.monotonicMs();
  }
  return true;
}

function* buildTimeoutErrorGen(
  ops: RuntimeOps,
  state: AcquireState,
  initialInsp: LockInspection | null,
): StepGen<LockTimeoutError> {
  const insp = initialInsp ?? (yield* inspectLockPathGen(ops, state.path));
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
    reclaimDenied: tok !== null && tok === state.reclaimDeniedToken,
    lastDenied: state.lastDenied,
    stageError: state.stageError,
  });
  return new LockTimeoutError(msg, {
    lockPath: state.path,
    holderToken: insp.kind === "valid" ? tok : null,
    holderState: HOLDER_STATES[verdict],
  });
}

function* finishAcquisitionGen(ops: RuntimeOps, state: AcquireState): StepGen<XfLock> {
  state.stageConsumed = true;
  const lease = createXfLock(state.path, state.token, ops);
  touchDirNofollow(ops, state.path);
  yield* maybePruneExpiredSidecarsGen(ops, state);
  tryRemoveEmptyLocktmp(ops, state.path);
  return lease;
}

/** Release `token`. If that keeps failing, make `state.error` say so, and return false. */
function* rollbackTokenGen(
  ops: RuntimeOps,
  state: AcquireState,
  token: string,
  giveUpAtMs: number,
): StepGen<boolean> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < RECONCILE_ATTEMPTS; attempt += 1) {
    try {
      return yield* releaseCheckedGen(ops, state.path, token, giveUpAtMs);
    } catch (releaseErr) {
      rethrowIfNonFsError(releaseErr);
      lastErr = releaseErr;
      if (attempt + 1 < RECONCILE_ATTEMPTS) {
        yield { sleepMs: RECONCILE_POLL_MS };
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
  let insp = yield* inspectLockPathGen(ops, state.path);
  for (let attempt = 0; attempt < 1 + LOSS_RECHECKS; attempt += 1) {
    if (attempt > 0) {
      dropStaleDirCache(ops, parentDirPath(state.path), state.path);
      insp = yield* inspectLockPathGen(ops, state.path);
    }
    const tok = inspectionToken(insp);
    if (tok !== null && state.unsettledTokens.includes(tok)) {
      return tok;
    }
    if (insp.kind === "valid") {
      return null;
    }
  }
  return insp.kind === "absent" || insp.kind === "empty"
    ? null
    : state.unsettledTokens[state.unsettledTokens.length - 1]!;
}

/**
 * Whether `stage-<token>` is still in `.locktmp`, which proves that no rename has published it.
 *
 * Both calls set a timestamp, so that a network client asks the server instead of its cache: the
 * change to `.locktmp` makes an NFS client look the stage up again, and an SMB client sends the
 * change to the stage by path.
 */
function isStageStillStaged(ops: RuntimeOps, state: AcquireState): boolean {
  return (
    state.stageDir !== null &&
    touchDirNofollow(ops, locktmpDir(state.path)) &&
    touchDirNofollow(ops, state.stageDir)
  );
}

function* rollbackFailedAcquireGen(ops: RuntimeOps, state: AcquireState): StepGen<void> {
  const giveUpAt = ops.clock.monotonicMs() + SMB_LEAKED_HANDLE_WAIT_MS;
  // A publish rename can run and still report contention or a denial, and the inspection that
  // follows can fail. Only a stage that is still in place proves that it did not run.
  if (state.stageStat !== null && (state.renameAttempted || !isStageStillStaged(ops, state))) {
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
  state.onLinuxSmb ??= isLinuxSmbFilesystem(ops, state.path);
  const deferRead = (token: string): boolean => {
    if (
      token === state.token ||
      state.unsettledTokens.includes(token) ||
      state.timeoutMs < SMB_READ_DELAY_MS
    ) {
      return false;
    }
    const now = ops.clock.monotonicMs();
    if (token !== state.smbHolder) {
      state.smbHolder = token;
      state.smbHolderSeenMonoMs = now;
    }
    return now < Math.min(state.smbHolderSeenMonoMs + SMB_READ_DELAY_MS, state.deadlineMonoMs);
  };
  return yield* inspectLockPathGen(ops, state.path, {
    ...(state.onLinuxSmb ? { deferRead } : {}),
  });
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
  return true;
}

function* recheckSmbNotADirGen(
  ops: RuntimeOps,
  state: AcquireState,
  initialInsp: LockInspection,
): StepGen<LockInspection> {
  let insp = initialInsp;
  if (
    insp.kind !== "not_a_dir" ||
    !isLinuxSmbFilesystem(ops, state.path) ||
    isPathSymlink(ops, state.path)
  ) {
    return insp;
  }
  const giveUp = Math.min(state.deadlineMonoMs, ops.clock.monotonicMs() + SMB_NOT_A_DIR_RECHECK_MS);
  while (insp.kind === "not_a_dir" && !isPathSymlink(ops, state.path)) {
    const remaining = giveUp - ops.clock.monotonicMs();
    if (remaining <= 0) {
      break;
    }
    yield { sleepMs: Math.min(5 * WIN_RETRY_POLL_MS, remaining) };
    revalidateParentDir(ops, parentDirPath(state.path));
    insp = yield* inspectAsWaiterGen(ops, state);
  }
  if (
    insp.kind === "not_a_dir" &&
    !isPathSymlink(ops, state.path) &&
    giveUp === state.deadlineMonoMs
  ) {
    return makeLockInspection("io_error", {
      detail:
        `${insp.detail}, but an SMB mount can say so wrongly for up to ` +
        `${SMB_NOT_A_DIR_RECHECK_MS / 1000.0} s, and the timeout ended before that`,
    });
  }
  return insp;
}

type CommitOutcome = "committed" | "contended" | "restage" | "retry_now" | "win_absent_sleep";

function* tryCommitStageGen(
  ops: RuntimeOps,
  state: AcquireState,
): StepGen<{ readonly outcome: CommitOutcome; readonly insp: LockInspection | null }> {
  const stageDir = state.stageDir!;
  const stageStat = state.stageStat!;
  try {
    state.renameAttempted = true;
    renameNoReplace(ops, stageDir, state.path, "ENOTDIR");
    return { outcome: "committed", insp: null };
  } catch (err) {
    if (isNotFoundError(err)) {
      dropStaleDirCache(ops, parentDirPath(state.path), locktmpDir(state.path));
      if (!isParentDir(ops, state.path)) {
        throw err;
      }
      const committed = yield* reconcileLostRenameGen(ops, state.path, state.token, stageStat);
      if (committed !== null) {
        return { outcome: "committed", insp: committed };
      }
      if (!isPathExisting(ops, stageDir)) {
        abandonVanishedStage(state);
        return { outcome: "restage", insp: null };
      }
      if (state.renameEnoentRetries < 3) {
        state.renameEnoentRetries += 1;
        state.renameAttempted = false;
        if (state.renameEnoentRetries > 1) {
          yield { sleepMs: WIN_RETRY_POLL_MS };
        }
        return { outcome: "retry_now", insp: null };
      }
      state.renameAttempted = false;
      throw err;
    }

    if (isNotDirError(err)) {
      if (isLinuxSmbFilesystem(ops, state.path)) {
        revalidateParentDir(ops, parentDirPath(state.path));
        const insp = yield* recheckSmbNotADirGen(ops, state, yield* inspectAsWaiterGen(ops, state));
        if (yield* isOwnCommittedInspectionGen(ops, state, insp)) {
          state.renameAttempted = true;
          return { outcome: "committed", insp };
        }
        if (insp.kind !== "not_a_dir") {
          state.renameAttempted = false;
          state.lastDenied = err;
          return { outcome: "contended", insp };
        }
      }
      if (isPathExisting(ops, stageDir)) {
        state.renameAttempted = false;
      }
      throw err;
    }

    const code = getErrnoCode(err);
    if (code === "EEXIST" || code === "ENOTEMPTY") {
      state.renameAttempted = false;
      return { outcome: "contended", insp: null };
    }

    if (ops.fs.platform === "win32" && isWindowsSharingError(err)) {
      const winInsp = yield* inspectAsWaiterGen(ops, state);
      if (yield* isOwnCommittedInspectionGen(ops, state, winInsp)) {
        return { outcome: "committed", insp: winInsp };
      }
      state.renameAttempted = false;
      if (winInsp.kind === "not_a_dir") {
        throw makeErrnoError("ENOTDIR", `${winInsp.detail}: ${state.path}`, state.path, err);
      }
      state.lastDenied = err;
      if (winInsp.kind === "absent") {
        return { outcome: "win_absent_sleep", insp: winInsp };
      }
      return { outcome: "contended", insp: winInsp };
    }

    const isSmbEio = isLinuxSmbTransientError(ops, err, state.path);
    if (isTransientDenial(err) || isSmbEio) {
      if (isSmbEio) {
        revalidateParentDir(ops, parentDirPath(state.path));
      }
      const insp = yield* inspectAsWaiterGen(ops, state);
      if (yield* isOwnCommittedInspectionGen(ops, state, insp)) {
        return { outcome: "committed", insp };
      }
      state.renameAttempted = false;
      if (insp.kind === "absent") {
        if (!isPermissionError(err)) {
          state.lastDenied = err;
          return { outcome: "contended", insp };
        }
        if (isLinuxSmbFilesystem(ops, state.path)) {
          const now = ops.clock.monotonicMs();
          state.smbDeniedSinceMonoMs ??= now;
          if (now - state.smbDeniedSinceMonoMs < SMB_DENIED_GRACE_MS) {
            state.lastDenied = err;
            return { outcome: "contended", insp };
          }
          throw withCrossUserHint(err, `cannot publish lock ${state.path}`);
        }
        if (state.deniedWhileAbsent) {
          throw withCrossUserHint(err, `cannot publish lock ${state.path}`);
        }
        state.deniedWhileAbsent = true;
        return { outcome: "retry_now", insp };
      }
      if (isPermissionError(err) && isOtherUsersLock(insp, stageStat.uid)) {
        throw withCrossUserHint(
          err,
          `cannot publish lock ${state.path}: it belongs to uid ${insp.uid}`,
        );
      }
      state.lastDenied = err;
      return { outcome: "contended", insp };
    }

    // Leave `state.renameAttempted = true` so outer rollback reconciles ambiguous errors (EIO).
    throw err;
  }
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
  initialInsp: LockInspection | null,
): StepGen<{ readonly action: ContentionAction; readonly insp: LockInspection }> {
  const stageStat = state.stageStat!;
  state.deniedWhileAbsent = false;
  state.renameEnoentRetries = 0;
  state.restageRetries = 0;

  let insp = initialInsp ?? (yield* inspectAsWaiterGen(ops, state));
  insp = yield* recheckSmbNotADirGen(ops, state, insp);

  if (yield* isOwnCommittedInspectionGen(ops, state, insp)) {
    state.renameAttempted = true;
    return { action: "committed", insp };
  }

  if (insp.kind === "not_a_dir") {
    throw makeErrnoError("ENOTDIR", `${insp.detail}: ${state.path}`, state.path);
  }

  if (insp.kind === "absent") {
    state.retriedAfterEmpty = false;
    if (ops.clock.monotonicMs() >= state.deadlineMonoMs) {
      throw yield* buildTimeoutErrorGen(ops, state, insp);
    }
    if (!state.retriedAfterAbsent) {
      state.retriedAfterAbsent = true;
      return { action: "retry_now", insp };
    }
    dropStaleDirCache(ops, parentDirPath(state.path), state.path);
    return { action: "sleep", insp };
  }

  state.retriedAfterAbsent = false;
  state.smbDeniedSinceMonoMs = null;

  if (insp.kind === "empty") {
    const removed = tryRmdirEmptyLock(ops, state.path);
    if (!removed) {
      state.retriedAfterEmpty = false;
      dropStaleDirCache(ops, parentDirPath(state.path), state.path);
      return { action: "sleep", insp };
    }
    if (ops.clock.monotonicMs() < state.deadlineMonoMs) {
      if (!state.retriedAfterEmpty) {
        state.retriedAfterEmpty = true;
        return { action: "retry_now", insp };
      }
      return { action: "sleep", insp };
    }
    if (state.postDeadlineEmptyRetries < 1) {
      state.postDeadlineEmptyRetries += 1;
      return { action: "retry_now", insp };
    }
    return { action: "sleep", insp };
  }

  state.retriedAfterEmpty = false;

  if (
    ops.fs.platform !== "win32" &&
    insp.kind === "valid" &&
    isOtherUsersLock(insp, stageStat.uid) &&
    locktmpShutsOutHolder(ops, state.path, insp)
  ) {
    throw makeErrnoError(
      "EACCES",
      `cannot wait for lock ${state.path}: it belongs to uid ${insp.uid}, who could not ` +
        `release it while this process waits (${CROSS_USER_HINT})`,
      locktmpDir(state.path),
    );
  }

  if (insp.kind === "unread") {
    return { action: "sleep", insp };
  }

  if (insp.kind === "io_error") {
    dropStaleDirCache(ops, parentDirPath(state.path), state.path);
    return { action: "sleep", insp };
  }

  if (insp.kind === "unexpected") {
    return { action: "sleep", insp };
  }

  const owner = inspectionOwner(insp);
  const holderToken = inspectionToken(insp);
  if (
    state.reclaimDead &&
    owner !== null &&
    isHolderProbeDue(ops, state, holderToken) &&
    probeOwnerLiveness(ops, owner, { lockPath: state.path, token: holderToken }) === false
  ) {
    const outcome = yield* reclaimDeadLockGen(
      ops,
      state.path,
      insp,
      stageStat.uid,
      state.deadlineMonoMs,
    );
    if (outcome === "denied") {
      state.reclaimDeniedToken = holderToken;
    } else if (outcome === "reclaimed") {
      if (ops.clock.monotonicMs() < state.deadlineMonoMs) {
        return { action: "retry_now", insp };
      }
      if (state.postDeadlineReclaimRetries < 1) {
        state.postDeadlineReclaimRetries += 1;
        return { action: "retry_now", insp };
      }
    }
  }

  return { action: "sleep", insp };
}

function* acquireXflockGen(
  ops: RuntimeOps,
  lockPath: string,
  options?: LockOptions,
): StepGen<XfLock> {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const pollIntervalMs = options?.pollIntervalMs ?? DEFAULT_LOCK_POLL_INTERVAL_MS;
  const reclaimDead = options?.reclaimDead ?? true;
  const makeParents = options?.makeParents ?? false;
  const fsync = options?.fsync ?? true;

  const validatedPath = validateLockPath(lockPath, () => anchoringCwd(ops));
  validateTiming(timeoutMs, pollIntervalMs);

  const parentDir = parentDirPath(validatedPath);
  if (!isParentDir(ops, validatedPath)) {
    if (!makeParents) {
      throw makeErrnoError(
        "ENOENT",
        "lock parent directory does not exist (pass makeParents: true to create it)",
        parentDir,
      );
    }
    ops.fs.mkdir(parentDir, LOCK_DIR_MODE, true);
  }

  const timeoutS = timeoutMs / 1000.0;
  const nowMono = ops.clock.monotonicMs();
  const state: AcquireState = {
    path: validatedPath,
    timeoutMs,
    pollIntervalMs,
    reclaimDead,
    fsync,
    retentionS: Math.max(SIDECAR_RETENTION_S, timeoutS + SIDECAR_RETENTION_S),
    deadlineMonoMs: nowMono + timeoutMs,
    token: "",
    stageDir: null,
    stageStat: null,
    stageConsumed: false,
    renameAttempted: false,
    unsettledTokens: [],
    postDeadlineReclaimRetries: 0,
    postDeadlineEmptyRetries: 0,
    lastRefreshMonoMs: nowMono,
    lastDenied: null,
    stageError: null,
    deniedWhileAbsent: false,
    smbDeniedSinceMonoMs: null,
    retriedAfterAbsent: false,
    retriedAfterEmpty: false,
    renameEnoentRetries: 0,
    restageRetries: 0,
    reclaimDeniedToken: null,
    onLinuxSmb: null,
    smbHolder: null,
    smbHolderSeenMonoMs: 0,
    probedToken: null,
    probedMonoMs: 0,
    error: undefined,
  };

  try {
    for (;;) {
      if (!(yield* ensureFreshStageGen(ops, state))) {
        const remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
        if (remaining <= 0) {
          throw yield* buildTimeoutErrorGen(ops, state, null);
        }
        // The first restage does not wait, but here an abort that came during the cleanup of the
        // vanished stage takes effect, before the next stage is published.
        yield { sleepMs: state.restageRetries > 0 ? Math.min(WIN_RETRY_POLL_MS, remaining) : 0 };
        state.restageRetries += 1;
        continue;
      }

      const commit = yield* tryCommitStageGen(ops, state);
      if (commit.outcome === "committed") {
        return yield* finishAcquisitionGen(ops, state);
      }
      if (commit.outcome === "restage") {
        const remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
        if (remaining <= 0) {
          throw yield* buildTimeoutErrorGen(ops, state, null);
        }
        if (state.restageRetries > 0) {
          yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
        }
        state.restageRetries += 1;
        continue;
      }
      if (commit.outcome === "retry_now") {
        continue;
      }
      if (commit.outcome === "win_absent_sleep") {
        const remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
        if (remaining <= 0) {
          throw yield* buildTimeoutErrorGen(ops, state, commit.insp);
        }
        yield { sleepMs: Math.min(WIN_RETRY_POLL_MS, remaining) };
        continue;
      }

      const contention = yield* handleContentionGen(ops, state, commit.insp);
      if (contention.action === "committed") {
        return yield* finishAcquisitionGen(ops, state);
      }
      if (contention.action === "retry_now") {
        continue;
      }
      if (ops.clock.monotonicMs() >= state.deadlineMonoMs && contention.insp.kind !== "unread") {
        throw yield* buildTimeoutErrorGen(ops, state, contention.insp);
      }
      const remaining = state.deadlineMonoMs - ops.clock.monotonicMs();
      if (remaining > 0) {
        const delayMs =
          state.pollIntervalMs > 0
            ? Math.min(state.pollIntervalMs * ops.clock.pollJitter(), remaining)
            : 0;
        yield { sleepMs: delayMs };
      }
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
      try {
        tryRemoveEmptyLocktmp(ops, state.path);
      } catch {
        // Best-effort locktmp cleanup during unwind.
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
  });
  return lease;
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

  private assertOwningProcess(internal: XfLockInternals): void {
    const curPid = internal.ops.fs.getPid();
    if (curPid !== internal.ownerPid) {
      throw new Error(
        `refusing to release lock ${this.lockPath} from pid ${curPid}: it was acquired by ` +
          `pid ${internal.ownerPid} (use releaseXflock(lockPath, { token }) for a deliberate ` +
          `cross-process release)`,
      );
    }
  }

  /**
   * Release this acquisition asynchronously if `lockPath` still holds it.
   */
  async release(): Promise<boolean> {
    const internal = getXfLockInternals(this);
    this.assertOwningProcess(internal);
    if (internal.inflightRelease !== null) {
      await internal.inflightRelease.catch(() => false);
    }
    if (internal.released) {
      return false;
    }
    const run = serializeInProcessReleaseAsync(internal.ops, this.lockPath, async () => {
      if (internal.released) {
        return false;
      }
      try {
        const released = await runAsync(
          releaseCheckedGen(internal.ops, this.lockPath, this.token),
          internal.ops,
        );
        if (released) {
          internal.released = true;
        }
        return released;
      } catch (err) {
        if (err instanceof ForeignEntriesLeftoverError) {
          internal.released = true;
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
  releaseSync(): boolean {
    const internal = getXfLockInternals(this);
    this.assertOwningProcess(internal);
    if (internal.released) {
      return false;
    }
    try {
      const released = runSync(
        releaseCheckedGen(internal.ops, this.lockPath, this.token),
        internal.ops,
      );
      if (released) {
        internal.released = true;
      }
      return released;
    } catch (err) {
      if (err instanceof ForeignEntriesLeftoverError) {
        internal.released = true;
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
export async function releaseForContextExitAsync(lease: XfLock): Promise<boolean> {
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
  const released = await lease.release();
  return released || internal.released;
}

/** @internal */
export function releaseForContextExitSync(lease: XfLock): boolean {
  const internal = getXfLockInternals(lease);
  if (internal.ops.fs.getPid() !== internal.ownerPid) {
    return true;
  }
  if (internal.released) {
    return true;
  }
  const released = lease.releaseSync();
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
async function endScopeAsync(lease: XfLock): Promise<void> {
  let released: boolean;
  try {
    released = await releaseForContextExitAsync(lease);
  } catch (err) {
    noteFailedRelease(err, lease);
    throw err;
  }
  throwIfLost(lease, released);
}

/** Synchronous `endScopeAsync`. */
function endScopeSync(lease: XfLock): void {
  let released: boolean;
  try {
    released = releaseForContextExitSync(lease);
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
    return await runAsync(releaseCheckedGen(ops, validatedPath, token), ops);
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
  return runSync(releaseCheckedGen(ops, validatedPath, token), ops);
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
  options: LockOptions | undefined,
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
  await endScopeAsync(lease);
  return result;
}

export function withXflockSyncWithOps<T>(
  lockPath: string,
  options: LockOptions | undefined,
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
  endScopeSync(lease);
  return result;
}

export async function withXflock<T>(
  lockPath: string,
  fn: (lock: XfLock) => Promise<T> | T,
): Promise<T>;
export async function withXflock<T>(
  lockPath: string,
  options: LockOptions | undefined,
  fn: (lock: XfLock) => Promise<T> | T,
): Promise<T>;
export async function withXflock<T>(
  lockPath: string,
  optionsOrFn: LockOptions | ((lock: XfLock) => Promise<T> | T) | undefined,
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
  options: LockOptions | undefined,
  fn: SyncCallback<T>,
): T;
export function withXflockSync<T>(
  lockPath: string,
  optionsOrFn: LockOptions | SyncCallback<T> | undefined,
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
