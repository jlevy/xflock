// Port of Python: python/src/xflock/__init__.py
/**
 * Public API surface of the `xflock` TypeScript package.
 */

export {
  DEFAULT_LOCK_POLL_INTERVAL_MS,
  DEFAULT_LOCK_TIMEOUT_MS,
  LOCK_OWNER_FILE_PREFIX,
  LockLostError,
  LockTimeoutError,
  LockWrongProcessError,
  XfLockError,
  isValidLockName,
  type LockHolderState,
  type LockInfo,
  type LockInvalidReason,
  type LockOwner,
  type LockOwnerLiveness,
  type LockStatus,
} from "./protocol.js";

export {
  ForeignEntriesLeftoverError,
  XfLock,
  acquireXflock,
  acquireXflockSync,
  inspectXflock,
  inspectXflockSync,
  releaseXflock,
  releaseXflockSync,
  withXflock,
  withXflockSync,
  type LockOptions,
  type ReleaseOptions,
} from "./locking.js";
