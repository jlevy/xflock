// Port of Python: python/src/xflock/__init__.py
/**
 * Public API surface of the `xflock` TypeScript package.
 */

export {
  DEFAULT_LOCK_POLL_INTERVAL_MS,
  DEFAULT_LOCK_TIMEOUT_MS,
  InvalidLockContainerError,
  LOCK_OWNER_FILE_PREFIX,
  LockLostError,
  LockTimeoutError,
  LockWrongProcessError,
  XfLockError,
  isValidLockName,
  type ContainerInvalidReason,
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
  cleanXflock,
  cleanXflockSync,
  inspectXflock,
  inspectXflockSync,
  releaseXflock,
  releaseXflockSync,
  withXflock,
  withXflockSync,
  type HandleReleaseOptions,
  type LockOptions,
  type ReleaseOptions,
  type WithLockOptions,
} from "./locking.js";
