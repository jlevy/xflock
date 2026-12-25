// Port of Python: python/src/xflock/__init__.py
/**
 * Public API surface of the `xflock` TypeScript package (`xflock/v1.0`).
 */

export {
  DEFAULT_LOCK_POLL_INTERVAL_MS,
  DEFAULT_LOCK_TIMEOUT_MS,
  LOCK_FORMAT_VERSION,
  LOCK_OWNER_FILE_PREFIX,
  LockLostError,
  LockTimeoutError,
  type LockHolderState,
} from "./protocol.js";

export {
  ForeignEntriesLeftoverError,
  XfLock,
  acquireXflock,
  acquireXflockSync,
  releaseXflock,
  releaseXflockSync,
  withXflock,
  withXflockSync,
  type LockOptions,
  type ReleaseOptions,
} from "./locking.js";

export const VERSION = "0.1.0";
