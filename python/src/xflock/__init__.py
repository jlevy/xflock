from importlib.metadata import PackageNotFoundError, version

from xflock.locking import (
    ForeignEntriesLeftoverError,
    ForeignEntriesPolicy,
    InvalidLockContainerError,
    LockCancelledError,
    LockContainerInvalidReason,
    LockHolderState,
    LockInfo,
    LockInvalidReason,
    LockLostError,
    LockNameError,
    LockOwner,
    LockOwnerLiveness,
    LockStatus,
    LockTimeoutError,
    LockWrongProcessError,
    XfLock,
    XfLockError,
    acquire_xflock,
    clean_xflock,
    format_release_command,
    inspect_xflock,
    is_valid_lock_name,
    release_xflock,
    xflock,
)

__all__ = (
    "__version__",
    "ForeignEntriesLeftoverError",
    "ForeignEntriesPolicy",
    "InvalidLockContainerError",
    "LockCancelledError",
    "LockContainerInvalidReason",
    "LockHolderState",
    "LockInfo",
    "LockInvalidReason",
    "LockLostError",
    "LockNameError",
    "LockOwner",
    "LockOwnerLiveness",
    "LockStatus",
    "LockTimeoutError",
    "LockWrongProcessError",
    "XfLock",
    "XfLockError",
    "acquire_xflock",
    "clean_xflock",
    "format_release_command",
    "inspect_xflock",
    "is_valid_lock_name",
    "release_xflock",
    "xflock",
)

try:
    __version__ = version("xflock")
except PackageNotFoundError:
    # Running from a source tree that isn't installed.
    __version__ = "0.0.0.dev0"
