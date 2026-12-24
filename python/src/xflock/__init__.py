from importlib.metadata import PackageNotFoundError, version

from xflock.mkdir_locking import (
    LockHolderState,
    LockLostError,
    LockTimeoutError,
    MkdirLock,
    acquire_mkdir_lock,
    mkdir_lock,
    release_mkdir_lock,
)

__all__ = (
    "__version__",
    "LockHolderState",
    "LockLostError",
    "LockTimeoutError",
    "MkdirLock",
    "acquire_mkdir_lock",
    "release_mkdir_lock",
    "mkdir_lock",
)

try:
    __version__ = version("xflock")
except PackageNotFoundError:
    # Running from a source tree that isn't installed.
    __version__ = "0.0.0.dev0"
