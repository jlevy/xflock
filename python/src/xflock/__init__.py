from importlib.metadata import PackageNotFoundError, version

from xflock.locking import (
    ForeignEntriesLeftoverError,
    LockHolderState,
    LockLostError,
    LockTimeoutError,
    XfLock,
    acquire_xflock,
    release_xflock,
    xflock,
)

__all__ = (
    "__version__",
    "ForeignEntriesLeftoverError",
    "LockHolderState",
    "LockLostError",
    "LockTimeoutError",
    "XfLock",
    "acquire_xflock",
    "release_xflock",
    "xflock",
)

try:
    __version__ = version("xflock")
except PackageNotFoundError:
    # Running from a source tree that isn't installed.
    __version__ = "0.0.0.dev0"
