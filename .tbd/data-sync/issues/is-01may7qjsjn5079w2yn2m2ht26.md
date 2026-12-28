---
type: is
id: is-01may7qjsjn5079w2yn2m2ht26
title: "Optional (unscheduled): Windows-only native N-API addon for full TypeScript/Node Windows conformance"
kind: feature
status: open
priority: 4
version: 1
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T11:49:19.280Z
updated_at: 2026-12-28T11:49:19.280Z
---
If Windows Node.js users need full xflock conformance (dead-owner auto-reclaim and single-winner concurrent NTFS release), add optional prebuilt Windows-only N-API packages (e.g. @xflock/win32-x64 and @xflock/win32-arm64 via optionalDependencies, falling back to pure Node) exposing the 4 Win32 primitives that node:fs/libuv lack: (1) OpenProcess + WaitForSingleObject + GetProcessTimes for Rule 6 liveness and PID-reuse-safe start times; (2) CreateFileW without FILE_SHARE_DELETE + SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=0) for exclusive Rule 4 retirement; (3) MoveFileExW(src, dst, 0) without MOVEFILE_REPLACE_EXISTING for atomic non-replacing publish; (4) FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS + dwFileAttributes for no-follow reads and arbitrary Win32 reparse detection (plus direct RegQueryValueExW for MachineGuid instead of spawning reg.exe). Keep core xflock pure zero-dep JS with --ignore-scripts compatibility.
