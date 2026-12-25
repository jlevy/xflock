---
type: is
id: is-01mapp52ptx06d02z4qtwbsfm0
title: Rust on Windows cannot tell that a lock directory was replaced
kind: bug
status: open
priority: 2
version: 1
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:27:26.169Z
updated_at: 2026-12-25T13:27:26.169Z
---
lstat in rust/src/fs.rs (metadata_to_stat_info) reports dev 0 and ino 0 on Windows, and the crate reads 0 as 'cannot tell, assume the same'. If a lock is replaced while its record or listing cannot be read, a release returns an error where Python and TypeScript report the lock as lost. No way to two holders was found: removal goes by token. Found by a new test on Windows CI (PR #15, 1a28128). Decision: take the IDs from the handle that lstat opens anyway, and fall back to 0. In work for PR #15.
