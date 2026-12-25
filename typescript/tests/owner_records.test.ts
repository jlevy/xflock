/**
 * What happens to a lock when its owner record is unusual. Each test has the name of the Python test
 * that it ports (`conformance/test-mapping/test-mapping.json`).
 */
import fs from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { LockTimeoutError } from "../src/index.js";
import {
  acquireXflockSyncWithOps,
  inspectLockPathGen,
  pruneExpiredSidecarsSync,
  releaseXflockSyncWithOps,
  runSync,
  withXflockSyncWithOps,
} from "../src/locking.js";
import {
  LOCK_FORMAT_VERSION,
  type LockInspection,
  isValidLockName,
  locktmpDir,
  newLockToken,
  ownerFilename,
  parseOwnerRecord,
} from "../src/protocol.js";
import {
  type FaultRuntime,
  TEST_BOOT_UUID,
  TEST_MACHINE_ID_HASH,
  createFaultRuntime,
} from "./fault_helpers.js";

const NOW = { timeoutMs: 0, fsync: false };

/** The JSON members of an owner that is dead on the machine of `createFaultRuntime`. */
const DEAD_OWNER = {
  pid: 99999,
  host: "fault-host.local",
  machine_id: TEST_MACHINE_ID_HASH,
  boot_id: TEST_BOOT_UUID,
  pidns: "pid:[4026531836]",
  timens: "time:[4026531834]",
  create_time: 100.0,
  start_ticks: 100,
};

function withRuntime(body: (rt: FaultRuntime) => void): void {
  const rt = createFaultRuntime();
  try {
    body(rt);
  } finally {
    rt.cleanup();
  }
}

function record(token: string, lockPath: string, patch: Record<string, unknown> = {}): string {
  return JSON.stringify({
    format: LOCK_FORMAT_VERSION,
    lock_name: path.basename(lockPath),
    token,
    owner: DEAD_OWNER,
    ...patch,
  });
}

/** Write `json` as the owner record of `lockPath`, and return the path of its file. */
function writeRecord(lockPath: string, fileName: string, json: string): string {
  fs.mkdirSync(lockPath);
  const file = path.join(lockPath, fileName);
  fs.writeFileSync(file, json);
  return file;
}

/** Write `json` as a retire receipt that is old enough to be removed, and return its path. */
function writeOldReceipt(lockPath: string, json: string): string {
  fs.mkdirSync(locktmpDir(lockPath), { recursive: true });
  const file = path.join(locktmpDir(lockPath), `retire-${newLockToken()}.json`);
  fs.writeFileSync(file, json);
  const old = Date.now() / 1000 - 10_000;
  fs.utimesSync(file, old, old);
  return file;
}

const inspect = (rt: FaultRuntime, lockPath: string): LockInspection =>
  runSync(inspectLockPathGen(rt.ops, lockPath), rt.ops);

/** Assert that nobody can acquire the lock, and return the message of the timeout. */
function acquireFails(rt: FaultRuntime, lockPath: string): string {
  try {
    acquireXflockSyncWithOps(lockPath, NOW, rt.ops);
  } catch (err) {
    expect(err).toBeInstanceOf(LockTimeoutError);
    return (err as Error).message;
  }
  return expect.unreachable("the lock was acquired");
}

describe("owner records that no reader understands", () => {
  it("malformed_owner_json_huge_ints_and_deep_nesting_fail_closed", () => {
    withRuntime((rt) => {
      const lockPath = path.join(rt.rootDir, "overflow.lock");
      const token = newLockToken();
      // JSON.stringify cannot write an integer that is too large for a double.
      const json = record(token, lockPath, {
        owner: { ...DEAD_OWNER, create_time: 0, start_ticks: null },
      }).replace('"create_time":0', `"create_time":1${"0".repeat(400)}`);
      const file = writeRecord(lockPath, ownerFilename(token), json);
      expect(acquireFails(rt, lockPath)).toContain("invalid owner");
      expect(() => releaseXflockSyncWithOps(lockPath, { token }, rt.ops)).toThrow(/invalid owner/);
      expect(fs.readFileSync(file, "utf8")).toBe(json);

      const digits = `{"format":"xflock/v1.0","token":"${token}","x":${"9".repeat(5000)}}`;
      const nested = "[".repeat(5000) + "]".repeat(5000);
      for (const [name, text] of [
        ["digits.lock", digits],
        ["nested.lock", nested],
      ] as const) {
        expect(parseOwnerRecord(Buffer.from(text))).toBeNull();
        const other = path.join(rt.rootDir, name);
        const kept = writeRecord(other, ownerFilename(token), text);
        acquireFails(rt, other);
        expect(fs.existsSync(kept)).toBe(true);
      }
    });
  });

  it("huge_digit_format_version_fails_closed_in_owner_and_retire", () => {
    for (const format of [`xflock/v1.${"0".repeat(5000)}`, `xflock/v${"9".repeat(5000)}.0`]) {
      withRuntime((rt) => {
        const lockPath = path.join(rt.rootDir, "huge.lock");
        const token = newLockToken();
        const file = writeRecord(
          lockPath,
          ownerFilename(token),
          record(token, lockPath, { format }),
        );
        const insp = inspect(rt, lockPath);
        expect(insp.kind).toBe("unexpected");
        expect(insp.detail.length).toBeLessThan(200);
        expect(acquireFails(rt, lockPath)).toContain("unsupported lock format");
        expect(fs.existsSync(file)).toBe(true);

        const other = path.join(rt.rootDir, "receipt.lock");
        const receipt = writeOldReceipt(other, record(newLockToken(), other, { format }));
        expect(pruneExpiredSidecarsSync(other, 60, { ops: rt.ops })).toBe(false);
        expect(() =>
          withXflockSyncWithOps(
            other,
            NOW,
            () => {
              throw new Error("body boom");
            },
            rt.ops,
          ),
        ).toThrow("body boom");
        expect(acquireXflockSyncWithOps(other, NOW, rt.ops).releaseSync()).toBe(true);
        expect(fs.existsSync(receipt)).toBe(true);
      });
    }
  });

  it("nested_owner_schema_structure_and_malformed_owner_fail_closed", () => {
    withRuntime((rt) => {
      const lockPath = path.join(rt.rootDir, "schema.lock");
      const lock = acquireXflockSyncWithOps(lockPath, NOW, rt.ops);
      const written = JSON.parse(
        fs.readFileSync(path.join(lockPath, ownerFilename(lock.token)), "utf8"),
      ) as Record<string, unknown>;
      expect(Object.keys(written).sort()).toEqual(["format", "lock_name", "owner", "token"]);
      expect(written).toMatchObject({
        format: LOCK_FORMAT_VERSION,
        lock_name: "schema.lock",
        token: lock.token,
        owner: { pid: 4242, host: "fault-host.local" },
      });
      expect(Object.keys(written.owner as object).sort()).toEqual(Object.keys(DEAD_OWNER).sort());
      expect(lock.releaseSync()).toBe(true);

      const host = "fault-host.local";
      for (const [idx, patch] of [
        { owner: undefined, pid: 99999, host },
        { owner: "not-an-object" },
        { owner: { pid: true, host } },
        { owner: { pid: 99999, host: 123 } },
      ].entries()) {
        const bad = path.join(rt.rootDir, `bad_${idx}.lock`);
        const token = newLockToken();
        const file = writeRecord(bad, ownerFilename(token), record(token, bad, patch));
        expect(inspect(rt, bad).kind).toBe("unexpected");
        acquireFails(rt, bad);
        expect(fs.existsSync(file)).toBe(true);
        const receipt = writeOldReceipt(bad, record(newLockToken(), bad, patch));
        expect(pruneExpiredSidecarsSync(bad, 60, { ops: rt.ops })).toBe(false);
        expect(fs.existsSync(receipt)).toBe(true);
      }
    });
  });

  it("non_generated_token_is_unexpected_and_fails_closed", () => {
    withRuntime((rt) => {
      const byName = path.join(rt.rootDir, "name.lock");
      writeRecord(byName, "owner-abc_DEF-123.json", record("abc_DEF-123", byName));
      expect(acquireFails(rt, byName)).toContain("unexpected entry");

      const byBody = path.join(rt.rootDir, "body.lock");
      writeRecord(byBody, ownerFilename(newLockToken()), record("abc_DEF-123", byBody));
      expect(acquireFails(rt, byBody)).toContain("invalid token");

      expect(fs.readdirSync(rt.rootDir).sort()).toEqual(["body.lock", "name.lock"]);
    });
  });
});

describe("owner records that readers must accept", () => {
  it("record_lock_name_is_informational_and_never_rejects_on_read", () => {
    const names = [undefined, "", "a\0b.lock", "a/b.lock", "a\\b.lock", ".", ".."];
    names.push(".x.lock.locktmp", "tab\t.lock", "trailing.", "trailing ", "CON", "nul.lock");
    withRuntime((rt) => {
      for (const lockName of names) {
        const lockPath = path.join(rt.rootDir, "named.lock");
        const token = newLockToken();
        writeRecord(
          lockPath,
          ownerFilename(token),
          record(token, lockPath, { lock_name: lockName }),
        );
        expect(inspect(rt, lockPath).kind, JSON.stringify(lockName)).toBe("valid");
        expect(acquireXflockSyncWithOps(lockPath, NOW, rt.ops).releaseSync()).toBe(true);
        expect(fs.readdirSync(rt.rootDir)).toEqual([]);
      }
    });
  });

  it("wire_schema_v1_optional_nullable_owner_keys_and_v1x_unknown_keys", () => {
    withRuntime((rt) => {
      const remote = { host: "remote.example", pid: 4242 };
      const minimal = path.join(rt.rootDir, "minimal.lock");
      const token = newLockToken();
      writeRecord(minimal, ownerFilename(token), record(token, minimal, { owner: remote }));
      expect(inspect(rt, minimal)).toMatchObject({
        kind: "valid",
        info: {
          token,
          owner: {
            ...remote,
            machine_id: null,
            boot_id: null,
            pidns: null,
            timens: null,
            start_ticks: null,
            create_time: null,
          },
        },
      });
      expect(releaseXflockSyncWithOps(minimal, { token }, rt.ops)).toBe(true);

      // A later minor version may add members. Its dead holder is still reclaimed.
      const v11 = path.join(rt.rootDir, "v11.lock");
      const v11Record = record(token, v11, {
        format: "xflock/v1.1",
        acquired_at: "2026-12-20T00:00:00Z",
        future_meta: { tier: 2 },
        owner: { ...DEAD_OWNER, container_name: "worker-1", future_flag: true },
      });
      writeRecord(v11, ownerFilename(token), v11Record);
      expect(inspect(rt, v11)).toMatchObject({ kind: "valid", info: { token } });
      expect(acquireXflockSyncWithOps(v11, NOW, rt.ops).releaseSync()).toBe(true);
      expect(fs.readdirSync(rt.rootDir)).toEqual([]);

      const v2 = path.join(rt.rootDir, "v2.lock");
      writeRecord(v2, ownerFilename(token), record(token, v2, { format: "xflock/v2.0" }));
      const inspV2 = inspect(rt, v2);
      expect(inspV2.kind).toBe("unexpected");
      expect(inspV2.detail).toContain("unsupported lock format");

      for (const owner of [
        { ...remote, start_ticks: -1 },
        { ...remote, machine_id: 123 },
        { ...remote, create_time: "not-a-number" },
        { ...remote, host: "" },
        { host: remote.host },
        { pid: remote.pid },
      ]) {
        const text = record(token, "x.lock", { owner });
        expect(parseOwnerRecord(Buffer.from(text)), text).toBeNull();
      }
    });
  });
});

describe("names of new locks", () => {
  it("reserved_and_unsafe_lock_names_are_rejected_at_acquisition", () => {
    const names = [".a.lock.locktmp", ".locktmp", ".x.LOCKTMP", ".a.lock.LockTmp"];
    names.push(".x.loc\u212atmp", "tab\t.lock", "bad\udcff.lock", "x".repeat(256));
    names.push("trailing.", "trailing ", "CON", "con.lock", "CON .lock", "PRN", "AUX", "NUL");
    names.push("nul.lock", "nul  .lock", "COM1", "com9.lock", "LPT1", "lpt9.lock");
    names.push("host:port.lock", "x.lock::$INDEX_ALLOCATION", "NUL:");
    names.push("a<b.lock", "a>b.lock", 'a"b.lock', "a|b.lock", "a?b.lock", "a*b.lock");
    if (process.platform !== "win32") {
      names.push("back\\slash.lock"); // On Windows a backslash separates path components.
    }
    withRuntime((rt) => {
      for (const name of names) {
        const lockPath = `${rt.rootDir}/${name}`;
        const token = newLockToken();
        const label = JSON.stringify(name);
        expect(isValidLockName(name), label).toBe(false);
        expect(() => acquireXflockSyncWithOps(lockPath, NOW, rt.ops), label).toThrow(
          /invalid lock path name.*at most 255 characters/s,
        );
        expect(() => releaseXflockSyncWithOps(lockPath, { token }, rt.ops), label).toThrow(
          /invalid lock path name/,
        );
      }
      for (const name of [".hidden.lock", "CON1.lock", "COM0.lock", "LPT0.lock"]) {
        const lock = acquireXflockSyncWithOps(path.join(rt.rootDir, name), NOW, rt.ops);
        expect(lock.releaseSync(), name).toBe(true);
      }
      expect(fs.readdirSync(rt.rootDir)).toEqual([]);
    });
  });
});
