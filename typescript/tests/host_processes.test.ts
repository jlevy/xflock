/** Real processes of this machine, as the code of `src/` sees them. Nothing here is faked. */
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";

import { describe, expect, it } from "vitest";

import { defaultRuntimeOps } from "../src/fs.js";
import {
  buildOwnerIdentity,
  parseMacosPs,
  pidIdentity,
  probeOwnerLiveness,
} from "../src/liveness.js";

/** What `/bin/ps` prints for `pid`, asked as `src/liveness.ts` asks, but with this `TZ`. */
function ps(pid: number, timeZone: string): string | null {
  const env = { ...process.env, TZ: timeZone, LC_ALL: "C" };
  return defaultRuntimeOps.fs.execText("/bin/ps", ["-p", String(pid), "-o", "state=,lstart="], env);
}

describe("the process that asks (XF-LIV-06)", () => {
  it("is never dead", () => {
    const own = buildOwnerIdentity(defaultRuntimeOps);
    expect(own.pid).toBe(process.pid);
    expect(pidIdentity(defaultRuntimeOps, own)).not.toBe("dead");
    expect(probeOwnerLiveness(defaultRuntimeOps, own)).not.toBe(false);
  });
});

if (process.platform === "win32") {
  describe("a real process that exited on Windows (XF-LIV-06)", () => {
    // Pure Node has no process handles there, so it must not take a missing process for a dead one.
    it("is unknown, never dead", () => {
      const child = spawnSync(process.execPath, ["-e", ""], { stdio: "ignore" });
      expect(child.status).toBe(0);
      const owner = { ...buildOwnerIdentity(defaultRuntimeOps), pid: child.pid };
      expect(pidIdentity(defaultRuntimeOps, owner)).toBeNull();
      expect(probeOwnerLiveness(defaultRuntimeOps, owner)).toBeNull();
    });
  });
}

if (process.platform !== "win32") {
  describe("a real process that exited but was not waited for (XF-LIV-06)", () => {
    it("is dead", async () => {
      // Node waits for its children in the event loop, which this test does not enter until it is
      // done. A shell would not do: it waits for all of its children while it runs any command.
      const child = spawn("sh", ["-c", "exit 0"], { stdio: "ignore" });
      const exited = once(child, "exit");
      const pid = child.pid!;
      const giveUpAt = performance.now() + 10_000;
      const owner = { ...buildOwnerIdentity(defaultRuntimeOps), pid };
      while (pidIdentity(defaultRuntimeOps, owner) !== "dead" && performance.now() < giveUpAt) {
        defaultRuntimeOps.clock.sleepSync(50);
      }
      expect(() => process.kill(pid, 0)).not.toThrow();
      expect(pidIdentity(defaultRuntimeOps, owner)).toBe("dead");
      if (process.platform === "darwin") {
        expect(parseMacosPs(ps(pid, "UTC") ?? "")).toMatchObject({ alive: false });
      }
      await exited;
    });
  });
}

if (process.platform === "darwin") {
  describe("the start time that ps prints on macOS (XF-LIV-07)", () => {
    // If `ps` ignored `TZ`, a holder west of UTC would record a start time that is hours too early,
    // and other processes would take it for a reused PID while it still holds the lock.
    it("follows TZ, and is the start time in UTC", () => {
      const startedAt = Date.now() - process.uptime() * 1000;
      const utc = parseMacosPs(ps(process.pid, "UTC") ?? "")?.start ?? Number.NaN;
      const honolulu = parseMacosPs(ps(process.pid, "Pacific/Honolulu") ?? "")?.start ?? Number.NaN;
      expect(utc - honolulu).toBe(36_000_000);
      expect(Math.abs(utc - startedAt)).toBeLessThanOrEqual(2000);
      expect(buildOwnerIdentity(defaultRuntimeOps).start).toBe(utc);
    });
  });
}
