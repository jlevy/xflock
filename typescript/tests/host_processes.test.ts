/** Real processes of this machine, as the code of `src/` sees them. Nothing here is faked. */
import { spawn } from "node:child_process";
import { once } from "node:events";

import { describe, expect, it } from "vitest";

import { defaultRuntimeOps } from "../src/fs.js";
import { buildOwnerIdentity, parseMacosPs, pidIdentity } from "../src/liveness.js";

/** What `/bin/ps` prints for `pid`, asked as `src/liveness.ts` asks, but with this `TZ`. */
function ps(pid: number, timeZone: string): string | null {
  const env = { ...process.env, TZ: timeZone, LC_ALL: "C" };
  return defaultRuntimeOps.fs.execText("/bin/ps", ["-p", String(pid), "-o", "state=,lstart="], env);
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
      while (pidIdentity(defaultRuntimeOps, pid) !== "dead" && performance.now() < giveUpAt) {
        defaultRuntimeOps.clock.sleepSync(50);
      }
      expect(() => process.kill(pid, 0)).not.toThrow();
      expect(pidIdentity(defaultRuntimeOps, pid)).toBe("dead");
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
      const startedAt = Date.now() / 1000 - process.uptime();
      const utc = parseMacosPs(ps(process.pid, "UTC") ?? "")?.createTime ?? Number.NaN;
      const honolulu =
        parseMacosPs(ps(process.pid, "Pacific/Honolulu") ?? "")?.createTime ?? Number.NaN;
      expect(utc - honolulu).toBe(36_000);
      expect(Math.abs(utc - startedAt)).toBeLessThanOrEqual(2);
      expect(buildOwnerIdentity(defaultRuntimeOps).create_time).toBe(utc);
    });
  });
}
