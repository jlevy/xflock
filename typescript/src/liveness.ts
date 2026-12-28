// Port of Python: python/src/xflock/_liveness.py
/**
 * Layer 2 (scoped process liveness, Rule 6): per-process immutable identity cache,
 * live host/machine-ID/boot-ID probes, Linux `/proc` namespace & process probing,
 * and two-stage lazy Rule 6 owner liveness evaluation.
 *
 * Imports only `./protocol.js` and `./fs.js`.
 */

import path from "node:path";

import {
  LINUX_MOUNTINFO_PATH,
  type RuntimeOps,
  getErrnoCode,
  isNotFoundError,
  isSymlinkOrReparsePoint,
  isVerifiedLocalFilesystem,
  readText,
} from "./fs.js";
import {
  type LivenessVerdict,
  type OwnerIdentity,
  type PidIdentityVerdict,
  type PidInfo,
  type PlatformOs,
  TIMENS_UNSUPPORTED,
  evaluateEarlierBoot,
  evaluateLivenessScope,
  evaluatePidProbe,
  formatMacosMachineId,
  hashMachineId,
  mountinfoCoversPath,
  normalizeBootId,
  normalizeLinuxMachineId,
  normalizeWindowsMachineId,
  nstgidNamesOnly,
  parseLinuxBtime,
  parseLinuxProcStat,
  parseTokenTimestampUtc,
} from "./protocol.js";

const LINUX_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id";
const LINUX_PROC_PATH = "/proc";
const LINUX_MACHINE_ID_PATHS: readonly string[] = ["/etc/machine-id", "/var/lib/dbus/machine-id"];

const MONTH_ABBR: Readonly<Record<string, number>> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

const MACOS_PS_LINE_RE =
  /^(\S+)\s+[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+([0-9]{1,2})\s+([0-9]{2}):([0-9]{2}):([0-9]{2})\s+([0-9]{4})$/;
const MACOS_BOOTTIME_RE = /sec\s*=\s*([0-9]+)\s*,\s*usec\s*=\s*([0-9]+)/;
const MACOS_IOPLATFORM_UUID_RE = /"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]+)"/;
const UUID_RE = /^[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}$/i;
const WIN_REG_MACHINE_GUID_RE = /^[ \t]*MachineGuid[ \t]+REG_SZ[ \t]+([^\r\n]+)/im;

interface LocalProcessIdentity {
  readonly pid: number;
  readonly bootId: string | null;
  readonly pidns: string | null;
  readonly timens: string | null;
  readonly start: number | null;
}

interface CachedProcessEntry {
  readonly pid: number;
  readonly platform: PlatformOs;
  readonly identity: LocalProcessIdentity;
}

// Only what is fixed for the life of the process is cached. The host name and the machine ID are
// not, because they can change when a snapshot of a running machine is cloned.
const IDENTITY_CACHE = new WeakMap<RuntimeOps, CachedProcessEntry>();

export function clearIdentityCache(ops?: RuntimeOps): void {
  if (ops !== undefined) {
    IDENTITY_CACHE.delete(ops);
  }
}

export function linuxBootIdIsAuthentic(
  ops: RuntimeOps,
  bootIdPath: string = LINUX_BOOT_ID_PATH,
): boolean {
  try {
    const st = ops.fs.lstat(bootIdPath);
    if (!st.isFile || isSymlinkOrReparsePoint(st)) {
      return false;
    }
    if (st.dev !== ops.fs.stat(LINUX_PROC_PATH).dev) {
      return false;
    }
    return !mountinfoCoversPath(readText(ops, LINUX_MOUNTINFO_PATH, "latin1"), bootIdPath);
  } catch {
    return false;
  }
}

/** Return the node name, or `""` if it is not UTF-8: Node puts U+FFFD for each invalid byte. */
function localHost(ops: RuntimeOps): string {
  const host = ops.fs.hostname();
  return host.includes("\ufffd") ? "" : host;
}

/** Return the platform ID that `IOPlatformUUID` gives, from the output of `ioreg`. */
export function parseMacosPlatformUuid(ioregOut: string): Uint8Array | null {
  const uuid = MACOS_IOPLATFORM_UUID_RE.exec(ioregOut)?.[1];
  return uuid !== undefined && UUID_RE.test(uuid)
    ? formatMacosMachineId(Buffer.from(uuid.replaceAll("-", ""), "hex"))
    : null;
}

/** Return `MachineGuid` from the output of `reg query`. */
export function parseWindowsMachineGuid(regOut: string): string | null {
  return WIN_REG_MACHINE_GUID_RE.exec(regOut)?.[1] ?? null;
}

function platformMachineId(ops: RuntimeOps): Uint8Array | null {
  if (ops.fs.platform === "linux") {
    for (const p of LINUX_MACHINE_ID_PATHS) {
      try {
        const norm = normalizeLinuxMachineId(ops.fs.readFileBytes(p));
        if (norm !== null) {
          return norm;
        }
      } catch {
        // fall through to next candidate path
      }
    }
    return null;
  }
  if (ops.fs.platform === "darwin") {
    const out = ops.fs.execText("/usr/sbin/ioreg", [
      "-d2",
      "-c",
      "IOPlatformExpertDevice",
      "-k",
      "IOPlatformUUID",
    ]);
    return out !== null ? parseMacosPlatformUuid(out) : null;
  }
  if (ops.fs.platform === "win32") {
    const rawSysRoot = process.env.SystemRoot;
    // Run no program from a network share or a relative path.
    const sysRoot =
      rawSysRoot !== undefined && /^[A-Za-z]:[\\/]/.test(rawSysRoot) ? rawSysRoot : "C:\\Windows";
    const out = ops.fs.execText(path.win32.join(sysRoot, "System32", "reg.exe"), [
      "query",
      "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
      "/v",
      "MachineGuid",
      "/reg:64",
    ]);
    const guid = out !== null ? parseWindowsMachineGuid(out) : null;
    return guid !== null ? normalizeWindowsMachineId(guid) : null;
  }
  return null;
}

export function localMachineId(ops: RuntimeOps): string | null {
  const platformId = platformMachineId(ops);
  return platformId !== null && platformId.byteLength > 0 ? hashMachineId(platformId) : null;
}

/** Return the UUID of the current boot, or `null`. Windows has none. */
export function localBootId(ops: RuntimeOps): string | null {
  if (ops.fs.platform === "linux") {
    if (!linuxBootIdIsAuthentic(ops)) {
      return null;
    }
    try {
      return normalizeBootId(readText(ops, LINUX_BOOT_ID_PATH));
    } catch {
      return null;
    }
  }
  if (ops.fs.platform === "darwin") {
    const out = ops.fs.execText("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"]);
    return out !== null ? normalizeBootId(out) : null;
  }
  return null;
}

/** Return the boot time in the output of `sysctl -n kern.boottime`, as UTC epoch seconds. */
export function parseMacosBootTime(sysctlOut: string): number | null {
  const m = MACOS_BOOTTIME_RE.exec(sysctlOut);
  if (m === null) {
    return null;
  }
  const sec = Number(m[1]);
  const usec = Number(m[2]);
  return sec > 0 && usec < 1_000_000 ? sec + usec / 1_000_000.0 : null;
}

function getCurrentBootTimeUtc(ops: RuntimeOps): number | null {
  if (ops.fs.platform === "linux") {
    try {
      return parseLinuxBtime(readText(ops, "/proc/stat"));
    } catch {
      return null;
    }
  }
  if (ops.fs.platform === "darwin") {
    const out = ops.fs.execText("/usr/sbin/sysctl", ["-n", "kern.boottime"]);
    return out !== null ? parseMacosBootTime(out) : null;
  }
  return null;
}

/** Parse the output of `ps -o state=,lstart=`, run with `TZ=UTC` and `LC_ALL=C`. */
export function parseMacosPs(psOut: string): PidInfo | null {
  const m = MACOS_PS_LINE_RE.exec(psOut.trim());
  if (m === null) {
    return null;
  }
  if (m[1]!.startsWith("Z")) {
    return { alive: false, start: null };
  }
  const month = MONTH_ABBR[m[2]!];
  const [day, hh, mm, ss, year] = m.slice(3).map(Number) as [
    number,
    number,
    number,
    number,
    number,
  ];
  const utcMs = month !== undefined ? Date.UTC(year, month, day, hh, mm, ss) : Number.NaN;
  return { alive: true, start: utcMs > 0 ? utcMs : null };
}

/**
 * Return what the process table says about `pid`, or `null` if it says nothing. On Linux, call it
 * only if `/proc` belongs to this PID namespace.
 */
function platformPidInfo(ops: RuntimeOps, pid: number): PidInfo | null {
  if (ops.fs.platform === "linux") {
    try {
      return parseLinuxProcStat(readText(ops, `/proc/${pid}/stat`));
    } catch {
      // Fall through to `killZero` for `/proc` hidepid=2 safety.
      return null;
    }
  }
  if (ops.fs.platform === "darwin") {
    const env = { ...process.env, TZ: "UTC", LC_ALL: "C" };
    const out = ops.fs.execText("/bin/ps", ["-p", String(pid), "-o", "state=,lstart="], env);
    return out !== null ? parseMacosPs(out) : null;
  }
  // HACK(conformance/fs-policy-matrix.md #19): Pure Node lacks Win32 `OpenProcess` /
  // `WaitForSingleObject` / `GetProcessTimes`, and spec `XF-LIV-06` forbids POSIX-emulated
  // `kill(pid, 0)` on Windows. So this pure-Node package answers `null` (`unknown`) there.
  return null;
}

function killZero(ops: RuntimeOps, pid: number): "alive" | "dead" | "unknown" {
  if (ops.fs.platform !== "linux" && ops.fs.platform !== "darwin") {
    return "unknown";
  }
  try {
    ops.fs.kill0(pid);
    return "alive";
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === "ESRCH") {
      return "dead";
    }
    return code === "EPERM" ? "alive" : "unknown";
  }
}

function procfsIsOwnPidns(ops: RuntimeOps): boolean {
  const pid = ops.fs.getPid();
  try {
    const fd = ops.fs.open("/proc/self/status", ops.fs.osConstants.O_RDONLY);
    let status: string;
    try {
      const buf = new Uint8Array(65_536);
      const n = ops.fs.read(fd, buf, 0, buf.byteLength);
      status = Buffer.from(buf.subarray(0, Math.max(0, n))).toString("utf8");
    } finally {
      ops.fs.close(fd);
    }
    const own = nstgidNamesOnly(status, pid);
    if (own !== null) {
      return own;
    }
    return ops.fs.readlink("/proc/self") === String(pid);
  } catch {
    return false;
  }
}

function localPidns(ops: RuntimeOps): string | null {
  if (ops.fs.platform !== "linux") {
    return null;
  }
  try {
    const link = ops.fs.readlink("/proc/self/ns/pid");
    return link.length > 0 ? link : null;
  } catch {
    return null;
  }
}

export function localTimens(ops: RuntimeOps): string | null {
  if (ops.fs.platform !== "linux") {
    return null;
  }
  for (const nsPath of ["/proc/thread-self/ns/time", "/proc/self/ns/time"]) {
    try {
      const link = ops.fs.readlink(nsPath);
      return link.length > 0 ? link : null;
    } catch (err) {
      if (isNotFoundError(err)) {
        continue;
      }
      return null;
    }
  }
  return TIMENS_UNSUPPORTED;
}

function computeLocalProcessIdentity(ops: RuntimeOps, pid: number): LocalProcessIdentity {
  // `/proc` of another PID namespace shows other processes under our PIDs.
  const ownTable = ops.fs.platform !== "linux" || procfsIsOwnPidns(ops);
  return {
    pid,
    bootId: localBootId(ops),
    pidns: ownTable ? localPidns(ops) : null,
    timens: localTimens(ops),
    start: ownTable ? (platformPidInfo(ops, pid)?.start ?? null) : null,
  };
}

function getLocalProcessIdentity(ops: RuntimeOps): LocalProcessIdentity {
  const pid = ops.fs.getPid();
  const platform = ops.fs.platform;
  const cached = IDENTITY_CACHE.get(ops);
  if (cached?.pid === pid && cached.platform === platform) {
    return cached.identity;
  }
  const identity = computeLocalProcessIdentity(ops, pid);
  IDENTITY_CACHE.set(ops, { pid, platform, identity });
  return identity;
}

export function buildOwnerIdentity(ops: RuntimeOps): OwnerIdentity {
  const ident = getLocalProcessIdentity(ops);
  return {
    host: localHost(ops),
    pid: ident.pid,
    machine_id: localMachineId(ops),
    boot_id: ident.bootId,
    pidns: ident.pidns,
    timens: ident.timens,
    start: ident.start,
  };
}

/** Judge the process that `owner` names. Call it only for an owner that Rule 6 lets us probe. */
export function pidIdentity(ops: RuntimeOps, owner: OwnerIdentity): PidIdentityVerdict {
  const info = platformPidInfo(ops, owner.pid);
  const state = info === null ? killZero(ops, owner.pid) : info.alive ? "alive" : "dead";
  return evaluatePidProbe(ops.fs.platform, state, info?.start ?? null, owner.start);
}

/**
 * Single-probe Rule 6 liveness classification returning `"verified"`, `"unverified"`,
 * `"dead"`, or `"unknown"`.
 */
export function probeOwnerLivenessVerdict(
  ops: RuntimeOps,
  owner: OwnerIdentity,
  options?: {
    readonly lockPath?: string | null;
    readonly token?: string | null;
  },
): LivenessVerdict {
  const plat = ops.fs.platform;
  if (plat === "win32") {
    // Pure Node cannot prove a death there: it has no process times, and no holder of an earlier
    // boot qualifies. So do not start `reg.exe` to compare machine IDs.
    return "unknown";
  }

  const ident = getLocalProcessIdentity(ops);
  const tokenUtc =
    options?.token !== undefined && options.token !== null
      ? parseTokenTimestampUtc(options.token)
      : null;

  const action = evaluateLivenessScope(
    owner,
    {
      platform: plat,
      host: localHost(ops),
      machineId: localMachineId(ops),
      pidns: ident.pidns,
      bootId: ident.bootId,
      timens: ident.timens,
    },
    tokenUtc,
  );

  if (action === "unknown") {
    return "unknown";
  }
  if (action === "need_earlier_boot_check") {
    const lp = options?.lockPath ?? null;
    if (lp === null || !isVerifiedLocalFilesystem(ops, lp)) {
      return "unknown";
    }
    const verdict = evaluateEarlierBoot({
      isVerifiedLocalFs: true,
      bootTimeUtc: getCurrentBootTimeUtc(ops),
      tokenUtc,
    });
    return verdict === "dead" ? "dead" : "unknown";
  }

  const identity = pidIdentity(ops, owner);
  return identity ?? "unknown";
}

/**
 * Evaluate scoped local process liveness (Rule 6) for a validated `"owner"` object.
 * Returns `true` (alive/unverified), `false` (strictly proven dead), or `null` (unknown).
 */
export function probeOwnerLiveness(
  ops: RuntimeOps,
  owner: OwnerIdentity,
  options?: {
    readonly lockPath?: string | null;
    readonly token?: string | null;
  },
): boolean | null {
  const verdict = probeOwnerLivenessVerdict(ops, owner, options);
  if (verdict === "unknown") {
    return null;
  }
  return verdict !== "dead";
}
