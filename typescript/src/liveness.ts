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
  EXACT_BOOT_ID_RE,
  type OwnerIdentity,
  type PidIdentityVerdict,
  type PidProbeOutcome,
  type PlatformOs,
  TIMENS_UNSUPPORTED,
  UNKNOWN_HOST_FALLBACK,
  bootIdsMatch,
  earlierBootPreconditionsMet,
  evaluateEarlierBoot,
  evaluateLivenessScope,
  evaluatePidProbe,
  hashMachineId,
  isExactBootIdForOs,
  isTextField,
  isValidCreateTime,
  isValidPidForOs,
  mountinfoCoversPath,
  needCreateTimeForProbe,
  normalizeLinuxMachineId,
  normalizeWindowsMachineId,
  nstgidNamesOnly,
  optionalTextOrNone,
  parseLinuxBtime,
  parseLinuxProcStat,
  parseTokenTimestampUtc,
  winDriveRoot,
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
const WIN_REG_MACHINE_GUID_RE = /^[ \t]*MachineGuid[ \t]+REG_SZ[ \t]+([^\r\n]+)/im;

export interface PlatformPidInfo {
  readonly alive: boolean;
  readonly createTime: number | null;
  readonly startTicks: bigint | null;
}

export interface LocalProcessIdentity {
  readonly pid: number;
  readonly bootId: string | null;
  readonly bootIdField: string | null;
  readonly procfsOwn: boolean;
  readonly pidns: string | null;
  readonly pidnsField: string | null;
  readonly timens: string | null;
  readonly timensField: string | null;
  readonly startTicks: bigint | null;
  readonly createTime: number | null;
}

interface CachedProcessEntry {
  readonly pid: number;
  readonly platform: PlatformOs;
  readonly identity: LocalProcessIdentity;
}

// Only what is fixed for the life of the process is cached. The host name and the machine ID are
// not, because they can change when a snapshot of a running machine is cloned.
const IDENTITY_CACHE = new WeakMap<RuntimeOps, CachedProcessEntry>();
const CLK_TCK_CACHE = new WeakMap<RuntimeOps, number>();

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
export function localHost(ops: RuntimeOps): string {
  const host = ops.fs.hostname();
  return host.includes("\ufffd") ? "" : host;
}

/** Return `IOPlatformUUID` from the output of `ioreg`. */
export function parseMacosPlatformUuid(ioregOut: string): string | null {
  const uuid = MACOS_IOPLATFORM_UUID_RE.exec(ioregOut)?.[1]?.trim().toUpperCase();
  return uuid !== undefined &&
    EXACT_BOOT_ID_RE.test(uuid) &&
    uuid !== "00000000-0000-0000-0000-000000000000"
    ? uuid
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
    const uuid = out !== null ? parseMacosPlatformUuid(out) : null;
    return uuid !== null ? Buffer.from(uuid, "ascii") : null;
  }
  if (ops.fs.platform === "win32") {
    const rawSysRoot = process.env.SystemRoot;
    const sysRoot =
      typeof rawSysRoot === "string" && rawSysRoot.length > 0 && winDriveRoot(rawSysRoot) !== null
        ? rawSysRoot
        : "C:\\Windows";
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

export function localBootId(ops: RuntimeOps): string | null {
  if (ops.fs.platform === "linux") {
    if (!linuxBootIdIsAuthentic(ops)) {
      return null;
    }
    try {
      const raw = readText(ops, LINUX_BOOT_ID_PATH).trim();
      return raw.length > 0 ? raw : null;
    } catch {
      return null;
    }
  }
  if (ops.fs.platform === "darwin") {
    const uuid = ops.fs.execText("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"])?.trim();
    if (uuid !== undefined && uuid.length > 0) {
      return uuid;
    }
  }
  if (ops.fs.platform === "darwin" || ops.fs.platform === "win32") {
    const bootTimeUtc = getCurrentBootTimeUtc(ops);
    return bootTimeUtc !== null ? `boot:${Math.floor(bootTimeUtc)}` : null;
  }
  return null;
}

export function isExactBootId(value: string, ops: RuntimeOps): boolean {
  return isExactBootIdForOs(value, ops.fs.platform);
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

export function getCurrentBootTimeUtc(ops: RuntimeOps): number | null {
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
  if (ops.fs.platform === "win32") {
    return ops.clock.nowMs() / 1000.0 - ops.fs.uptimeS();
  }
  return null;
}

function linuxClkTck(ops: RuntimeOps): number {
  let clkTck = CLK_TCK_CACHE.get(ops);
  if (clkTck === undefined) {
    const out =
      ops.fs.execText("/usr/bin/getconf", ["CLK_TCK"]) ??
      ops.fs.execText("/bin/getconf", ["CLK_TCK"]);
    const val = Number(out?.trim());
    clkTck = Number.isInteger(val) && val > 0 ? val : 0;
    CLK_TCK_CACHE.set(ops, clkTck);
  }
  return clkTck;
}

/** Parse the output of `ps -o state=,lstart=`, run with `TZ=UTC` and `LC_ALL=C`. */
export function parseMacosPs(psOut: string): PlatformPidInfo | null {
  const m = MACOS_PS_LINE_RE.exec(psOut.trim());
  if (m === null) {
    return null;
  }
  if (m[1]!.startsWith("Z")) {
    return { alive: false, createTime: null, startTicks: null };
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
  return { alive: true, createTime: utcMs > 0 ? utcMs / 1000.0 : null, startTicks: null };
}

/**
 * Return what the process table says about `pid`, or `null` if it says nothing. On Linux, call it
 * only if `/proc` belongs to this PID namespace.
 */
function platformPidInfo(
  ops: RuntimeOps,
  pid: number,
  needCreateTime: boolean,
): PlatformPidInfo | null {
  if (ops.fs.platform === "linux") {
    let raw: string;
    try {
      raw = readText(ops, `/proc/${pid}/stat`);
    } catch {
      // Fall through to `killZero` for `/proc` hidepid=2 safety.
      return null;
    }
    return needCreateTime
      ? parseLinuxProcStat(raw, linuxClkTck(ops), getCurrentBootTimeUtc(ops))
      : parseLinuxProcStat(raw, 0, null);
  }
  if (ops.fs.platform === "darwin") {
    const env = { ...process.env, TZ: "UTC", LC_ALL: "C" };
    const out = ops.fs.execText("/bin/ps", ["-p", String(pid), "-o", "state=,lstart="], env);
    return out !== null ? parseMacosPs(out) : null;
  }
  // HACK(conformance/fs-policy-matrix.md #19): Pure Node lacks Win32 `OpenProcess` /
  // `WaitForSingleObject` / `GetProcessTimes`, and spec `XF-LIV-06` forbids POSIX-emulated
  // `kill(pid, 0)` on Windows. Fail closed to `null` (`unknown`) until optional `napi-rs`.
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

export function procfsIsOwnPidns(ops: RuntimeOps): boolean {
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

export function localPidns(ops: RuntimeOps, procfsKnownOwn = false): string | null {
  if (ops.fs.platform !== "linux") {
    return null;
  }
  try {
    if (!procfsKnownOwn && !procfsIsOwnPidns(ops)) {
      return null;
    }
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
  const linux = ops.fs.platform === "linux";
  const procfsOwn = linux ? procfsIsOwnPidns(ops) : true;
  let createTime: number | null = null;
  let startTicks: bigint | null = null;
  let pidns: string | null = null;

  if (!linux || procfsOwn) {
    const info = platformPidInfo(ops, pid, true);
    if (info?.alive) {
      createTime = info.createTime;
      startTicks = info.startTicks;
    }
    pidns = localPidns(ops, true);
  }

  const bootId = localBootId(ops);
  const timens = localTimens(ops);
  const validTicks = startTicks !== null && startTicks >= 0n ? startTicks : null;
  let validCt = isValidCreateTime(createTime) ? createTime : null;
  if (linux && validTicks === null) {
    // Spec XF-JSN-04: never emit `create_time` without `start_ticks` on Linux.
    validCt = null;
  }

  return {
    pid,
    bootId,
    bootIdField: optionalTextOrNone(bootId),
    procfsOwn,
    pidns,
    pidnsField: optionalTextOrNone(pidns),
    timens,
    timensField: optionalTextOrNone(timens),
    startTicks: validTicks,
    createTime: validCt,
  };
}

export function getLocalProcessIdentity(ops: RuntimeOps): LocalProcessIdentity {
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
  const host = localHost(ops);
  const machineId = localMachineId(ops);
  return {
    host: isTextField(host, false) ? host : UNKNOWN_HOST_FALLBACK,
    pid: ident.pid,
    machine_id: optionalTextOrNone(machineId),
    boot_id: ident.bootIdField,
    pidns: ident.pidnsField,
    timens: ident.timensField,
    start_ticks: ident.startTicks,
    create_time: ident.createTime,
  };
}

export function isEarlierBootOfThisMachine(
  ops: RuntimeOps,
  params: {
    readonly host: string;
    readonly machineId: string | null;
    readonly pidns: string | null;
    readonly recordedBootId: string;
    readonly currentBootId: string;
    readonly lockPath?: string | null;
    readonly token?: string | null;
  },
): boolean {
  const tokenUtc = params.token != null ? parseTokenTimestampUtc(params.token) : null;
  if (
    !earlierBootPreconditionsMet({
      platform: ops.fs.platform,
      host: params.host,
      machineId: params.machineId,
      pidns: params.pidns,
      recordedBootId: params.recordedBootId,
      currentBootId: params.currentBootId,
      tokenUtc,
    })
  ) {
    return false;
  }
  if (
    params.lockPath === undefined ||
    params.lockPath === null ||
    !isVerifiedLocalFilesystem(ops, params.lockPath)
  ) {
    return false;
  }
  return (
    evaluateEarlierBoot({
      isVerifiedLocalFs: true,
      bootTimeUtc: getCurrentBootTimeUtc(ops),
      tokenUtc,
    }) === "dead"
  );
}

export function pidIdentity(
  ops: RuntimeOps,
  pid: unknown,
  options?: {
    readonly expectedCreateTime?: number | null;
    readonly expectedStartTicks?: bigint | null;
  },
): PidIdentityVerdict {
  const plat = ops.fs.platform;
  if (!isValidPidForOs(pid, plat)) {
    return null;
  }
  const expectedCreateTime = options?.expectedCreateTime ?? null;
  const expectedStartTicks = options?.expectedStartTicks ?? null;
  const needCreateTime = needCreateTimeForProbe(plat, {
    expectedStartTicks,
    expectedCreateTime,
  });

  const info =
    plat !== "linux" || getLocalProcessIdentity(ops).procfsOwn
      ? platformPidInfo(ops, pid, needCreateTime)
      : null;

  let outcome: PidProbeOutcome;
  if (info === null) {
    outcome = { state: killZero(ops, pid) };
  } else if (info.alive) {
    outcome = {
      state: "alive",
      actualCreateTime: info.createTime,
      actualStartTicks: info.startTicks,
    };
  } else {
    outcome = { state: "dead" };
  }

  return evaluatePidProbe(plat, outcome, {
    expectedCreateTime,
    expectedStartTicks,
  });
}

export function probeLocalPid(
  ops: RuntimeOps,
  pid: unknown,
  options?: {
    readonly expectedCreateTime?: number | null;
    readonly expectedStartTicks?: bigint | null;
  },
): boolean | null {
  const identity = pidIdentity(ops, pid, options);
  return identity === null ? null : identity !== "dead";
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
  const plat = ops.fs.platform;
  if (plat === "win32") {
    // Pure Node cannot prove a death there: it has no process times, and no holder of an earlier
    // boot qualifies. So do not start `reg.exe` to compare machine IDs.
    return null;
  }
  const hostNow = localHost(ops);
  if (!isTextField(hostNow, false)) {
    return null;
  }
  const machineId = localMachineId(ops);
  if (owner.host !== hostNow || owner.machine_id !== machineId) {
    return null;
  }

  const cached = getLocalProcessIdentity(ops);
  const curPidns = cached.pidns;
  if (plat === "linux") {
    if (owner.pidns === null || curPidns === null || owner.pidns !== curPidns) {
      return null;
    }
  } else if (owner.pidns !== curPidns) {
    return null;
  }

  const curBoot = cached.bootId;

  // Keep `timens` strictly lazy on Linux: only probe after pidns and boot_id match.
  let curTimens: string | null = null;
  if (
    plat === "linux" &&
    curPidns !== null &&
    owner.pidns === curPidns &&
    curBoot !== null &&
    owner.boot_id !== null &&
    bootIdsMatch(owner.boot_id, curBoot)
  ) {
    curTimens = cached.timens;
  }

  const tokenUtc =
    options?.token !== undefined && options.token !== null
      ? parseTokenTimestampUtc(options.token)
      : null;

  const decision = evaluateLivenessScope(
    owner,
    {
      platform: plat,
      host: hostNow,
      machineId,
      pidns: curPidns,
      bootId: curBoot,
      timens: curTimens,
    },
    tokenUtc,
  );

  if (decision.action === "unknown") {
    return null;
  }
  if (decision.action === "need_earlier_boot_check") {
    const lp = options?.lockPath ?? null;
    if (lp === null || !isVerifiedLocalFilesystem(ops, lp)) {
      return null;
    }
    const verdict = evaluateEarlierBoot({
      isVerifiedLocalFs: true,
      bootTimeUtc: getCurrentBootTimeUtc(ops),
      tokenUtc,
    });
    return verdict === "dead" ? false : null;
  }

  return probeLocalPid(ops, owner.pid, {
    expectedCreateTime: owner.create_time,
    expectedStartTicks: owner.start_ticks,
  });
}
