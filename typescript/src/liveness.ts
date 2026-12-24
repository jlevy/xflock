// Port of Python: python/src/xflock/_liveness.py
/**
 * Layer 2 (scoped process liveness, Rule 6): per-process immutable identity cache,
 * live host/machine-ID/boot-ID probes, Linux `/proc` namespace & process probing,
 * and two-stage lazy Rule 6 owner liveness evaluation.
 *
 * Imports only `./protocol.js` and `./fs.js`.
 */

import {
  LINUX_BOOT_ID_PATH,
  LINUX_MOUNTINFO_PATH,
  LINUX_PROC_PATH,
  type PlatformPidInfo,
  type RuntimeOps,
  isNotFoundError,
  isSymlinkOrReparsePoint,
  isVerifiedLocalFilesystem,
} from "./fs.js";
import {
  type OwnerIdentity,
  type PidIdentityVerdict,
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
  nstgidNamesOnly,
  optionalTextOrNone,
  parseTokenTimestampUtc,
} from "./protocol.js";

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
    const mountinfo = Buffer.from(ops.fs.readFileBytes(LINUX_MOUNTINFO_PATH)).toString("latin1");
    return !mountinfoCoversPath(mountinfo, bootIdPath);
  } catch {
    return false;
  }
}

export function localHost(ops: RuntimeOps): string {
  return ops.fs.hostname();
}

export function localMachineId(ops: RuntimeOps): string | null {
  const platformId = ops.fs.platformMachineId();
  return platformId !== null && platformId.byteLength > 0 ? hashMachineId(platformId) : null;
}

export function localBootId(ops: RuntimeOps): string | null {
  return ops.fs.localBootId();
}

export function isExactBootId(value: string, ops: RuntimeOps): boolean {
  return isExactBootIdForOs(value, ops.fs.platform);
}

export function getCurrentBootTimeUtc(ops: RuntimeOps): number | null {
  return ops.fs.getCurrentBootTimeUtc();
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
    const info = ops.fs.platformPidInfo(pid, { procfsKnownOwn: true, needCreateTime: true });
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

  let info: PlatformPidInfo | null;
  if (plat === "linux") {
    const ident = getLocalProcessIdentity(ops);
    info = ident.procfsOwn
      ? ops.fs.platformPidInfo(pid, { procfsKnownOwn: true, needCreateTime })
      : null;
  } else {
    info = ops.fs.platformPidInfo(pid, { procfsKnownOwn: false, needCreateTime });
  }

  let outcome;
  if (info === null) {
    if (plat === "linux" || plat === "darwin") {
      const state = ops.fs.killZero(pid);
      outcome = { state };
    } else {
      outcome = { state: "unknown" as const };
    }
  } else if (info.alive) {
    outcome = {
      state: "alive" as const,
      actualCreateTime: info.createTime,
      actualStartTicks: info.startTicks,
    };
  } else {
    outcome = { state: "dead" as const };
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

  const curBoot = plat === "win32" ? null : cached.bootId;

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
