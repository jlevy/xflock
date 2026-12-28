import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CLEAN_ENTRY_RE,
  type LocalLivenessScope,
  OWNER_FILE_RE,
  type OwnerIdentity,
  type PlatformOs,
  RECORD_FORMAT,
  RETIRE_ENTRY_RE,
  STAGE_ENTRY_RE,
  UNSUPPORTED_FORMAT_DETAIL,
  evaluateEarlierBoot,
  evaluateLivenessScope,
  evaluatePidProbe,
  formatMacosMachineId,
  hashMachineId,
  isLinuxLocalFs,
  isMacosLocalFs,
  isValidLockName,
  isValidToken,
  locktmpDir,
  mountinfoCoversPath,
  normalizeBootId,
  normalizeLinuxMachineId,
  normalizeWindowsMachineId,
  nstgidNamesOnly,
  parseLinuxBtime,
  parseLinuxFdinfoMntId,
  parseLinuxMountinfoFstype,
  parseLinuxProcStat,
  parseOwnerRecordWithDetail,
  parseTokenTimestampUtc,
  serializeOwnerRecord,
  unescapeMountinfoPath,
  validateLockPath,
} from "../src/protocol.js";

interface DiffFuzzCase {
  readonly id: string;
  readonly family: string;
  readonly input: Record<string, unknown>;
}

function asString(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new TypeError(`expected string for ${label}`);
  }
  return raw;
}

function asNumber(raw: unknown, label: string): number {
  if (typeof raw !== "number") {
    throw new TypeError(`expected number for ${label}`);
  }
  return raw;
}

function asBoolean(raw: unknown, label: string): boolean {
  if (typeof raw !== "boolean") {
    throw new TypeError(`expected boolean for ${label}`);
  }
  return raw;
}

function asRecord(raw: unknown, label: string): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new TypeError(`expected object for ${label}`);
  }
  return raw as Record<string, unknown>;
}

function parsePlatform(raw: unknown): PlatformOs {
  if (raw === "linux" || raw === "darwin" || raw === "win32" || raw === "other") {
    return raw;
  }
  return "other";
}

function asNullableString(raw: unknown): string | null {
  return typeof raw === "string" ? raw : null;
}

function asNullableNumber(raw: unknown): number | null {
  return typeof raw === "number" ? raw : null;
}

function ownerFields(raw: Record<string, unknown>): OwnerIdentity {
  return {
    host: asNullableString(raw.host),
    pid: asNumber(raw.pid, "owner.pid"),
    machine_id: asNullableString(raw.machine_id),
    boot_id: asNullableString(raw.boot_id),
    pidns: asNullableString(raw.pidns),
    timens: asNullableString(raw.timens),
    start: asNullableNumber(raw.start),
  };
}

export function evaluateCase(c: DiffFuzzCase): Record<string, unknown> {
  const inp = c.input;
  switch (c.family) {
    case "token": {
      const raw = asString(inp.raw, "token.raw");
      return {
        valid: isValidToken(raw),
        timestamp_utc: parseTokenTimestampUtc(raw),
      };
    }

    case "name": {
      const raw = asString(inp.raw, "name.raw");
      const valid = isValidLockName(raw);
      return {
        valid_lock_name: valid,
        sidecar: valid ? path.posix.basename(locktmpDir(`d/${raw}`, false)) : null,
      };
    }

    case "file_name": {
      const raw = asString(inp.raw, "file_name.raw");
      return {
        owner: OWNER_FILE_RE.exec(raw)?.[1] ?? null,
        stage: STAGE_ENTRY_RE.exec(raw)?.[1] ?? null,
        retire: RETIRE_ENTRY_RE.exec(raw)?.[1] ?? null,
        clean: CLEAN_ENTRY_RE.exec(raw)?.[1] ?? null,
      };
    }

    case "serialize": {
      const written = serializeOwnerRecord({
        token: asString(inp.token, "serialize.token"),
        owner: ownerFields(asRecord(inp.owner, "serialize.owner")),
      });
      return { written: Buffer.from(written).toString("utf8") };
    }

    case "owner_json": {
      const rawHex = asString(inp.raw_hex, "owner_json.raw_hex");
      const filenameToken = asNullableString(inp.filename_token);
      const raw = Buffer.from(rawHex, "hex");
      const { info, detail } = parseOwnerRecordWithDetail(raw, { filenameToken });
      if (info === null) {
        return {
          valid: false,
          unsupported_format: detail.startsWith(UNSUPPORTED_FORMAT_DETAIL),
        };
      }
      return {
        valid: true,
        unsupported_format: false,
        record: { xflock: RECORD_FORMAT, token: info.token, ...info.owner },
      };
    }

    case "hmac": {
      const op = asString(inp.op, "hmac.op");
      switch (op) {
        case "hash": {
          const raw = Buffer.from(asString(inp.raw_hex, "hmac.raw_hex"), "hex");
          return { machine_id: hashMachineId(raw) };
        }
        case "linux": {
          const raw = Buffer.from(asString(inp.raw_hex, "hmac.linux.raw_hex"), "hex");
          const norm = normalizeLinuxMachineId(raw);
          if (norm === null) {
            return { normalized_hex: null, machine_id: null };
          }
          return {
            normalized_hex: Buffer.from(norm).toString("hex"),
            machine_id: hashMachineId(norm),
          };
        }
        case "windows": {
          const raw = asString(inp.raw, "hmac.windows.raw");
          const norm = normalizeWindowsMachineId(raw);
          if (norm === null) {
            return { normalized_hex: null, machine_id: null };
          }
          return {
            normalized_hex: Buffer.from(norm).toString("hex"),
            machine_id: hashMachineId(norm),
          };
        }
        case "macos": {
          const raw = Buffer.from(asString(inp.uuid_hex, "hmac.macos.uuid_hex"), "hex");
          const fmt = formatMacosMachineId(raw);
          if (fmt === null) {
            return { formatted_hex: null, machine_id: null };
          }
          return {
            formatted_hex: Buffer.from(fmt).toString("hex"),
            machine_id: hashMachineId(fmt),
          };
        }
        default:
          throw new Error(`unknown hmac op: ${op}`);
      }
    }

    case "proc_mount": {
      const op = asString(inp.op, "proc_mount.op");
      switch (op) {
        case "proc_stat": {
          return { parsed: parseLinuxProcStat(asString(inp.raw, "proc_stat.raw")) };
        }
        case "nstgid": {
          const status = asString(inp.status, "nstgid.status");
          const pid = asNumber(inp.pid, "nstgid.pid");
          return { result: nstgidNamesOnly(status, pid) };
        }
        case "btime": {
          const procStat = asString(inp.proc_stat, "btime.proc_stat");
          return { btime: parseLinuxBtime(procStat) };
        }
        case "fdinfo": {
          return { mount_id: parseLinuxFdinfoMntId(asString(inp.fdinfo, "fdinfo.fdinfo")) };
        }
        case "fstype": {
          const mountinfo = asString(inp.mountinfo, "fstype.mountinfo");
          const mountId = asString(inp.mount_id, "fstype.mount_id");
          return { fstype: parseLinuxMountinfoFstype(mountinfo, mountId) };
        }
        case "unescape": {
          const raw = asString(inp.raw, "unescape.raw");
          return { unescaped: unescapeMountinfoPath(raw) };
        }
        case "covers": {
          const mountinfo = asString(inp.mountinfo, "covers.mountinfo");
          const targetPosix = asString(inp.target_posix, "covers.target_posix");
          return { covered: mountinfoCoversPath(mountinfo, targetPosix) };
        }
        default:
          throw new Error(`unknown proc_mount op: ${op}`);
      }
    }

    case "local_fs": {
      const op = asString(inp.op, "local_fs.op");
      switch (op) {
        case "linux":
          return {
            local: isLinuxLocalFs(asNullableNumber(inp.magic), asNullableString(inp.fstype)),
          };
        case "macos": {
          const fstype = Buffer.from(asString(inp.fstype_hex, "macos.fstype_hex"), "hex");
          return { local: isMacosLocalFs(asNumber(inp.flags, "macos.flags"), fstype) };
        }
        default:
          throw new Error(`unknown local_fs op: ${op}`);
      }
    }

    case "rule6": {
      const op = asString(inp.op, "rule6.op");
      switch (op) {
        case "scope": {
          const owner = ownerFields(asRecord(inp.owner, "rule6.scope.owner"));
          const rawLocal = asRecord(inp.local, "rule6.scope.local");
          const local: LocalLivenessScope = {
            platform: parsePlatform(rawLocal.platform),
            host: asString(rawLocal.host, "local.host"),
            machineId: asNullableString(rawLocal.machine_id),
            pidns: asNullableString(rawLocal.pidns),
            bootId: asNullableString(rawLocal.boot_id),
            timens: asNullableString(rawLocal.timens),
          };
          const tokenUtc = asNullableNumber(inp.token_utc);
          return { action: evaluateLivenessScope(owner, local, tokenUtc) };
        }
        case "earlier_boot": {
          const verdict = evaluateEarlierBoot({
            isVerifiedLocalFs: asBoolean(inp.is_verified_local_fs, "is_verified_local_fs"),
            bootTimeUtc: asNullableNumber(inp.boot_time_utc),
            tokenUtc: asNullableNumber(inp.token_utc),
          });
          return { verdict };
        }
        case "pid_probe": {
          const state = asString(inp.state, "pid_probe.state");
          if (state !== "alive" && state !== "dead" && state !== "unknown") {
            throw new Error(`unknown probe state: ${state}`);
          }
          const actual = asNullableNumber(inp.actual_start);
          const expected = asNullableNumber(inp.expected_start);
          return {
            verdict: evaluatePidProbe(parsePlatform(inp.platform), state, actual, expected),
          };
        }
        case "boot_id":
          return { boot_id: normalizeBootId(asString(inp.raw, "boot_id.raw")) };
        default:
          throw new Error(`unknown rule6 op: ${op}`);
      }
    }

    case "lock_path": {
      const raw = asString(inp.raw, "lock_path.raw");
      const cwd = asString(inp.cwd, "lock_path.cwd");
      const platform = asBoolean(inp.win, "lock_path.win") ? "win32" : "linux";
      try {
        return { valid: true, anchored: validateLockPath(raw, cwd, platform) };
      } catch (err) {
        if (err instanceof RangeError) {
          return { valid: false, anchored: null };
        }
        throw err;
      }
    }

    default:
      throw new Error(`unknown diff_fuzz family: ${c.family}`);
  }
}

function main(): void {
  const inputPath = process.argv[2];
  const outputPath = process.argv[3];
  if (inputPath === undefined || outputPath === undefined) {
    process.stderr.write("Usage: diff_fuzz_eval.js <input.jsonl> <output.jsonl>\n");
    process.exit(2);
  }
  const raw = fs.readFileSync(inputPath, "utf8");
  const outLines: string[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const parsed = JSON.parse(trimmed) as DiffFuzzCase;
    const output = evaluateCase(parsed);
    outLines.push(JSON.stringify({ id: parsed.id, family: parsed.family, output }));
  }
  if (outLines.length === 0) {
    throw new Error("diff_fuzz input batch must not be empty");
  }
  fs.writeFileSync(outputPath, `${outLines.join("\n")}\n`, "utf8");
}

const invokedPath = process.argv[1];
if (
  invokedPath !== undefined &&
  fs.realpathSync(path.resolve(invokedPath)) === fs.realpathSync(fileURLToPath(import.meta.url))
) {
  main();
}
