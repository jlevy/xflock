import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  CLEAN_ENTRY_RE,
  MACHINE_ID_HEX_CHARS,
  MACHINE_ID_HMAC_MESSAGE,
  MAX_OWNER_BYTES,
  OWNER_FILE_RE,
  type OwnerIdentity,
  type PlatformOs,
  RETIRE_ENTRY_RE,
  STAGE_ENTRY_RE,
  UNSUPPORTED_FORMAT_DETAIL,
  bootIdsMatch,
  evaluateEarlierBoot,
  evaluateLivenessScope,
  evaluatePidProbe,
  formatMacosMachineId,
  hashMachineId,
  isExactBootIdForOs,
  isLinuxLocalFs,
  isMacosLocalFs,
  isTextField,
  isValidLockName,
  isValidToken,
  isWindowsLocalFs,
  mountinfoCoversPath,
  normalizeLinuxMachineId,
  normalizeWindowsMachineId,
  nstgidNamesOnly,
  parseLinuxBtime,
  parseLinuxFdinfoMntId,
  parseLinuxMountinfoFstype,
  parseLinuxProcStat,
  parseOwnerRecordWithDetail,
  parseTokenTimestampUtc,
  unescapeMountinfoPath,
  validateLockPath,
  winDriveRoot,
} from "../src/protocol.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const VECTORS_DIR = process.env.XFLOCK_CONFORMANCE_DIR
  ? path.join(process.env.XFLOCK_CONFORMANCE_DIR, "vectors")
  : path.join(REPO_ROOT, "conformance", "vectors");

const EXPECTED_VECTOR_FILES = [
  "tokens.json",
  "names_and_paths.json",
  "owner_records.json",
  "hmac_machine_id.json",
  "proc_and_mountinfo.json",
  "liveness_rule6.json",
] as const;

function loadVectorFile(name: string): Record<string, unknown> {
  const fullPath = path.join(VECTORS_DIR, name);
  const raw = fs.readFileSync(fullPath, "utf8");
  return JSON.parse(raw) as Record<string, unknown>;
}

function parseOptionalU64(raw: string | null): bigint | null {
  return raw !== null ? BigInt(raw) : null;
}

describe("Tier 1 Conformance Vectors (conformance/vectors/*.json)", () => {
  it("validates metadata and global ID uniqueness", () => {
    const seenIds = new Map<string, string>();

    for (const filename of EXPECTED_VECTOR_FILES) {
      const doc = loadVectorFile(filename);
      expect(doc.schema_version).toBe(1);
      expect(doc.generator).toBe("devtools/generate_vectors.py");
      expect(doc.source_commit).toBe("xflock/v1.0");
      let fileCases = 0;
      for (const value of Object.values(doc)) {
        if (Array.isArray(value)) {
          for (const rawItem of value) {
            const item = rawItem as { id: string; spec_ids: unknown[] };
            expect(typeof item.id).toBe("string");
            expect(item.id.length).toBeGreaterThan(0);
            expect(
              seenIds.has(item.id),
              `Duplicate vector id ${item.id} in ${filename} and ${seenIds.get(item.id) ?? ""}`,
            ).toBe(false);
            seenIds.set(item.id, filename);
            expect(Array.isArray(item.spec_ids)).toBe(true);
            expect(item.spec_ids.length).toBeGreaterThan(0);
            fileCases += 1;
          }
        }
      }
      expect(fileCases, `No cases in ${filename}`).toBeGreaterThan(0);
    }
  });

  it("passes all tokens.json vectors", () => {
    interface TokenCase {
      id: string;
      input: string;
      expected: { valid_token: boolean; timestamp_utc: number | null };
    }
    interface FilenameCase {
      id: string;
      filename: string;
      expected: { kind: string | null; token: string | null };
    }
    const doc = loadVectorFile("tokens.json");
    const tokenCases = doc.token_cases as TokenCase[];
    for (const tc of tokenCases) {
      expect(isValidToken(tc.input), tc.id).toBe(tc.expected.valid_token);
      const actualTs = parseTokenTimestampUtc(tc.input);
      if (tc.expected.timestamp_utc === null) {
        expect(actualTs, tc.id).toBeNull();
      } else {
        expect(actualTs, tc.id).not.toBeNull();
        expect(Math.abs(actualTs! - tc.expected.timestamp_utc), tc.id).toBeLessThanOrEqual(1e-6);
      }
    }

    const patterns: readonly (readonly [string, RegExp])[] = [
      ["owner", OWNER_FILE_RE],
      ["stage", STAGE_ENTRY_RE],
      ["retire", RETIRE_ENTRY_RE],
      ["clean", CLEAN_ENTRY_RE],
    ];
    const filenameCases = doc.filename_cases as FilenameCase[];
    for (const fc of filenameCases) {
      let matchedKind: string | null = null;
      let matchedTok: string | null = null;
      for (const [kind, re] of patterns) {
        const m = re.exec(fc.filename);
        if (m !== null) {
          expect(matchedKind, `${fc.id}: multiple patterns matched`).toBeNull();
          matchedKind = kind;
          matchedTok = m[1]!;
        }
      }
      expect(matchedKind, fc.id).toBe(fc.expected.kind);
      expect(matchedTok, fc.id).toBe(fc.expected.token);
    }
  });

  it("passes all names_and_paths.json vectors", () => {
    interface TextCase {
      id: string;
      input: string;
      expected: { valid_non_empty: boolean; valid_allow_empty: boolean };
    }
    interface SurrogateCase {
      id: string;
      codepoint: number;
      expected: { valid_non_empty: boolean; valid_allow_empty: boolean; valid_lock_name: boolean };
    }
    interface SimpleValidCase {
      id: string;
      input: string;
      expected: { valid: boolean };
    }
    interface WinLockPathCase {
      id: string;
      input: string;
      cwd: string;
      cwd_independent: boolean;
      expected: { valid: boolean; anchored?: string };
    }
    const doc = loadVectorFile("names_and_paths.json");
    const families = Object.keys(doc).filter((key) => Array.isArray(doc[key]));
    expect(families.sort(), "a new family needs a loop below").toEqual([
      "lock_name_cases",
      "lock_path_cases",
      "surrogate_codepoint_cases",
      "text_field_cases",
      "win_lock_path_cases",
    ]);

    for (const tc of doc.text_field_cases as TextCase[]) {
      expect(isTextField(tc.input, false), tc.id).toBe(tc.expected.valid_non_empty);
      expect(isTextField(tc.input, true), tc.id).toBe(tc.expected.valid_allow_empty);
    }

    for (const sc of doc.surrogate_codepoint_cases as SurrogateCase[]) {
      const s = `a${String.fromCharCode(sc.codepoint)}b`;
      expect(isTextField(s, false), sc.id).toBe(sc.expected.valid_non_empty);
      expect(isTextField(s, true), sc.id).toBe(sc.expected.valid_allow_empty);
      expect(isValidLockName(s), sc.id).toBe(sc.expected.valid_lock_name);
    }

    for (const lc of doc.lock_name_cases as SimpleValidCase[]) {
      expect(isValidLockName(lc.input), lc.id).toBe(lc.expected.valid);
    }

    for (const pc of doc.lock_path_cases as SimpleValidCase[]) {
      let valid;
      try {
        validateLockPath(pc.input);
        valid = true;
      } catch {
        valid = false;
      }
      expect(valid, pc.id).toBe(pc.expected.valid);
    }

    for (const wc of doc.win_lock_path_cases as WinLockPathCase[]) {
      const cwd = (): string => {
        expect(wc.cwd_independent, `${wc.id} read the working directory`).toBe(false);
        return wc.cwd;
      };
      let anchored: string | null = null;
      try {
        anchored = validateLockPath(wc.input, cwd, "win32");
      } catch (err) {
        expect(err, wc.id).toBeInstanceOf(RangeError);
      }
      expect(anchored !== null, wc.id).toBe(wc.expected.valid);
      expect(anchored, wc.id).toBe(wc.expected.anchored ?? anchored);
    }
  });

  it("passes all owner_records.json vectors (strict bigint RFC 8259 JSON)", () => {
    interface OwnerRecordCase {
      id: string;
      filename_token: string | null;
      raw_utf8?: string;
      raw_hex?: string;
      pad_trailing_spaces?: number;
      expected: {
        valid: boolean;
        unsupported_format?: boolean;
        format?: string;
        token?: string;
        owner?: {
          host: string;
          pid: number;
          machine_id: string | null;
          boot_id: string | null;
          pidns: string | null;
          timens: string | null;
          start_ticks_str: string | null;
          create_time: number | null;
        };
      };
    }
    const doc = loadVectorFile("owner_records.json");
    expect(doc.max_owner_bytes).toBe(MAX_OWNER_BYTES);

    for (const rc of doc.cases as OwnerRecordCase[]) {
      let raw: Uint8Array;
      if (rc.raw_utf8 !== undefined) {
        const pad = rc.pad_trailing_spaces ?? 0;
        const body = Buffer.from(rc.raw_utf8, "utf8");
        raw = pad > 0 ? Buffer.concat([body, Buffer.alloc(pad, 0x20)]) : body;
      } else {
        raw = Buffer.from(rc.raw_hex!, "hex");
      }

      const { info, detail } = parseOwnerRecordWithDetail(raw, {
        filenameToken: rc.filename_token,
      });

      if (!rc.expected.valid) {
        expect(info, rc.id).toBeNull();
        expect(detail.startsWith(UNSUPPORTED_FORMAT_DETAIL), `${rc.id}: detail=${detail}`).toBe(
          rc.expected.unsupported_format ?? false,
        );
      } else {
        expect(info, `${rc.id}: unexpected rejection detail=${detail}`).not.toBeNull();
        expect(info!.format, rc.id).toBe(rc.expected.format);
        expect(info!.token, rc.id).toBe(rc.expected.token);
        const expOwner = rc.expected.owner!;
        expect(info!.owner.host, rc.id).toBe(expOwner.host);
        expect(info!.owner.pid, rc.id).toBe(expOwner.pid);
        expect(info!.owner.machine_id, rc.id).toBe(expOwner.machine_id);
        expect(info!.owner.boot_id, rc.id).toBe(expOwner.boot_id);
        expect(info!.owner.pidns, rc.id).toBe(expOwner.pidns);
        expect(info!.owner.timens, rc.id).toBe(expOwner.timens);
        expect(info!.owner.start_ticks, rc.id).toBe(parseOptionalU64(expOwner.start_ticks_str));
        expect(info!.owner.create_time, rc.id).toBe(expOwner.create_time);
      }
    }
  });

  it("passes all hmac_machine_id.json vectors", () => {
    interface HmacCase {
      id: string;
      input_utf8?: string;
      input_hex?: string;
      expected: { machine_id: string };
    }
    interface LinuxMidCase {
      id: string;
      raw_utf8: string;
      expected: { normalized_utf8: string | null; machine_id: string | null };
    }
    interface MacosMidCase {
      id: string;
      uuid_hex: string;
      expected: { formatted_utf8: string | null; machine_id: string | null };
    }
    interface WinMidCase {
      id: string;
      raw_utf8: string;
      expected: { normalized_utf8: string | null; machine_id: string | null };
    }
    const doc = loadVectorFile("hmac_machine_id.json");
    expect(Buffer.from(doc.hmac_message as string, "ascii")).toEqual(MACHINE_ID_HMAC_MESSAGE);
    expect(doc.hex_chars).toBe(MACHINE_ID_HEX_CHARS);

    for (const hc of doc.hmac_cases as HmacCase[]) {
      const raw =
        hc.input_utf8 !== undefined
          ? Buffer.from(hc.input_utf8, "utf8")
          : Buffer.from(hc.input_hex!, "hex");
      expect(hashMachineId(raw), hc.id).toBe(hc.expected.machine_id);
    }

    for (const lc of doc.linux_cases as LinuxMidCase[]) {
      const norm = normalizeLinuxMachineId(Buffer.from(lc.raw_utf8, "utf8"));
      if (lc.expected.normalized_utf8 === null) {
        expect(norm, lc.id).toBeNull();
        expect(lc.expected.machine_id, lc.id).toBeNull();
      } else {
        expect(norm, lc.id).not.toBeNull();
        expect(Buffer.from(norm!).toString("ascii"), lc.id).toBe(lc.expected.normalized_utf8);
        expect(hashMachineId(norm!), lc.id).toBe(lc.expected.machine_id);
      }
    }

    for (const mc of doc.macos_cases as MacosMidCase[]) {
      const formatted = formatMacosMachineId(Buffer.from(mc.uuid_hex, "hex"));
      if (mc.expected.formatted_utf8 === null) {
        expect(formatted, mc.id).toBeNull();
        expect(mc.expected.machine_id, mc.id).toBeNull();
      } else {
        expect(formatted, mc.id).not.toBeNull();
        expect(Buffer.from(formatted!).toString("ascii"), mc.id).toBe(mc.expected.formatted_utf8);
        expect(hashMachineId(formatted!), mc.id).toBe(mc.expected.machine_id);
      }
    }

    for (const wc of doc.windows_cases as WinMidCase[]) {
      const norm = normalizeWindowsMachineId(wc.raw_utf8);
      if (wc.expected.normalized_utf8 === null) {
        expect(norm, wc.id).toBeNull();
        expect(wc.expected.machine_id, wc.id).toBeNull();
      } else {
        expect(norm, wc.id).not.toBeNull();
        expect(Buffer.from(norm!).toString("utf8"), wc.id).toBe(wc.expected.normalized_utf8);
        expect(hashMachineId(norm!), wc.id).toBe(wc.expected.machine_id);
      }
    }
  });

  it("passes all proc_and_mountinfo.json vectors", () => {
    const doc = loadVectorFile("proc_and_mountinfo.json");

    for (const c of doc.nstgid_cases as {
      id: string;
      status: string;
      pid: number;
      expected: boolean | null;
    }[]) {
      expect(nstgidNamesOnly(c.status, c.pid), c.id).toBe(c.expected);
    }

    for (const c of doc.btime_cases as {
      id: string;
      proc_stat: string;
      expected: number | null;
    }[]) {
      expect(parseLinuxBtime(c.proc_stat), c.id).toBe(c.expected);
    }

    for (const c of doc.proc_stat_cases as {
      id: string;
      raw: string;
      clk_tck: number;
      boot_time_s: number | null;
      expected: {
        alive: boolean;
        create_time: number | null;
        start_ticks_str: string | null;
      } | null;
    }[]) {
      const actual = parseLinuxProcStat(c.raw, c.clk_tck, c.boot_time_s);
      if (c.expected === null) {
        expect(actual, c.id).toBeNull();
      } else {
        expect(actual, c.id).not.toBeNull();
        expect(actual!.alive, c.id).toBe(c.expected.alive);
        if (c.expected.create_time === null) {
          expect(actual!.createTime, c.id).toBeNull();
        } else {
          expect(Math.abs(actual!.createTime! - c.expected.create_time), c.id).toBeLessThanOrEqual(
            1e-9,
          );
        }
        expect(actual!.startTicks, c.id).toBe(parseOptionalU64(c.expected.start_ticks_str));
      }
    }

    for (const c of doc.mountinfo_unescape_cases as {
      id: string;
      raw: string;
      expected: string;
    }[]) {
      expect(unescapeMountinfoPath(c.raw), c.id).toBe(c.expected);
    }

    for (const c of doc.mountinfo_covers_cases as {
      id: string;
      mountinfo: string;
      target_posix: string;
      expected: boolean;
    }[]) {
      expect(mountinfoCoversPath(c.mountinfo, c.target_posix), c.id).toBe(c.expected);
    }

    for (const c of doc.fdinfo_mnt_id_cases as {
      id: string;
      fdinfo: string;
      expected: string | null;
    }[]) {
      expect(parseLinuxFdinfoMntId(c.fdinfo), c.id).toBe(c.expected);
    }

    for (const c of doc.mountinfo_fstype_cases as {
      id: string;
      mountinfo: string;
      mount_id: string;
      expected: string | null;
    }[]) {
      expect(parseLinuxMountinfoFstype(c.mountinfo, c.mount_id), c.id).toBe(c.expected);
    }

    for (const c of doc.win_drive_root_cases as {
      id: string;
      path: string;
      expected: string | null;
    }[]) {
      expect(winDriveRoot(c.path), c.id).toBe(c.expected);
    }

    for (const c of doc.linux_local_fs_cases as {
      id: string;
      fs_magic: number | null;
      fstype: string | null;
      expected: boolean;
    }[]) {
      expect(isLinuxLocalFs(c.fs_magic, c.fstype), c.id).toBe(c.expected);
    }

    for (const c of doc.macos_local_fs_cases as {
      id: string;
      f_flags: number;
      raw_fstype_utf8: string;
      expected: boolean;
    }[]) {
      expect(isMacosLocalFs(c.f_flags, Buffer.from(c.raw_fstype_utf8, "ascii")), c.id).toBe(
        c.expected,
      );
    }

    for (const c of doc.windows_local_fs_cases as {
      id: string;
      drive_root: string | null;
      drive_type: number | null;
      expected: boolean;
    }[]) {
      expect(isWindowsLocalFs(c.drive_root, c.drive_type), c.id).toBe(c.expected);
    }
  });

  it("passes all liveness_rule6.json vectors", () => {
    const doc = loadVectorFile("liveness_rule6.json");

    for (const c of doc.boot_id_cases as {
      id: string;
      recorded: string | null;
      current: string | null;
      expected: boolean;
    }[]) {
      expect(bootIdsMatch(c.recorded, c.current), c.id).toBe(c.expected);
    }

    for (const c of doc.exact_boot_id_cases as {
      id: string;
      value: string;
      platform: PlatformOs;
      expected: boolean;
    }[]) {
      expect(isExactBootIdForOs(c.value, c.platform), c.id).toBe(c.expected);
    }

    for (const c of doc.stage1_scope_cases as {
      id: string;
      owner: {
        host: string;
        pid: number;
        machine_id: string | null;
        boot_id: string | null;
        pidns: string | null;
        timens: string | null;
        create_time: number | null;
        start_ticks_str: string | null;
      };
      local: {
        platform: PlatformOs;
        host: string;
        machine_id: string | null;
        pidns: string | null;
        boot_id: string | null;
        timens: string | null;
      };
      token_utc: number | null;
      expected: { action: string; need_create_time: boolean };
    }[]) {
      const owner: OwnerIdentity = {
        host: c.owner.host,
        pid: c.owner.pid,
        machine_id: c.owner.machine_id,
        boot_id: c.owner.boot_id,
        pidns: c.owner.pidns,
        timens: c.owner.timens,
        create_time: c.owner.create_time,
        start_ticks: parseOptionalU64(c.owner.start_ticks_str),
      };
      const decision = evaluateLivenessScope(
        owner,
        {
          platform: c.local.platform,
          host: c.local.host,
          machineId: c.local.machine_id,
          pidns: c.local.pidns,
          bootId: c.local.boot_id,
          timens: c.local.timens,
        },
        c.token_utc,
      );
      expect(decision.action, c.id).toBe(c.expected.action);
      expect(decision.needCreateTime, c.id).toBe(c.expected.need_create_time);
    }

    for (const c of doc.stage2a_earlier_boot_cases as {
      id: string;
      is_verified_local_fs: boolean;
      boot_time_utc: number | null;
      token_utc: number | null;
      expected: string;
    }[]) {
      expect(
        evaluateEarlierBoot({
          isVerifiedLocalFs: c.is_verified_local_fs,
          bootTimeUtc: c.boot_time_utc,
          tokenUtc: c.token_utc,
        }),
        c.id,
      ).toBe(c.expected);
    }

    for (const c of doc.stage2b_pid_probe_cases as {
      id: string;
      platform: PlatformOs;
      outcome: {
        state: "alive" | "dead" | "unknown";
        actual_create_time: number | null;
        actual_start_ticks_str: string | null;
      };
      expected_create_time: number | null;
      expected_start_ticks_str: string | null;
      expected_verdict: string | null;
    }[]) {
      const verdict = evaluatePidProbe(
        c.platform,
        {
          state: c.outcome.state,
          actualCreateTime: c.outcome.actual_create_time,
          actualStartTicks: parseOptionalU64(c.outcome.actual_start_ticks_str),
        },
        {
          expectedCreateTime: c.expected_create_time,
          expectedStartTicks: parseOptionalU64(c.expected_start_ticks_str),
        },
      );
      expect(verdict, c.id).toBe(c.expected_verdict);
    }
  });
});
