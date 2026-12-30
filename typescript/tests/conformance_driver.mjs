#!/usr/bin/env node
/**
 * Thin black-box conformance CLI adapter for the TypeScript `xflock` package.
 *
 * Imports ONLY `xflock`'s public API (`withXflock`, `acquireXflock`, `releaseXflock`,
 * `LockTimeoutError`, `LockLostError`, `XfLock`) — never private source modules.
 *
 * Pass `--module <path>` (or set `XFLOCK_TS_MODULE`) to point at a packed/installed
 * `dist/index.mjs` artifact, or omit to resolve the installed `xflock` package from
 * the surrounding `node_modules`.
 */

import { spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

class BodyError extends Error {
  constructor(message) {
    super(message);
    this.name = "BodyError";
  }
}

function emit(payload) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

function parseBool(raw) {
  const low = String(raw).trim().toLowerCase();
  if (low === "true" || low === "1" || low === "yes") {
    return true;
  }
  if (low === "false" || low === "0" || low === "no") {
    return false;
  }
  throw new RangeError(`invalid boolean value: ${raw}`);
}

function randomBase36(byteCount = 12) {
  return BigInt(`0x${randomBytes(byteCount).toString("hex")}`).toString(36);
}

function applyUmask(rawUmask) {
  if (rawUmask === undefined || rawUmask === null || process.platform === "win32") {
    return null;
  }
  return process.umask(parseInt(rawUmask, 8));
}

function restoreUmask(oldUmask) {
  if (oldUmask !== null && process.platform !== "win32") {
    process.umask(oldUmask);
  }
}

function errorKind(err, api) {
  if (err instanceof api.LockTimeoutError) {
    return "timeout";
  }
  if (err instanceof api.LockLostError) {
    return "lost";
  }
  if (err instanceof api.ForeignEntriesLeftoverError) {
    return "foreign_entries_leftover";
  }
  if (err instanceof api.InvalidLockContainerError) {
    return "invalid_container";
  }
  if (err instanceof api.LockWrongProcessError) {
    return "wrong_process";
  }
  if (err instanceof BodyError) {
    return "body_error";
  }
  if (err instanceof RangeError || err instanceof TypeError) {
    return "invalid_input";
  }
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = err.code;
    if (code === "ENOTDIR") {
      return "not_a_directory";
    }
    if (code === "ENOENT") {
      return "parent_not_found";
    }
  }
  return "io_error";
}

function errorPayload(err, api) {
  let holderState = null;
  let holderToken = null;
  if (err instanceof api.LockTimeoutError) {
    holderState = err.holderState;
    holderToken = err.holderToken;
  }
  const payload = {
    ok: false,
    error_kind: errorKind(err, api),
    holder_state: holderState,
    holder_token: holderToken,
    message: err instanceof Error ? err.message : String(err),
  };
  if (err instanceof api.ForeignEntriesLeftoverError) {
    payload.token = err.token;
    payload.foreign_entries = [...err.entries];
  }
  if (err instanceof api.InvalidLockContainerError) {
    payload.invalid_reason = err.reason;
    payload.record_token = err.recordToken;
    payload.foreign_entries = [...err.entries];
  }
  return payload;
}

function parseArgs(argv) {
  const opts = {};
  let modulePath = process.env.XFLOCK_TS_MODULE || null;
  let subcommand = null;
  const cmdAfterDash = [];
  let i = 0;

  while (i < argv.length) {
    const tok = argv[i];
    if (tok === "--") {
      cmdAfterDash.push(...argv.slice(i + 1));
      break;
    }
    if (subcommand === null && tok === "--module") {
      modulePath = argv[i + 1] ?? null;
      i += 2;
      continue;
    }
    if (subcommand === null && !tok.startsWith("-")) {
      subcommand = tok;
      i += 1;
      continue;
    }
    if (tok.startsWith("--")) {
      const eqIdx = tok.indexOf("=");
      if (eqIdx >= 0) {
        opts[tok.slice(2, eqIdx)] = tok.slice(eqIdx + 1);
        i += 1;
      } else {
        opts[tok.slice(2)] = argv[i + 1];
        i += 2;
      }
      continue;
    }
    i += 1;
  }

  return { modulePath, subcommand, opts, cmdAfterDash };
}

async function loadXflockModule(explicitModulePath) {
  if (explicitModulePath) {
    const resolved = path.resolve(explicitModulePath);
    const mod = await import(pathToFileURL(resolved).href);
    return { api: mod, artifact: fs.realpathSync(resolved) };
  }
  const req = createRequire(path.join(process.cwd(), "package.json"));
  let resolved;
  try {
    resolved = req.resolve("xflock");
  } catch {
    const fallback = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "..",
      "dist",
      "index.mjs",
    );
    resolved = fallback;
  }
  const mod = await import(pathToFileURL(resolved).href);
  return { api: mod, artifact: fs.realpathSync(resolved) };
}

function lockOptionsFromArgs(opts, defaultTimeoutS) {
  const timeoutS = opts.timeout !== undefined ? Number(opts.timeout) : defaultTimeoutS;
  const pollIntervalS = opts["poll-interval"] !== undefined ? Number(opts["poll-interval"]) : 0.05;
  return {
    timeoutMs: timeoutS * 1000,
    pollIntervalMs: pollIntervalS * 1000,
    reclaimDead: opts["reclaim-dead"] !== undefined ? parseBool(opts["reclaim-dead"]) : true,
    makeParents: opts["make-parents"] !== undefined ? parseBool(opts["make-parents"]) : false,
    fsync: opts.fsync !== undefined ? parseBool(opts.fsync) : true,
  };
}

function cmdMeta(artifact) {
  const packageJson = path.join(path.dirname(artifact), "..", "package.json");
  emit({
    surface: "typescript",
    version: JSON.parse(fs.readFileSync(packageJson, "utf8")).version,
    artifact,
    pid: process.pid,
    capabilities: {
      fork: false,
      fifo: process.platform !== "win32",
      posix_mode: process.platform !== "win32",
    },
  });
  return 0;
}

async function cmdIdentity(api, opts) {
  const targetDir = path.resolve(opts.path);
  fs.mkdirSync(targetDir, { recursive: true });
  const probeId = randomBase36(6);
  const probeLock = path.join(targetDir, `xflock-id-${probeId}.lock`);
  const lease = await api.acquireXflock(probeLock, { timeoutMs: 5000, fsync: false });
  let owner;
  try {
    const ownerFile = path.join(probeLock, "held", `owner-${lease.token}.json`);
    const record = JSON.parse(fs.readFileSync(ownerFile, "utf8"));
    owner = record;
  } finally {
    await lease.release();
    fs.rmSync(probeLock, { recursive: true, force: true });
  }

  // Behavioral probe for `is_verified_local_fs` using ONLY public `acquireXflock`.
  const synthLock = path.join(targetDir, `xflock-localprobe-${probeId}.lock`);
  const synthToken = `20000101T000000Z-000000-${randomBase36(8)}`;
  const ownBoot = String(owner.boot_id ?? "").toLowerCase();
  let synthBoot = randomUUID();
  while (synthBoot.toLowerCase() === ownBoot) {
    synthBoot = randomUUID();
  }
  const synthRecord = {
    ...owner,
    token: synthToken,
    pid: process.pid,
    boot_id: synthBoot,
    start: null,
  };

  let isVerifiedLocalFs;
  try {
    fs.mkdirSync(path.join(synthLock, "held"), { recursive: true });
    fs.writeFileSync(path.join(synthLock, ".xflock-f02"), "");
    fs.writeFileSync(
      path.join(synthLock, "held", `owner-${synthToken}.json`),
      JSON.stringify(synthRecord),
      "utf8",
    );
    try {
      const reclaimed = await api.acquireXflock(synthLock, {
        timeoutMs: 0,
        reclaimDead: true,
        fsync: false,
      });
      isVerifiedLocalFs = true;
      await reclaimed.release();
    } catch (err) {
      if (err instanceof api.LockTimeoutError) {
        // On a Linux SMB mount, nobody looks at the holder: "contended".
        if (!["unknown", "contended"].includes(err.holderState)) {
          throw new Error(
            `unexpected holderState during behavioral local-FS probe: ${err.holderState}`,
            { cause: err },
          );
        }
        isVerifiedLocalFs = false;
      } else {
        throw err;
      }
    }
  } finally {
    fs.rmSync(synthLock, { recursive: true, force: true });
  }

  emit({ owner, is_verified_local_fs: isVerifiedLocalFs });
  return 0;
}

async function cmdAcquire(api, opts) {
  const oldUmask = applyUmask(opts.umask);
  let lease = null;
  try {
    lease = await api.acquireXflock(opts.lock, lockOptionsFromArgs(opts, 0.0));
    const releaseAfter =
      opts["release-after"] !== undefined ? parseBool(opts["release-after"]) : false;
    const released = releaseAfter ? await lease.release() : false;
    emit({ ok: true, token: lease.token, released });
    return 0;
  } catch (err) {
    const payload = errorPayload(err, api);
    if (lease !== null) {
      payload.token = lease.token;
      payload.released = lease.released;
    }
    emit(payload);
    return 1;
  } finally {
    restoreUmask(oldUmask);
  }
}

async function cmdHold(api, opts) {
  const oldUmask = applyUmask(opts.umask);
  let lease;
  try {
    lease = await api.acquireXflock(opts.lock, lockOptionsFromArgs(opts, 30.0));
  } catch (err) {
    emit(errorPayload(err, api));
    return 1;
  } finally {
    restoreUmask(oldUmask);
  }

  emit({ event: "acquired", token: lease.token, pid: process.pid });

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const rawLine of rl) {
    const cmd = rawLine.trim();
    if (!cmd) {
      continue;
    }
    if (cmd === "release") {
      try {
        const released = await lease.release();
        emit({ event: "released", ok: true, released });
        rl.close();
        return 0;
      } catch (err) {
        const payload = errorPayload(err, api);
        payload.event = "released";
        payload.released = lease.released;
        emit(payload);
        rl.close();
        return 1;
      }
    }
    if (cmd === "try-release") {
      try {
        const released = await lease.release();
        emit({
          event: "try_released",
          ok: true,
          released,
          handle_released: lease.released,
        });
      } catch (err) {
        const payload = errorPayload(err, api);
        payload.event = "try_released";
        payload.handle_released = lease.released;
        emit(payload);
      }
      continue;
    }
    if (cmd === "acquire-nested") {
      try {
        const nested = await api.acquireXflock(lease.lockPath, {
          timeoutMs: 50,
          pollIntervalMs: 10,
        });
        await nested.release();
        emit({ event: "acquire_nested", ok: true, token: nested.token });
      } catch (err) {
        const payload = errorPayload(err, api);
        payload.event = "acquire_nested";
        emit(payload);
      }
      continue;
    }
    if (cmd === "exit") {
      rl.close();
      return 0;
    }
  }
  return 0;
}

async function cmdRelease(api, opts) {
  try {
    const released = await api.releaseXflock(opts.lock, { token: opts.token });
    emit({ ok: true, released });
    return 0;
  } catch (err) {
    emit(errorPayload(err, api));
    return 1;
  }
}

async function cmdClean(api, opts) {
  try {
    const cleaned = await api.cleanXflock(opts.lock);
    emit({ ok: true, cleaned });
    return 0;
  } catch (err) {
    emit(errorPayload(err, api));
    return 1;
  }
}

async function cmdInspect(api, opts) {
  try {
    const info = await api.inspectXflock(opts.lock);
    const owner =
      info.owner === null
        ? null
        : {
            format: info.owner.format,
            token: info.owner.token,
            host: info.owner.host,
            pid: info.owner.pid,
            machine_id: info.owner.machineId,
            boot_id: info.owner.bootId,
            pidns: info.owner.pidns,
            timens: info.owner.timens,
            start: info.owner.start,
          };
    emit({
      ok: true,
      status: info.status,
      holder_state: info.holderState,
      invalid_reason: info.invalidReason,
      token: info.token,
      record_token: info.recordToken,
      owner,
      foreign_entries: [...info.foreignEntries],
      detail: info.detail,
    });
    return 0;
  } catch (err) {
    emit(errorPayload(err, api));
    return 1;
  }
}

function cmdValidateName(api, opts) {
  const raw = opts.name;
  if (raw === undefined) {
    emit({
      ok: false,
      error_kind: "invalid_input",
      holder_state: null,
      holder_token: null,
      message: "missing --name",
    });
    return 1;
  }
  emit({ ok: true, valid: api.isValidLockName(raw) });
  return 0;
}

async function runWithLockBody(api, lk, body, cmd, extra) {
  if (cmd.length > 0) {
    const env = {
      ...process.env,
      XFLOCK_LOCK_PATH: lk.lockPath,
      XFLOCK_TOKEN: lk.token,
    };
    const proc = spawnSync(cmd[0], cmd.slice(1), { env, stdio: "inherit" });
    const status = proc.status ?? 1;
    extra.cmd_exit_code = status;
    if (status !== 0) {
      throw new BodyError(`body command exited with status ${status}`);
    }
    return;
  }

  const mode = body || "ok";
  if (mode === "ok") {
    return;
  }
  if (mode === "raise") {
    throw new BodyError("body failed");
  }
  if (mode === "early-release") {
    extra.first_release = await lk.release();
    extra.second_release = await lk.release();
    return;
  }
  if (mode === "early-release-then-raise") {
    extra.first_release = await lk.release();
    throw new BodyError("body failed");
  }
  if (mode === "external-steal") {
    extra.stolen = await api.releaseXflock(lk.lockPath, { token: lk.token });
    return;
  }
  if (mode === "external-steal-then-raise") {
    extra.stolen = await api.releaseXflock(lk.lockPath, { token: lk.token });
    throw new BodyError("body failed");
  }
  if (mode === "early-release-after-steal") {
    extra.stolen = await api.releaseXflock(lk.lockPath, { token: lk.token });
    extra.early_release = await lk.release();
    return;
  }
  if (mode === "unlink-owner") {
    fs.unlinkSync(path.join(lk.lockPath, "held", `owner-${lk.token}.json`));
    return;
  }
  if (mode === "corrupt-owner") {
    fs.writeFileSync(path.join(lk.lockPath, "held", `owner-${lk.token}.json`), "{corrupt", "utf8");
    return;
  }
  if (mode.startsWith("add-foreign:")) {
    const foreignName = mode.slice("add-foreign:".length);
    fs.writeFileSync(path.join(lk.lockPath, "held", foreignName), Buffer.from("junk"));
    return;
  }
  throw new RangeError(`unknown --body mode: ${mode}`);
}

async function cmdWithLock(api, opts, cmdAfterDash) {
  const oldUmask = applyUmask(opts.umask);
  const extra = {};
  let held = null;
  try {
    await api.withXflock(opts.lock, lockOptionsFromArgs(opts, 0.5), async (lk) => {
      held = lk;
      await runWithLockBody(api, lk, opts.body ?? null, cmdAfterDash, extra);
    });
  } catch (err) {
    const payload = errorPayload(err, api);
    if (err instanceof api.LockLostError) {
      payload.lock_lost = true;
      payload.token = err.token;
      payload.released = held !== null ? held.released : false;
    } else if (err instanceof BodyError) {
      payload.lock_lost = false;
      payload.released = held !== null ? held.released : false;
    } else {
      payload.lock_lost = false;
      if (held !== null) {
        payload.released = held.released;
        payload.token = held.token;
      }
    }
    Object.assign(payload, extra);
    emit(payload);
    return 1;
  } finally {
    restoreUmask(oldUmask);
  }

  emit({
    ok: true,
    lock_lost: false,
    released: held !== null ? held.released : true,
    ...extra,
  });
  return 0;
}

async function cmdBrokenHold() {
  emit({ event: "acquired", token: "broken", pid: process.pid });
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const rawLine of rl) {
    if (rawLine.trim() === "release") {
      emit({ event: "released", released: true });
      rl.close();
      return 0;
    }
  }
  return 0;
}

async function main() {
  const { modulePath, subcommand, opts, cmdAfterDash } = parseArgs(process.argv.slice(2));
  const { api, artifact } = await loadXflockModule(modulePath);

  switch (subcommand) {
    case "meta":
      return cmdMeta(artifact);
    case "identity":
      return await cmdIdentity(api, opts);
    case "acquire":
      return await cmdAcquire(api, opts);
    case "hold":
      return await cmdHold(api, opts);
    case "release":
      return await cmdRelease(api, opts);
    case "clean":
      return await cmdClean(api, opts);
    case "inspect":
      return await cmdInspect(api, opts);
    case "validate-name":
      return cmdValidateName(api, opts);
    case "with-lock":
      return await cmdWithLock(api, opts, cmdAfterDash);
    case "broken-hold":
      return await cmdBrokenHold();
    default:
      throw new RangeError(`unknown subcommand: ${String(subcommand)}`);
  }
}

main()
  .then((code) => {
    process.exit(code);
  })
  .catch((err) => {
    process.stderr.write(`${err instanceof Error ? err.stack : String(err)}\n`);
    process.exit(2);
  });
