import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { FAULT_HANDLERS_CORE, type FaultHandler } from "./fault_handlers_core.js";
import { FAULT_HANDLERS_IO } from "./fault_handlers_io.js";
import { FAULT_HANDLERS_NETFS } from "./fault_handlers_netfs.js";

interface FaultEntry {
  readonly id: string;
  readonly category: string;
  readonly spec_ids: readonly string[];
  readonly python_test: string;
}

interface FaultCatalog {
  readonly schema_version: number;
  readonly fault_count: number;
  readonly faults: readonly FaultEntry[];
}

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const CATALOG_PATH = process.env.XFLOCK_CONFORMANCE_DIR
  ? path.join(process.env.XFLOCK_CONFORMANCE_DIR, "faults", "catalog.json")
  : path.join(REPO_ROOT, "conformance", "faults", "catalog.json");

const catalog = JSON.parse(fs.readFileSync(CATALOG_PATH, "utf8")) as FaultCatalog;

const ALL_FAULT_HANDLERS: Readonly<Record<string, FaultHandler>> = {
  ...FAULT_HANDLERS_CORE,
  ...FAULT_HANDLERS_IO,
  ...FAULT_HANDLERS_NETFS,
};

const executedFaultIds = new Set<string>();

describe("Tier 3 Fault Catalog (100% of conformance/faults/catalog.json)", () => {
  it("declares exact 1-to-1 handler bijection for all 103 catalog fault IDs", () => {
    expect(catalog.schema_version).toBe(1);
    expect(catalog.fault_count).toBe(103);
    expect(catalog.faults.length).toBe(103);

    const catalogIds = new Set(catalog.faults.map((f) => f.id));
    const handlerIds = new Set(Object.keys(ALL_FAULT_HANDLERS));

    const missing = [...catalogIds].filter((id) => !handlerIds.has(id));
    const extra = [...handlerIds].filter((id) => !catalogIds.has(id));
    expect(missing, `Missing handlers for catalog faults: ${missing.join(", ")}`).toEqual([]);
    expect(extra, `Extra handlers not in catalog: ${extra.join(", ")}`).toEqual([]);
  });

  for (const fault of catalog.faults) {
    it(`[${fault.category}] ${fault.id}`, async () => {
      const handler = ALL_FAULT_HANDLERS[fault.id];
      expect(handler, `No handler registered for ${fault.id}`).toBeDefined();
      await handler!();
      executedFaultIds.add(fault.id);
    });
  }

  it("verifies programmatically that 100% of all 103 catalog faults executed", () => {
    const unexecuted = catalog.faults.map((f) => f.id).filter((id) => !executedFaultIds.has(id));
    expect(unexecuted).toEqual([]);
    expect(executedFaultIds.size).toBe(catalog.fault_count);
  });
});
