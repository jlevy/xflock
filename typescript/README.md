# `xflock` (TypeScript)—Planned Port

This directory will hold the wire-compatible TypeScript/Node.js implementation of
`xflock`.

## Design and Implementation References

- **Normative wire specification:** [docs/xflock-spec.md](../docs/xflock-spec.md)
  (`xflock/v1.0` Wire and Interoperability Specification)
- **TypeScript port notes:**
  [Implementing `xflock/v1.0` in TypeScript](../docs/xflock-notes.md#implementing-xflockv10-in-typescript)
- **Design rationale and boundaries:** [docs/xflock-reference.md](../docs/xflock-reference.md)
- **Repository layout and roadmap:** [docs/development.md](../docs/development.md#repository-layout)
- **Tracking bead:** `xf-qtim` (plus cross-language interoperability suite `xf-obj2`)

## Target Quality Floor

When scaffolding `typescript/`, follow `tbd guidelines typescript-lint-format-rules`,
`typescript-rules`, and `supply-chain-hardening`:

- Zero runtime dependencies (Node.js built-ins only, `engines.node >= 20`).
- `pnpm` with `minimumReleaseAge: 20160` (14-day cool-off), `ignoreScripts: true`, and
  committed `pnpm-lock.yaml` (`--frozen-lockfile` in CI).
- Strict `tsc --noEmit`, zero-warning lint/format verify-only CI gate, and Vitest test
  suite.
- Wired into root `Makefile` (`ts-check`, `ts-lint`, `ts-test`) and
  `.github/workflows/ci.yml`.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
