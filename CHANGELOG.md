# Changelog

All notable changes to BenchGate are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow SemVer.

## [0.3.0] - 2026-12-26

Compose and credential-surface hardening on top of v0.2.0.

### Fixed

- Compose volume specs are split with brace-aware scanning, so bind mounts whose
  host source is `${VAR:-default}` (including defaults containing colons) are kept as
  mounts and reach detection, the audit ledger and gate's pre-flight refusal instead
  of being silently dropped.
- Compose env declarations are preserved per service (service, variable, value,
  inline vs `env_file` origin, and env_file path). Detection, rewrite and
  re-verification scan every occurrence, so a credential in one service can no
  longer be masked by a benign value for the same variable in another service.
- A credential injected by `env_file` in any service triggers gate's pre-flight
  refusal even when another service overrides the same variable inline.
- A gateway base-URL variable given as a host-side `${VAR}` template that attributes
  to OpenRouter or ModelScope by variable name is rewritten to the mock base URL and
  re-verified; non-gateway templates such as `CACHE_URL` stay untouched.
- Rewriting an already patched config is idempotent: the mock key is not treated as
  a fresh real credential, and a gateway-named base URL pointing at a previous
  loopback mock address is refreshed to the current mock URL.
- `audit --json --output FILE` now writes the report file as well as printing JSON
  to stdout; the write is independent of the stdout format, a write failure exits
  non-zero naming the path, and `--output` alone still prints the terminal ledger
  with the written path echoed on stderr.
- An existing `<config>.benchgate.bak` left by an interrupted gate run is treated
  as the authoritative original: gate restores from it first, never overwrites a
  backup (new backups use `O_CREATE|O_EXCL`), refreshes a stale loopback mock base
  URL, and removes the backup only after a verified restore.
- A failed config restore is propagated on every post-backup path. The original is
  written atomically through a same-directory temp file and verified on disk; the
  backup is kept whenever restore fails, no success message is printed, and gate
  exits non-zero even when the eval exited 0.
- Repeated SIGINT/SIGTERM during an eval are handled: the first signal is forwarded
  to the eval process group, and a second signal or the grace timeout force-stops
  the eval, restores the config and exits non-zero.

### Added

- Regression tests for brace-aware compose mounts, per-service env occurrences,
  masked inline and `env_file` fixtures across audit and gate, templated gateway
  URLs, idempotent rewrites, combined `--json --output` reports, crash-backup
  recovery, restore-failure propagation and repeated-signal handling.

### Changed

- The compatibility `Env` map gives the main compose service precedence; consumers
  keep the per-service occurrence list for scanning and rewriting.
- Version surfaces (`VERSION`, README.md, README.en.md, web/site.json,
  docs/demo-results.json) record v0.3.0 from a fresh real demo run.

## [0.2.0] - 2026-11-22

Fix-led iteration on v0.1.0: three fail-open defects closed, plus the promised
container-reachable mock injection.

### Fixed

- `audit` attributes a name-only credential (`OPENROUTER_API_KEY = "${...}"`) to its
  gateway (`openrouter`/`modelscope` from the variable name) and, under `allowlist`,
  treats an unattributable gateway as reachable (fail closed) instead of matching an
  empty host and printing `covers ""`.
- docker-compose `env_file` entries are read into the env union and audited; a declared
  but unreadable env_file is a hard error instead of a silent skip that exited 0.
- Bind mounts whose host source is host-interpolated (`${HOME}/.aws/credentials`) are kept
  as surfaces instead of being dropped by the volume parser.
- `gate` refuses before starting the mock or the eval when a credential lives in a
  bind-mounted file or an `env_file`; it previously warned, declared "no credential
  findings", ran the eval and exited 0 with the real credentials still readable.

### Added

- `gate --container-reachable`: binds the mock on all interfaces and writes a base URL
  containers can reach (`host.docker.internal` on Docker Desktop, first non-loopback IPv4
  on Linux); a loopback-only `--listen` is rejected. This ships the v0.2 roadmap item; the
  `benchgate-action` promise is re-scoped to v0.3.
- Regression tests for every fix above, verified failing against the v0.1.0 tag.

### Changed

- README.md / README.en.md capability tables, caveats, command reference and roadmap now
  describe the shipped behavior; the site content baseline is refreshed to v0.2.0.

## [0.1.0] - 2026-10-18

First release: pre-bench credential audit and mock-gateway gate for Harbor/Pier eval sandboxes.

### m1 — evidence: verify the exposure

- `docs/evidence/repro.md`: the three INVESTIGATE checks, recorded with citations —
  upstream source verification that Harbor (`harbor-framework/harbor` @ `c3cc0d2e`) and
  Pier (`datacurve-ai/pier` @ `4d3c1404`) still inject `[environment.env]` credentials
  into the agent process with public egress by default; retrieval and cross-check of the
  r/LocalLLaMA PSA; operator-demand signals (interviews not conducted — recorded as a
  partial pass with public substitutes).

### m2 — audit: the exposure ledger and CI exit code

- Config loader for the surfaces a sandbox exposes: Harbor `task.toml` (with `[agent]`
  phase override and legacy `allow_internet`), job-level `config.yaml`, and
  docker-compose (env union across services, bind mounts, egress-conservative policy).
- Credential detectors that return metadata only (name, prefix class, length, SHA-256
  fingerprint): OpenRouter `sk-or-v1-`/`sk-or-`, ModelScope `ms-` UUID tokens, generic
  `sk-`/`Bearer` shapes, credential-name conventions, and credential-carrying mount files.
- Reachability probe: policy-based verdicts for `public`/`allowlist`/`no-network`, plus
  an unauthenticated `GET {gateway}/models` liveness check that never sends the audited
  credential (`--offline` to skip).
- Exposure ledger as terminal text, JSON (`--json`) and Markdown (`--output report.md`).
- CI gate: any finding exits 1; clean configs exit 0.

### m3 — gate and demo: mock replacement, bilingual docs

- `benchgate gate`: local OpenAI-compatible mock gateway (models, chat/completions,
  completions, key, provider-shaped 404 elsewhere), in-place config rewrite to the mock
  key/URL, re-verification that no real credential shape or gateway host remains, eval
  execution with `BENCHGATE_MOCK_URL` injected, and crash-safe restore of the original
  config (including `--dry-run` and `--listen`).
- Demo cast recorded from real runs (`docs/demo/benchgate-audit.cast`, asciinema v2,
  script in `docs/demo/record.sh`) and a bilingual README (Chinese primary,
  `README.en.md` sibling).
- CI (`build`/`vet`/`test`) and tag-triggered release via goreleaser
  (linux/darwin × amd64/arm64 tarballs + checksums).
