# Contributing to Overwatch

Thank you for helping make Overwatch more reliable, legible, and safe. This
project welcomes focused bug fixes, documentation improvements, tests, and
well-scoped feature proposals that preserve its local-first security boundary.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before opening an issue

- Use the [bug report](https://github.com/isaiahneal/overwatch/issues/new?template=bug_report.yml)
  for reproducible defects.
- Use the [feature request](https://github.com/isaiahneal/overwatch/issues/new?template=feature_request.yml)
  to describe a problem before proposing a large implementation.
- Read [SUPPORT.md](SUPPORT.md) for setup and troubleshooting questions.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
  Do not include credentials, private network data, or exploit details in a
  public issue.

## Product boundaries

Contributions must keep these invariants intact:

- Scanning is limited to networks the operator owns or is explicitly authorized
  to assess. Public targets are denied by default and revalidated before
  execution.
- Packet payloads, credentials, HTTP bodies, process arguments, file contents,
  and raw advertising identifiers are not retained.
- Sensor placement and capabilities remain explicit. Health or promiscuous mode
  must not imply whole-network visibility.
- Geography, infrastructure identity, and traffic labels remain qualified
  evidence—not maliciousness, exact-location, application, or actor verdicts.
- The control plane remains loopback or explicitly authenticated private-LAN
  HTTPS. Wildcard and public binds are unsupported.
- Remote mTLS sensors, native AF_PACKET/eBPF, and automated Foundry integration
  are not implemented features unless a reviewed change delivers and validates
  those paths end to end.

Read the [threat model](docs/security/threat-model.md) and
[known limitations](docs/operations/known-limitations.md) before changing a
security-sensitive path.

## Development setup

The supported local loop uses Go 1.27, Node 26/npm 11, Docker, and PostgreSQL
18.6:

```bash
make bootstrap
# Enter your local database password. For a new volume, choose a unique one.
printf 'Database password: '
read -r -s PGPASSWORD
printf '\n'
export PGPASSWORD
make db-up
export OVERWATCH_DATABASE_URL='postgres://overwatch@127.0.0.1:54330/overwatch?sslmode=disable'
make migrate
make dev
```

Run the Go server and Vite in separate terminals as printed by `make dev`.
Development, integration, benchmark, and E2E work uses the isolated database on
port 54330. Never redirect those commands to the always-on operational database
on port 54329.

See [development and test strategy](docs/operations/development.md) for the full
toolchain and fixture model.

## Making a change

1. Start from current `main` and create a focused branch.
2. Keep the patch narrow; separate refactors from behavior changes when
   practical.
3. Add or update tests at the closest deterministic boundary.
4. Update user-facing documentation and `CHANGELOG.md` when behavior changes.
5. Run the proportional validation listed below.
6. Open a pull request using the repository template and include exact evidence.

Use clear, imperative commit subjects. Do not commit secrets, runtime databases,
packet captures from real networks, generated certificates, session files, or
machine-specific configuration.

## Database and generated files

- Migrations are append-only once shipped. Never rewrite an applied migration.
- Schema changes must preserve explicit constraints, indexes, foreign keys, and
  bounded query behavior.
- Do not hand-edit generated sqlc or OpenAPI client output. Change the source
  schema or query, then regenerate it.
- Protobuf fields are additive within v1. Never reuse a field number or silently
  change an existing field's meaning.

Useful generation commands:

```bash
make generate-sqlc
make generate-openapi
make generated-check
```

## Validation

Choose the smallest gate that proves the change, then run the broader gate for
cross-cutting or release-bound work.

| Command                | Purpose                                                           |
| ---------------------- | ----------------------------------------------------------------- |
| `make test`            | Go unit/fuzz-seed tests and Vitest component tests                |
| `make lint`            | Go lint, formatting, ESLint, Prettier, and strict TypeScript      |
| `make generated-check` | Reject generated sqlc/OpenAPI drift                               |
| `make integration`     | PostgreSQL migration and persistence behavior                     |
| `make e2e`             | Desktop/mobile Chromium, accessibility, and core UI workflows     |
| `make security`        | Go vulnerability scan and high-severity npm audit                 |
| `make check`           | Main local correctness gate, including race and production builds |
| `make release-check`   | Full release acceptance, including benchmarks and containers      |

Tests must not require root access, a live network, or the operator's production
database. New captures and provider fixtures must be synthetic or redistributable
and clearly attributed.

## Pull requests

A reviewable pull request explains:

- the problem and why this scope is appropriate;
- the implementation and any security/privacy tradeoffs;
- exact commands run and their outcomes;
- migrations, generated files, docs, or release notes affected;
- what remains unverified, especially hardware, privileged capture, or live-LAN
  behavior.

CI success is required, but workflow configuration alone is not evidence that a
specific commit passed. Release hand-offs must identify the exact pushed commit
and its remote checks.
