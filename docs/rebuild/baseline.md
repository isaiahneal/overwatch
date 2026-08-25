# Overwatch rebuild baseline

Recorded on 2026-08-23 in `${HOME}/overwatch`, before implementation.

## Repository state

The supplied workspace was empty: `find . -maxdepth 3` returned only `.`. It was not a Git repository. Consequently there was no current branch, remote, history, tracked or untracked file, manifest, README, architecture document, database model, migration, capture implementation, scanner, event contract, Redis/Postgres integration, Python analytics package, CLI source, test suite, container definition, environment configuration, lint setup, CI workflow, TODO, generated file, or working-tree change to preserve.

`git status --short --branch`, `git branch --show-current`, `git remote -v`, and `git ls-files` all failed with `fatal: not a git repository`. Overwatch was initialized afterward as a new local `main` repository with no remote. No history was rewritten and no remote will be pushed.

## Recoverable legacy evidence

The only pre-Overwatch artifact found was a broken editable Python installation under the former prototype name:

- Distribution: legacy package version `0.3.1`
- Summary: `Hybrid LAN scanner with Go capture engine & Python analytics/DPI`
- Entrypoint: a stale global Python launcher
- Declared packages: `cli`, `config`, `core`, and `db`
- Missing editable source: the former prototype checkout
- Declared dependencies included Typer, SQLAlchemy, asyncpg, Alembic, python-nmap, Redis, FastAPI, NumPy, pandas, scikit-learn, and Scapy.

Because the editable source directory no longer exists, no legacy implementation or data model can be safely recovered, tested, or migrated from source. The installed launcher fails to resolve its `cli` module. The package metadata is archaeological evidence only.

## Commands and results

| Command | Result |
| --- | --- |
| `git status --short --branch` | Failed: no repository |
| `git branch --show-current` | Failed: no repository |
| `git remote -v` | Failed: no repository |
| `find . -maxdepth 3 -not -path './.git/*' -print` | Passed; workspace empty |
| `git ls-files` | Failed: no repository |
| manifest, document, migration, config, CI, TODO, version searches | Passed; zero files/matches |
| installed legacy distribution inspection | Passed; metadata found, editable source missing |
| existing tests, linters, builds, and static checks | Not runnable; none existed |

## Toolchain

| Tool | Observed version/status |
| --- | --- |
| macOS | arm64 (`darwin`) |
| Git | 2.55.0 |
| Go | 1.27.0 |
| Node.js | 26.7.0 |
| npm | 11.19.0 |
| Python | 3.12.7 |
| uv | 0.12.5 |
| Docker CLI | 29.5.2 |
| PostgreSQL client | 16.15 |
| Nmap | 7.991 |
| golangci-lint | unavailable |
| staticcheck | unavailable |

The first probe used `go --version`, which correctly failed because the Go command uses `go version`; the corrected command reported Go 1.27.0.

## Baseline liabilities and decisions

- There is no trustworthy legacy code to preserve or delete.
- The global editable installation is stale and must not be used by Overwatch.
- No old database was located or touched. Overwatch will never auto-destroy or auto-import an unknown database.
- With no baseline application, all security controls, schemas, bounded queues, capture diagnostics, tests, and operator surfaces must be established explicitly.
- The strongest recoverable concepts are the product name, the old hybrid-capture intent, and evidence that Redis/Python/SQLAlchemy/Typer once existed. None justifies restoring those production dependencies.
- Overwatch therefore starts as a Go-first modular monolith with PostgreSQL, a separate least-privilege sensor process, versioned contracts, a strict React/TypeScript console, and no mandatory broker or Python runtime.

## Validation boundary

No pre-change behavior passed because no source existed. Hardware capture, elevated packet permissions, remote mTLS enrollment, and live-network scanning were not exercised during baseline collection.
