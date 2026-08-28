# Six-Character Operator Credential Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Permit a temporary six-character Overwatch operator credential, deploy it as v1.3.2, and rotate the live credential without recording its value in source control or logs.

**Architecture:** Keep the existing single Argon2id credential path and change only its lower input bound from 12 bytes to 6 bytes. Preserve every surrounding control—TLS, secure cookies, CSRF, login throttling, private-LAN bind validation, session revocation—and ship the change through the existing embedded-console release process.

**Tech Stack:** Go 1.27, Argon2id via `golang.org/x/crypto/argon2`, PostgreSQL 18.6, React/Vite, macOS launchd and Keychain, GitHub Actions.

---

### Task 1: Change the password lower bound test-first

**Files:**
- Modify: `internal/auth/password_test.go`
- Modify: `internal/auth/password.go`

- [ ] **Step 1: Write the failing boundary test**

Replace `TestPasswordBounds` with a test that proves six bytes are accepted and five are rejected without using the live credential:

```go
func TestPasswordBounds(t *testing.T) {
	minimum := []byte("123456")
	hash, err := HashPassword(minimum)
	if err != nil {
		t.Fatalf("six-byte password rejected: %v", err)
	}
	if !VerifyPassword(hash, minimum) {
		t.Fatal("six-byte password did not verify")
	}
	if _, err := HashPassword([]byte("12345")); err == nil {
		t.Fatal("five-byte password accepted")
	}
	if _, err := HashPassword(make([]byte, maximumPassword+1)); err == nil {
		t.Fatal("oversized password accepted")
	}
}
```

- [ ] **Step 2: Run the focused test and verify RED**

Run:

```bash
go test ./internal/auth -run '^TestPasswordBounds$' -count=1
```

Expected: FAIL with `six-byte password rejected: password must be between 12 and 1024 bytes`.

- [ ] **Step 3: Implement the minimal six-byte policy**

Add a named lower bound beside `maximumPassword` and use it in `HashPassword`:

```go
const (
	argonMemory      = 64 * 1024
	argonIterations  = 3
	argonParallelism = 2
	argonSaltBytes   = 16
	argonKeyBytes    = 32
	minimumPassword  = 6
	maximumPassword  = 1024
)

func HashPassword(password []byte) (string, error) {
	if len(password) < minimumPassword || len(password) > maximumPassword {
		return "", errors.New("password must be between 6 and 1024 bytes")
	}
	// Existing salt generation and Argon2id encoding remain unchanged.
}
```

- [ ] **Step 4: Verify GREEN and the complete auth package**

Run:

```bash
go test ./internal/auth -run '^TestPasswordBounds$' -count=1
go test ./internal/auth -count=1
```

Expected: both commands exit 0 and report `ok github.com/isaiahneal/overwatch/internal/auth`.

- [ ] **Step 5: Commit the policy change**

```bash
git add internal/auth/password.go internal/auth/password_test.go
git commit -m "Allow temporary six-character operator credentials"
```

### Task 2: Align v1.3.2 release identity and documentation

**Files:**
- Modify: `VERSION`
- Modify: `internal/version/version.go`
- Modify: `web/package.json`
- Modify: `web/package-lock.json`
- Modify: `web/src/App.tsx`
- Modify: `docs/api/openapi.yaml`
- Modify: `internal/api/server_test.go`
- Modify: `README.md`
- Modify: `CHANGELOG.md`
- Modify: `docs/operations/known-limitations.md`
- Modify: `docs/operations/upgrade.md`
- Create: `docs/releases/1.3.2.md`
- Regenerate: `internal/api/webdist/**`

- [ ] **Step 1: Bump every current product-version surface to 1.3.2**

Apply these exact logical replacements while leaving historical 1.3.1 release references intact:

```text
VERSION:                         1.3.1 -> 1.3.2
internal/version/version.go:    var Version = "1.3.2"
web package metadata:           "version": "1.3.2"
web/src/App.tsx:                Overwatch · v1.3.2
docs/api/openapi.yaml:          version: 1.3.2
internal/api/server_test.go:    version: 1.3.2
README.md current heading:      Version 1.3.2 — Temporary Credential Flexibility
known-limitations.md heading:   Known limitations — 1.3.2
```

Use npm to update only package metadata and its lockfile consistently:

```bash
cd web && npm version 1.3.2 --no-git-tag-version && cd ..
```

- [ ] **Step 2: Document the temporary security tradeoff**

Add this changelog entry immediately below `Unreleased`:

```markdown
## 1.3.2 — Temporary Credential Flexibility — 2026-08-28

- Temporarily lowered the single-operator credential minimum from 12 bytes to
  6 bytes for functionality-focused local development while retaining Argon2id,
  TLS, secure cookies, CSRF protection, private-LAN bind validation, login
  throttling, expiry, and revoke-all behavior.
```

Create `docs/releases/1.3.2.md` with the same boundary, state that migration 12 remains current, and explicitly defer YubiKey/WebAuthn work. Add a v1.3.1-to-v1.3.2 section to `docs/operations/upgrade.md` and add the 1.3.2 release-notes link beside the existing README release links. Never include the live credential value.

- [ ] **Step 3: Rebuild and embed the console**

Run:

```bash
make build-web
```

Expected: Vite completes successfully and `internal/api/webdist` contains the new versioned bundle.

- [ ] **Step 4: Verify version consistency and generated output**

Run:

```bash
make generated-check
go test ./internal/auth ./internal/api ./internal/version -count=1
git diff --check
```

Expected: all commands exit 0; the API contract test finds `version: 1.3.2`.

- [ ] **Step 5: Commit the release surfaces**

```bash
git add VERSION internal/version/version.go web/package.json web/package-lock.json \
  web/src/App.tsx docs/api/openapi.yaml internal/api/server_test.go README.md \
  CHANGELOG.md docs/operations/known-limitations.md docs/operations/upgrade.md \
  docs/releases/1.3.2.md internal/api/webdist
git commit -m "Prepare Overwatch v1.3.2"
```

### Task 3: Build, rotate the live credential, and restart services

**Files and state:**
- Build: `bin/overwatch`, `bin/overwatch-server`, `bin/overwatch-sensor-live`
- Update: macOS Keychain item `com.isaiahneal.overwatch.operator` / `operator`
- Restart: `com.overwatch.server`, `com.overwatch.sensor`
- Update: PostgreSQL `operator_credentials` and session revocation state through the CLI

- [ ] **Step 1: Build the release candidates**

```bash
make build build-sensor-live
./bin/overwatch version
otool -L ./bin/overwatch-sensor-live | grep '/usr/lib/libpcap.A.dylib'
```

Expected: version output is `Overwatch 1.3.2`; the live sensor links Apple system libpcap.

- [ ] **Step 2: Set the approved credential through the non-echoing CLI**

Run `./bin/overwatch auth set-password` in a trusted local TTY, enter the approved six-character value twice, and confirm the command reports that the password was updated and existing sessions were revoked. Do not place the value in shell history, process arguments, source files, snapshots, or captured output.

- [ ] **Step 3: Update the Keychain item interactively**

Run this with `-w` last so `security` prompts instead of exposing the value in process arguments:

```bash
security add-generic-password -U \
  -s com.isaiahneal.overwatch.operator \
  -a operator \
  -w
```

Enter the approved credential at the secure prompt. Verify presence without printing it:

```bash
security find-generic-password \
  -s com.isaiahneal.overwatch.operator \
  -a operator >/dev/null
```

- [ ] **Step 4: Restart server and sensor from the rebuilt binaries**

```bash
launchctl bootout "gui/$(id -u)/com.overwatch.sensor"
launchctl bootout "gui/$(id -u)/com.overwatch.server"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.overwatch.server.plist"
curl -ksSf https://overwatch.local:7842/readyz
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.overwatch.sensor.plist"
```

Expected: readiness returns `{"status":"ready"}` before the sensor resumes.

- [ ] **Step 5: Verify login, logout, and live ingestion**

Use a fresh browser session to authenticate with the approved six-character value, confirm the v1.3.2 dashboard loads, then log out. Verify `operator_sessions` has zero active rows afterward and `sensors` reports running capture, zero spool rejections, and a fresh heartbeat. Do not save browser storage or credential-bearing snapshots.

### Task 4: Run release gates and publish v1.3.2

**Files and state:**
- Verify: entire repository and installed runtime
- Create: annotated Git tag `v1.3.2`
- Update: `origin/main`
- Create: GitHub release `v1.3.2`

- [ ] **Step 1: Run complete local verification**

```bash
make -s check
make -s security
git diff --check
git status --short
```

Expected: all checks exit 0, no vulnerabilities are reachable, and the worktree is clean.

- [ ] **Step 2: Tag and rebuild from the exact clean release identity**

```bash
git tag -a v1.3.2 -m "Overwatch v1.3.2"
make build build-sensor-live
go version -m ./bin/overwatch
```

Expected: module version is `v1.3.2`, `vcs.modified=false`, and `vcs.revision` equals `git rev-parse HEAD`. Restart both LaunchAgents once more so the running processes use these exact binaries.

- [ ] **Step 3: Push and publish**

```bash
git push origin main v1.3.2
gh release create v1.3.2 \
  --title "Overwatch v1.3.2 — Temporary Credential Flexibility" \
  --notes-file docs/releases/1.3.2.md
```

- [ ] **Step 4: Verify remote and live deployment identities**

Wait for every `verify` workflow whose `headSha` equals `git rev-parse HEAD` to finish successfully. Confirm `origin/main`, `v1.3.2^{}`, the installed binary revision, `/healthz`, `/readyz`, and the running sensor heartbeat all refer to the same accepted release state.

- [ ] **Step 5: Record the temporary boundary in the handoff**

Report that the approved six-character credential works, prior sessions were revoked, Keychain was updated, tests and exact-commit CI passed, and YubiKey/WebAuthn remain deferred. Do not repeat the credential value in the handoff.
