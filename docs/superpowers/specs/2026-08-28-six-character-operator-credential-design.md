# Temporary Six-Character Operator Credential

## Goal

Allow the single Overwatch operator to use a user-selected six-character
credential during functionality-focused development. Hardware-backed YubiKey
authentication is deliberately deferred.

## Design

Lower the shared operator-credential minimum from 12 bytes to 6 bytes while
retaining the existing 1,024-byte maximum. The credential continues through
the same Argon2id hashing and constant-time verification path. TLS, secure
HTTP-only cookies, CSRF protection, login throttling, LAN bind restrictions,
and session expiry remain unchanged.

This is a temporary global minimum, not a separate PIN subsystem. The console
continues to call the value an operator password, avoiding schema, API, and UI
mode changes that would be thrown away when hardware-backed authentication is
implemented.

## Runtime Change

After deploying the policy change, set the approved live credential through the
non-echoing local CLI, update the existing macOS Keychain item, and revoke all
prior sessions. Verify one fresh authenticated login and logout without printing
the credential into source control, command output, or artifacts.

## Tests and Acceptance

- A six-byte credential hashes and verifies successfully.
- A five-byte credential is rejected.
- Existing longer credentials continue to work.
- The focused authentication tests fail before the policy change and pass
  afterward.
- The full repository verification and security gates pass.
- The rebuilt live control plane reports the new patch version, accepts the
  approved six-character credential, and remains healthy with the sensor
  ingesting normally.

## Release and Rollback

Ship this as Overwatch v1.3.2 so the installed binary, source commit, tag, and
runtime identity remain exact. Rollback restores the prior binary and sets a
new 12-or-more-character operator credential; database schema changes are not
required in either direction.

## Out of Scope

- YubiKey, WebAuthn, passkeys, platform biometrics, or recovery credentials.
- Multi-user identity and access management.
- Removing login throttling or exposing Overwatch to the public internet.
