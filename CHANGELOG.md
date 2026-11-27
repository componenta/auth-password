# Changelog

## Unreleased (3.0.0)

### Dependency compatibility

- Require Componenta Auth 4, Auth Session 2 and Auth Session HTTP 3, including
  the CSRF 4 browser transport. Upgrade the authentication packages together;
  the previous Auth 3 and Session HTTP 2 dependency families are incompatible.
- Require `componenta/identity ^1.1.1`.
- Require `componenta/auth-http ^2.0.0` for the shared credential transport.
- Require `componenta/auth-token ^1.0.1` for corrected token lifecycle handling.
- Require `componenta/password ^2.0.0`. Bcrypt passwords exceeding 72 bytes
  or containing NUL bytes are rejected instead of verifying a truncated prefix.
  Applications supporting such legacy passwords need a password-reset path.
  Existing Argon2 hashes continue to support longer passwords.

### Verification

- Exercise password authentication with the real password library, including
  the bcrypt length boundary, rejected suffixes and NUL bytes, incorrect
  passwords, and long Argon2 passwords when new hashes are configured as bcrypt.

## v2.0.0 — coordinated session-http 2 / CSRF v3 migration (2026-10-10)

### Dependency compatibility
- Require `componenta/auth-session-http ^2.0.1` instead of ^1.0.
- Adopt its `componenta/http-csrf-middleware ^3.0` browser security dependency transitively.
- Preserve the existing password login and reset public API; no second session issuer or CSRF implementation is introduced.
- Update the development branch alias to `2.0.x-dev`.

### Migration
- Consumers must upgrade `componenta/auth-session-http` to 2.0.1 or newer within major 2 and use the CSRF v3 family.
- Browser clients must provide permitted Origin/Referer information for unsafe CSRF-protected operations; do not bypass fail-closed verification.
- Upgrade in a coordinated dependency graph; `componenta/auth-session-http` 1.x cannot coexist with this release.
- Validate actual HTTP / session / CSRF interaction on PHP 8.4 and 8.5 before deploying the new stack.

### Verification
- The GitHub release workflow checks Composer metadata, dependency resolution, dependency advisories, PHPStan and PHPUnit on both supported PHP versions before publishing its tag.
