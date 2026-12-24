# Componenta Auth Password

Password authentication for Componenta Auth 5.

The package owns password payload extraction, password verification, browser
password login, and password-reset HTTP contracts. Password persistence and
application password policy stay with the application/identity model.

Browser login requires a Componenta pre-authentication transaction and always
issues a fresh `AuthSession`. Remember-me is deliberately a separate
capability.

## Requirements

PHP 8.4 or newer with `componenta/auth ^5.0`,
`componenta/auth-session ^2.1`, `componenta/auth-session-http ^4.0`
and `componenta/identity ^1.3`. The browser transport uses
`componenta/http-csrf-middleware ^4.0.2`. Unsafe CSRF-protected requests require
valid Origin/Referer evidence and an admitted CSRF token.

Upgrade these packages together. Session issuance uses the shared Componenta
Auth session APIs. See [CHANGELOG.md](CHANGELOG.md) for migration details.

One-time bearer support requires `componenta/auth-token ^3.0`.

`PasswordIdentityProviderInterface` specializes the shared identifier lookup to
return an identity that exposes its password hash through
`PasswordHashAwareInterface`. The identity exposes the stored string through
`$passwordHash`. When creating it with `PasswordHasher::hash()`, persist
the returned `PasswordHash` object's `value` property. The strategy also uses
this string representation for its generated dummy hash.

Password verification uses `componenta/password ^2.0.0`. Bcrypt verification
rejects passwords longer than 72 bytes or containing a NUL byte; an identical
72-byte prefix is insufficient. Applications that previously accepted longer
bcrypt passwords must provide a password-reset path. Configure Argon2 when
longer passwords are required. Verification follows the stored hash algorithm,
including when the configured algorithm for new hashes differs.

Password-reset response bodies and response headers use the common Auth HTTP
helpers. A failed response preparation cannot enqueue a reset request or invoke
the reset service on the success path. JSON and header transport errors are
reported without retaining a potentially secret-bearing exception.

Browser password login requires consumption of the same pre-authentication
transaction that was verified before password authentication. A missing or
different consumed transaction denies session issuance and clears the stale
browser pre-authentication credentials.
