# Changelog

## 1.0.0 - 2026-12-28

### Fixed
- `docs/API.md` said a burned paste returns `404`. It returns `410 Gone` until its row is deleted 24 hours after the read, and `404` after that.

### Added
- `docs/SECURITY.md` says that a link-only key stays in the browser history, so anyone who can read it can open a paste until it expires, and what to use instead for sensitive text.

## 0.3.0 - 2026-12-14

### Security
- When a duress password was set and the decoy content left empty, the client encrypted the real content a second time as the decoy, so the duress password showed the real paste. The decoy slot now only ever holds the decoy content, and creating or exporting a paste with a duress password but no decoy content is refused. Pastes created this way by earlier versions still open the real content with the duress password: delete and recreate them.

### Fixed
- On a server whose time zone is ahead of UTC, garbage collection deleted pastes up to that many hours before they expired: it compared the stored UTC expiry with local time as text. A one-hour paste on a UTC+3 server was gone at the next sweep.
- Pastes larger than about 100 KB could not be created in Chrome ("Maximum call stack size exceeded").
- After a failed create or export, the previous paste's link or ciphertext stayed on screen.
- The README gave 256 KiB as the maximum paste size. That limit applies to the encrypted paste; the web client fits about 190 KiB of text in it.
- `docs/CRYPTO.md` and `docs/SECURITY.md` called delete tokens HMAC-based and proposed signing them. They are random tokens stored as SHA-256 hashes; `docs/CRYPTO.md` now describes that.

### Changed
- A burned paste's row is deleted 24 hours after it is read; until then a second read still gets `410 Gone`. Before, it stayed until the paste expired, or forever for `ttl=never`. Rows burned by earlier versions get the same 24 hours from the first sweep.
- SQLite's `secure_delete` is on, so deleted pastes and wiped ciphertext are overwritten in the database file.
- The web client sends the delete token in an `Authorization: Bearer` header instead of the query string, which reverse proxies write to their access logs. The server still accepts `?token=`.

### Added
- `NULLPASTE_MAX_STORAGE` caps the total ciphertext the server keeps; once it is reached, creating a paste returns `507 Insufficient Storage`. Off by default.
- Tests for the browser code, run with `node --test web/` and in CI.

## 0.2.1 - 2026-12-14

### Security
- Go toolchain 1.26.12 (GO-2026-7052 in `net/http`).

## 0.2.0 - 2026-11-27

### Fixed
- Pastes created with `ttl=never` were deleted by the first GC sweep.
- Burn-after-read could reveal a paste to several concurrent readers.
- Burned pastes kept their ciphertext in the database.
- `NULLPASTE_DEFAULT_TTL` was ignored; an empty `ttl` now uses it, as documented in the API docs.
- The Docker image exited on start because `--addr` and `--db-path` were not defined.
- SQLite WAL and busy timeout were never applied (wrong DSN syntax for the driver).
- Request bodies were not bounded for chunked uploads.
- Day-based TTLs could overflow into the past.
- `LICENSE` held only part of the AGPL-3.0 text.

### Changed
- Real command line flags: `--addr`, `--db-path`, `--version`.
- HTTP server timeouts and graceful shutdown (the database is now closed on exit).
- CSP no longer allows inline scripts. Added `Referrer-Policy`, `X-Frame-Options` and `Cache-Control: no-store` on the API.
- Unknown routes return 404 instead of redirecting to the index page.
- Delete tokens are compared in constant time.
- Docker image is built from source in a multi-stage build and runs as non-root.
- Go toolchain 1.26.11 (fixes stdlib advisories reported by govulncheck).

### Added
- Unit and HTTP tests for every package, race detector in CI.
- CI: tidy check, lint, govulncheck, Docker smoke test, Linux/macOS/Windows test matrix.
