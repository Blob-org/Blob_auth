# Blob_auth

Login service for the Blob_storage system. It stores users, issues short-lived JWT access tokens, and publishes its public key so other services (`blob_storage`, `todos_service`) can check tokens themselves without calling this service.

```
Browser ──login/refresh──▶ auth_service ──▶ SQLite (users, refresh tokens)
   │                          │ /.well-known/jwks.json (public key)
   │ Bearer access token      ▼
   ├──────────────▶ blob_storage  ─┐ verify signature locally
   └──────────────▶ todos_service ─┘
```

## Requirements

- Bun v1.3 or newer

## Getting started

```bash
bun install
cp .env.example .env
bun run gen-key >> .env   # adds AUTH_PRIVATE_KEY (keep it secret)
bun run gen-mfa-key >> .env   # adds MFA_ENCRYPTION_KEY (keep it secret too)
bun run dev               # http://localhost:4000
```

For local development over plain http, set `COOKIE_SECURE=false` in `.env`.

### Run with Docker

```bash
cp .env.example .env && bun run gen-key >> .env && bun run gen-mfa-key >> .env   # once
docker compose up -d --build                      # http://localhost:4000
```

`compose.yaml` reads `AUTH_PRIVATE_KEY` and `MFA_ENCRYPTION_KEY` from `.env` and sets the rest itself (`COOKIE_SECURE=false` for local http). The SQLite database lives in the `auth-data` volume, so users survive restarts. `docker compose down -v` deletes it.

The stack also creates the Docker network `blob-storage`. blob_service's `compose.yaml` joins it and fetches the public keys from `http://auth:4000`, so start this stack first.

## Tokens

| Token | Lifetime | Where it lives |
| --- | --- | --- |
| Access token (JWT, EdDSA) | 15 min | In the frontend's memory. Sent as `Authorization: Bearer <token>` to the other services. |
| Refresh token (random, stored hashed) | 14 days, replaced on every refresh | `httpOnly`, `SameSite=Strict` cookie `refresh_token`. |

Access token claims: `sub` (user id), `iss` (`AUTH_ISSUER`), `aud` (`AUTH_AUDIENCE`), `iat`, `exp`, and `amr`: `["pwd"]`, or `["pwd", "otp"]` when the session was opened with a second factor. Refreshing keeps it, so a service can require MFA for a sensitive action by checking `amr` without calling this service.

If a refresh token that has already been replaced is used again, every session of that user is revoked (likely token theft).

## API

Full reference with request/response schemas: **http://localhost:4000/docs** (Swagger UI). The raw spec is `openapi.yaml`, also served at `/openapi.json`.

| Method & path | Body | Response |
| --- | --- | --- |
| `POST /register` | `{ email, password }` (password 8–256 chars) | `201 { id, email, verificationRequired: true, emailSent }` and emails a confirmation link, `400 password_breached` if the password appears in a known data breach, `409` if the email exists |
| `POST /verify-email` | `{ token, password }` (token from the link, the sign-up password) | `200 { verified: true }`; `400` for an unknown, used, replaced or expired link; `401 wrong_password`, and the link still works |
| `POST /verify-email/resend` | `{ email }` | Always `202 { accepted: true }`; sends a new link only to an unconfirmed account within 24 hours of sign-up, at most once a minute and 5 emails per sign-up |
| `POST /password/forgot` | `{ email }` | Always `202 { accepted: true }`; emails a reset link only when the address has an account, at most once a minute and 5 times a day |
| `POST /password/reset` | `{ token, password }` (token from the link) | `200 { reset: true }`, signs the account out everywhere; `400 invalid_reset_link` for an unknown, used, replaced or expired link; `400 invalid_password_length` or `password_breached` (the link still works) |
| `POST /login` | `{ email, password }` | `200 { accessToken }` and sets the refresh cookie, `401` on bad credentials, `403 email_not_verified` when the password is right but the email isn't confirmed yet, `403 verification_expired` when the 24 hours to confirm it have passed (sign up again), `429 login_backoff` (with `Retry-After` and `retryAfterSeconds`) after too many wrong passwords for this address. With MFA on: `200 { mfaRequired: true, mfaToken }` and no cookie |
| `POST /login/mfa` | `{ mfaToken, code }` | `200 { accessToken }` and sets the refresh cookie; `401 { error, code }` for a wrong code (try again) or `401 { error, code, restart: true }` to start over |
| `POST /mfa/setup` | – (`Authorization: Bearer …`) | `200 { secret, otpauthUrl }`; `409` if MFA is on |
| `POST /mfa/enable` | `{ code }` (Bearer) | `200 { recoveryCodes }` (shown once); `400` without setup, `401` wrong code |
| `POST /mfa/disable` | `{ password, code }` (Bearer) | `204`; `401` wrong password or code |
| `POST /refresh` | – (uses the cookie) | `200 { accessToken }` and a new cookie, `401` otherwise |
| `POST /logout` | – (uses the cookie) | `204`, revokes the refresh token |
| `GET /me` | – (`Authorization: Bearer …`) | `200 { id, email, mfaEnabled }`, `401` otherwise |
| `DELETE /me` | `{ password, code? }` (`Authorization: Bearer …`; `code` required with MFA on) | `204` and the cookie is cleared; `401` for a bad token or wrong password; `502` if another service couldn't erase the user's data (nothing was deleted, retry) |
| `GET /.well-known/jwks.json` | – | `{ keys: [...] }` public keys |

**Errors** are `{ error, code }`. `error` is English text for people reading responses and logs and may be reworded. `code` is stable, so clients key on it: blob_frontend shows it in the user's language. The codes are listed once in `ERRORS` in `src/routes.ts` and as an enum in `openapi.yaml`, and `src/openapi.test.ts` fails if the two differ. Never change a code's meaning; a new kind of failure gets a new code.

**Deleting an account (GDPR right to erasure).** `DELETE /me` first calls every URL in `ERASE_URLS` (comma-separated, default `http://localhost:3000/files`, compose uses `http://blob:3000/files`) with `DELETE` and the user's own access token, so each service erases that user's data. Only when all of them return 2xx are the user and their sessions deleted. Add todos_service's erase endpoint to the list once it exists.

**Email verification.** A new account can't sign in until its address is confirmed, so the storage quota can't be multiplied with made-up addresses. `POST /register` emails a link to `<APP_URL>/verify-email#token=…` (the token is in the fragment, so it never reaches a server log or a `Referer` header). The frontend asks for the password and posts it with the token to `POST /verify-email`: the link alone isn't enough, so the owner of an address can't be tricked into confirming a sign-up someone else made with it (and that person's password). A link works once and a resend replaces it. Every link, resent ones too, expires 24 hours after sign-up; after that, signing up again with the same address starts over, so nobody can hold someone else's address by resending. Only its SHA-256 is stored. `POST /login` answers `403 email_not_verified` only after the password check, so it reveals no more than before. Accounts that existed before this feature count as confirmed.

**Forgot password.** `POST /password/forgot` answers the same `202` whether or not the address has an account, and doesn't wait for the mail provider, so it can't be used to find accounts. For an account it emails `<APP_URL>/reset-password#token=…`: a random 32-byte token, stored only as its SHA-256, that works once and expires after 1 hour; a new request replaces the earlier link. Each account gets at most one reset email a minute and 5 a day, whatever IPs ask. `POST /password/reset` applies the sign-up password rules (length and the breached-password check). On success, in one transaction, it sets the password, uses up the link, revokes every refresh token of the account, clears the login backoff streak, and marks an unconfirmed address as confirmed, even past the 24 hours to confirm it (only its owner could open the email; this also takes over a sign-up someone else made with that address). A sign-in that passed the password step before the reset can't finish its code step. Access tokens already issued keep working until they expire (15 minutes). MFA stays on, so the next sign-in still asks for the code.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MAIL_TRANSPORT` | `log` | `ses` sends with Amazon SES (API v2). `log` writes the email, link included, to the log instead: local development and the e2e suite only. With `NODE_ENV=production` (set in the Docker image) it must be set explicitly, or the service won't start. |
| `MAIL_FROM` | – | Sender, e.g. `Blob storage <no-reply@example.com>`. Required with `ses`; the address or its domain must be a verified SES identity. |
| `SES_REGION` | `AWS_REGION` | Region of the SES identity; with `ses`, one of the two is required. Credentials come from the usual AWS sources (environment, profile, task role) and need `ses:SendEmail` on that identity. |
| `APP_URL` | `http://localhost:5173` | The frontend's address, used in links. Required with `NODE_ENV=production` (set in the Docker image), so a deploy can't send links to localhost; must be an `http(s)` URL. |

New SES accounts are in the sandbox and can only send to verified addresses: request production access before real sign-ups.

**Multi-factor authentication (optional per user).** TOTP codes from any authenticator app (SHA-1, 6 digits, 30 s; the previous and next 30 s also pass), with 10 one-time recovery codes as a fallback.

1. `POST /mfa/setup` returns a secret and an `otpauth://` link for a QR code.
2. `POST /mfa/enable` with a code from the app turns MFA on and returns the recovery codes, once.
3. From then on `POST /login` returns an `mfaToken` instead of a session: a 5-minute JWT with audience `mfa`, so neither this service's `/me` nor the other services accept it. `POST /login/mfa` exchanges it plus a code for the session. Each token allows 5 wrong codes and one sign-in.
4. Each TOTP code works once (the last accepted 30 s step is stored), and so does each recovery code.

TOTP secrets are stored encrypted with AES-256-GCM, and recovery codes as HMAC-SHA-256, both with keys derived from `MFA_ENCRYPTION_KEY`. Losing that key locks every MFA user out until an admin resets them. If a user loses their phone and their recovery codes, check it's really them, then run `bun run reset-mfa <email>` (in Docker: `docker compose exec auth bun run reset-mfa <email>`). It turns MFA off and signs them out everywhere.

**Guessing passwords.** On top of the per-IP limit below, sign-in is slowed down per email address, so many IPs taking turns can't guess one account's password. After 5 wrong passwords in a row for an address, `POST /login` answers `429 login_backoff` for 30 seconds, without checking the password; each further wrong password doubles that, up to 15 minutes. The right password clears the count, and a streak with no wrong password for an hour starts over. The count is in SQLite, so it survives restarts, and unknown addresses are counted the same way, so a lock reveals nothing about which accounts exist. Someone who knows your address can keep it locked for up to 15 minutes at a time, but can't guess faster than that.

**Breached passwords.** `POST /register` refuses a password that appears in a known data breach (`400 password_breached`), using the [Have I Been Pwned range API](https://haveibeenpwned.com/API/v3#PwnedPasswords): only the first 5 characters of the password's SHA-1 leave the service, with padding. If the API doesn't answer within 2 seconds, sign-up goes ahead and the log says so. `PWNED_PASSWORDS=off` turns the check off, e.g. without internet access.

`/register`, `/login`, `/login/mfa`, `/verify-email`, `/verify-email/resend`, `/mfa/enable`, `/mfa/disable` and `DELETE /me` are rate limited to 20 requests per minute per IP. Behind api_gateway every request comes from the gateway's address, so set `TRUST_PROXY` there: the client IP is then the last `X-Forwarded-For` entry, the one the gateway appended. `X-Forwarded-For` is only believed when the connecting address is trusted: `true` trusts loopback and private addresses (127/8, 10/8, 172.16/12, 192.168/16, ::1, fc00::/7; compose sets this), and a comma-separated list of addresses and CIDR ranges, such as `10.0.1.20,172.18.0.0/16`, trusts only those (use the gateway's addresses in production). From anyone else the header is ignored, so a client that reaches this service directly can't pick its own IP. A malformed value stops startup. The browser must call the API with `credentials: "include"` so the refresh cookie is sent; CORS allows only `CORS_ORIGIN`.

```bash
curl -X POST localhost:4000/register -H 'content-type: application/json' \
  -d '{"email":"me@example.com","password":"password123"}'
# With MAIL_TRANSPORT=log the link is in the log ("email not sent"); post its token:
curl -X POST localhost:4000/verify-email -H 'content-type: application/json' \
  -d '{"token":"<token from the link>","password":"password123"}'
curl -i -X POST localhost:4000/login -H 'content-type: application/json' \
  -d '{"email":"me@example.com","password":"password123"}'
```

## Verifying tokens in another service

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const jwks = createRemoteJWKSet(new URL("http://localhost:4000/.well-known/jwks.json"));
const { payload } = await jwtVerify(token, jwks, {
    issuer: "http://localhost:4000",
    audience: "blob_storage",
});
// payload.sub is the user id
```

## Project layout

| Path | What it is |
| --- | --- |
| `src/app.ts` | `startServer(options)`: reads config from options or env and starts `Bun.serve()`. |
| `src/routes.ts` | All routes, token signing, cookies, CORS. |
| `src/db.ts` | `bun:sqlite` queries (`users`, `refresh_tokens`, `recovery_codes`, `email_verifications`, `login_failures`, `password_resets`). Opening the database runs the migrations. |
| `src/migrate.ts`, `src/migrations/*.sql` | Versioned schema changes, see [Database migrations](#database-migrations). |
| `src/mfa.ts` | TOTP checking, recovery codes, and encryption of TOTP secrets. |
| `src/mail.ts` | Verification and password reset emails: Amazon SES, or the log for local use (`MAIL_TRANSPORT`). |
| `src/pwned.ts` | Breached-password check at sign-up (Have I Been Pwned range API, `PWNED_PASSWORDS`). |
| `src/keys.ts` | Loads the private JWK and derives the public JWK. |
| `openapi.yaml`, `src/docs.ts` | OpenAPI spec and the `/docs` + `/openapi.json` routes. `src/openapi.test.ts` fails if a route is added or removed without updating the spec. |
| `src/log.ts` | JSON line logger (see [Logging](#logging)). |
| `src/rateLimit.ts` | In-memory per-IP rate limiter. |
| `scripts/gen-key.ts` | Prints a new Ed25519 key as an `.env` line. |
| `scripts/gen-mfa-key.ts` | Prints a new `MFA_ENCRYPTION_KEY` line. |
| `scripts/reset-mfa.ts` | Admin: turns MFA off for a locked-out user and signs them out. |
| `.github/workflows/` | `ci.yml`, `release.yml`, and `pr-checks.yml` (labels, issue), `branch-name.yml`, `security.yml` and `static-analysis.yml`, which call the shared workflows in Blob_infra. |
| `Dockerfile`, `compose.yaml` | Container image and the local Docker stack. |

## Database migrations

The schema lives in numbered SQL files in `src/migrations/`. When auth_service opens the database it applies, in order, every file newer than the version stored in SQLite's `PRAGMA user_version`. Each file runs in one transaction together with its version bump, so a failed migration leaves the database at the previous version, and the next start retries it. A startup that changed something logs `database migrated` with `from` and `to`.

To change the schema:

1. Add the next file, e.g. `src/migrations/003_add_display_name.sql`, with plain SQL.
2. List it in `MIGRATIONS` in `src/migrate.ts`. A test fails if the numbers have a gap.
3. Change the queries in `src/db.ts` and add tests.

Never edit a migration that has been released: databases that already ran it won't run it again. Fix mistakes with a new migration. Back up the database (the `auth-data` volume in Docker) before deploying a release that adds migrations.

auth_service refuses to start on a database whose version is newer than its latest migration, so an older build can't run against a schema it doesn't understand. Databases created before migrations existed (version 0) are recognised and adopted as version 1, or as version 2 if they already have the MFA columns.

## Logging

Every line on stdout is one JSON object:

```json
{"time":"2026-10-30T12:00:00.000Z","level":"info","service":"auth","message":"request","requestId":"…","method":"POST","route":"/login","status":200,"ms":42,"userId":"…"}
```

Always present: `time` (ISO 8601), `level`, `service` (`"auth"`), `message`. Lines written while handling a request also have `requestId`: the incoming `X-Request-Id` (api_gateway sends one) if it matches `^[A-Za-z0-9._-]{1,128}$`, otherwise a new UUID. Every response, errors and preflights included, carries it back in `X-Request-Id`.

`LOG_LEVEL` (`debug`, `info`, `warn`, `error`; default `info`) drops lines below that level.

| Message | Level | Fields |
| --- | --- | --- |
| `listening` | info | `port` |
| `database migrated` | info | `from`, `to`: schema versions, only when migrations ran |
| `request` | info | Access log, one per request: `method`, `route` (the route pattern, `unmatched` for 404s), `status`, `ms`, and `userId` when the request was authenticated |
| `user registered` | info | `userId` |
| `verification email sent` | info | `userId` |
| `verification email failed` | error | `userId`, `error`: the mail provider refused or was unreachable; the account exists and the user can ask for a resend |
| `email not sent (MAIL_TRANSPORT=log)` | warn | `to`, `link`: local use only, the link is a credential |
| `email verified` | info | `userId` |
| `email verification failed` | info | `clientIp`: an unknown, used or expired link |
| `resend skipped` | info | `reason` (`unknown_email`, `already_verified`, `cooldown`, `limit`, `expired`), `email` (masked) or `userId` |
| `stale unverified account removed` | info | `email` (masked): an unconfirmed sign-up past its link's lifetime gave up the address |
| `password reset requested` | info | `userId`, `clientIp`: an email is being sent |
| `password reset email sent` | info | `userId` |
| `password reset email failed` | error | `userId`, `error`: the mail provider refused or was unreachable; the user can ask again after a minute |
| `password reset skipped` | info | `reason` (`unknown_email`, `cooldown`, `limit`), `email` (masked) or `userId`, `clientIp` |
| `password reset rejected` | warn | `reason` (`invalid_link`, `invalid_password`, `password_breached`), `clientIp`, `userId` once the link is known |
| `password reset` | info | `userId`: the password changed and every session was revoked |
| `password reset rate limited` | warn | `clientIp` |
| `login refused` | info | `reason` (`email_not_verified`, `verification_expired`), `userId`, `clientIp`: the password was right |
| `register rejected` | warn | `reason` (`invalid_email`, `invalid_password`, `password_breached`, `duplicate`, `rate_limited`), `email` (masked) or `clientIp` |
| `login succeeded` | info | `userId`, `clientIp`, and `mfa` (`totp` or `recovery`) after the code step |
| `mfa challenge issued` | info | `userId`, `clientIp`: the password was right and a code is needed |
| `mfa failed` | warn | `reason` (`wrong_code`, `expired_token`, `invalid_token`, `too_many_attempts`, `password_changed`), `clientIp`, `userId` when known, `during` (`enable` or `disable`) outside login |
| `mfa rate limited` | warn | `clientIp` |
| `recovery code used` | warn | `userId`, `remaining` |
| `mfa setup started` / `mfa enabled` / `mfa disabled` | info | `userId` |
| `mfa disable rejected` | warn | `reason` (`wrong_password`), `userId` |
| `mfa reset by admin` | warn | `userId` (from `bun run reset-mfa`) |
| `login failed` | warn | `email` (masked), `clientIp`, `reason` (`unknown_email` or `wrong_password`; the client always gets the same 401), `failures` in a row for this address, `lockedForSeconds` once it locks |
| `login locked` | warn | `email` (masked), `clientIp`, `retryAfterSeconds`: a sign-in refused by the per-account backoff |
| `breached password check unavailable` | warn | `error`: Have I Been Pwned didn't answer in 2 s; sign-up went ahead without the check |
| `login rate limited` | warn | `clientIp` |
| `token refreshed` | debug | `userId` |
| `refresh token reuse detected` | warn | `userId`; all of that user's sessions were revoked |
| `refresh rejected` | info | `reason` (`no_cookie`, `unknown_token`, `expired`) |
| `logged out` | info | `userId` when the token was known |
| `account deleted` | info | `userId` |
| `account deletion rejected` | warn | `reason` (`wrong_password` or `wrong_code` with `userId`, or `rate_limited` with `clientIp`) |
| `account deletion failed` | error | `userId`, `service` (host of the erase URL), `status` (`0` when unreachable); the account was kept |
| `unhandled error` | error | `route`, `error` |

`clientIp` honours `TRUST_PROXY` the same way the rate limiter does. Emails are masked as `u***@example.com`. Never logged: passwords, access and refresh tokens, the `Authorization` header, cookies, private keys and query strings.

In Docker the `json-file` driver keeps the logs, rotated at 10 MB × 3 files (`compose.yaml`).

## Checks

| Command | What it does |
| --- | --- |
| `bun test` | Runs the tests (in-memory database, generated key). |
| `bun run typecheck` | `tsc --noEmit` |
| `bun run lint` / `lint:fix` | Biome |

Husky runs Biome on commit. On push, it checks the branch name (see below) and runs typecheck and tests. GitHub Actions runs all three on every push to any branch and on every PR.

**Security** (`.github/workflows/security.yml`, on every PR, on push to `main` and weekly):

| Job | What it checks |
| --- | --- |
| `secrets (gitleaks)` | No secrets anywhere in the git history. |
| `dependencies (bun audit)` | No known vulnerabilities of moderate severity or above in the dependencies. One dev-only advisory is ignored; the reason is in Blob_infra's `reusable-security.yml`. |
| `codeql (…)` | Static analysis of the TypeScript and of the workflow files. Findings appear under the repo's **Security → Code scanning**. Skipped (not failed) where code scanning isn't available. |
| `image (trivy)` | Builds the Docker image and fails on HIGH or CRITICAL vulnerabilities that have a fix, or on secrets baked into the image. |

Dependabot (`.github/dependabot.yml`) opens weekly update PRs for dependencies, the base image and the GitHub Actions. It skips releases younger than 14 days. Each release gets an SBOM (`sbom.cdx.json`, CycloneDX) listing everything in the image.

**Static analysis** (`.github/workflows/static-analysis.yml`, on every PR and on push to `main`): Semgrep's security rules, plus actionlint, shellcheck, hadolint and Trivy misconfiguration checks for whichever workflows, scripts and Dockerfiles the repo has. What each covers and how to accept a finding: [Blob_infra](https://github.com/Blob-org/Blob_infra#what-static-analysis-runs-where).

## PR rules

The branch-name, PR, security and static-analysis checks are shared: each workflow here calls its version in [Blob_infra](https://github.com/Blob-org/Blob_infra#shared-workflows) pinned by commit SHA (Dependabot proposes a new release on its weekly run once it is 14 days old), so a check is changed there, not here. In branch protection they are named `pr-checks / labels`, `pr-checks / issue` and `branch-name / branch-name`.

`main` is protected: changes reach it only through a pull request, and these four checks must pass (admins included):

| Check | Requires |
| --- | --- |
| **Lint, typecheck, test** | `ci.yml` passes. |
| **branch-name** | The branch is named `<feat\|fix\|docs\|chore>/<issue number>-short-slug`, e.g. `feat/12-refresh-rotation`. This is also checked by the pre-push hook, so a wrongly named branch can't be pushed. Rename with `git branch -m`. |
| **labels** | At least one of `feature`, `enhancement`, `bug`, `documentation`; none of `wontfix`, `invalid`, `duplicate`. |
| **issue** | The PR references an open issue: `Closes #123` in the description, `#123` in the title, or the number in the branch name. The check tries each referenced number and passes on the first open issue. |

With Claude Code, asking to "ship this" or "open a PR" uses the `ship-pr` skill in `.claude/skills/`, which follows these rules.

## Releases

Pushing a version tag re-runs CI on the tagged commit and, if it passes, publishes a GitHub release with notes grouped by PR label (`.github/release.yml`):

```bash
git switch main && git pull
git tag v1.0.0 && git push origin v1.0.0
```

A tag with a suffix such as `v1.1.0-beta.1` becomes a pre-release.

## Known limitations

- The per-IP rate limiter and the count of wrong MFA codes per `mfaToken` are in memory: they reset on restart and aren't shared between instances. The per-account login backoff is in SQLite.
- Only one signing key at a time. To rotate, the JWKS would need to serve the old and new public keys for one access-token lifetime.
