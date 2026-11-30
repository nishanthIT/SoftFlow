# Security Operations & Asset Intelligence

The platform retains Security Scan (EXE/MSI/BAT, VirusTotal behavior, Hybrid Analysis and reports) and SSL Analysis. `/` is now the operations dashboard; `/security-scan` is the existing scan dashboard.

## Accounts and access

Set `SUPER_ADMIN_USERNAME` and `SUPER_ADMIN_PASSWORD` in the protected `.env`. Migration `0009` preserves historical users as inactive accounts. Startup seeds exactly one superadmin and synchronizes its scrypt password hash with `SUPER_ADMIN_PASSWORD`. The superadmin does not need an initial password change, and its password cannot be changed through the application. To change it, update `.env` and restart the app; existing superadmin sessions are then revoked. An unchanged password does not rewrite the hash or revoke sessions. The existing account username must match `SUPER_ADMIN_USERNAME`. Keep `.env` mode 0600 and out of source control. All other accounts still require a password change after creation or an administrator reset.

There is no registration endpoint. Administrators create users at `/admin`, manage reusable roles at `/roles`, and assign individual Allow/Deny overrides. Deny overrides take precedence over inherited role grants. Unknown permission keys and unregistered APIs/routes are denied. Superadmins, self-administration and grants above the acting administrator's authority are protected. User deletion deactivates the account and preserves historical attribution: the username and ID remain on historical records, while the password and sessions are removed.

Sessions are opaque random tokens stored only as hashes in the database. Each request reads the current account state and role permissions. Logout, password changes, resets, deactivation and deletion revoke sessions. Mutation requests require the session's `X-CSRF-Token`; browser writes also pass same-origin checks. Login and password attempts are rate-limited. SSE streams recheck session access throughout their lifetime.

Environment settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SUPER_ADMIN_USERNAME` | unset | Bootstrap account name |
| `SUPER_ADMIN_PASSWORD` | unset | Authoritative superadmin password, at least 12 characters; synchronized on startup |
| `SESSION_COOKIE_SECURE` | `true` | Send session cookies only over HTTPS |
| `SESSION_HOURS` | `12` | Absolute session lifetime (1–168 hours) |
| `SESSION_IDLE_MINUTES` | `60` | Idle timeout (5–1440 minutes) |
| `LOGIN_MAX_ATTEMPTS` | `10` | Account attempts per 15 minutes; IP limit is ten times this |

The native launcher serves HTTP. This private-LAN installation explicitly uses `SESSION_COOKIE_SECURE=false`, as requested, so login works at its existing IP address without buying a domain or certificate. HttpOnly cookies, SameSite=Strict, CSRF checks, session expiry and permission checks remain enabled. HTTP does not encrypt network traffic; keep this mode on a trusted private network. For a public deployment, use HTTPS and restore `SESSION_COOKIE_SECURE=true`. Forwarded client-IP headers are not trusted; the local proxy shares an IP throttle bucket. No provider secrets or passwords appear in API responses or client bundles.

## Ownership registry and requests

Migration `0010` creates normalized machine/domain ownership, complete before/after history, requests, contributions, subscriptions and notifications. Names are lowercase IDNA hostnames, without terminal dots; URL paths, IP addresses, ports and wildcards are rejected. Unique constraints prevent duplicate names. PostgreSQL transaction locks serialize changes to the same asset; version checks reject stale edits and stale verification with HTTP 409.

Registry forms require only a hostname/domain and at least one POC email. The owner-name input is removed; status, source/evidence and notes are optional. New records default to Unverified. Existing records and historical owner names remain intact.

Registry screens support partial search, POC-email/status filters, sorting, pagination, exact lookup, bulk paste and CSV/XLSX import/export. For files without headers, the first column is the asset name and all following columns contain its contact emails. Headers such as `Machine`, `Hostname`, `Domain`, `POC Email` and `Email 2` are recognized; legacy named columns remain readable. Optional named columns are `status`, `source` (or `evidence`) and `notes`. Multiple addresses may also share a quoted cell, separated by commas, semicolons or whitespace. CSV, semicolon-delimited files and tab-separated spreadsheet rows use the same parser. Full addresses such as `ext.user@rambold.com` are accepted without restricting email domains.

```csv
Machine,POC Email,Email 2
host-01,ext.user@rambold.com,team@example.com
host-02,ext.other@rambold.com,
```

Upload values take priority: an existing normalized asset is updated with the uploaded contact list, replacing the previous list rather than appending to it. Omitted or blank optional source/notes cells preserve existing metadata; fill these fields to replace them, or clear them through Edit. Changed contacts default to Unverified and clear the previous verification timestamp unless an authorized importer explicitly supplies Confirmed status. Unchanged rows are skipped. Every change records the previous/new values and uploader; import results report added, updated, unchanged and replaced-contact counts. Updating existing assets requires edit permission, and changing confirmed records also requires manage permission. These checks and the entire batch run in one transaction. Concurrent imports serialize per asset.

Imports are capped at 500 rows / 2 MiB. Invalid rows and duplicate names within one batch reject the batch with an error; existing stored names are updated. XLSX formulas and oversized expanded workbooks are rejected; exports neutralize spreadsheet formulas. Filtered exports are capped at 10,000 rows, with hostname/domain first and emails second. CSV templates are downloadable from both registries.

`Unknown`, `Unverified` and `Confirmed` distinguish missing ownership, supplied information and verified information. Confirmation requires a POC email and the module's `manage` permission; source/evidence remains optional. Changes to confirmed ownership also require `manage`. Deletion retains a tombstone and all history; adding the name again restores its identity with a new history event.

Ask the Team supports single/bulk requests, purpose, priority, timezone-aware deadlines and notes. A unique active-request key prevents duplicates; another requester subscribes to the existing request. Contributions remain proposals until verified. Verification requires `requests.manage` and the asset module's `manage`, compares the latest registry/request versions, records contributor and verifier, updates the registry, resolves the request and notifies subscribers in one transaction. Direct confirmation in the registry also resolves matching requests. Conflicting proposals remain visible; they never silently overwrite an owner.

Request lists, dashboard counts, activity and notification content are filtered by machine/domain view permission as well as request view permission. Historical usernames survive deletion/deactivation. Notification delivery is in-app only; no team emails are sent.

## Deployment and validation

Back up PostgreSQL and `.env` before updating an existing installation. Apply `alembic upgrade head` from `backend` using the existing environment and restart the API/workers/frontend. Both migrations are additive and forward-only; rollback requires a verified backup. Audit logs and ownership history are retained independently of the seven-day sample/report retention. The application exposes no audit modification API; DB administrators remain responsible for backups and storage-level access controls.

The repository includes tests for real session flows, CSRF, role boundaries, ownership imports/history, team conflicts/notifications, dashboard visibility and scan regressions. `backend/tests/test_platform_postgres.py` and `test_retention_postgres.py` use only disposable schemas in `RETENTION_TEST_DATABASE_URL`. Browser workflow checks in `frontend/tests/platform_browser.py` require a separate migrated test database and a private `PLATFORM_TEST_CONFIG`; they must never use production accounts. Existing behavioral/layout browser suites use an authenticated disposable storage state via `VERIFY_STORAGE_STATE`.

Provider reports remain subject to the configured API subscription, quotas and sandbox availability. External file submission still requires both the server policy and per-analysis consent. Uploaded files are never executed by the host. The AI explanation describes the actual deterministic indicator workflow; no generative assessment or confidence probability is invented.

The authentication middleware preserves the browser's host for redirects, including loopback IPs behind the native launcher. It disables Next's URL normalization for this purpose; see the [Next.js middleware URL flags](https://nextjs.org/docs/15/app/api-reference/file-conventions/middleware). Backend authorization remains authoritative regardless of client navigation.

Verification on November 30, 2026: 413 backend/launcher tests passed with the disposable PostgreSQL checks enabled; 6 optional infrastructure tests were skipped. Eight frontend unit tests and the production build passed. Browser checks covered real login and forced password change, user/role provisioning, registry imports/exports, verified team contributions, notifications, audit access, direct-route permission denials and mobile layouts. Existing behavioral and scan-layout suites also passed using clearly marked provider fixtures. No uploaded file was executed on the host.

The local installation was backed up to `.local/backups/before-platform-20261130T152726Z.dump`, migrated to `0010`, and restarted. API, frontend, analysis/SSL/maintenance workers, scheduler, PostgreSQL and Redis passed readiness checks. A live Chromium check verified the seeded account, Secure/HttpOnly/SameSite cookies, first-password enforcement, host-preserving redirects and logout. The bootstrap password was left unchanged for the user; no production test accounts or registry fixtures were created. Disposable test services, database and credentials were removed afterward.

## Principal modified files

- Backend: `app/auth.py`, `permissions.py`, `ownership.py`, `team_requests.py`, `operations.py`, plus `models.py`, `main.py`, `config.py`, `retention.py`, `uploads.py` and `ssl_checks.py`.
- Database: `migrations/versions/0009_auth_rbac.py` and `0010_ownership_workflows.py`.
- Frontend: authentication middleware/access helpers; account, ownership, request and operations components; corresponding app routes; navigation/layout/styles and scan/SSL action permission gates.
- Scan improvements: `vt_behavior.py`, `explainability.py`, provider/static/file-validation services, JSON/PDF reporting and behavioral/explanation components; see [behavioral analysis](behavioral-analysis.md).
- Tests: authentication, ownership, requests, dashboard/audit and PostgreSQL migration/concurrency suites; platform and scan browser checks; existing scanner, retention and launcher regressions.
- Configuration/documentation: `.env.example`, `README.md`, security/API guidance, and the native startup readiness check.

Superadmin exception: the environment-managed account signs in directly to the dashboard. Normal user password changes and initial/reset requirements remain enforced. Authentication tests cover environment password rotation, old-session revocation, unchanged-configuration idempotence and rejection of in-app superadmin password changes.

Ownership import simplification verified on November 30, 2026: 429 backend/launcher tests passed with PostgreSQL enabled, 6 optional tests skipped, and all 8 frontend unit tests passed. Production builds and real-browser checks cover the two-field forms, optional headers, multiple contacts, CSV/XLSX import/export, replacing existing machine/domain contacts, POC-email search, templates and mobile layout. Required-email validation also applies to manual API writes and bulk JSON/paste. No database migration or dependency was needed.

The ownership update is deployed locally. A live browser check verified environment-managed superadmin login over LAN HTTP, both forms with exactly two required fields, optional metadata, CSV templates, bulk entry and logout. Production registry records were not changed by verification. The disposable test services, database, credentials and session state were removed afterward.
