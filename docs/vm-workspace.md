# Vulnerability Management workspace

The local launcher (`npm start`) builds the UI, applies Alembic migrations and reloads affected services. For an independently managed installation, apply `python -m alembic upgrade head` from `backend/` using the application's environment. Deploy the matching frontend, API, maintenance worker and Beat configuration together. Migration `0012` adds internal CVE work and history, `0013` adds runbook blocks and confirmations, and `0014` adds binary expiry and backfills known timestamps. Existing packages can qualify on the first maintenance tick. Migration `0015` adds the receipt index, exposure assessments and asset links. It defaults earlier records to **Not assessed**.

## Assign and follow up

1. Open **Global CVE Feed → Assign CVEs**. The searchable roster starts empty. Luna has a single workspace and no additional team membership table. The roster uses active, undeleted workspace members with `scan.view` and either `scan.execute` or `scan.manage`, including effective account overrides. Assigning requires `cves.assign` and access to each CVE. You can also use **Assign** or **Reassign** in a CVE detail panel.
2. Select available analysts. Pick individual rows, including rows on different pages, or use all unassigned results. Filters and scoring rules are shared with the feed. Rejected records stay outside triage. **Include assigned CVEs for reassignment** opts into changing existing owners.
3. Balance across priorities or select one or more analysts per band. The feed includes P4 and Pending. Unmapped bands retain their current owners. Review the count without a proposal and individual changes before confirming.
4. Previews are private to their creator. The database stores every proposed owner and previous owner version, including for results beyond page one. Newly arriving CVEs wait for another batch. A changed owner or newly rejected CVE blocks the entire confirmation and the UI requests a new preview. Unconfirmed previews expire after 30 minutes. A repeated confirmation of a committed batch returns its original count. Assignment history keeps the actual changes.
5. Use **My Assigned CVEs** to see your assignments, including when your role lacks `cves.view`. Only the current assignee can save results, workflow or asset links. A reassignment retains that work and invalidates pending saves from the old owner. The four checks are manual entries. No external queries or notifications are triggered. Changing workflow updates the event history. **Operations overview → Remediated CVEs** opens the current list. Reopening clears the current remediation timestamp while the event remains in history.

## CVE overview

Open **Operations overview → CVE overview** with both `dashboard.view` and `cves.view`. The dashboard uses the first time this workspace received each CVE (`global_cves.first_seen`). Refreshes, publication dates and subsequent edits leave that timestamp unchanged. The dashboard includes all received records, including rejected ones. The feed's default active view and assignment eligibility are unchanged.

- **Today** starts at midnight in `WORKSPACE_TIMEZONE` (default `Asia/Kolkata`). Last 7 and 30 days include today. Pick a date within a specific week to see Monday through Sunday. A specific month or year uses the calendar period. Both ends of a custom range are inclusive.
- Search the assignment directory, select **Assigned to me** or **Unassigned**, or click an analyst in the workload table. The roster retains current owners who are no longer eligible for new assignments. Each coverage row counts the same filtered CVEs once. A missing tool check belongs to **Not yet checked**.
- Select **All time → Not yet remediated** for the backlog, including CVEs with no work record. Use **Tool check** in the list to narrow it further. Choosing a CVE opens the same detail panel as the feed. Closing the panel returns to the filtered list.
- For **Internet-facing asset affected?**, choose **Yes** to record exposure immediately. Enter stable IDs or hostnames separated by commas or new lines. IDs are trimmed and compared case-insensitively. A Yes with no ID appears as **Asset details pending** and contributes only to the CVE count. Selecting **No** or **Not assessed** clears the current links on save. Changes keep the actor, timestamp and previous IDs in history.
- **Unique internet-facing assets affected** opens one row per identified asset with its linked CVEs. Choose **Not yet remediated** there to limit the links to current outstanding work. Remediation preserves the assessment and links.

## New Joiner Runbook

All signed-in members can read `/runbook` and confirm only their own access. Checking a box records confirmation and does not submit an access request. Super Admins can add, edit, move and change tracking. Stable block IDs retain progress across moves and temporarily disabling tracking. API startup inserts missing seed IDs from [runbook.json](../backend/app/runbook.json) and leaves existing rows untouched.

The 19 supplied sections include 14 access items. Additional software installations, Rambla for CIS, Vulnerability Advisory, Guideline and Runbook, and IT Organization Structure are references. The two network paths use UNC prefixes and can be copied directly.

**Authenticated verification is outstanding.** All 35 HTTPS links (34 distinct URLs) were compared with the source after repairing the malformed Markdown. The Teams distribution address is a separate mail link. Validate access under a company account for the following destinations.

| Sections | Destinations to verify |
| --- | --- |
| 1–4 | Citrix, ServiceNow request and incident records, Rapid7 Insight and CyCognito |
| 5–9 | Microsoft Security tenant, Azure PIM activation, Azure DevOps TCS-VMST, ServiceNow dashboard/catalog/tickets, CyberArk redirect and both Windows shares |
| 10–13 | Four Teams groups, mailing list membership, Artifactory, SonarQube, DevOps catalog and ticket, Software store. Cuckoo has no supplied URL. |
| 14–17 | SharePoint CIS wiki, both advisory document links and the IT organization PDF |
| 18–19 | SolarWinds and the two ServiceNow incident links |

Filter the runbook by **Super Admin review**. The guidelines link shares the advisory SOP document ID. Rapid7 and CyCognito share INC1878270. The first share spells the directory “Approved Software Repostroy”. The Azure App Request URL leads to an incident. The original destinations and spelling are retained for review.

## Upload storage

The browser uses `POST /api/uploads`, chunk PUTs and `POST /api/uploads/{id}/complete`. The multipart `POST /api/samples` route and resumable handler both call `uploads.persist` → `storage.put_file`. Backend settings come from [config.py](../backend/app/config.py), with process environment taking precedence over the root `.env`. [configure_local.py](../scripts/configure_local.py) configures local filesystem storage.

| Purpose | Resolved path in this checkout |
| --- | --- |
| Final package | `/home/n1sh/Luna/.local/storage/samples/<sha256>` |
| Temporary chunk | `/home/n1sh/Luna/.local/storage/uploads/<upload-id>/chunks/<offset>` |
| Unlinked assembly and worker scratch | `/home/n1sh/Luna/.local/work` |

`STORAGE_BACKEND=filesystem` uses `LOCAL_STORAGE_PATH`. `WORKER_TEMP_PATH` selects scratch space. Neither onboarding share is used. The standard [Compose configuration](../docker-compose.yml) with `STORAGE_BACKEND=minio` and `STORAGE_BUCKET=sentinel` uses `s3://sentinel/samples/` and `s3://sentinel/uploads/`. `MINIO_ENDPOINT` selects the object service. MinIO mounts `minio-data` at `/data`, and the API and workers mount `upload-work` at `/work` for scratch. Under the default project name these are `sentinelscan_minio-data` and `sentinelscan_upload-work`. Object storage manages the bytes under `/data` internally. Use the API for object inventory. The standard read-only API container has no mount for the local workstation's filesystem root.

Run these read-only checks from the repository root in the deployed environment. The location command prints only paths, backend, bucket and reserve. The dry run reads eligible package bytes to verify their hashes, including each object version.

```bash
PYTHONPATH=backend .venv-local/bin/python -m app.package_retention --location
PYTHONPATH=backend .venv-local/bin/python -m app.package_retention --dry-run
```

For Compose, inspect the live configuration and the actual mount sources, including any overrides.

```bash
docker compose exec -T api python -m app.package_retention --location
docker compose exec -T maintenance python -m app.package_retention --location
docker compose exec -T maintenance python -m app.package_retention --dry-run
docker inspect --format '{{.Name}} {{range .Mounts}}{{.Destination}} = {{.Source}} ({{.Name}}) {{end}}' $(docker compose ps -q api worker maintenance minio)
```

## Expiry and storage diagnostics

The existing `retention-expiration-check` runs every 60 seconds on the maintenance queue. A package qualifies at the recorded UTC upload time plus 72 hours. Normal scheduling adds at most 60 seconds before the next check, plus processing time. Active analyses, worker downtime, a backlog or storage errors can extend this. Failed deletions retry on the next check. The hourly cleanup retires staged chunks independently. Assessment results and reports keep their existing 168-hour policy. The 72-hour operation preserves assessment history, tickets, audit records, completed upload receipts and shared repositories.

- The latest successful upload of identical bytes refreshes the shared object's deadline. Reanalysis does not. For older data the migration uses the latest job with a submitted filename, falling back to the sample creation timestamp for linked legacy samples. File modification times never establish upload age.
- The worker checks the database link, storage key, byte count and SHA-256. Local objects must be regular files with no symlink or additional hard links. S3 requires version listing, reading and deletion. Mismatches and unclaimed files remain for review. Dry-run `review` entries identify sample IDs or object keys. `eligible` counts package keys and `reclaimable_bytes` sums verified payload bytes across versions. Allocated disk space can differ because of storage overhead.
- A successful deletion marks the package **Expired**. Reanalysis then requires a fresh upload. A retry after a missing file reconciles the marker without counting a second deletion. Search for `package_expiry` in maintenance logs for counts, bytes freed and failures, and `upload_storage_failed` in API logs for the stage, backend, error type and OS error code.
- The local check on 23 December 2026 found an empty storage root, zero sample, upload and assessment rows, about 468 GiB available and 5% inode use. The configured safety reserve is 1 GiB. Available logs contained no upload HTTP 507, disk-full, quota or permission error. The reported incident's cause remains unconfirmed. A full filesystem, quota, read-only or unwritable mount, or insufficient scratch capacity can all interrupt uploads. Chunks, the assembled temporary file and an atomic destination copy can overlap during finalization.

For the affected host, correlate the incident time and HTTP response with API and maintenance logs. Check both storage and scratch filesystems, the service account's quota and write permissions, and any bucket capacity or version policy. Use the paths from `--location` if they differ.

```bash
df -h .local/storage .local/work
df -i .local/storage .local/work
du -sh .local/storage .local/work
grep -aEi 'upload_storage_failed|package_expiry| 507 |ENOSPC|EDQUOT|EACCES|EROFS' .local/logs/{api,maintenance}.log
docker compose logs --since 24h api maintenance minio
```

## Verification on 23 December 2026

- Migration `0015` preserved an existing analyst, workflow, work version and Rapid7 result in the PostgreSQL upgrade test. SQLite and PostgreSQL integration tests compared each filtered count and tool cell with its underlying list. Receipt tests covered an old CVE updated today, the Kolkata midnight boundary and a daylight saving transition.
- The dashboard browser checks used a separate database. The analyst filter, stacked tool and workflow filters, shared assets X and Y, pending details, remediation, and mobile navigation passed. The all-time list was also checked with 452,955 synthetic CVEs, including a page change followed by a tool filter.
- The managed local app reached `0015`. All services reported running and the frontend health endpoint returned HTTP 200. At verification the workspace had 452,957 CVEs, including 354 first received on 23 December in Asia/Kolkata. The feed remained active during the update.
- The backend and launcher suites passed 460 tests, including clean and legacy PostgreSQL upgrades, overlapping confirmations, stale owners, saved checks after collection, remediation history and per-user runbook progress. Five opt-in large upload cases and one isolated PM2 case were skipped.
- The browser test used a production build and disposable PostgreSQL database at 1440 px and 390 px. Two selected analysts received four CVEs each with the 3/2 and 1/2 band split. The mapped test selected rows on two pages, left P3 unassigned, forced a stale owner conflict and confirmed the refreshed proposal. Saved tool checks, dashboard navigation, runbook confirmation, reorder, edit and insertion passed. Frontend unit tests, type checking and production build passed.
- Temporary package fixtures included 73-hour and 71-hour uploads. The dry run selected only the older eligible file. Repeating cleanup freed zero additional bytes and preserved assessment records. Tests also covered exact 72-hour expiry, shared content, a fresh upload after expiry, failed deletion, a crash after unlink, unclaimed objects, changed bytes, hard links and simulated S3 versions. Live S3/MinIO and authenticated company destinations remain unverified.
- At revision `0014` the local dry run found zero eligible files, zero failures and no unclaimed objects. Two successive minute checks finished successfully.
