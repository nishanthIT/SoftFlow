# Security Scan: behavioral evidence and file formats

VirusTotal uses the server-side `VIRUSTOTAL_API_KEY` from `.env`. Each successful file lookup now retrieves `/files/{sha256}/behaviour_summary` and `/files/{sha256}/behaviours`. The UI, printable report, JSON export and PDF include available processes, commands, file/registry activity, network traffic and contacts, ATT&CK techniques, provider highlights and sandbox verdicts. Each observation retains its aggregate or sandbox source. Vendor antivirus results remain independent and are included in the PDF.

Optional behavior requests cannot erase successful antivirus results. Pending responses, HTTP 200 with `data:null`, missing reports, denied access, invalid credentials, rate limits, timeouts, malformed responses and service failures have explicit statuses. A 429 stops further optional requests and retains `Retry-After` when supplied. Pagination accepts only the same VirusTotal origin and file path, passes cursor parameters through the HTTP client, and stops after five pages of up to 40 reports. Available pages survive later failures. A new analysis retries the provider; completed exports remain retrieval-time snapshots. UI/PDF limits are labeled; JSON retains all retrieved fields.

Behavioral findings are never counted as antivirus votes. Provider detections or suspicious sandbox verdicts require review even when antivirus detections are below the configured threshold. Missing fields do not establish benign behavior. Existing Hybrid Analysis search, submission, polling and full-report handling remain intact.

## File formats and confidentiality

| Format | Local validation and inspection | Isolated execution |
|---|---|---|
| EXE | Existing x86/x64 PE checks, sections, imports, resources, strings and YARA | Existing sandbox execution |
| MSI | Compound-file header, bounded root directory lookup and Installer package CLSID; embedded strings and YARA | MSI package for Cuckoo/CAPE; fixed `msiexec.exe` guest command for Cuckoo 3 |
| BAT | Nonempty text checked in bounded chunks, Windows byte-oriented text or BOM-marked Unicode; script strings and YARA | BAT package for Cuckoo/CAPE; fixed `cmd.exe` guest command for Cuckoo 3 |

MSI inspection does not install the package, decompress embedded payloads, decode installer tables or verify Authenticode trust. BAT commands are static text until a sandbox supplies execution evidence. Product/version can be supplied through the existing software lookup fields. Missing runtime evidence remains partial; format support alone never qualifies a file for approval.

Both upload paths validate format contents as well as extensions. Worker recovery revalidates stored files and hashes. Original filenames stay in the workspace; external submissions use `sample.exe`, `sample.msi` or `sample.bat`. Hash lookup is allowed independently, but file submission still requires both `EXTERNAL_UPLOADS_ENABLED` and per-analysis consent. Sandbox package/command options are sent as API data to the isolated Windows guest; the application host never runs a sample, installer or script.

Provider compatibility was checked against VirusTotal's format-independent file API, Hybrid Analysis's published EXE/MSI/BAT reports, and the installed Cuckoo 3 submission/launch source. Actual execution still depends on provider account permissions, guest capabilities and file identification. Cuckoo may reject an unidentified format; that is preserved as an incomplete analysis, with no host fallback.

## AI explanation

“How AI Detection Works” describes the implemented signature rules. This application detects indicators of AI/LLM usage; it does not call a generative model to assess malware. Static provider/SDK/model markers, local sandbox DNS/HTTP evidence and captured inference API calls determine AI usage status. Confidence is an ordinal rule-based evidence level, not a calibrated probability. External antivirus and sandbox findings remain attributed to their providers and are separate from AI usage indicators. Malware classification continues to use the existing antivirus-count and evidence-coverage policy, with behavioral conflicts requiring review.

Display branding, API/report metadata, PDF headers/footers, export filenames and package metadata use Security Scan. Existing deployment service names, firewall tables and storage identities are retained for compatibility with installed infrastructure.

## Validation

Final results: 391 backend/launcher tests passed; 11 infrastructure-dependent or opt-in tests skipped. All 8 frontend unit tests, TypeScript checking, the production build, the new behavioral browser checks and the existing presentation browser suite passed. The existing FastAPI/Starlette test-client deprecation warning remains.

Backend and launcher tests use isolated databases, harmless structural file fixtures and explicit provider HTTP fixtures. Tests cover multipart/resumable uploads, all three static-analysis paths, guest-only launch settings, external-upload consent and filenames, behavioral categories and pagination, pending/error responses, report projection, AI explanation and readable PDF content. Browser fixtures cover the single dashboard action, upload choices, source attribution, behavioral statuses, report pages and desktop/mobile widths.

```sh
PYTHONPATH=backend .venv-local/bin/python -m pytest backend/tests scripts/tests -q --tb=short
cd frontend
npm run typecheck
npm test
NEXT_DIST_DIR=.next-validation npm run build
NEXT_DIST_DIR=.next-validation npm start -- --hostname 127.0.0.1 --port 3107
# From the repository root, against that isolated preview:
.venv-local/bin/python frontend/tests/behavior_browser.py
```

The Node test runner needs a Node build with TypeScript transform support. Validation used the already-installed Node 24.19.0 because the environment's default Node build lacks it. Browser checks use the already-installed Playwright and Chromium. No dependency was added.

Live checks on November 30, 2026 used only public hashes: the configured VirusTotal key returned HTTP 200 for the empty-file lookup and both behavior endpoints; Hybrid Analysis `/key/current` returned HTTP 200. The empty-file result contained 72 antivirus vendor entries, a null behavior summary and no individual sandbox reports. A public BAT hash with no available VirusTotal summary returned 404. No customer sample was uploaded and no live guest detonation was performed.

Sources: [VirusTotal behavior summary](https://docs.virustotal.com/reference/file-all-behaviours-summary), [individual reports](https://docs.virustotal.com/reference/get-all-behavior-reports-for-a-file), [behavior fields](https://docs.virustotal.com/reference/file-behaviour-summary), [file type independence](https://blog.virustotal.com/2014/), [Hybrid Analysis published submissions](https://hybrid-analysis.com/submissions/sandbox/files), [Microsoft Installer file identification](https://devblogs.microsoft.com/setup/identifying-windows-installer-file-types/).
