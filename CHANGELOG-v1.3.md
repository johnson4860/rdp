# RDP Monitor v1.3 — Windows Update Monitor

## Added
- Microsoft Learn Windows 10 release history monitor.
- Microsoft Learn Windows 11 release history monitor.
- Microsoft Learn Windows Server release history monitor (2016/2019/2022/2025 as listed by Microsoft).
- Extraction of product/version, servicing option, update type/kind, release date, OS Build, KB and KB URL.
- Persistent `windows-updates.json` database with first-observed time and revision history.
- `windows-update-report.json` with latest release overview, new KBs and revised records.
- Exact OS Build correlation between Microsoft release records and Candidate `os_build_hints`.
- Separate same-Build-family newer-update hint for human review.
- Baseline initialization that imports historical Microsoft rows without falsely alerting all historical KBs as new.
- Fail-safe parser behavior: empty/unrecognized Microsoft page data aborts the update step before overwriting the existing database.
- Standard-library-only implementation; no new Python package dependency or Microsoft Graph credential.

## Preserved
- v1.2.4 upstream GitHub Issue/Comment monitoring.
- Candidate content hashing and source history.
- Explicit `.x86` / `.x64` architecture detection and architecture-aware Production comparison.
- Existing `monitor-state.json`, `compatibility-candidates.json`, and `production-comparison.json` schema and role.
- Existing 6-hour schedule and `GITHUB_TOKEN` authentication for GitHub API.

## Safety boundaries
- No Windows Update download or installation.
- No client/customer PC polling or remote scan.
- No `termsrv.dll` version inference from OS Build.
- No automatic Candidate verification or promotion.
- No editing, merging, publishing or overwriting `rdpwrap.ini`.

## Validation
- 47 existing v1.2.4 tests pass.
- 11 new Windows Update Monitor tests pass.
- Total: 58 tests passed locally.
- Python syntax compilation passed.
- Live GitHub Actions fetch against Microsoft Learn still requires the user's first v1.3 workflow run; this development container had no direct DNS/network access.
