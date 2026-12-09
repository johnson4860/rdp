# RDP Monitor v1.3.2

## Fixed
- Extended Microsoft Learn version-heading detection to recognize numeric Windows release headings such as `Version 1809` and `Version 1607`, in addition to `20H2` / `21H2`.
- Fixed Windows 10 release-table association that caused multiple later historical tables to inherit the preceding `20H2` label.

## Safety and data integrity
- Added a Windows 10 page-integrity guard: if one parsed version unexpectedly captures at least 70% of all records across three or more build families, the run fails before writing the historical database.
- Added a one-time parser revision migration for existing v1.3.1 `windows-updates.json` databases.
- The migration rebuilds only the Windows 10 slice from the corrected Microsoft source, preserves `first_seen` / `revision_history` where records can be mapped by KB and Build, and records reclassification details in the report.
- Historical rows recovered during migration are not reported as newly released KBs.
- Windows 11 and Windows Server database records are retained and merged normally.
- The monitor still does not download or install updates and never modifies `rdpwrap.ini`.

## Report additions
- `parser_migration`
- `reclassified_update_count`
- `reclassified_updates`
- `retired_legacy_record_count`
- Source-level `version_count` and `version_counts`

## Validation
- 17 Windows Update Monitor unit tests pass locally.
- Includes regression coverage for paragraph-based numeric version headings, Windows 10 parser mis-association detection, and v1.3.1 database migration without false new-update alerts.
- Python compile check and package integrity check are performed before delivery.
- Live fetch from GitHub Actions remains required to verify the current Microsoft HTML response in the user's environment.
