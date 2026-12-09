# Sample — Windows Update Report v1.3.2

The first run after upgrading a v1.3.1 database should include:

- `status: success`
- `parser_migration: true`
- `reclassified_update_count`: the count of historical Windows 10 rows moved to their correct release headings
- `retired_legacy_record_count`: legacy grouped rows no longer retained as active records
- `source_results[].version_counts`: per-source counts grouped by the release version labels identified from Microsoft Learn

For Windows 10, look for separate groups such as `22H2`, `21H2`, `21H1`, `20H2`, `1909`, `1903`, `1809`, `1709`, or `1607` when those sections are present on the Microsoft page. The precise set depends on the page's current support/history contents.

The migration should not emit hundreds of old KBs as `new_updates`. Old release dates at or before the existing database's `last_checked` date are treated as recovered historical records. New releases dated after that baseline can still be reported as new.

This report is still metadata-only: exact OS Build matches do not prove `termsrv.dll` changes or RDP Wrapper failure.
