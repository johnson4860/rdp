# v1.3 sample — Microsoft Build correlation

This is a focused example based on the current uploaded Candidate database and Microsoft Learn's published Windows 10 release-history rows (checked 2026-11-30). It is not a live output from the user's GitHub Actions run.

| Microsoft Windows 10 22H2 release | OS Build | KB | Candidate relationship |
|---|---:|---|---|
| 2026-11 B | 19045.7846 | KB5131096 | Exact OS Build match to Candidate `9a5825a8120e53d5` from Issue #4569 |
| 2026-11 OOB | 19045.7850 | KB5136493 | Newer Build in the same OS build family as Candidate `9a5825a8120e53d5` |

The Candidate source reports OS Build `19045.7846`; this is distinct from its INI target version `10.0.19041.7811`.

Interpretation:
- The first row confirms only that the reported OS Build equals Microsoft's release Build for that KB.
- The second row is a same-build-family review hint because `19045.7850` is newer than `19045.7846`.
- Neither relationship proves that the KB modifies `termsrv.dll`, nor that RDP Wrapper does or does not work on that build.

Microsoft source: https://learn.microsoft.com/en-us/windows/release-health/release-information
