import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "windows_update_monitor.py"
SPEC = importlib.util.spec_from_file_location("windows_update_monitor", SCRIPT)
monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(monitor)


WIN10_HTML = """
<html><body>
<h2>Windows 10 release history</h2>
<h3>Version 22H2 (OS build 19045)</h3>
<table><thead><tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr></thead>
<tbody>
<tr><td>General Availability Channel</td><td>2026-11 B</td><td>2026-11-10</td><td>19045.7846</td><td><a href="https://support.microsoft.com/help/5131096">KB5131096</a></td></tr>
<tr><td>General Availability Channel</td><td>2026-11 OOB</td><td>2026-11-13</td><td>19045.7850</td><td><a href="https://support.microsoft.com/help/5136493">KB5136493</a></td></tr>
<tr><td>General Availability Channel</td><td>2026-10 B</td><td>2026-10-13</td><td>19045.7807</td><td></td></tr>
</tbody></table>
</body></html>
"""

WIN11_HTML = """
<html><body>
<h3>Version 26H2 (OS build 26300)</h3>
<table><tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>General Availability Channel</td><td>2026-11 D</td><td>2026-11-19</td><td>26300.10075</td><td><a href="https://support.microsoft.com/help/5132057">KB5132057</a></td></tr>
</table>
</body></html>
"""

SERVER_HTML = """
<html><body>
<h3>Windows Server 2022 (OS build 20348)</h3>
<table><tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>LTSC</td><td>2026-11 OOB</td><td>2026-11-13</td><td>20348.5873</td><td><a href="https://support.microsoft.com/help/5136487">KB5136487</a></td></tr>
</table>
<h4>Calendar year 2026</h4>
<table><tr><th>Month</th><th>Update type</th><th>Type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>November</td><td>2026.11 B</td><td>Hotpatch</td><td>2026-11-10</td><td>20348.5860</td><td><a href="https://support.microsoft.com/help/5131000">KB5131000</a></td></tr>
</table>
</body></html>
"""


class HtmlParsingTests(unittest.TestCase):
    def test_windows10_release_rows_extract_kb_build_date_and_heading(self):
        source = {"source_id": "windows10", "product_family": "Windows 10", "url": "https://learn.microsoft.com/windows10"}
        records = monitor.parse_release_html(WIN10_HTML, source)
        self.assertEqual(len(records), 2)  # Row without a KB is intentionally skipped.
        self.assertEqual(records[0]["product"], "Windows 10")
        self.assertEqual(records[0]["version"], "22H2")
        self.assertEqual(records[0]["os_base_build"], "19045")
        self.assertEqual(records[0]["build"], "19045.7846")
        self.assertEqual(records[0]["kb"], "KB5131096")
        self.assertEqual(records[0]["kb_url"], "https://support.microsoft.com/help/5131096")

    def test_version_context_in_paragraph_is_associated_with_following_table(self):
        html = """<html><body>
        <h2>Windows 10 release history</h2>
        <p>Version <span>22H2</span> (OS build <strong>19045</strong>)</p>
        <table><tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
        <tr><td>GA</td><td>2026-11 B</td><td>2026-11-10</td><td>19045.7846</td><td><a href="https://support.microsoft.com/help/5131096">KB5131096</a></td></tr>
        </table></body></html>"""
        source = {"source_id": "windows10", "product_family": "Windows 10", "url": "https://example.invalid"}
        records = monitor.parse_release_html(html, source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["version"], "22H2")
        self.assertEqual(records[0]["os_base_build"], "19045")
        self.assertEqual(records[0]["version_source"], "section_heading")

    def test_missing_version_heading_uses_transparent_build_family_fallback(self):
        html = """<html><body><h2>Windows 10 release history</h2>
        <table><tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
        <tr><td>GA</td><td>2026-11 B</td><td>2026-11-10</td><td>19045.7846</td><td><a href="https://support.microsoft.com/help/5131096">KB5131096</a></td></tr>
        </table></body></html>"""
        source = {"source_id": "windows10", "product_family": "Windows 10", "url": "https://example.invalid"}
        records = monitor.parse_release_html(html, source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["version"], "Build-19045")
        self.assertEqual(records[0]["os_base_build"], "19045")
        self.assertEqual(records[0]["version_source"], "build_family_fallback")

    def test_windows11_release_version(self):
        source = {"source_id": "windows11", "product_family": "Windows 11", "url": "https://learn.microsoft.com/windows11"}
        records = monitor.parse_release_html(WIN11_HTML, source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["version"], "26H2")
        self.assertEqual(records[0]["build"], "26300.10075")

    def test_windows_server_hotpatch_table_uses_previous_os_build_heading(self):
        source = {"source_id": "windows_server", "product_family": "Windows Server", "url": "https://learn.microsoft.com/server"}
        records = monitor.parse_release_html(SERVER_HTML, source)
        self.assertEqual(len(records), 2)
        self.assertEqual({item["product"] for item in records}, {"Windows Server 2022"})
        hotpatch = next(item for item in records if item["kb"] == "KB5131000")
        self.assertEqual(hotpatch["update_kind"], "Hotpatch")
        self.assertEqual(hotpatch["version"], "2022")

    def test_windows10_ltsc_heading_uses_parenthetical_version(self):
        source = {"source_id": "windows10", "product_family": "Windows 10", "url": "https://learn.microsoft.com/windows10"}
        product, version, base_build = monitor.extract_product_version(source, "Version 2021 (21H2) (OS build 19044)")
        self.assertEqual(product, "Windows 10")
        self.assertEqual(version, "21H2")
        self.assertEqual(base_build, "19044")

    def test_no_kb_build_table_is_not_treated_as_kb_update(self):
        html = """<h3>Version 22H2 (OS build 19045)</h3><table>
        <tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
        <tr><td>GA</td><td>Feature</td><td>2026-11-20</td><td>19045.8000</td><td></td></tr></table>"""
        source = {"source_id": "windows10", "product_family": "Windows 10", "url": "https://example.invalid"}
        self.assertEqual(monitor.parse_release_html(html, source), [])


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.candidate_db = {"candidates": {
            "a": {
                "candidate_id": "candidate-x86",
                "review_classification": "unverified",
                "sources": [{"issue_number": 4569, "os_build_hints": ["19045.7846"]}],
            },
            "b": {
                "candidate_id": "candidate-x64",
                "sources": [{"issue_number": 4540, "os_build_hints": ["19045.7807"]}],
            },
        }}
        self.index = monitor.build_candidate_index(self.candidate_db)

    def test_exact_build_match_is_distinct_from_newer_same_family(self):
        exact = monitor.correlate_candidates({"build": "19045.7846"}, self.index)
        self.assertEqual([x["candidate_id"] for x in exact["exact_os_build_matches"]], ["candidate-x86"])
        self.assertNotIn("candidate-x86", {x["candidate_id"] for x in exact["newer_builds_same_family"]})
        self.assertIn("candidate-x64", {x["candidate_id"] for x in exact["newer_builds_same_family"]})
        newer = monitor.correlate_candidates({"build": "19045.7850"}, self.index)
        self.assertEqual(newer["exact_os_build_matches"], [])
        self.assertEqual({x["candidate_id"] for x in newer["newer_builds_same_family"]}, {"candidate-x86", "candidate-x64"})

    def test_different_build_family_does_not_correlate(self):
        result = monitor.correlate_candidates({"build": "26100.33828"}, self.index)
        self.assertEqual(result["exact_os_build_matches"], [])
        self.assertEqual(result["newer_builds_same_family"], [])

    def test_known_windows_product_context_prevents_cross_product_build_match(self):
        db = {"candidates": {
            "a": {
                "candidate_id": "win11-candidate",
                "sources": [{"issue_number": 4550, "os_build_hints": ["26100.33828"], "os_releases": ["Windows 11"]}],
            }
        }}
        index = monitor.build_candidate_index(db)
        server = monitor.correlate_candidates({"product": "Windows Server 2025", "build": "26100.33828"}, index)
        win11 = monitor.correlate_candidates({"product": "Windows 11", "build": "26100.33828"}, index)
        self.assertEqual(server["exact_os_build_matches"], [])
        self.assertEqual(len(win11["exact_os_build_matches"]), 1)


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "windows-updates.json"
        self.report = self.root / "windows-update-report.json"
        self.candidates = self.root / "compatibility-candidates.json"
        self.candidates.write_text(json.dumps({"candidates": {
            "a": {"candidate_id": "candidate-x86", "sources": [{"issue_number": 4569, "os_build_hints": ["19045.7846"]}]}
        }}), encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_initial_baseline_does_not_raise_old_kbs_as_new_alerts(self):
        pages = {"win10": WIN10_HTML}
        source = {"source_id": "windows10", "product_family": "Windows 10", "url": "win10"}
        report = monitor.run_monitor(
            fetcher=lambda url: pages[url], database_path=self.db, report_path=self.report,
            candidates_path=self.candidates, sources=[source],
            now=datetime(2026, 11, 30, 0, 0, tzinfo=timezone.utc),
        )
        self.assertTrue(report["initial_baseline"])
        self.assertEqual(report["new_update_count"], 0)
        self.assertEqual(report["baseline_records_added"], 2)
        db = json.loads(self.db.read_text(encoding="utf-8"))
        self.assertEqual(db["update_count"], 2)
        exact = next(item for item in db["updates"].values() if item["kb"] == "KB5131096")
        self.assertEqual(exact["candidate_correlations"]["exact_os_build_matches"][0]["candidate_id"], "candidate-x86")

    def test_following_run_reports_only_new_records(self):
        source = {"source_id": "windows10", "product_family": "Windows 10", "url": "win10"}
        monitor.run_monitor(
            fetcher=lambda url: WIN10_HTML, database_path=self.db, report_path=self.report,
            candidates_path=self.candidates, sources=[source],
            now=datetime(2026, 11, 30, 0, 0, tzinfo=timezone.utc),
        )
        revised_html = WIN10_HTML.replace("19045.7850", "19045.7851").replace(
            "<tr><td>General Availability Channel</td><td>2026-11 OOB</td>",
            "<tr><td>General Availability Channel</td><td>2026-11 OOB</td>",
        )
        new_html = revised_html.replace(
            "</tbody></table>",
            '<tr><td>General Availability Channel</td><td>2026-11 D</td><td>2026-11-20</td><td>19045.7900</td><td><a href="https://support.microsoft.com/help/5137000">KB5137000</a></td></tr></tbody></table>',
        )
        report = monitor.run_monitor(
            fetcher=lambda url: new_html, database_path=self.db, report_path=self.report,
            candidates_path=self.candidates, sources=[source],
            now=datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc),
        )
        self.assertFalse(report["initial_baseline"])
        self.assertEqual(report["new_update_count"], 1)
        self.assertEqual(report["revised_update_count"], 1)
        self.assertEqual(report["new_updates"][0]["kb"], "KB5137000")
        self.assertEqual(report["new_updates"][0]["candidate_correlations"]["newer_builds_same_family"][0]["candidate_id"], "candidate-x86")

    def test_page_parse_failure_does_not_overwrite_existing_database(self):
        self.db.write_text('{"schema_version":1,"initialized":true,"updates":{"keep":{}}}', encoding="utf-8")
        before = self.db.read_text(encoding="utf-8")
        source = {"source_id": "bad", "product_family": "Windows 10", "url": "bad"}
        with self.assertRaises(RuntimeError):
            monitor.run_monitor(
                fetcher=lambda url: "<html><body>structure changed</body></html>",
                database_path=self.db, report_path=self.report, candidates_path=self.candidates,
                sources=[source],
            )
        self.assertEqual(self.db.read_text(encoding="utf-8"), before)

    def test_failure_report_is_written_without_overwriting_database(self):
        self.db.write_text('{"schema_version":1,"initialized":true,"updates":{"keep":{}}}', encoding="utf-8")
        before = self.db.read_text(encoding="utf-8")
        report = monitor.write_failure_report(RuntimeError("test parse failure"), self.report)
        self.assertEqual(report["status"], "failed")
        self.assertFalse(report["database_written"])
        self.assertEqual(self.db.read_text(encoding="utf-8"), before)
        saved_report = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(saved_report["error"], "test parse failure")


if __name__ == "__main__":
    unittest.main()
