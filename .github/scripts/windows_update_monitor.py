#!/usr/bin/env python3
"""Microsoft Windows release-history monitor for the RDP compatibility project.

Reads public Microsoft Learn release-history tables, stores KB/build history,
and correlates official OS builds with upstream RDP Wrapper candidate metadata.
It does not install updates, download binaries, or modify rdpwrap.ini.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

WINDOWS_UPDATES_PATH = Path("windows-updates.json")
WINDOWS_REPORT_PATH = Path("windows-update-report.json")
CANDIDATES_PATH = Path("compatibility-candidates.json")

SOURCES = [
    {
        "source_id": "windows10",
        "product_family": "Windows 10",
        "url": "https://learn.microsoft.com/en-us/windows/release-health/release-information",
    },
    {
        "source_id": "windows11",
        "product_family": "Windows 11",
        "url": "https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information",
    },
    {
        "source_id": "windows_server",
        "product_family": "Windows Server",
        "url": "https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info",
    },
]

DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
BUILD_RE = re.compile(r"\b(\d{4,6}\.\d{1,8})\b")
KB_RE = re.compile(r"\bKB\s*(\d{6,8})\b", re.IGNORECASE)
OS_BASE_RE = re.compile(r"OS\s+build\s+(\d{4,6})", re.IGNORECASE)
VERSION_RE = re.compile(
    r"\bVersion\s+([0-9]{2,4}H[12]|[0-9]{4})(?:\s*\(([0-9]{2,4}H[12]|[0-9]{4})\))?",
    re.IGNORECASE,
)
# Microsoft Learn has rendered some release labels as paragraphs/inline content
# instead of semantic h2-h6 elements. Capture explicit version/build text outside
# tables too, while avoiding unrelated prose such as the page title.
VERSION_CONTEXT_RE = re.compile(
    r"(?:\bVersion\s+(?:[0-9]{2,4}H[12]|[0-9]{4})(?:\s*\([^)]*\))?"
    r"|\bWindows\s+Server\s+(?:20\d{2}|,?\s*version\s*[0-9]{2,4}H[12]))"
    r"(?:\s*\(\s*OS\s+build\s+\d{4,6}\s*\))?",
    re.IGNORECASE,
)
SERVER_YEAR_RE = re.compile(r"\bWindows\s+Server\s+(20\d{2})\b", re.IGNORECASE)
SERVER_AC_RE = re.compile(r"\bWindows\s+Server\s*,?\s*version\s*([0-9]{2,4}H[12])\b", re.IGNORECASE)


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent), delete=False) as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        temp_name = handle.name
    Path(temp_name).replace(path)


def normalize_text(value: str) -> str:
    return " ".join((value or "").replace("\xa0", " ").split())


class ReleaseTableParser(HTMLParser):
    """Small stdlib-only parser for Microsoft Learn's rendered HTML tables."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.heading_buffer: list[str] | None = None
        self.last_heading = ""
        self.version_heading = ""
        self.outside_text: list[str] = []
        self.tables: list[dict] = []
        self.table: dict | None = None
        self.row: list[dict] | None = None
        self.cell: dict | None = None
        self.anchor: dict | None = None

    def handle_starttag(self, tag: str, attrs):
        attr = dict(attrs)
        tag = tag.lower()
        if tag in {"h1", "h2", "h3", "h4", "h5", "h6"} and self.table is None:
            self.heading_buffer = []
        elif tag == "table" and self.table is None:
            self.table = {"heading": self.last_heading, "version_heading": self.version_heading, "rows": []}
        elif tag == "tr" and self.table is not None:
            self.row = []
        elif tag in {"th", "td"} and self.row is not None:
            self.cell = {"text": [], "links": []}
        elif tag == "a" and self.cell is not None:
            href = attr.get("href")
            if href:
                self.anchor = {"href": href, "text": []}

    def handle_data(self, data: str):
        if self.heading_buffer is not None:
            self.heading_buffer.append(data)
        # Keep nearby text outside table cells. In the live Learn page the
        # "Version XXHn (OS build N)" label may be a paragraph rather than h3.
        if self.table is None and data.strip():
            self.outside_text.append(data)
            context = normalize_text(" ".join(self.outside_text[-120:])[-2500:])
            matches = list(VERSION_CONTEXT_RE.finditer(context))
            if matches:
                self.version_heading = matches[-1].group(0)
        if self.cell is not None:
            self.cell["text"].append(data)
            if self.anchor is not None:
                self.anchor["text"].append(data)

    def handle_endtag(self, tag: str):
        tag = tag.lower()
        if tag == "a" and self.anchor is not None:
            self.anchor["text"] = normalize_text("".join(self.anchor["text"]))
            self.cell["links"].append(self.anchor)
            self.anchor = None
        elif tag in {"th", "td"} and self.cell is not None and self.row is not None:
            self.cell["text"] = normalize_text("".join(self.cell["text"]))
            self.row.append(self.cell)
            self.cell = None
        elif tag == "tr" and self.row is not None and self.table is not None:
            if self.row:
                self.table["rows"].append(self.row)
            self.row = None
        elif tag == "table" and self.table is not None:
            self.tables.append(self.table)
            self.table = None
        elif tag in {"h1", "h2", "h3", "h4", "h5", "h6"} and self.heading_buffer is not None:
            self.last_heading = normalize_text("".join(self.heading_buffer))
            if is_version_heading(self.last_heading):
                self.version_heading = self.last_heading
            self.heading_buffer = None


def is_version_heading(heading: str) -> bool:
    if not heading:
        return False
    return bool(OS_BASE_RE.search(heading) or SERVER_YEAR_RE.search(heading) or SERVER_AC_RE.search(heading) or VERSION_RE.search(heading))


def extract_product_version(source: dict, heading: str) -> tuple[str, str, str | None]:
    """Return product, release version label, and OS build family from a section heading."""
    product_family = source["product_family"]
    if product_family == "Windows Server":
        year = SERVER_YEAR_RE.search(heading)
        ac = SERVER_AC_RE.search(heading)
        if year:
            product = f"Windows Server {year.group(1)}"
            version = year.group(1)
        elif ac:
            product = "Windows Server"
            version = ac.group(1).upper()
        else:
            product = "Windows Server"
            version = "unknown"
    else:
        product = product_family
        version_match = VERSION_RE.search(heading)
        version = (version_match.group(2) or version_match.group(1)).upper().replace(" ", "") if version_match else "unknown"

    base_match = OS_BASE_RE.search(heading)
    os_base_build = base_match.group(1) if base_match else None
    return product, version, os_base_build


def find_header_index(headers: list[str], *names: str) -> int | None:
    lowered = [normalize_text(item).casefold() for item in headers]
    for name in names:
        try:
            return lowered.index(name.casefold())
        except ValueError:
            continue
    return None


def parse_release_html(html: str, source: dict) -> list[dict]:
    parser = ReleaseTableParser()
    parser.feed(html)
    records: dict[str, dict] = {}

    for table in parser.tables:
        if not table["rows"]:
            continue
        headers = [cell["text"] for cell in table["rows"][0]]
        date_idx = find_header_index(headers, "Availability date")
        build_idx = find_header_index(headers, "Build")
        kb_idx = find_header_index(headers, "KB article")
        if date_idx is None or build_idx is None or kb_idx is None:
            continue

        servicing_idx = find_header_index(headers, "Servicing option")
        update_idx = find_header_index(headers, "Update type")
        kind_idx = find_header_index(headers, "Type")
        heading = table.get("version_heading") or table.get("heading") or ""
        product, version, os_base_build = extract_product_version(source, heading)

        for row in table["rows"][1:]:
            def cell_text(index: int | None) -> str:
                if index is None or index >= len(row):
                    return ""
                return normalize_text(row[index]["text"])

            release_date = cell_text(date_idx)
            build_raw = cell_text(build_idx)
            kb_raw = cell_text(kb_idx)
            date_match = DATE_RE.search(release_date)
            build_match = BUILD_RE.search(build_raw)
            kb_match = KB_RE.search(kb_raw)
            if not (date_match and build_match and kb_match):
                continue

            kb = f"KB{kb_match.group(1)}"
            build = build_match.group(1)
            row_base_build = build.split(".", 1)[0]
            # The Build column is authoritative for the numeric OS build family.
            # If the page omits an explicit version label, retain the update with
            # a transparent fallback label instead of aborting the entire run.
            version_source = "section_heading"
            record_version = version
            if record_version == "unknown":
                record_version = f"Build-{row_base_build}"
                version_source = "build_family_fallback"
            if kb_idx >= len(row):
                continue
            kb_links = []
            for link in row[kb_idx].get("links", []):
                if KB_RE.search(link.get("text", "")):
                    href = link.get("href", "")
                    if href.startswith("/"):
                        href = "https://support.microsoft.com" + href
                    elif href.startswith("//"):
                        href = "https:" + href
                    if href.startswith("https://"):
                        kb_links.append(href)
            kb_url = kb_links[0] if kb_links else f"https://support.microsoft.com/help/{kb_match.group(1)}"

            record = {
                "product": product,
                "version": record_version,
                "version_source": version_source,
                "os_base_build": os_base_build or row_base_build,
                "build": build,
                "kb": kb,
                "release_date": date_match.group(1),
                "servicing_option": cell_text(servicing_idx),
                "update_type": cell_text(update_idx),
                "update_kind": cell_text(kind_idx),
                "kb_url": kb_url,
                "source_url": source["url"],
                "source_id": source["source_id"],
                "source_heading": heading,
            }
            record_key = update_key(record)
            previous = records.get(record_key)
            if previous is None or (record["update_kind"] and not previous["update_kind"]):
                records[record_key] = record

    return list(records.values())


def validate_source_records(source: dict, records: list[dict]) -> dict:
    """Reject obviously mis-grouped page data before it can pollute the history DB."""
    if not records:
        raise RuntimeError(f"No KB/build release rows were parsed from {source['url']}.")

    version_counts = Counter(record.get("version", "unknown") for record in records)
    if source.get("source_id") == "windows10" and len(records) >= 100:
        dominant_version, dominant_count = version_counts.most_common(1)[0]
        dominant_records = [record for record in records if record.get("version") == dominant_version]
        build_families = {
            (record.get("build", "").split(".", 1)[0])
            for record in dominant_records
            if record.get("build")
        }
        # In the December 2026 Learn layout the old parser assigned all headings
        # after 20H2 (1607, 1809, 1903, etc.) to 20H2. A single section owning
        # most rows across many unrelated build families is a strong drift signal.
        if dominant_count >= len(records) * 0.70 and len(build_families) >= 3:
            raise RuntimeError(
                "Windows 10 release rows appear to be assigned to one version heading: "
                f"{dominant_version} contains {dominant_count}/{len(records)} rows across "
                f"{len(build_families)} OS build families. The page heading association may have changed; "
                "the existing database was not overwritten."
            )

    return {
        "version_counts": dict(sorted(version_counts.items())),
        "version_count": len(version_counts),
    }


def update_key(record: dict) -> str:
    """Stable key: product + release version + KB. Build changes become revisions."""
    return "|".join(part.casefold() for part in (record.get("product", ""), record.get("version", ""), record.get("kb", "")))


def fetch_html(url: str) -> str:
    request = Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; johnson4860-rdp-update-monitor/1.3.2; +https://github.com/johnson4860/rdp)",
        "Accept": "text/html,application/xhtml+xml",
    })
    try:
        with urlopen(request, timeout=45) as response:
            content_type = (response.headers.get("Content-Type") or "").casefold()
            if "html" not in content_type and "text" not in content_type:
                raise RuntimeError(f"Microsoft source returned unexpected content type: {content_type or 'unknown'}")
            body = response.read()
            charset = response.headers.get_content_charset() or "utf-8"
            html = body.decode(charset, errors="replace")
            if len(html) < 1000:
                raise RuntimeError(f"Microsoft source returned an unexpectedly short page ({len(html)} bytes): {url}")
            return html
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"Microsoft release source HTTP {exc.code}: {url}; {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Unable to reach Microsoft release source {url}: {exc}") from exc


def load_existing_database(path: Path = WINDOWS_UPDATES_PATH) -> tuple[dict, bool]:
    if not path.exists():
        return {
            "schema_version": 2,
            "parser_revision": 2,
            "source_authority": "Microsoft Learn",
            "initialized": False,
            "last_checked": None,
            "updates": {},
        }, True
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Cannot read {path}: {exc}") from exc
    if data.get("schema_version") not in (1, 2) or not isinstance(data.get("updates"), dict):
        raise RuntimeError(f"Unsupported {path} schema; expected schema_version 1 or 2 and an updates object.")
    data.setdefault("initialized", True)
    data.setdefault("updates", {})
    data.setdefault("parser_revision", 1)
    return data, False


def load_candidate_database(path: Path = CANDIDATES_PATH) -> dict:
    if not path.exists():
        return {"candidates": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Cannot read {path}: {exc}") from exc
    if not isinstance(data.get("candidates", {}), dict):
        raise RuntimeError(f"{path} does not contain a candidates object.")
    return data


def numeric_build(value: str) -> tuple[int, ...] | None:
    if not re.fullmatch(r"\d+(?:\.\d+)+", value or ""):
        return None
    return tuple(int(part) for part in value.split("."))


def build_candidate_index(candidate_db: dict) -> list[dict]:
    """Index OS Build hints with the issue source that actually supplied each hint."""
    indexed = []
    for candidate in (candidate_db.get("candidates") or {}).values():
        candidate_id = candidate.get("candidate_id") or (candidate.get("sha256", "")[:16])
        evidence_by_build: dict[str, dict] = {}
        for source in candidate.get("sources", []):
            source_hints = [str(value).strip() for value in (source.get("os_build_hints") or [])]
            issue_number = source.get("issue_number")
            os_releases = [str(value).strip() for value in (source.get("os_releases") or []) if str(value).strip()]
            for build in source_hints:
                if numeric_build(build):
                    evidence = evidence_by_build.setdefault(build, {"issue_numbers": set(), "os_releases": set()})
                    if str(issue_number or "").isdigit():
                        evidence["issue_numbers"].add(int(issue_number))
                    evidence["os_releases"].update(os_releases)
        # Top-level hints are supported for forward compatibility, but have no source context.
        for value in candidate.get("os_build_hints", []) or []:
            build = str(value).strip()
            if numeric_build(build):
                evidence_by_build.setdefault(build, {"issue_numbers": set(), "os_releases": set()})
        for build, evidence in sorted(evidence_by_build.items()):
            indexed.append({
                "candidate_id": candidate_id,
                "os_build_hint": build,
                "issue_numbers": sorted(evidence["issue_numbers"]),
                "os_releases": sorted(evidence["os_releases"]),
                "review_classification": candidate.get("review_classification", "unverified"),
            })
    return indexed


def candidate_product_matches(product: str, os_releases: list[str]) -> bool:
    """Avoid linking known Windows 10/11/Server contexts across product families."""
    labels = [label.casefold() for label in os_releases if label]
    if not labels:
        return True
    product_lower = (product or "").casefold()
    if product_lower.startswith("windows server"):
        year_match = re.search(r"20\d{2}", product_lower)
        server_labels = [label for label in labels if "windows server" in label]
        if not server_labels:
            return not any("windows 10" in label or "windows 11" in label for label in labels)
        if not year_match:
            return True
        year = year_match.group(0)
        return any(not re.search(r"20\d{2}", label) or year in label for label in server_labels)
    if product_lower.startswith("windows 10"):
        if any("windows 10" in label for label in labels):
            return True
        if any("windows 11" in label or "windows server" in label for label in labels):
            return False
    if product_lower.startswith("windows 11"):
        if any("windows 11" in label for label in labels):
            return True
        if any("windows 10" in label or "windows server" in label for label in labels):
            return False
    return True


def correlate_candidates(record: dict, candidate_index: list[dict]) -> dict:
    exact_matches = []
    newer_same_family = []
    update_build = numeric_build(record.get("build", ""))
    for evidence in candidate_index:
        if not candidate_product_matches(record.get("product", ""), evidence.get("os_releases", [])):
            continue
        candidate_build_text = evidence["os_build_hint"]
        candidate_build = numeric_build(candidate_build_text)
        if not candidate_build:
            continue
        match = None
        if candidate_build_text == record.get("build"):
            match = {
                "candidate_id": evidence["candidate_id"],
                "candidate_os_build": candidate_build_text,
                "issue_numbers": evidence["issue_numbers"],
                "review_classification": evidence["review_classification"],
                "match_type": "exact_os_build",
            }
            exact_matches.append(match)
        elif (
            update_build
            and len(update_build) >= 2
            and len(candidate_build) >= 2
            and update_build[0] == candidate_build[0]
            and update_build > candidate_build
        ):
            newer_same_family.append({
                "candidate_id": evidence["candidate_id"],
                "candidate_os_build": candidate_build_text,
                "issue_numbers": evidence["issue_numbers"],
                "review_classification": evidence["review_classification"],
                "match_type": "newer_build_same_family_only",
            })
    sort_key = lambda item: (item["candidate_id"], item["candidate_os_build"])
    return {
        "exact_os_build_matches": sorted(exact_matches, key=sort_key),
        "newer_builds_same_family": sorted(newer_same_family, key=sort_key),
    }


def merge_updates(
    existing: dict,
    fetched_records: list[dict],
    candidate_index: list[dict],
    checked_at: str,
    is_new_database: bool,
) -> tuple[dict, dict]:
    updates = existing.setdefault("updates", {})
    first_baseline = not existing.get("initialized", False) or is_new_database
    previous_checked = existing.get("last_checked") or ""
    previous_checked_date = previous_checked[:10]
    old_parser_revision = int(existing.get("parser_revision", 1) or 1)
    parser_migration = (not first_baseline and old_parser_revision < 2 and any(
        item.get("source_id") == "windows10" for item in fetched_records
    ))

    new_events: list[dict] = []
    revised_events: list[dict] = []
    reclassified_events: list[dict] = []
    retired_legacy_count = 0

    def apply_existing(incoming: dict, current: dict) -> dict:
        changed_fields = [
            field for field in (
                "build", "release_date", "update_type", "update_kind",
                "servicing_option", "kb_url", "source_heading", "version_source",
            )
            if (current.get(field) or "") != (incoming.get(field) or "")
        ]
        stored = dict(current)
        stored.update(incoming)
        stored["first_seen"] = current.get("first_seen", checked_at)
        stored["revision_history"] = list(current.get("revision_history") or [])
        if changed_fields:
            stored["revision_history"].append({
                "observed_at": checked_at,
                "previous": {field: current.get(field) for field in changed_fields},
                "updated": {field: incoming.get(field) for field in changed_fields},
            })
            stored["last_seen_change"] = checked_at
            revised_events.append({
                "key": update_key(incoming),
                "kb": incoming["kb"],
                "product": incoming["product"],
                "version": incoming["version"],
                "changed_fields": changed_fields,
                "previous_build": current.get("build"),
                "current_build": incoming.get("build"),
            })
        else:
            stored["last_seen_change"] = current.get("last_seen_change", checked_at)
        return stored

    if parser_migration:
        # v1.3.1 used a paragraph-heading pattern that missed numeric Windows 10
        # release headings (1607/1809/1903...). Rebuild only the Windows 10 slice
        # from the now-correct authoritative scrape, while preserving timestamps
        # wherever the old KB/build can be mapped unambiguously.
        old_windows10 = {
            key: record for key, record in updates.items()
            if record.get("source_id") == "windows10"
        }
        old_by_signature: dict[tuple[str, str, str], list[tuple[str, dict]]] = defaultdict(list)
        for old_key, old_record in old_windows10.items():
            signature = (
                old_record.get("product", ""),
                old_record.get("kb", ""),
                old_record.get("build", ""),
            )
            old_by_signature[signature].append((old_key, old_record))

        rebuilt_windows10: dict[str, dict] = {}
        consumed_old_keys: set[str] = set()
        migrated_signatures: dict[tuple[str, str, str], dict] = {}
        windows10_records = [item for item in fetched_records if item.get("source_id") == "windows10"]

        for incoming in windows10_records:
            key = update_key(incoming)
            current = old_windows10.get(key)
            if current is not None:
                rebuilt_windows10[key] = apply_existing(incoming, current)
                consumed_old_keys.add(key)
                continue

            signature = (incoming.get("product", ""), incoming.get("kb", ""), incoming.get("build", ""))
            prior_candidates = [
                (old_key, old_record)
                for old_key, old_record in old_by_signature.get(signature, [])
                if old_key not in consumed_old_keys
            ]
            prior = prior_candidates[0][1] if len(prior_candidates) == 1 else migrated_signatures.get(signature)
            stored = dict(incoming)
            stored["first_seen"] = (prior or {}).get("first_seen", checked_at)
            stored["last_seen_change"] = (prior or {}).get("last_seen_change", checked_at)
            stored["revision_history"] = list((prior or {}).get("revision_history") or [])
            rebuilt_windows10[key] = stored

            if prior_candidates and len(prior_candidates) == 1:
                old_key, old_record = prior_candidates[0]
                consumed_old_keys.add(old_key)
                migrated_signatures[signature] = old_record
                reclassified_events.append({
                    "from_key": old_key,
                    "to_key": key,
                    "from_version": old_record.get("version"),
                    "to_version": incoming.get("version"),
                    "kb": incoming.get("kb"),
                    "build": incoming.get("build"),
                    "release_date": incoming.get("release_date"),
                    "reason": "release_version_heading_reclassified",
                })
            elif signature in migrated_signatures:
                reclassified_events.append({
                    "from_key": "legacy_windows10_group",
                    "to_key": key,
                    "from_version": "20H2_or_previous_parser_group",
                    "to_version": incoming.get("version"),
                    "kb": incoming.get("kb"),
                    "build": incoming.get("build"),
                    "release_date": incoming.get("release_date"),
                    "reason": "duplicate_release_row_reclassified",
                })
            elif previous_checked_date and incoming.get("release_date", "") <= previous_checked_date:
                # Older rows that v1.3.1 collapsed or overwrote are part of the
                # existing history, not newly released updates.
                reclassified_events.append({
                    "from_key": "legacy_windows10_group",
                    "to_key": key,
                    "from_version": "20H2_or_previous_parser_group",
                    "to_version": incoming.get("version"),
                    "kb": incoming.get("kb"),
                    "build": incoming.get("build"),
                    "release_date": incoming.get("release_date"),
                    "reason": "historical_row_recovered_during_parser_migration",
                })
            else:
                new_events.append(stored.copy())

        retired_legacy_count = len(set(old_windows10) - consumed_old_keys)
        for old_key in list(updates):
            if updates[old_key].get("source_id") == "windows10":
                del updates[old_key]
        updates.update(rebuilt_windows10)

        # The Windows 11 and Windows Server parsers did not require the Windows 10
        # numeric-heading migration; merge their records by the existing stable key.
        remaining_records = [item for item in fetched_records if item.get("source_id") != "windows10"]
    else:
        remaining_records = fetched_records

    for incoming in remaining_records:
        key = update_key(incoming)
        current = updates.get(key)
        if current is None:
            stored = dict(incoming)
            stored.update({
                "first_seen": checked_at,
                "last_seen_change": checked_at,
                "revision_history": [],
            })
            if not first_baseline:
                new_events.append(stored.copy())
            updates[key] = stored
        else:
            updates[key] = apply_existing(incoming, current)

    # Correlation metadata is derived from the current candidate DB each run.
    for key, record in updates.items():
        record["candidate_correlations"] = correlate_candidates(record, candidate_index)

    existing["schema_version"] = 2
    existing["parser_revision"] = 2
    existing["source_authority"] = "Microsoft Learn"
    existing["initialized"] = True
    existing["last_checked"] = checked_at
    existing["update_count"] = len(updates)

    for event in new_events:
        event["candidate_correlations"] = updates[update_key(event)].get("candidate_correlations", {})

    report = {
        "schema_version": 2,
        "generated_at": checked_at,
        "initial_baseline": first_baseline,
        "parser_migration": parser_migration,
        "reclassified_update_count": len(reclassified_events),
        "reclassified_updates": reclassified_events,
        "retired_legacy_record_count": retired_legacy_count,
        "baseline_records_added": len(fetched_records) if first_baseline else 0,
        "new_update_count": len(new_events),
        "revised_update_count": len(revised_events),
        "updates_observed_this_run": len(fetched_records),
        "database_update_count": len(updates),
        "new_updates": new_events,
        "revised_updates": revised_events,
        "exact_candidate_match_count": sum(
            1 for record in updates.values()
            if record.get("candidate_correlations", {}).get("exact_os_build_matches")
        ),
        "newer_same_family_candidate_match_count": sum(
            1 for record in updates.values()
            if record.get("candidate_correlations", {}).get("newer_builds_same_family")
        ),
        "latest_updates_by_product_version": latest_updates_by_product_version(list(updates.values())),
    }
    return existing, report


def latest_updates_by_product_version(records: list[dict]) -> list[dict]:
    latest: dict[tuple[str, str], dict] = {}
    for record in records:
        key = (record.get("product", ""), record.get("version", ""))
        current = latest.get(key)
        if current is None or (record.get("release_date", ""), numeric_build(record.get("build", "")) or ()) > (
            current.get("release_date", ""), numeric_build(current.get("build", "")) or ()
        ):
            latest[key] = record
    return sorted(latest.values(), key=lambda item: (item.get("product", ""), item.get("version", "")))


def build_markdown_report(report: dict, source_results: list[dict]) -> str:
    lines = [
        "## Microsoft Windows Update Monitor (v1.3.2)",
        "",
        f"- Microsoft sources fetched: `{len(source_results)}`",
        f"- Update rows observed this run: `{report['updates_observed_this_run']}`",
        f"- Historical update records stored: `{report['database_update_count']}`",
        f"- Parser revision: `{2}`",
        f"- New update records: `{report['new_update_count']}`",
        f"- Revised existing records: `{report['revised_update_count']}`",
        f"- Records with exact Candidate OS Build matches: `{report['exact_candidate_match_count']}`",
        f"- Records with newer Build in same family as a Candidate: `{report['newer_same_family_candidate_match_count']}`",
        "",
    ]
    if report["initial_baseline"]:
        lines.extend([
            "> Initial baseline run: existing Microsoft history was imported without raising historical KBs as new-update alerts. Future newly observed KB records will be reported as new.",
            "",
        ])
    if report.get("parser_migration"):
        lines.extend([
            "> Parser migration: historical Windows 10 rows were reclassified using the corrected numeric release headings. These recovered historical rows were not raised as new KB alerts.",
            "",
        ])

    lines.extend([
        "### Latest update by product / release version",
        "",
        "| Product | Version | Release date | OS Build | KB | Update type |",
        "|---|---|---|---|---|---|",
    ])
    for record in report.get("latest_updates_by_product_version", []):
        lines.append(
            f"| {record.get('product', '')} | {record.get('version', '')} | {record.get('release_date', '')} | "
            f"`{record.get('build', '')}` | [{record.get('kb', '')}]({record.get('kb_url', '')}) | "
            f"{record.get('update_type') or record.get('update_kind') or '—'} |"
        )

    lines.extend(["", "### New updates detected", ""])
    if report.get("new_updates"):
        for record in sorted(report["new_updates"], key=lambda item: (item.get("release_date", ""), item.get("product", "")), reverse=True):
            lines.append(
                f"- **{record['product']} {record['version']}** — {record['release_date']} — "
                f"Build `{record['build']}` — [{record['kb']}]({record['kb_url']})"
            )
            correlations = record.get("candidate_correlations", {})
            for match in correlations.get("exact_os_build_matches", []):
                issues = ", ".join(f"#{number}" for number in match.get("issue_numbers", [])) or "no issue number"
                lines.append(f"  - Exact OS Build match to Candidate `{match['candidate_id']}` ({issues}); metadata match only, not compatibility verification.")
            for match in correlations.get("newer_builds_same_family", []):
                issues = ", ".join(f"#{number}" for number in match.get("issue_numbers", [])) or "no issue number"
                lines.append(f"  - Newer Build in same OS build family as Candidate `{match['candidate_id']}` ({issues}); possible update relevance only.")
    else:
        lines.append("No newly observed KB records in this run.")

    lines.extend(["", "### Revised records", ""])
    if report.get("revised_updates"):
        for event in report["revised_updates"]:
            changed = ", ".join(event["changed_fields"])
            lines.append(
                f"- **{event['product']} {event['version']} {event['kb']}** — changed: {changed}; "
                f"Build `{event.get('previous_build') or 'unknown'}` → `{event.get('current_build') or 'unknown'}`"
            )
    else:
        lines.append("No existing KB records were revised.")

    lines.extend(["", "### Source checks", ""])
    for source in source_results:
        lines.append(
            f"- [{source['source_id']}]({source['url']}) — {source['record_count']} KB/build record(s), "
            f"{source.get('version_count', 0)} release version group(s) parsed"
        )
    lines.extend([
        "",
        "### Interpretation and safety",
        "",
        "- Microsoft Learn OS Build is not treated as a `termsrv.dll` file version.",
        "- Exact Build matching only means the Candidate's reported OS Build equals Microsoft's release Build.",
        "- Same-family Build matching is a review hint only; it does not prove that the update changes `termsrv.dll` or breaks RDP Wrapper.",
        "- This monitor only reads public release information. It does not install updates, download update packages, edit Candidate INI content, or modify `rdpwrap.ini`.",
    ])
    return "\n".join(lines) + "\n"


def run_monitor(
    fetcher=fetch_html,
    database_path: Path = WINDOWS_UPDATES_PATH,
    report_path: Path = WINDOWS_REPORT_PATH,
    candidates_path: Path = CANDIDATES_PATH,
    sources: list[dict] | None = None,
    now: datetime | None = None,
) -> dict:
    now = now or utc_now()
    checked_at = iso_utc(now)
    sources = sources or SOURCES
    fetched_records = []
    source_results = []
    for source in sources:
        try:
            html = fetcher(source["url"])
            records = parse_release_html(html, source)
            if not records:
                raise RuntimeError(
                    f"No KB/build release rows were parsed from {source['url']}. "
                    "The Microsoft page structure may have changed; existing database was not overwritten."
                )
            source_integrity = validate_source_records(source, records)
        except Exception as exc:
            source_results.append({
                "source_id": source["source_id"],
                "url": source["url"],
                "status": "failed",
                "error": str(exc),
            })
            failure = RuntimeError(f"Microsoft source {source['source_id']} failed: {exc}")
            failure.source_results = source_results
            raise failure from exc
        fetched_records.extend(records)
        source_results.append({
            "source_id": source["source_id"],
            "url": source["url"],
            "status": "success",
            "record_count": len(records),
            "version_count": source_integrity["version_count"],
            "version_counts": source_integrity["version_counts"],
            "version_fallback_count": sum(
                1 for record in records if record.get("version_source") == "build_family_fallback"
            ),
        })

    # Deduplicate rows across page tables without losing a distinct release version.
    by_key: dict[str, dict] = {}
    for record in fetched_records:
        key = update_key(record)
        current = by_key.get(key)
        if current is None or (record.get("update_kind") and not current.get("update_kind")):
            by_key[key] = record
    fetched_records = list(by_key.values())

    existing, is_new_database = load_existing_database(database_path)
    candidate_db = load_candidate_database(candidates_path)
    candidate_index = build_candidate_index(candidate_db)
    merged, report = merge_updates(existing, fetched_records, candidate_index, checked_at, is_new_database)
    report["status"] = "success"
    report["source_results"] = source_results
    report["candidate_index_count"] = len(candidate_index)
    report["sources"] = [dict(source) for source in sources]

    atomic_write_json(database_path, merged)
    atomic_write_json(report_path, report)

    markdown = build_markdown_report(report, source_results)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary_file:
            summary_file.write(markdown)
    print(markdown)
    print(f"Saved {len(merged['updates'])} Microsoft update record(s).")
    return report


def write_failure_report(error: Exception, report_path: Path = WINDOWS_REPORT_PATH) -> dict:
    """Write diagnostics without touching the historical Windows update database."""
    report = {
        "schema_version": 2,
        "status": "failed",
        "generated_at": iso_utc(utc_now()),
        "initial_baseline": False,
        "database_written": False,
        "error": str(error),
        "source_results": getattr(error, "source_results", []),
        "note": "No windows-updates.json changes were made because not all Microsoft sources could be parsed successfully.",
    }
    atomic_write_json(report_path, report)
    markdown = [
        "## Microsoft Windows Update Monitor (v1.3.2)",
        "",
        "- Status: **FAILED**",
        f"- Error: `{str(error)}`",
        "- Historical database was not overwritten.",
        "",
        "### Source checks",
        "",
    ]
    for source in report["source_results"]:
        markdown.append(f"- `{source.get('source_id', 'unknown')}` — {source.get('status', 'unknown')}: {source.get('error', source.get('record_count', ''))}")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary_file:
            summary_file.write("\n".join(markdown) + "\n")
    return report


def main() -> int:
    try:
        report = run_monitor()
    except Exception as exc:
        write_failure_report(exc)
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    print(
        "Windows Update Monitor completed: "
        f"{report['updates_observed_this_run']} observed, "
        f"{report['new_update_count']} new, "
        f"{report['revised_update_count']} revised."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
