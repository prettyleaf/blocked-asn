#!/usr/bin/env python3
"""Build sing-box rulesets that upstream projects only publish for Mihomo.

`legiz-ru/sb-rule-sets` mirrors only `torrent-clients` out of the `other/`
directory of `legiz-ru/mihomo-rule-sets`, so `torrent-trackers`,
`torrent-websites` and `games-direct` have no `.srs` anywhere. This script
rebuilds them from the same upstream sources legiz-ru builds from, writes a
sing-box headless rule source JSON, and asks sing-box to compile it to `.srs`.

Mihomo `PROCESS-NAME-REGEX` has no sing-box counterpart: sing-box only offers
`process_name`, `process_path` and `process_path_regex`. Those entries are
rewritten into `process_path_regex` anchored at a path component boundary.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence


PI_HOLE_TORRENT_BLOCKLIST_URL = (
    "https://raw.githubusercontent.com/sakib-m/Pi-hole-Torrent-Blocklist/main"
)
LEGIZ_MIHOMO_RULE_SETS_URL = (
    "https://raw.githubusercontent.com/legiz-ru/mihomo-rule-sets/main/other"
)

DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_RETRIES = 4
USER_AGENT = (
    "blocked-asn-extra-ruleset-builder/1.0 "
    "(+https://github.com/legiz-ru/mihomo-rule-sets)"
)

# Binary rule-set format written into the .srs output. Version 2 is understood
# by sing-box 1.10 and newer; the source JSON must always declare it.
SRS_FORMAT_VERSION = 2

# Order in which headless rules are emitted, one rule per populated field.
# Rules inside a rule-set are OR-ed, fields inside one rule are AND-ed, so each
# field has to live in a rule of its own.
FIELD_ORDER = (
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "ip_cidr",
    "process_name",
    "process_path",
    "process_path_regex",
)

MIHOMO_FIELD_MAP = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain_suffix",
    "DOMAIN-KEYWORD": "domain_keyword",
    "DOMAIN-REGEX": "domain_regex",
    "PROCESS-NAME": "process_name",
    "PROCESS-PATH": "process_path",
    "PROCESS-PATH-REGEX": "process_path_regex",
    "IP-CIDR": "ip_cidr",
    "IP-CIDR6": "ip_cidr",
}

DOMAIN_RE = re.compile(
    r"^(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))+$"
)
PAYLOAD_ENTRY_RE = re.compile(r"^\s*-\s*(.+?)\s*$")
INLINE_COMMENT_RE = re.compile(r"\s+#.*$")
LEADING_FLAGS_RE = re.compile(r"^\(\?[a-zA-Z]+\)")
# A Mihomo process-name regex matches the executable name; on a full path that
# means it has to start at the beginning or right after a path separator.
PATH_COMPONENT_PREFIX = r"(?:^|[\\/])"

MAX_REPORTED_SKIPPED_LINES = 50


@dataclass(frozen=True)
class Ruleset:
    name: str
    url: str
    description: str
    parser: Callable[[str], "ParsedRuleset"]
    min_entries: int


@dataclass
class ParsedRuleset:
    entries: dict[str, list[str]] = field(default_factory=dict)
    skipped_lines: list[str] = field(default_factory=list)

    @property
    def entry_count(self) -> int:
        return sum(len(values) for values in self.entries.values())


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Build sing-box .srs rulesets for the Mihomo rule-providers that "
            "have no upstream sing-box build."
        )
    )
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--report-dir", required=True, type=Path)
    parser.add_argument("--sing-box", required=True, type=Path)
    parser.add_argument(
        "--only",
        action="append",
        default=[],
        help="Build only the named ruleset. May be repeated.",
    )
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    return parser.parse_args()


def make_request(url: str) -> urllib.request.Request:
    return urllib.request.Request(url, headers={"User-Agent": USER_AGENT})


def fetch_text(url: str, timeout_seconds: int, retries: int) -> str:
    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(
                make_request(url), timeout=timeout_seconds
            ) as response:
                return response.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt + 1 < retries:
                time.sleep(2**attempt)
    raise RuntimeError(f"Failed to download {url}: {last_error}")


def parse_domain_blocklist(body: str) -> ParsedRuleset:
    parsed = ParsedRuleset()
    domains: list[str] = []
    seen: set[str] = set()
    for raw_line in body.splitlines():
        line = raw_line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if not DOMAIN_RE.match(line):
            parsed.skipped_lines.append(raw_line.strip())
            continue
        if line in seen:
            continue
        seen.add(line)
        domains.append(line)
    if domains:
        parsed.entries["domain"] = sorted(domains)
    return parsed


def process_name_regex_to_path_regex(pattern: str) -> str:
    """Rewrite a Mihomo process-name regex into a sing-box process-path regex."""
    match = LEADING_FLAGS_RE.match(pattern)
    flags, body = (match.group(0), pattern[match.end() :]) if match else ("", pattern)
    return f"{flags}{PATH_COMPONENT_PREFIX}(?:{body})"


def parse_mihomo_classical_yaml(body: str) -> ParsedRuleset:
    parsed = ParsedRuleset()
    entries: dict[str, list[str]] = {}
    seen: dict[str, set[str]] = {}
    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "payload:":
            continue
        entry_match = PAYLOAD_ENTRY_RE.match(raw_line)
        if not entry_match:
            parsed.skipped_lines.append(stripped)
            continue
        entry = INLINE_COMMENT_RE.sub("", entry_match.group(1)).strip()
        if len(entry) >= 2 and entry[0] == entry[-1] and entry[0] in "'\"":
            entry = entry[1:-1]
        rule_type, separator, value = entry.partition(",")
        rule_type = rule_type.strip().upper()
        value = value.strip()
        if not separator or not value:
            parsed.skipped_lines.append(stripped)
            continue
        if rule_type == "PROCESS-NAME-REGEX":
            field_name = "process_path_regex"
            value = process_name_regex_to_path_regex(value)
        else:
            field_name = MIHOMO_FIELD_MAP.get(rule_type, "")
            if not field_name:
                raise RuntimeError(
                    f"Unsupported Mihomo rule type {rule_type!r} in line: {stripped}"
                )
        if field_name.endswith("_regex"):
            try:
                re.compile(value)
            except re.error as exc:
                raise RuntimeError(f"Invalid regex {value!r}: {exc}") from exc
        if value in seen.setdefault(field_name, set()):
            continue
        seen[field_name].add(value)
        entries.setdefault(field_name, []).append(value)
    parsed.entries = {
        field_name: entries[field_name]
        for field_name in FIELD_ORDER
        if entries.get(field_name)
    }
    return parsed


RULESETS: tuple[Ruleset, ...] = (
    Ruleset(
        name="torrent-trackers",
        url=f"{PI_HOLE_TORRENT_BLOCKLIST_URL}/all-torrent-trackers.txt",
        description="Pi-hole public torrent tracker blocklist",
        parser=parse_domain_blocklist,
        min_entries=100,
    ),
    Ruleset(
        name="torrent-websites",
        url=f"{PI_HOLE_TORRENT_BLOCKLIST_URL}/all-torrent-websites.txt",
        description="Pi-hole public torrent websites blocklist",
        parser=parse_domain_blocklist,
        min_entries=500,
    ),
    Ruleset(
        name="games-direct",
        url=f"{LEGIZ_MIHOMO_RULE_SETS_URL}/games-direct.yaml",
        description="legiz-ru games-direct classical ruleset",
        parser=parse_mihomo_classical_yaml,
        min_entries=50,
    ),
)
RULESETS_BY_NAME = {ruleset.name: ruleset for ruleset in RULESETS}


def build_headless_rules(entries: dict[str, list[str]]) -> list[dict[str, list[str]]]:
    return [
        {field_name: entries[field_name]}
        for field_name in FIELD_ORDER
        if entries.get(field_name)
    ]


def write_srs_source(path: Path, rules: list[dict[str, list[str]]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    source = {"version": SRS_FORMAT_VERSION, "rules": rules}
    path.write_text(json.dumps(source, indent=2) + "\n", encoding="utf-8")


def build_srs(sing_box: Path, source_json: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    command = [
        str(sing_box),
        "rule-set",
        "compile",
        "--output",
        str(output),
        str(source_json),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        if completed.stdout:
            print(completed.stdout, file=sys.stderr, end="")
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, end="")
        raise RuntimeError(f"sing-box failed to compile {source_json}")
    if not output.exists() or output.stat().st_size == 0:
        raise RuntimeError(f"sing-box produced no usable .srs for {source_json}")


def write_report(
    path: Path,
    ruleset: Ruleset,
    parsed: ParsedRuleset,
    output_json: Path,
    output_srs: Path,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "name": ruleset.name,
        "source_url": ruleset.url,
        "source_description": ruleset.description,
        "output_json": str(output_json),
        "output_srs": str(output_srs),
        "srs_format_version": SRS_FORMAT_VERSION,
        "entry_count": parsed.entry_count,
        "entry_counts_by_field": {
            field_name: len(values) for field_name, values in parsed.entries.items()
        },
        "skipped_line_count": len(parsed.skipped_lines),
        "skipped_lines": parsed.skipped_lines[:MAX_REPORTED_SKIPPED_LINES],
    }
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def build_ruleset(ruleset: Ruleset, args: argparse.Namespace) -> ParsedRuleset:
    body = fetch_text(ruleset.url, args.timeout_seconds, args.retries)
    parsed = ruleset.parser(body)
    if parsed.entry_count < ruleset.min_entries:
        raise RuntimeError(
            f"{ruleset.name}: {ruleset.url} yielded {parsed.entry_count} entries, "
            f"expected at least {ruleset.min_entries}"
        )

    output_json = args.output_dir / f"{ruleset.name}.json"
    output_srs = args.output_dir / f"{ruleset.name}.srs"
    write_srs_source(output_json, build_headless_rules(parsed.entries))
    build_srs(args.sing_box, output_json, output_srs)
    write_report(
        args.report_dir / f"{ruleset.name}-report.json",
        ruleset,
        parsed,
        output_json,
        output_srs,
    )

    fields = ", ".join(
        f"{field_name}={len(values)}" for field_name, values in parsed.entries.items()
    )
    print(f"Built {output_srs} from {ruleset.url} ({fields})", flush=True)
    if parsed.skipped_lines:
        print(
            f"{ruleset.name}: skipped {len(parsed.skipped_lines)} unparsable lines",
            flush=True,
        )
    return parsed


def select_rulesets(requested: Sequence[str]) -> list[Ruleset]:
    if not requested:
        return list(RULESETS)
    unknown = [name for name in requested if name not in RULESETS_BY_NAME]
    if unknown:
        raise RuntimeError(
            "Unknown ruleset(s): "
            + ", ".join(unknown)
            + ". Available: "
            + ", ".join(RULESETS_BY_NAME)
        )
    return [RULESETS_BY_NAME[name] for name in requested]


def main() -> int:
    args = parse_args()
    selected = select_rulesets(args.only)
    print(
        f"Building {len(selected)} ruleset(s) into {args.output_dir}",
        flush=True,
    )
    total_entries = 0
    for ruleset in selected:
        total_entries += build_ruleset(ruleset, args).entry_count
    print(
        f"Built {len(selected)} ruleset(s) with {total_entries} entries in total",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # pragma: no cover - top-level CLI guard
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
