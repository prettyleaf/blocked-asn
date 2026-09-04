#!/usr/bin/env python3
"""Build Mihomo blocked-ASN rulesets from ASN source lists.

The source file in this repository is a `payload` of `IP-ASN,...` entries.
The default MetaCubeX method downloads per-ASN lists from meta-rules-dat.
The MaxMind-compatible method fetches announced prefixes from RIPE Stat and
merges provider-specific ranges for services that publish better source data.
Both methods write a plain CIDR `.list`, an intermediate ipcidr YAML file, and
ask Mihomo to convert that YAML into `.mrs`. When the sing-box options are
given, the same prefixes are also written as a sing-box headless rule source
and compiled into `.srs`.

The provider-specific source shape in the maxmind method follows the approach
used by:
https://github.com/123jjck/cdn-ip-ranges
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence


ASN_LINE_RE = re.compile(r"^\s*-\s*IP-ASN,(\d+)(?:\s*,[^\s#]+)?\s*(?:#.*)?$")
DEFAULT_ASN_BASE_URL = (
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/asn"
)
RIPE_ANNOUNCED_PREFIXES_URL = (
    "https://stat.ripe.net/data/announced-prefixes/data.json?resource={resource}"
)
AWS_IP_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
ORACLE_IP_RANGES_URL = "https://docs.oracle.com/iaas/tools/public_ip_ranges.json"
DIGITALOCEAN_GEO_CSV_URL = "https://digitalocean.com/geo/google.csv"
NETWORKSDB_ORG_NETWORKS_URL = "https://networksdb.io/api/org-networks"
TELEGRAM_STATIC_PREFIXES = ("5.28.192.0/18", "109.239.140.0/24", "2a0a:f280::/32")

# Binary rule-set format written into the .srs output. Version 2 is understood
# by sing-box 1.10 and newer; the source JSON must always declare it.
SRS_FORMAT_VERSION = 2

DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_WORKERS = 12
DEFAULT_RETRIES = 4
USER_AGENT = (
    "templates-blocked-asn-builder/2.0 "
    "(+https://github.com/123jjck/cdn-ip-ranges)"
)


@dataclass(frozen=True)
class PrefixEntry:
    cidr: str
    detail: str = ""


ProviderFetcher = Callable[[int, int], Sequence[PrefixEntry]]


@dataclass(frozen=True)
class ProviderEnrichment:
    name: str
    trigger_asns: frozenset[str]
    fetcher: ProviderFetcher
    description: str
    allow_empty: bool = False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Build blocked ASN .list and .mrs rulesets from MetaCubeX or "
            "MaxMind-compatible IP range sources."
        )
    )
    parser.add_argument(
        "--method",
        choices=("metacubex", "maxmind"),
        default="metacubex",
        help="Source method to use for resolving ASNs into CIDR prefixes.",
    )
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--generated-yaml", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--output-list", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--mihomo", required=True, type=Path)
    parser.add_argument(
        "--sing-box",
        type=Path,
        help="Path to a sing-box binary. Required to build the .srs output.",
    )
    parser.add_argument(
        "--output-srs",
        type=Path,
        help="Write a sing-box binary rule-set to this path.",
    )
    parser.add_argument(
        "--generated-srs-json",
        type=Path,
        help="Intermediate sing-box headless rule source for the .srs output.",
    )
    parser.add_argument(
        "--asn-base-url",
        default=DEFAULT_ASN_BASE_URL,
        help="Base URL for MetaCubeX ASxxxx.list files.",
    )
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    parser.add_argument(
        "--include-provider",
        action="append",
        choices=sorted(PROVIDER_ENRICHMENTS_BY_NAME),
        default=[],
        help=(
            "With --method maxmind, include a non-ASN provider enrichment "
            "explicitly. Currently useful for providers such as vercel that "
            "are not represented by IP-ASN rules in the source YAML."
        ),
    )
    parser.add_argument(
        "--disable-provider-enrichment",
        action="store_true",
        help="With --method maxmind, use only RIPE announced prefixes.",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Fail if the selected method returns no prefixes for any source ASN.",
    )
    args = parser.parse_args()
    srs_options = (args.sing_box, args.output_srs, args.generated_srs_json)
    if any(srs_options) and not all(srs_options):
        parser.error(
            "--sing-box, --output-srs and --generated-srs-json must be used together"
        )
    return args


def read_asns(path: Path) -> list[str]:
    asns: list[str] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        match = ASN_LINE_RE.match(line)
        if not match:
            continue
        asn = match.group(1)
        if asn in seen:
            continue
        seen.add(asn)
        asns.append(asn)

    if not asns:
        raise ValueError(f"No IP-ASN entries found in {path}")

    return asns


class MissingAsnListError(RuntimeError):
    def __init__(self, asn: str, url: str) -> None:
        super().__init__(f"MetaCubeX ASN list not found for AS{asn}: {url}")
        self.asn = asn
        self.url = url


def make_request(url: str) -> urllib.request.Request:
    return urllib.request.Request(url, headers={"User-Agent": USER_AGENT})


def urlopen_with_retries(
    request: urllib.request.Request,
    timeout_seconds: int,
    retries: int,
) -> urllib.response.addinfourl:
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            return urllib.request.urlopen(request, timeout=timeout_seconds)
        except urllib.error.HTTPError as exc:
            last_error = exc
            is_transient = exc.code in {408, 425, 429} or 500 <= exc.code <= 599
            if not is_transient or attempt == retries:
                raise
        except (
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            ConnectionError,
        ) as exc:
            last_error = exc
            if attempt == retries:
                raise

        sleep_seconds = min(2 ** (attempt - 1), 20)
        print(
            f"request retry {attempt}/{retries - 1} after error: {last_error}; "
            f"waiting {sleep_seconds}s",
            file=sys.stderr,
            flush=True,
        )
        time.sleep(sleep_seconds)

    raise RuntimeError("unreachable: retries exhausted") from last_error


def fetch_text(
    url_or_request: str | urllib.request.Request,
    timeout_seconds: int,
    retries: int,
) -> str:
    if isinstance(url_or_request, str):
        request = make_request(url_or_request)
        url = url_or_request
    else:
        request = url_or_request
        url = request.full_url

    try:
        with urlopen_with_retries(request, timeout_seconds, retries) as response:
            charset = response.headers.get_content_charset() or "utf-8"
            return response.read().decode(charset)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP error {exc.code} while fetching {url}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error while fetching {url}: {exc.reason}") from exc
    except (TimeoutError, socket.timeout) as exc:
        raise RuntimeError(f"Network timeout while fetching {url}: {exc}") from exc


def fetch_json(
    url_or_request: str | urllib.request.Request,
    timeout_seconds: int,
    retries: int,
) -> dict:
    url = url_or_request if isinstance(url_or_request, str) else url_or_request.full_url
    body = fetch_text(url_or_request, timeout_seconds, retries)
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON payload from {url}") from exc


def asn_list_url(base_url: str, asn: str) -> str:
    return f"{base_url.rstrip('/')}/AS{asn}.list"


def parse_metacubex_asn_list(asn: str, body: str) -> list[str]:
    prefixes: list[str] = []
    for line_number, line in enumerate(body.splitlines(), start=1):
        candidate = line.split("#", 1)[0].strip()
        if not candidate:
            continue
        try:
            prefixes.append(str(ipaddress.ip_network(candidate, strict=False)))
        except ValueError as exc:
            raise ValueError(
                f"Invalid prefix in AS{asn}.list at line {line_number}: {candidate}"
            ) from exc
    return prefixes


def fetch_metacubex_asn_prefixes(
    asn: str,
    base_url: str,
    timeout_seconds: int,
    retries: int,
) -> list[str]:
    url = asn_list_url(base_url, asn)
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/plain",
        },
    )

    try:
        body = fetch_text(request, timeout_seconds, retries)
    except RuntimeError as exc:
        cause = exc.__cause__
        if isinstance(cause, urllib.error.HTTPError) and cause.code == 404:
            raise MissingAsnListError(asn, url) from exc
        raise RuntimeError(
            f"Failed to fetch MetaCubeX list for AS{asn}: {exc}"
        ) from exc

    return parse_metacubex_asn_list(asn, body)


def normalize_resource_asn(asn: str) -> str:
    asn = asn.upper().strip()
    return asn if asn.startswith("AS") else f"AS{asn}"


def fetch_ripe_asn_prefixes(
    asn: str,
    timeout_seconds: int,
    retries: int,
) -> list[PrefixEntry]:
    resource = normalize_resource_asn(asn)
    url = RIPE_ANNOUNCED_PREFIXES_URL.format(resource=resource)
    payload = fetch_json(url, timeout_seconds, retries)
    prefixes: list[PrefixEntry] = []

    for entry in payload.get("data", {}).get("prefixes", []):
        prefix = entry.get("prefix")
        if prefix:
            prefixes.append(PrefixEntry(prefix))

    return prefixes


def fetch_aws_ranges(timeout_seconds: int, retries: int) -> Sequence[PrefixEntry]:
    raw = fetch_json(AWS_IP_RANGES_URL, timeout_seconds, retries)
    prefixes: list[PrefixEntry] = []

    for entry in raw.get("prefixes", []):
        prefix = entry.get("ip_prefix")
        if prefix:
            prefixes.append(PrefixEntry(prefix, entry.get("region", "")))

    for entry in raw.get("ipv6_prefixes", []):
        prefix = entry.get("ipv6_prefix")
        if prefix:
            prefixes.append(PrefixEntry(prefix, entry.get("region", "")))

    return prefixes


def fetch_oracle_ranges(timeout_seconds: int, retries: int) -> Sequence[PrefixEntry]:
    payload = fetch_json(ORACLE_IP_RANGES_URL, timeout_seconds, retries)
    prefixes: list[PrefixEntry] = []

    for region in payload.get("regions", []):
        region_name = region.get("region", "")
        for entry in region.get("cidrs", []):
            prefix = entry.get("cidr")
            if prefix:
                prefixes.append(PrefixEntry(prefix, region_name))

    return prefixes


def fetch_digitalocean_ranges(
    timeout_seconds: int,
    retries: int,
) -> Sequence[PrefixEntry]:
    body = fetch_text(DIGITALOCEAN_GEO_CSV_URL, timeout_seconds, retries)
    prefixes: list[PrefixEntry] = []

    for row in csv.reader(body.splitlines()):
        if not row:
            continue
        prefix = row[0].strip()
        if prefix:
            detail = row[2].strip() if len(row) > 2 else ""
            prefixes.append(PrefixEntry(prefix, detail))

    return prefixes


def fetch_telegram_static_ranges(
    _timeout_seconds: int,
    _retries: int,
) -> Sequence[PrefixEntry]:
    return [PrefixEntry(prefix, "static") for prefix in TELEGRAM_STATIC_PREFIXES]


def fetch_vercel_ranges(timeout_seconds: int, retries: int) -> Sequence[PrefixEntry]:
    api_key = os.environ.get("NETWORKSDB_API_KEY")
    if not api_key:
        raise RuntimeError("vercel: NETWORKSDB_API_KEY environment variable is not set")

    request = urllib.request.Request(
        NETWORKSDB_ORG_NETWORKS_URL,
        data=urllib.parse.urlencode({"id": "vercel-inc"}).encode("utf-8"),
        headers={
            "User-Agent": USER_AGENT,
            "X-Api-Key": api_key,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    payload_json = fetch_json(request, timeout_seconds, retries)

    prefixes: list[PrefixEntry] = []
    for entry in payload_json.get("results", []):
        prefix = entry.get("cidr")
        if prefix:
            prefixes.append(PrefixEntry(prefix))

    return prefixes


PROVIDER_ENRICHMENTS: tuple[ProviderEnrichment, ...] = (
    ProviderEnrichment(
        name="aws",
        trigger_asns=frozenset({"16509"}),
        fetcher=fetch_aws_ranges,
        description="AWS official ip-ranges.json",
    ),
    ProviderEnrichment(
        name="oracle",
        trigger_asns=frozenset({"31898", "6142", "20054", "54253"}),
        fetcher=fetch_oracle_ranges,
        description="Oracle official public_ip_ranges.json",
    ),
    ProviderEnrichment(
        name="digitalocean",
        trigger_asns=frozenset({"14061"}),
        fetcher=fetch_digitalocean_ranges,
        description="DigitalOcean Google geofeed CSV",
    ),
    ProviderEnrichment(
        name="telegram-static",
        trigger_asns=frozenset({"62041", "62014", "211157", "44907", "59930"}),
        fetcher=fetch_telegram_static_ranges,
        description="Telegram static prefixes used by cdn-ip-ranges",
    ),
    ProviderEnrichment(
        name="vercel",
        trigger_asns=frozenset(),
        fetcher=fetch_vercel_ranges,
        description="NetworksDB org-networks lookup for vercel-inc",
    ),
)
PROVIDER_ENRICHMENTS_BY_NAME = {
    enrichment.name: enrichment for enrichment in PROVIDER_ENRICHMENTS
}


def validate_prefix_entries(
    source_name: str,
    entries: Iterable[PrefixEntry],
) -> list[PrefixEntry]:
    result: list[tuple[PrefixEntry, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    seen: set[str] = set()
    duplicates: set[str] = set()

    for entry in entries:
        prefix = entry.cidr.strip()
        if not prefix:
            continue
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError as exc:
            raise RuntimeError(f"{source_name}: invalid prefix '{prefix}'") from exc

        canonical = str(network)
        if canonical in seen:
            duplicates.add(canonical)
            continue
        seen.add(canonical)
        result.append((PrefixEntry(canonical, entry.detail), network))

    if duplicates:
        sample = ", ".join(sorted(duplicates)[:10])
        print(
            f"{source_name}: removed {len(duplicates)} duplicate prefixes "
            f"(e.g. {sample})",
            file=sys.stderr,
            flush=True,
        )

    result.sort(key=lambda item: network_sort_key(item[1]))
    return [entry for entry, _ in result]


def network_sort_key(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> tuple[int, int, int]:
    return (network.version, int(network.network_address), network.prefixlen)


def collapse_prefixes(
    prefixes_by_source: dict[str, Sequence[PrefixEntry | str]],
) -> tuple[list[str], int, int]:
    ipv4_networks: set[ipaddress.IPv4Network] = set()
    ipv6_networks: set[ipaddress.IPv6Network] = set()

    for prefixes in prefixes_by_source.values():
        for entry in prefixes:
            prefix = entry.cidr if isinstance(entry, PrefixEntry) else entry
            network = ipaddress.ip_network(prefix, strict=False)
            if network.version == 4:
                ipv4_networks.add(network)
            else:
                ipv6_networks.add(network)

    raw_count = len(ipv4_networks) + len(ipv6_networks)
    collapsed_v4 = list(ipaddress.collapse_addresses(ipv4_networks))
    collapsed_v6 = list(ipaddress.collapse_addresses(ipv6_networks))
    collapsed = sorted([*collapsed_v4, *collapsed_v6], key=network_sort_key)
    return [str(network) for network in collapsed], raw_count, len(collapsed)


def write_list(path: Path, prefixes: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(prefixes) + "\n", encoding="utf-8")


def write_generated_yaml(
    path: Path,
    prefixes: list[str],
    asn_count: int,
    source_description: str,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Generated from mihomo/rule-sets/blocked-asn.yaml by combining",
        f"# {source_description}.",
        f"# Source ASNs: {asn_count}",
        f"# Generated prefixes: {len(prefixes)}",
        "payload:",
    ]
    lines.extend(f"  - {prefix}" for prefix in prefixes)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_srs_source(path: Path, prefixes: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    source = {
        "version": SRS_FORMAT_VERSION,
        "rules": [{"ip_cidr": prefixes}],
    }
    path.write_text(json.dumps(source, indent=2) + "\n", encoding="utf-8")


def write_metacubex_report(
    path: Path,
    source: Path,
    asn_base_url: str,
    generated_yaml: Path,
    output_list: Path,
    output: Path,
    generated_srs_json: Path | None,
    output_srs: Path | None,
    asns: list[str],
    prefixes_by_asn: dict[str, list[str]],
    missing_asn_urls: dict[str, str],
    raw_prefix_count: int,
    collapsed_prefix_count: int,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    missing_asns = [f"AS{asn}" for asn in asns if not prefixes_by_asn.get(asn)]
    report = {
        "source": str(source),
        "source_method": "MetaCubeX meta-rules-dat ASN lists",
        "asn_base_url": asn_base_url,
        "generated_yaml": str(generated_yaml),
        "output_list": str(output_list),
        "output": str(output),
        "generated_srs_json": str(generated_srs_json) if generated_srs_json else None,
        "output_srs": str(output_srs) if output_srs else None,
        "asn_count": len(asns),
        "missing_asns": missing_asns,
        "missing_asn_urls": missing_asn_urls,
        "raw_prefix_count": raw_prefix_count,
        "collapsed_prefix_count": collapsed_prefix_count,
        "prefix_counts_by_asn": {
            f"AS{asn}": len(prefixes_by_asn.get(asn, [])) for asn in asns
        },
    }
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def write_maxmind_report(
    path: Path,
    source: Path,
    generated_yaml: Path,
    output_list: Path,
    output: Path,
    generated_srs_json: Path | None,
    output_srs: Path | None,
    asns: list[str],
    prefixes_by_source: dict[str, list[PrefixEntry]],
    selected_provider_enrichments: Sequence[ProviderEnrichment],
    raw_prefix_count: int,
    collapsed_prefix_count: int,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    missing_asns = [
        f"AS{asn}" for asn in asns if not prefixes_by_source.get(f"AS{asn}")
    ]
    provider_names = {enrichment.name for enrichment in selected_provider_enrichments}
    report = {
        "source": str(source),
        "source_method": "RIPE Stat announced-prefixes",
        "provider_method_reference": "https://github.com/123jjck/cdn-ip-ranges",
        "generated_yaml": str(generated_yaml),
        "output_list": str(output_list),
        "output": str(output),
        "generated_srs_json": str(generated_srs_json) if generated_srs_json else None,
        "output_srs": str(output_srs) if output_srs else None,
        "asn_count": len(asns),
        "missing_asns": missing_asns,
        "raw_prefix_count": raw_prefix_count,
        "collapsed_prefix_count": collapsed_prefix_count,
        "prefix_counts_by_asn": {
            f"AS{asn}": len(prefixes_by_source.get(f"AS{asn}", []))
            for asn in asns
        },
        "provider_enrichments": [
            {
                "name": enrichment.name,
                "description": enrichment.description,
                "trigger_asns": sorted(f"AS{asn}" for asn in enrichment.trigger_asns),
                "prefix_count": len(prefixes_by_source.get(enrichment.name, [])),
            }
            for enrichment in selected_provider_enrichments
        ],
        "prefix_counts_by_provider": {
            source_name: len(prefixes)
            for source_name, prefixes in prefixes_by_source.items()
            if source_name in provider_names
        },
    }
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def build_mrs(mihomo: Path, generated_yaml: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    command = [
        str(mihomo),
        "convert-ruleset",
        "ipcidr",
        "yaml",
        str(generated_yaml),
        str(output),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        if completed.stdout:
            print(completed.stdout, file=sys.stderr, end="")
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, end="")
        raise RuntimeError("Mihomo failed to build the .mrs output")
    if not output.exists() or output.stat().st_size == 0:
        raise RuntimeError("Mihomo completed without producing a non-empty .mrs file")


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
        raise RuntimeError("sing-box failed to build the .srs output")
    if not output.exists() or output.stat().st_size == 0:
        raise RuntimeError("sing-box completed without producing a non-empty .srs file")


def build_srs_ruleset(args: argparse.Namespace, prefixes: list[str]) -> None:
    if not args.output_srs:
        return
    write_srs_source(args.generated_srs_json, prefixes)
    build_srs(args.sing_box, args.generated_srs_json, args.output_srs)


def select_provider_enrichments(
    asns: Sequence[str],
    requested_provider_names: Sequence[str],
    disabled: bool,
) -> list[ProviderEnrichment]:
    if disabled:
        return []

    selected: dict[str, ProviderEnrichment] = {}
    asn_set = set(asns)
    for enrichment in PROVIDER_ENRICHMENTS:
        if enrichment.trigger_asns and enrichment.trigger_asns.intersection(asn_set):
            selected[enrichment.name] = enrichment

    for name in requested_provider_names:
        selected[name] = PROVIDER_ENRICHMENTS_BY_NAME[name]

    return [selected[name] for name in sorted(selected)]


def fetch_all_metacubex_prefixes(
    args: argparse.Namespace,
    asns: list[str],
) -> tuple[dict[str, list[str]], dict[str, str]]:
    prefixes_by_asn: dict[str, list[str]] = {}
    missing_asn_urls: dict[str, str] = {}

    print(f"Fetching prefixes from {args.asn_base_url.rstrip('/')}", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_to_asn = {
            executor.submit(
                fetch_metacubex_asn_prefixes,
                asn,
                args.asn_base_url,
                args.timeout_seconds,
                args.retries,
            ): asn
            for asn in asns
        }
        for index, future in enumerate(
            concurrent.futures.as_completed(future_to_asn), start=1
        ):
            asn = future_to_asn[future]
            try:
                prefixes = future.result()
            except MissingAsnListError as exc:
                prefixes = []
                missing_asn_urls[f"AS{asn}"] = exc.url
                print(
                    f"[{index}/{len(asns)}] AS{asn}: missing in MetaCubeX",
                    flush=True,
                )
            else:
                print(
                    f"[{index}/{len(asns)}] AS{asn}: {len(prefixes)} prefixes",
                    flush=True,
                )
            prefixes_by_asn[asn] = prefixes

    ordered_prefixes_by_asn = {asn: prefixes_by_asn.get(asn, []) for asn in asns}
    return ordered_prefixes_by_asn, missing_asn_urls


def fetch_all_ripe_prefixes(
    args: argparse.Namespace,
    asns: list[str],
) -> dict[str, list[PrefixEntry]]:
    prefixes_by_source: dict[str, list[PrefixEntry]] = {}

    print("Fetching ASN prefixes from RIPE Stat announced-prefixes", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_to_asn = {
            executor.submit(
                fetch_ripe_asn_prefixes,
                asn,
                args.timeout_seconds,
                args.retries,
            ): asn
            for asn in asns
        }
        for index, future in enumerate(
            concurrent.futures.as_completed(future_to_asn), start=1
        ):
            asn = future_to_asn[future]
            source_name = f"AS{asn}"
            try:
                prefixes = validate_prefix_entries(source_name, future.result())
            except Exception as exc:
                raise RuntimeError(
                    f"Failed to fetch RIPE prefixes for {source_name}: {exc}"
                ) from exc

            prefixes_by_source[source_name] = prefixes
            print(
                f"[{index}/{len(asns)}] {source_name}: {len(prefixes)} prefixes",
                flush=True,
            )

    return prefixes_by_source


def fetch_provider_enrichments(
    args: argparse.Namespace,
    enrichments: Sequence[ProviderEnrichment],
) -> dict[str, list[PrefixEntry]]:
    prefixes_by_source: dict[str, list[PrefixEntry]] = {}

    for enrichment in enrichments:
        print(f"Fetching provider enrichment {enrichment.name}", flush=True)
        prefixes = validate_prefix_entries(
            enrichment.name,
            enrichment.fetcher(args.timeout_seconds, args.retries),
        )
        if not prefixes and not enrichment.allow_empty:
            raise RuntimeError(f"{enrichment.name}: no provider prefixes fetched")
        prefixes_by_source[enrichment.name] = prefixes
        print(
            f"{enrichment.name}: {len(prefixes)} provider prefixes",
            flush=True,
        )

    return prefixes_by_source


def build_metacubex_rulesets(args: argparse.Namespace, asns: list[str]) -> None:
    prefixes_by_asn, missing_asn_urls = fetch_all_metacubex_prefixes(args, asns)

    missing_asns = [f"AS{asn}" for asn in asns if not prefixes_by_asn.get(asn)]
    if missing_asns and args.fail_on_missing:
        raise RuntimeError(
            f"MetaCubeX does not have lists for {len(missing_asns)} ASNs: "
            + ", ".join(missing_asns)
        )

    prefixes, raw_prefix_count, collapsed_prefix_count = collapse_prefixes(
        prefixes_by_asn
    )
    if not prefixes:
        raise RuntimeError(
            "MetaCubeX ASN list merge completed, but no prefixes were produced"
        )

    write_list(args.output_list, prefixes)
    write_generated_yaml(
        args.generated_yaml,
        prefixes,
        len(asns),
        "MetaCubeX meta-rules-dat ASN lists",
    )
    build_mrs(args.mihomo, args.generated_yaml, args.output)
    build_srs_ruleset(args, prefixes)
    write_metacubex_report(
        args.report,
        args.source,
        args.asn_base_url,
        args.generated_yaml,
        args.output_list,
        args.output,
        args.generated_srs_json,
        args.output_srs,
        asns,
        prefixes_by_asn,
        missing_asn_urls,
        raw_prefix_count,
        collapsed_prefix_count,
    )

    if missing_asns:
        print(
            f"Skipped {len(missing_asns)} ASNs missing in MetaCubeX: "
            + ", ".join(missing_asns),
            flush=True,
        )
    print_build_summary(
        "metacubex", args, len(asns), raw_prefix_count, collapsed_prefix_count
    )


def build_maxmind_rulesets(args: argparse.Namespace, asns: list[str]) -> None:
    prefixes_by_source = fetch_all_ripe_prefixes(args, asns)

    missing_asns = [
        f"AS{asn}" for asn in asns if not prefixes_by_source.get(f"AS{asn}")
    ]
    if missing_asns and args.fail_on_missing:
        raise RuntimeError(
            f"RIPE Stat returned no prefixes for {len(missing_asns)} ASNs: "
            + ", ".join(missing_asns)
        )

    selected_enrichments = select_provider_enrichments(
        asns,
        args.include_provider,
        args.disable_provider_enrichment,
    )
    if selected_enrichments:
        print(
            "Selected provider enrichments: "
            + ", ".join(enrichment.name for enrichment in selected_enrichments),
            flush=True,
        )
        prefixes_by_source.update(fetch_provider_enrichments(args, selected_enrichments))

    prefixes, raw_prefix_count, collapsed_prefix_count = collapse_prefixes(
        prefixes_by_source
    )
    if not prefixes:
        raise RuntimeError("Prefix merge completed, but no prefixes were produced")

    write_list(args.output_list, prefixes)
    write_generated_yaml(
        args.generated_yaml,
        prefixes,
        len(asns),
        "RIPE Stat announced-prefixes and provider-specific source data",
    )
    build_mrs(args.mihomo, args.generated_yaml, args.output)
    build_srs_ruleset(args, prefixes)
    write_maxmind_report(
        args.report,
        args.source,
        args.generated_yaml,
        args.output_list,
        args.output,
        args.generated_srs_json,
        args.output_srs,
        asns,
        prefixes_by_source,
        selected_enrichments,
        raw_prefix_count,
        collapsed_prefix_count,
    )

    if missing_asns:
        print(
            f"RIPE Stat returned no prefixes for {len(missing_asns)} ASNs: "
            + ", ".join(missing_asns),
            flush=True,
        )
    print_build_summary(
        "maxmind", args, len(asns), raw_prefix_count, collapsed_prefix_count
    )


def print_build_summary(
    method: str,
    args: argparse.Namespace,
    asn_count: int,
    raw_prefix_count: int,
    collapsed_prefix_count: int,
) -> None:
    outputs = [str(args.output), str(args.output_list)]
    if args.output_srs:
        outputs.append(str(args.output_srs))
    print(
        "Built "
        f"{', '.join(outputs)} with {method} from {asn_count} ASNs "
        f"({raw_prefix_count} raw prefixes -> "
        f"{collapsed_prefix_count} collapsed prefixes)",
        flush=True,
    )


def main() -> int:
    args = parse_args()
    asns = read_asns(args.source)

    print(f"Loaded {len(asns)} unique ASNs from {args.source}", flush=True)
    if args.method == "metacubex":
        build_metacubex_rulesets(args, asns)
    elif args.method == "maxmind":
        build_maxmind_rulesets(args, asns)
    else:
        raise ValueError(f"Unsupported build method: {args.method}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # pragma: no cover - top-level CLI guard
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
