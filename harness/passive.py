"""Passive discovery: what public records say about a domain.

Nothing here connects to the domain's own hosts. Lookups go to certificate logs
(crt.sh), a DNS-over-HTTPS resolver, RDAP registries and RIPEstat. The result is
a candidate asset list for the client to approve before any testing.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import requests

from harness.evidence import Evidence


Fetch = Callable[[str], Any]
# Only these services are asked. A redirect elsewhere is refused, except RDAP's
# hand-off to the registry that holds the record.
LOOKUP_HOSTS = ("crt.sh", "cloudflare-dns.com", "rdap.org", "stat.ripe.net")
RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")
DNS_TYPES = {1: "A", 5: "CNAME", 2: "NS", 15: "MX", 16: "TXT", 28: "AAAA"}
NAME = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
MAX_HOSTS = 200


def http_json(url: str) -> Any:
    host = urlsplit(url).hostname or ""
    if host not in LOOKUP_HOSTS:
        raise ValueError(f"not a lookup service: {host}")
    headers = {"Accept": "application/dns-json, application/rdap+json, application/json"}
    response = requests.get(url, headers=headers, timeout=60, allow_redirects=False)
    hops = 0
    while response.is_redirect and hops < 2 and host == "rdap.org":
        # rdap.org only points at the registry's own RDAP server.
        location = response.headers["Location"]
        if urlsplit(location).scheme != "https":
            raise ValueError("RDAP redirect is not https")
        response = requests.get(location, headers=headers, timeout=60, allow_redirects=False)
        hops += 1
    response.raise_for_status()
    return response.json()


class Discovery:
    def __init__(self, domain: str, fetch: Fetch = http_json) -> None:
        domain = domain.strip().strip(".").lower()
        if not NAME.match(domain):
            raise ValueError(f"not a domain name: {domain!r}")
        self.domain = domain
        self.fetch = fetch
        self.errors: list[str] = []
        self.evidence: list[Evidence] = []

    def _ask(self, source: str, url: str, title: str) -> Any:
        try:
            data = self.fetch(url)
        except (OSError, ValueError, requests.RequestException) as exc:
            self.errors.append(f"{source}: {url}: {type(exc).__name__}: {exc}"[:300])
            return None
        stamp = datetime.now(UTC).isoformat(timespec="seconds")
        raw = json.dumps(data)
        self.evidence.append(Evidence(f"passive:{source}", "observed", title, url, raw, stamp))
        return data

    def certificate_names(self) -> set[str]:
        rows = self._ask(
            "crt.sh",
            f"https://crt.sh/?q={quote('%.' + self.domain)}&output=json",
            f"certificate log names for {self.domain}",
        )
        names = {self.domain}
        for row in rows or []:
            for raw in str(row.get("name_value", "")).lower().splitlines():
                name = raw.strip().removeprefix("*.").strip(".")
                if (name == self.domain or name.endswith(f".{self.domain}")) and NAME.match(name):
                    names.add(name)
        return names

    def dns(self, host: str) -> dict[str, list[str]]:
        records: dict[str, list[str]] = {}
        for kind in RECORD_TYPES:
            answer = self._ask(
                "dns",
                f"https://cloudflare-dns.com/dns-query?name={quote(host)}&type={kind}",
                f"DNS {kind} for {host}",
            )
            for item in (answer or {}).get("Answer") or []:
                found = DNS_TYPES.get(item.get("type"))
                value = str(item.get("data", "")).strip('"')
                if found and value not in records.get(found, []):
                    records.setdefault(found, []).append(value)
        return records

    def network(self, address: str) -> dict[str, Any]:
        info = self._ask(
            "ripestat",
            f"https://stat.ripe.net/data/network-info/data.json?resource={address}",
            f"network of {address}",
        )
        data = (info or {}).get("data") or {}
        asns = [str(asn) for asn in data.get("asns") or []]
        holder = ""
        if asns:
            overview = self._ask(
                "ripestat",
                f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asns[0]}",
                f"owner of AS{asns[0]}",
            )
            holder = str(((overview or {}).get("data") or {}).get("holder") or "")
        return {"ip": address, "asns": asns, "prefix": data.get("prefix", ""), "holder": holder}

    def registration(self) -> dict[str, Any]:
        data = self._ask(
            "rdap", f"https://rdap.org/domain/{self.domain}", f"registration of {self.domain}"
        )
        if not data:
            return {}
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or []}
        registrar = ""
        for entity in data.get("entities") or []:
            if "registrar" in (entity.get("roles") or []):
                card = entity.get("vcardArray") or [None, []]
                registrar = next((v[3] for v in card[1] if v[0] == "fn"), "")
        return {
            "registrar": registrar,
            "registered": events.get("registration", ""),
            "expires": events.get("expiration", ""),
            "nameservers": sorted(
                str(ns.get("ldhName", "")).lower() for ns in data.get("nameservers") or []
            ),
            "status": data.get("status") or [],
        }

    def run(self) -> dict[str, Any]:
        names = sorted(self.certificate_names())
        skipped = names[MAX_HOSTS:]
        assets, networks = [], {}
        for host in names[:MAX_HOSTS]:
            records = self.dns(host)
            addresses = records.get("A", []) + records.get("AAAA", [])
            for address in addresses:
                if address not in networks and _public(address):
                    networks[address] = self.network(address)
            assets.append({"host": host, "dns": records, "resolves": bool(addresses)})
        return {
            "domain": self.domain,
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "method": "passive: certificate logs, DNS over HTTPS, RDAP, RIPEstat. "
            "No connection was made to the domain's own hosts.",
            "registration": self.registration(),
            "assets": assets,
            "networks": list(networks.values()),
            "not_looked_up": skipped,
            "errors": self.errors,
        }


def _public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def signoff_sheet(found: dict[str, Any]) -> str:
    """A list the client ticks to approve each host for testing."""
    owners = {n["ip"]: f"AS{','.join(n['asns'])} {n['holder']}".strip() for n in found["networks"]}
    lines = [
        f"# Candidate assets for {found['domain']}",
        "",
        f"Found {found['generated_at']} by {found['method']}",
        "",
        "Tick each host you approve for testing. Anything not ticked stays out of scope.",
        "",
        "| Approve | Host | Addresses | Network |",
        "|---|---|---|---|",
    ]
    for asset in found["assets"]:
        addresses = asset["dns"].get("A", []) + asset["dns"].get("AAAA", [])
        network = "; ".join(sorted({owners.get(a, "private or unknown") for a in addresses}))
        shown = ", ".join(addresses) or "does not resolve"
        lines.append(f"| [ ] | {asset['host']} | {shown} | {network or '-'} |")
    if found["errors"]:
        lines += ["", "Lookups that failed, so the list may be incomplete:", ""]
        lines += [f"- {error}" for error in found["errors"]]
    return "\n".join(lines) + "\n"
