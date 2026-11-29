"""Aliases that port forwards and firewall rules can name, for the forms' type-ahead lists, and a check that
every alias a rule names exists (a typo in an alias name makes pfSense's rules fail to load)."""
from __future__ import annotations

import difflib
import ipaddress
import re
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..models import Device, DeviceStatus, Policy, PolicyType
from .configview import config_summary, current_backup
from .policies import ALIAS_NAME_RE, PolicyError

# Alias types by what they can stand for.
ADDRESS_TYPES = {"host", "network", "url", "urltable"}
PORT_TYPES = {"port", "url_ports", "urltable_ports"}
NUMERIC_PORT = re.compile(r"^[0-9]{1,5}([:-][0-9]{1,5})?$")


def _alias_entry(a: dict[str, Any], where: str = "") -> dict[str, str]:
    return {"name": str(a.get("name", "")), "type": str(a.get("type") or "host"),
            "descr": str(a.get("descr") or ""), "where": where}


def device_aliases(settings: Settings, db: Session, device: Device) -> list[dict[str, str]] | None:
    """The aliases in the firewall's current configuration (None: no backup yet, so nothing to check against)."""
    backup = current_backup(db, device)
    if backup is None:
        return None
    try:
        summary = config_summary(settings, backup)
    except Exception:  # noqa: BLE001 - an unreadable backup only means no suggestions
        return None
    return [_alias_entry(a) for a in summary.get("aliases") or [] if a.get("name")]


def policy_aliases(db: Session) -> list[dict[str, str]]:
    """Aliases defined in ComSense alias configurations (deployed wherever those are assigned)."""
    out = []
    for p in db.scalars(select(Policy).where(Policy.type == PolicyType.aliases)):
        for a in (p.content or {}).get("aliases") or []:
            if isinstance(a, dict) and a.get("name"):
                out.append(_alias_entry(a, f"configuration {p.name}"))
    return out


def fleet_aliases(settings: Settings, db: Session, devices: Iterable[Device] | None = None) -> list[dict[str, str]]:
    """Aliases from alias configurations plus those on the given firewalls (default: every approved firewall),
    one entry per name, saying where it is defined."""
    if devices is None:
        devices = db.scalars(select(Device).where(Device.status != DeviceStatus.pending)).all()
    seen: dict[str, dict[str, str]] = {}
    counts: dict[str, int] = {}
    for a in policy_aliases(db):
        seen.setdefault(a["name"], a)
    for d in devices:
        for a in device_aliases(settings, db, d) or []:
            counts[a["name"]] = counts.get(a["name"], 0) + 1
            seen.setdefault(a["name"], a)
    for name, n in counts.items():
        if not seen[name]["where"]:
            seen[name] = {**seen[name], "where": f"on {n} firewall{'' if n == 1 else 's'}"}
    return sorted(seen.values(), key=lambda a: a["name"].lower())


def endpoint_choices(interfaces: Iterable[str]) -> list[str]:
    """The special source / destination words, as the forms take them."""
    out = ["any", "this firewall"]
    for i in interfaces:
        out += [f"{i} address", f"{i} net"]
    return out


def _is_alias_name(value: str) -> bool:
    if not value or not ALIAS_NAME_RE.match(value) or value.isdigit():
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return False
    except ValueError:
        return True


def references(rules: Iterable[dict[str, Any]]) -> list[tuple[str, str]]:
    """(alias name, "address" or "port") for every alias the rules (port forwards or firewall rules) name."""
    found: list[tuple[str, str]] = []
    for r in rules:
        if not isinstance(r, dict):
            continue
        for side in ("source", "destination"):
            ep = r.get(side) or {}
            if not isinstance(ep, dict):
                continue
            addr = str(ep.get("address") or "")
            if _is_alias_name(addr):
                found.append((addr, "address"))
            port = str(ep.get("port") or "")
            if port and not NUMERIC_PORT.match(port) and ALIAS_NAME_RE.match(port):
                found.append((port, "port"))
        target = str(r.get("target") or "")
        if _is_alias_name(target):
            found.append((target, "address"))
        local = str(r.get("local_port") or "")
        if local and not NUMERIC_PORT.match(local) and ALIAS_NAME_RE.match(local):
            found.append((local, "port"))
    return found


def check_references(rules: Iterable[dict[str, Any]], known: list[dict[str, str]], scope: str) -> None:
    """Refuse alias names that do not exist (raises PolicyError, with the closest names as suggestions), and
    port aliases used as addresses or the other way round. scope says where we looked ("on this firewall")."""
    by_name = {a["name"]: a for a in known}
    lower = {a["name"].lower(): a["name"] for a in known}
    problems = []
    for name, kind in dict.fromkeys(references(rules)):
        alias = by_name.get(name)
        if alias is None:
            hint = lower.get(name.lower())
            if hint is None:
                close = difflib.get_close_matches(name.lower(), list(lower), n=2, cutoff=0.6)
                hint = " or ".join(lower[c] for c in close) if close else ""
            problems.append(f"there is no alias {name} {scope}" + (f" (did you mean {hint}?)" if hint else ""))
            continue
        if kind == "port" and alias["type"] not in PORT_TYPES:
            problems.append(f"{name} is a {alias['type']} alias, not a port alias")
        elif kind == "address" and alias["type"] in PORT_TYPES:
            problems.append(f"{name} is a port alias; use it for ports, not addresses")
    if problems:
        text = "; ".join(problems)
        raise PolicyError(text[:1].upper() + text[1:] + ". Pick an alias from the list or type an address.")
