"""Configurations: aliases, firewall rules and inbound NAT (port forwards) managed from ComSense, plus
firewall groups to assign them to. Stored as policies (models.Policy) and enforced by the agent;
services/policies.py validates them and works out which firewalls get what.

Aliases, rules and port forwards are edited in forms (one row per item). The other policy types
(system settings, packages, raw config values) stay JSON documents under Advanced.

Editing and assigning always works. Configurations are only sent to firewalls while firewall
changes are enabled (CSFM_ENABLE_FIREWALL_CHANGES) and the firewall allows policies.
"""
from __future__ import annotations

import json
import re
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import Settings, get_settings
from ..db import get_db
from ..models import Device, DeviceGroup, Organization, Policy, PolicyAssignment, PolicyType, Role, User, utcnow
from ..services import aliasref, apiops, geoip, opennat
from ..services.configview import current_backup
from ..services.policies import (
    ALIAS_FORM_TYPES,
    TYPE_LABELS,
    PolicyError,
    desired_policies,
    endpoint_text,
    parse_alias_entries,
    parse_endpoint,
    policy_hash,
    validate_policy,
)
from ..services.policy_examples import EXAMPLES
from .auth import flash, require, verify_csrf
from .routes import _ip, redirect, render

router = APIRouter(dependencies=[Depends(verify_csrf)])
viewer = require(Role.viewer)
operator = require(Role.operator)

# (path, label, policy types shown there)
SECTIONS = [
    ("aliases", "Aliases", (PolicyType.aliases,)),
    ("rules", "Firewall rules", (PolicyType.firewall_rules,)),
    ("nat", "NAT (inbound)", (PolicyType.port_forward,)),
    ("notifications", "Notifications", (PolicyType.notifications,)),
    ("ssh", "SSH", (PolicyType.ssh,)),
    ("geoip", "pfBlocker GeoIP", (PolicyType.geoip,)),
    ("groups", "Firewall groups", ()),
    ("advanced", "Advanced", (PolicyType.system, PolicyType.packages, PolicyType.config_set)),
]
SECTION_OF = {t: path for path, _, types in SECTIONS for t in types}
FORM_TYPES = (PolicyType.aliases, PolicyType.firewall_rules, PolicyType.port_forward, PolicyType.notifications,
              PolicyType.ssh, PolicyType.geoip)
RULE_PROTOCOLS = ("any", "tcp", "udp", "tcp/udp", "icmp")
NAT_PROTOCOLS = ("tcp", "udp", "tcp/udp")


def _render(request: Request, template: str, section: str, settings: Settings, **ctx: Any):
    return render(
        request, template, section=section, config_sections=SECTIONS, type_labels=TYPE_LABELS,
        changes_enabled=settings.enable_firewall_changes, **ctx,
    )


# ------------------------------------------------------------ endpoints

# ------------------------------------------------------------ form <-> content

def _rows(form, prefix: str, fields: tuple[str, ...]) -> list[dict[str, str]]:
    """Rows of a repeated-row table. Each row posts a hidden "<prefix>row" key; checkboxes post that key."""
    keys = form.getlist(f"{prefix}row")
    columns = {f: form.getlist(f"{prefix}{f}") for f in fields}
    rows = []
    for i, key in enumerate(keys):
        row = {f: str(columns[f][i]).strip() if i < len(columns[f]) else "" for f in fields}
        row["_key"] = str(key)
        rows.append(row)
    return rows


def _checked(form, prefix: str, name: str) -> set[str]:
    return {str(v) for v in form.getlist(f"{prefix}{name}")}


def content_from_form(ptype: PolicyType, form) -> dict[str, Any]:
    if ptype == PolicyType.aliases:
        aliases = []
        for row in _rows(form, "a_", ("name", "type", "address", "descr")):
            if not row["name"] and not row["address"]:
                continue
            addresses, details = parse_alias_entries(row["address"])
            alias: dict[str, Any] = {"name": row["name"], "type": row["type"], "address": addresses,
                                     "descr": row["descr"] or "Managed by ComSense"}
            if any(details):
                alias["detail"] = details
            aliases.append(alias)
        return {"aliases": aliases, "remove_unlisted": True, "adopt_existing": form.get("adopt_existing") == "true"}

    if ptype == PolicyType.firewall_rules:
        fields = ("interface", "type", "ipprotocol", "protocol", "src", "srcport", "dst", "dstport", "descr")
        log, disabled = _checked(form, "r_", "log"), _checked(form, "r_", "disabled")
        rules = []
        for row in _rows(form, "r_", fields):
            if not row["interface"] and not row["descr"] and not row["dst"] and not row["src"]:
                continue
            rule: dict[str, Any] = {
                "interface": row["interface"].lower() or "wan",
                "type": row["type"] or "pass",
                "ipprotocol": row["ipprotocol"] or "inet",
                "protocol": row["protocol"] or "any",
                "source": parse_endpoint(row["src"], row["srcport"]),
                "destination": parse_endpoint(row["dst"], row["dstport"]),
                "descr": row["descr"],
            }
            if row["_key"] in log:
                rule["log"] = True
            if row["_key"] in disabled:
                rule["disabled"] = True
            rules.append(rule)
        return {"position": form.get("position") or "top", "rules": rules}

    if ptype == PolicyType.port_forward:
        fields = ("interface", "protocol", "src", "dst", "dstport", "target", "localport", "descr")
        disabled = _checked(form, "n_", "disabled")
        rules = []
        for row in _rows(form, "n_", fields):
            if not row["dstport"] and not row["target"] and not row["descr"]:
                continue
            rule = {
                "interface": row["interface"].lower() or "wan",
                "protocol": row["protocol"] or "tcp",
                "source": parse_endpoint(row["src"]),
                "destination": parse_endpoint(row["dst"] or "wan address", row["dstport"]),
                "target": row["target"],
                "local_port": row["localport"] or row["dstport"],
                "descr": row["descr"],
                "disabled": row["_key"] in disabled,
            }
            rules.append(rule)
        return {"position": form.get("position") or "top", "rules": rules}

    if ptype == PolicyType.notifications:
        return {"smtp": form.get("smtp") == "on"}

    if ptype == PolicyType.ssh:
        try:
            port = int(str(form.get("port", "22")).strip() or "22")
        except ValueError:
            raise PolicyError("SSH port must be a number") from None
        keys = [k.strip() for k in str(form.get("admin_keys", "")).splitlines() if k.strip()]
        return {"enabled": form.get("enabled") == "on", "port": port, "auth": str(form.get("auth", "password_or_key")),
                "agent_forwarding": form.get("agent_forwarding") == "on", "admin_keys": keys}

    if ptype == PolicyType.geoip:
        def codes(name: str) -> list[str]:
            return [c for c in re.split(r"[\s,]+", str(form.get(name, "")).strip()) if c]

        return {"permit": str(form.get("permit", "")), "countries4": codes("countries4"),
                "countries6": codes("countries6"), "maxmind_account": str(form.get("maxmind_account", "")).strip(),
                "maxmind_key": str(form.get("maxmind_key", "")).strip(),
                "limit_port_forwards": form.get("limit_port_forwards") == "on"}

    raw = str(form.get("content", ""))
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"Content is not valid JSON: {exc}") from exc


def rows_for(ptype: PolicyType, content: dict[str, Any]) -> list[dict[str, Any]]:
    """The editor's rows for stored content."""
    if ptype == PolicyType.aliases:
        rows = []
        for a in content.get("aliases", []):
            details = a.get("detail") or []
            lines = [f"{v} {details[i]}".strip() if i < len(details) else v for i, v in enumerate(a.get("address", []))]
            rows.append({"name": a.get("name", ""), "type": a.get("type", "host"), "address": "\n".join(lines),
                         "descr": a.get("descr", "")})
        return rows
    if ptype == PolicyType.firewall_rules:
        return [{
            "interface": r.get("interface", "wan"), "type": r.get("type", "pass"),
            "ipprotocol": r.get("ipprotocol", "inet"), "protocol": r.get("protocol", "any"),
            "src": endpoint_text(r.get("source")), "srcport": (r.get("source") or {}).get("port", ""),
            "dst": endpoint_text(r.get("destination")), "dstport": (r.get("destination") or {}).get("port", ""),
            "descr": r.get("descr", ""), "log": bool(r.get("log")), "disabled": bool(r.get("disabled")),
        } for r in content.get("rules", [])]
    if ptype == PolicyType.port_forward:
        return [{
            "interface": r.get("interface", "wan"), "protocol": r.get("protocol", "tcp"),
            "src": endpoint_text(r.get("source")), "dst": endpoint_text(r.get("destination") or {"network": "wanip"}),
            "dstport": (r.get("destination") or {}).get("port", ""), "target": r.get("target", ""),
            "localport": r.get("local_port", ""), "descr": r.get("descr", ""),
            "disabled": bool(r.get("disabled")),
        } for r in content.get("rules", [])]
    return []


def _interfaces(db: Session) -> list[str]:
    names = {"wan", "lan"}
    for inv in db.scalars(select(Device.inventory)):
        for iface in (inv or {}).get("interfaces", []) or []:
            name = str(iface.get("name", "")).lower()
            if name and len(name) <= 16:
                names.add(name)
    return sorted(names, key=lambda n: (n not in ("wan", "lan"), n != "wan", n))


RULE_TYPES = (PolicyType.firewall_rules, PolicyType.port_forward)


def _alias_scope(db: Session, policy: Policy | None) -> list[Device] | None:
    """The firewalls whose aliases a configuration may use: those it is assigned to, else every firewall."""
    if policy is None:
        return None
    assigned = [d for d, _ in _targets(db, policy)]
    return assigned or None


def _check_aliases(settings: Settings, db: Session, policy: Policy | None, ptype: PolicyType,
                   content: dict[str, Any]) -> None:
    """Every alias the rules name must exist in an alias configuration or on a firewall (raises PolicyError)."""
    if ptype not in RULE_TYPES:
        return
    scope = _alias_scope(db, policy)
    known = aliasref.fleet_aliases(settings, db, scope)
    where = "on the firewalls it is assigned to or in an alias configuration" if scope else \
        "on any firewall or in an alias configuration"
    aliasref.check_references(content.get("rules") or [], known, where)


def _get_policy(db: Session, policy_id: int) -> Policy:
    policy = db.get(Policy, policy_id)
    if policy is None:
        raise HTTPException(404, "Configuration not found")
    return policy


def _targets(db: Session, policy: Policy) -> list[tuple[Device, bool]]:
    digest = policy_hash(policy)
    out = []
    for device in db.scalars(select(Device).order_by(Device.name)):
        if any(p.id == policy.id for p in desired_policies(db, device)):
            out.append((device, (device.applied_policies or {}).get(str(policy.id)) == digest))
    return out


def _editor(request: Request, settings: Settings, db: Session, policy: Policy | None, ptype: PolicyType,
            content: dict[str, Any], status_code: int = 200, **extra: Any):
    ctx: dict[str, Any] = dict(
        policy=policy, ptype=ptype, rows=rows_for(ptype, content), content=content,
        content_json=json.dumps(content, indent=2), interfaces=_interfaces(db),
        alias_types=ALIAS_FORM_TYPES, rule_protocols=RULE_PROTOCOLS, nat_protocols=NAT_PROTOCOLS,
        advanced_types=[t for t in PolicyType if t not in FORM_TYPES],
    )
    if ptype in RULE_TYPES:
        ctx.update(alias_choices=aliasref.fleet_aliases(settings, db, _alias_scope(db, policy)),
                   endpoint_specials=[("any", "Any address"), ("this firewall", "Any address of the firewall")]
                   + [(f"{i} {k}", f"{i.upper()} {'subnet' if k == 'net' else 'address'}")
                      for i in ctx["interfaces"] for k in ("address", "net")])
    if ptype == PolicyType.geoip:
        ctx.update(geoip_regions={k: v[0] for k, v in geoip.REGIONS.items()},
                   geoip_alias=geoip.alias_name(content.get("permit")) if content.get("permit") in geoip.REGIONS else "",
                   geoip_sources=[d for d in db.scalars(select(Device).order_by(Device.name))
                                  if any("pfBlocker" in str(p.get("name", "")) for p in (d.inventory or {}).get("packages", []))])
    if policy is not None:
        ctx.update(
            targets=_targets(db, policy),
            orgs=db.scalars(select(Organization).order_by(Organization.name)).all(),
            groups=db.scalars(select(DeviceGroup).order_by(DeviceGroup.name)).all(),
            devices=db.scalars(select(Device).order_by(Device.name)).all(),
        )
    ctx.update(extra)
    response = _render(request, "configuration.html", SECTION_OF[ptype], settings, **ctx)
    response.status_code = status_code
    return response


# ------------------------------------------------------------ pages

@router.get("/configurations")
def configurations_index(user: User = Depends(viewer)):
    return redirect("/configurations/aliases")


@router.get("/policies")
def old_policies_page(user: User = Depends(viewer)):
    return redirect("/configurations/aliases")


@router.get("/policies/{policy_id:int}")
def old_policy_page(policy_id: int, user: User = Depends(viewer)):
    return redirect(f"/configurations/{policy_id}")


@router.get("/configurations/groups", response_class=HTMLResponse)
def groups_page(request: Request, settings: Settings = Depends(get_settings), user: User = Depends(viewer),
                db: Session = Depends(get_db)):
    groups = db.scalars(select(DeviceGroup).order_by(DeviceGroup.name)).all()
    counts = {g.id: len([a for a in db.scalars(select(PolicyAssignment).where(PolicyAssignment.group_id == g.id))])
              for g in groups}
    return _render(request, "config_groups.html", "groups", settings, groups=groups, assignment_counts=counts)


@router.post("/configurations/groups")
def group_create(request: Request, name: str = Form(...), description: str = Form(""),
                 user: User = Depends(operator), db: Session = Depends(get_db)):
    name = name.strip()[:128]
    if not name:
        flash(request, "Give the group a name.", "error")
        return redirect("/configurations/groups")
    group = DeviceGroup(name=name, description=description.strip())
    db.add(group)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        flash(request, "A group with that name already exists.", "error")
        return redirect("/configurations/groups")
    audit(db, user.username, "group.created", target=name, ip=_ip(request))
    db.commit()
    flash(request, "Group created. Pick its firewalls below.", "success")
    return redirect(f"/configurations/groups/{group.id}")


def _get_group(db: Session, group_id: int) -> DeviceGroup:
    group = db.get(DeviceGroup, group_id)
    if group is None:
        raise HTTPException(404, "Group not found")
    return group


@router.get("/configurations/groups/{group_id:int}", response_class=HTMLResponse)
def group_page(group_id: int, request: Request, settings: Settings = Depends(get_settings),
               user: User = Depends(viewer), db: Session = Depends(get_db)):
    group = _get_group(db, group_id)
    assignments = db.scalars(select(PolicyAssignment).where(PolicyAssignment.group_id == group.id)).all()
    devices = db.scalars(select(Device).order_by(Device.name)).all()
    return _render(request, "config_group.html", "groups", settings, group=group, devices=devices,
                   members={d.id for d in group.devices}, assignments=assignments)


@router.post("/configurations/groups/{group_id:int}")
async def group_update(group_id: int, request: Request, user: User = Depends(operator), db: Session = Depends(get_db)):
    group = _get_group(db, group_id)
    form = await request.form()
    name = str(form.get("name", "")).strip()[:128]
    if name and name != group.name:
        if db.scalar(select(DeviceGroup.id).where(DeviceGroup.name == name, DeviceGroup.id != group.id)):
            flash(request, "A group with that name already exists.", "error")
            return redirect(f"/configurations/groups/{group_id}")
        group.name = name
    group.description = str(form.get("description", "")).strip()
    wanted = {str(v) for v in form.getlist("device_ids")}
    group.devices = list(db.scalars(select(Device).where(Device.id.in_(wanted)))) if wanted else []
    audit(db, user.username, "group.updated", target=group.name, detail=f"{len(group.devices)} firewall(s)",
          ip=_ip(request))
    db.commit()
    flash(request, "Group saved. Its firewalls pick up the group's configurations at their next check-in.", "success")
    return redirect(f"/configurations/groups/{group_id}")


@router.post("/configurations/groups/{group_id:int}/delete")
def group_delete(group_id: int, request: Request, user: User = Depends(operator), db: Session = Depends(get_db)):
    group = _get_group(db, group_id)
    # Explicitly: databases upgraded in place have no foreign key on policy_assignments.group_id.
    for a in db.scalars(select(PolicyAssignment).where(PolicyAssignment.group_id == group.id)):
        db.delete(a)
    audit(db, user.username, "group.deleted", target=group.name, ip=_ip(request))
    db.delete(group)
    db.commit()
    flash(request, "Group deleted. Its firewalls remove the group's configurations at their next check-in.", "success")
    return redirect("/configurations/groups")


@router.get("/configurations/new", response_class=HTMLResponse)
def configuration_new(request: Request, type: str = "aliases", source: str = "",
                      settings: Settings = Depends(get_settings), user: User = Depends(operator),
                      db: Session = Depends(get_db)):
    ptype = PolicyType(type) if type in PolicyType.__members__ else PolicyType.aliases
    content = {"position": "top", "rules": []} if ptype in (PolicyType.firewall_rules, PolicyType.port_forward) \
        else {"aliases": []} if ptype == PolicyType.aliases else {"smtp": False} if ptype == PolicyType.notifications \
        else dict(EXAMPLES[ptype])
    extra: dict[str, Any] = {}
    if ptype == PolicyType.geoip and source:
        # "Copy from a firewall": its pfBlockerNG GeoIP settings, from its newest backup.
        device = db.get(Device, source)
        backup = current_backup(db, device) if device is not None else None
        try:
            if backup is None:
                raise PolicyError("That firewall has no configuration backup yet")
            content = geoip.capture(settings, backup)
            extra["name"] = f"pfBlocker GeoIP from {device.name}"
            flash(request, f"Copied from {device.name}'s pfBlockerNG settings (backup of {backup.created_at:%Y-%m-%d}). "
                           "Check them, then save.", "success")
        except PolicyError as exc:
            flash(request, str(exc), "error")
    return _editor(request, settings, db, None, ptype, content, **extra)


# Raw config.xml writes reach far into the firewall, so only admins write them.
ADMIN_ONLY_TYPES = frozenset({PolicyType.config_set})


def _require_admin_for(ptype: PolicyType, user: User) -> None:
    if ptype in ADMIN_ONLY_TYPES and user.role != Role.admin:
        raise HTTPException(403, "Only admins can create or change this type of configuration")


@router.post("/configurations")
async def configuration_create(request: Request, settings: Settings = Depends(get_settings),
                               user: User = Depends(operator), db: Session = Depends(get_db)):
    form = await request.form()
    raw_type = str(form.get("type", ""))
    if raw_type not in PolicyType.__members__:
        raise HTTPException(400, "Unknown configuration type")
    ptype = PolicyType(raw_type)
    _require_admin_for(ptype, user)
    name = str(form.get("name", "")).strip()[:128]
    description = str(form.get("description", "")).strip()
    content: dict[str, Any] = {}
    try:
        if not name:
            raise PolicyError("Give the configuration a name.")
        content = content_from_form(ptype, form)
        if ptype == PolicyType.geoip:
            content = geoip.protect_key(content, None, settings.secret_key)
        validate_policy(ptype, content)
        _check_aliases(settings, db, None, ptype, content)
    except PolicyError as exc:
        flash(request, str(exc), "error")
        return _editor(request, settings, db, None, ptype, content or {}, status_code=400, name=name,
                       description=description, raw_content=str(form.get("content", "")))
    policy = Policy(name=name, type=ptype, description=description, content=content, updated_by=user.username)
    db.add(policy)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        flash(request, "A configuration with that name already exists.", "error")
        return _editor(request, settings, db, None, ptype, content, status_code=400, name=name, description=description)
    audit(db, user.username, "policy.created", target=policy.name, ip=_ip(request))
    db.commit()
    flash(request, "Saved. Assign it to firewalls, groups or customers below.", "success")
    return redirect(f"/configurations/{policy.id}")


@router.get("/configurations/{policy_id:int}", response_class=HTMLResponse)
def configuration_page(policy_id: int, request: Request, settings: Settings = Depends(get_settings),
                       user: User = Depends(viewer), db: Session = Depends(get_db)):
    policy = _get_policy(db, policy_id)
    return _editor(request, settings, db, policy, policy.type, policy.content)


@router.post("/configurations/{policy_id:int}")
async def configuration_update(policy_id: int, request: Request, settings: Settings = Depends(get_settings),
                               user: User = Depends(operator), db: Session = Depends(get_db)):
    policy = _get_policy(db, policy_id)
    _require_admin_for(policy.type, user)
    form = await request.form()
    try:
        content = content_from_form(policy.type, form)
        if policy.type == PolicyType.geoip:
            content = geoip.protect_key(content, policy.content, settings.secret_key)
        validate_policy(policy.type, content)
        _check_aliases(settings, db, policy, policy.type, content)
    except PolicyError as exc:
        flash(request, str(exc), "error")
        return redirect(f"/configurations/{policy_id}")
    name = str(form.get("name", "")).strip()[:128] or policy.name
    if name != policy.name and db.scalar(select(Policy.id).where(Policy.name == name, Policy.id != policy.id)):
        flash(request, "A configuration with that name already exists.", "error")
        return redirect(f"/configurations/{policy_id}")
    if content != policy.content:
        policy.revision += 1
    policy.name = name
    policy.description = str(form.get("description", "")).strip()
    policy.content = content
    policy.enabled = form.get("enabled") == "true"
    policy.updated_at = utcnow()
    policy.updated_by = user.username
    audit(db, user.username, "policy.updated", target=policy.name, detail=f"rev={policy.revision}", ip=_ip(request))
    db.commit()
    flash(request, f"Saved revision {policy.revision}. Assigned firewalls update at their next check-in.", "success")
    return redirect(f"/configurations/{policy_id}")


@router.post("/configurations/{policy_id:int}/delete")
def configuration_delete(policy_id: int, request: Request, user: User = Depends(operator),
                         db: Session = Depends(get_db)):
    policy = _get_policy(db, policy_id)
    section = SECTION_OF[policy.type]
    audit(db, user.username, "policy.deleted", target=policy.name, ip=_ip(request))
    db.delete(policy)
    db.commit()
    flash(request, "Deleted. Firewalls remove what it created at their next check-in.", "success")
    return redirect(f"/configurations/{section}")


@router.post("/configurations/{policy_id:int}/assign")
def configuration_assign(policy_id: int, request: Request, target: str = Form(...), user: User = Depends(operator),
                         db: Session = Depends(get_db)):
    policy = _get_policy(db, policy_id)
    kind, _, ident = target.partition(":")
    q = select(PolicyAssignment.id).where(PolicyAssignment.policy_id == policy.id)
    if kind == "all":
        values: dict[str, Any] = {"all_devices": True}
        q = q.where(PolicyAssignment.all_devices.is_(True))
    elif kind == "group" and ident.isdigit() and db.get(DeviceGroup, int(ident)):
        values = {"group_id": int(ident)}
        q = q.where(PolicyAssignment.group_id == int(ident))
    elif kind == "org" and ident.isdigit() and db.get(Organization, int(ident)):
        values = {"organization_id": int(ident)}
        q = q.where(PolicyAssignment.organization_id == int(ident))
    elif kind == "device" and db.get(Device, ident):
        values = {"device_id": ident}
        q = q.where(PolicyAssignment.device_id == ident)
    else:
        raise HTTPException(400, "Invalid assignment target")
    if db.scalar(q) is not None:
        flash(request, "That assignment already exists.", "error")
        return redirect(f"/configurations/{policy_id}")
    db.add(PolicyAssignment(policy_id=policy.id, **values))
    audit(db, user.username, "policy.assigned", target=policy.name, detail=target, ip=_ip(request))
    db.commit()
    flash(request, "Assigned.", "success")
    return redirect(f"/configurations/{policy_id}")


@router.post("/assignments/{assignment_id:int}/delete")
def assignment_delete(assignment_id: int, request: Request, user: User = Depends(operator),
                      db: Session = Depends(get_db)):
    assignment = db.get(PolicyAssignment, assignment_id)
    if assignment is None:
        raise HTTPException(404, "Assignment not found")
    policy_id = assignment.policy_id
    db.delete(assignment)
    audit(db, user.username, "policy.unassigned", target=str(policy_id), ip=_ip(request))
    db.commit()
    back = request.headers.get("referer", "")
    if "/configurations/groups/" in back:
        return redirect(back[back.index("/configurations/groups/"):])
    return redirect(f"/configurations/{policy_id}")


# ------------------------------------------------------------ open port forwards

class _ConsoleUser(apiops.Principal):
    """A console user making the same change the API makes; recorded under their own name."""

    @property
    def actor(self) -> str:
        return self.name[:64]


@router.get("/configurations/nat/open", response_class=HTMLResponse)
def open_port_forwards_page(request: Request, settings: Settings = Depends(get_settings), user: User = Depends(viewer),
                            db: Session = Depends(get_db)):
    """Port forwards open to anyone, fleet-wide, to limit to the pfBlocker GeoIP alias."""
    rows = opennat.open_port_forwards(db, settings)
    return _render(request, "config_open_nat.html", "nat", settings, rows=rows, alias=opennat.DEFAULT_ALIAS)


@router.post("/configurations/nat/open")
async def open_port_forwards_restrict(request: Request, settings: Settings = Depends(get_settings),
                                      user: User = Depends(operator), db: Session = Depends(get_db)):
    """Limit the chosen port forwards' source to the alias (each firewall must already have it)."""
    form = await request.form()
    chosen = [str(v) for v in form.getlist("forward")]
    alias = opennat.DEFAULT_ALIAS
    ready = {(r["device"].id, r["id"]): r for r in opennat.open_port_forwards(db, settings) if r["alias_ready"]}
    who = _ConsoleUser(0, user.username, user.role)
    queued, skipped = [], []
    for value in chosen:
        device_id, _, forward_id = value.partition(":")
        row = ready.get((device_id, forward_id))
        if row is None:
            skipped.append(value)
            continue
        try:
            apiops.edit_port_forward(db, settings, who, device_id, forward_id, {"source": alias}, _ip(request))
        except apiops.ApiError as exc:
            skipped.append(f"{row['device'].name} {row['descr'] or row['port']}: {exc.message}")
            continue
        queued.append(f"{row['device'].name}: {row['descr'] or row['port']}")
    db.commit()
    if queued:
        flash(request, f"Limiting {len(queued)} port forward(s) to {alias}: " + "; ".join(queued[:10])
              + (" ..." if len(queued) > 10 else "") + ". Each firewall applies it under probation.", "success")
    if skipped:
        flash(request, f"Not changed ({len(skipped)}): the firewall has no {alias} yet (assign a pfBlocker GeoIP "
                       "configuration first), or the port forward changed since its last backup.", "error")
    if not chosen:
        flash(request, "Choose the port forwards to limit.", "error")
    return redirect("/configurations/nat/open")


# Last: "/configurations/<section>" would otherwise match the numeric and fixed paths above.
@router.get("/configurations/{section}", response_class=HTMLResponse)
def configurations_section(section: str, request: Request, settings: Settings = Depends(get_settings),
                           user: User = Depends(viewer), db: Session = Depends(get_db)):
    found = [s for s in SECTIONS if s[0] == section and s[2]]
    if not found:
        raise HTTPException(404, "Not found")
    _, label, types = found[0]
    policies = db.scalars(select(Policy).where(Policy.type.in_(types)).order_by(Policy.name)).all()
    return _render(request, "configurations.html", section, settings, label=label, types=types, policies=policies,
                   geoip_summary=geoip.summary)
