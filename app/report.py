"""Structured incident report (JSON + Markdown)."""
from __future__ import annotations

from datetime import datetime, timezone

from . import config
from . import investigate as inv


def _when(t) -> str:
    return inv.local(t).isoformat(timespec="seconds")


def build(iid: int) -> dict | None:
    a = inv.investigate(iid)
    if not a:
        return None
    tl = inv.get_timeline(iid)
    i = a["incident"]
    return {
        "generated_at": _when(datetime.now(timezone.utc)),
        "incident_id": iid, "title": i["title"], "severity": i["severity_level"], "status": i["status"],
        "risk_score": float(i["risk_score"]), "analyst": i["analyst"],
        "executive_summary": a["explanation"], "summary_source": a["explanation_source"],
        "timeline": [{"step": r["step_sequence"], "time": _when(r["event_timestamp"]),
                      "category": r["event_category"], "user": r["username"], "host": r["hostname"],
                      "source_ip": r["source_ip"], "risk": float(r["risk_score"]), "detail": r["detail"],
                      "event_id": r["event_id"]} for r in tl],
        "affected": {"users": [u["username"] for u in a["entities"]["users"]],
                     "devices": [d["hostname"] for d in a["entities"]["devices"]],
                     "ip_addresses": a["entities"]["ips"]},
        "findings": a["patterns"], "kill_chain": a["kill_chain"],
        "risk_breakdown": [{"component": r["component"], "contribution": float(r["contribution"]),
                            "rule": r["weight"]} for r in a["risk_breakdown"]],
        "framework_context": a["context"],
        "containment": [{"type": b["entity_type"], "entity": b["entity"], "by": "automatic" if b["actor"] == "auto-response" else b["blocked_by"],
                         "since": _when(b["created_at"]), "active": b["active"],
                         "blocked_attempts": b["blocked_attempts"], "reason": b["reason"]} for b in inv.get_blocks(iid)],
        "investigation_actions": [{"time": _when(a["performed_at"]), "type": a["action_type"],
                                   "notes": a["action_notes"], "analyst": a["analyst"]} for a in inv.get_actions(iid)],
        "involved": {"user": i.get("primary_user"), "user_role": i.get("user_entity_role"),
                     "device": i.get("primary_device"), "device_role": i.get("device_entity_role")},
        "audit_trail": [{"time": _when(x["changed_at"]), "field": x["field_changed"],
                         "old": x["old_value"], "new": x["new_value"], "by": x["analyst"] or x["actor"]}
                        for x in inv.get_audit(iid) if x["field_changed"] != "evidence_added"],
    }


def to_markdown(r: dict) -> str:
    L = [f"# Incident Report #{r['incident_id']}: {r['title']}", "",
         f"**Severity:** {r['severity']}  |  **Risk:** {r['risk_score']}/100  |  **Status:** {r['status']}  |  "
         f"**Analyst:** {r['analyst'] or 'unassigned'}", f"*Generated {r['generated_at']}; all times in {config.ORG_TZ_LABEL}*", "",
         "## Executive summary", r["executive_summary"], "", "## Affected entities",
         f"- Primary user: {r['involved']['user'] or 'n/a'} ({r['involved']['user_role'] or '-'}); "
         f"primary device: {r['involved']['device'] or 'n/a'} ({r['involved']['device_role'] or '-'})",
         f"- Users: {', '.join(r['affected']['users']) or 'n/a'}",
         f"- Devices: {', '.join(r['affected']['devices'])}",
         f"- IP addresses: {', '.join(r['affected']['ip_addresses'])}", "", "## Timeline",
         f"| # | Time ({config.ORG_TZ_LABEL}) | Category | User | Host | Source IP | Risk |", "|---|---|---|---|---|---|---|"]
    for t in r["timeline"]:
        L.append(f"| {t['step']} | {t['time']} | {t['category']} | {t['user'] or '-'} | {t['host']} | {t['source_ip'] or '-'} | {t['risk']} |")
    L += ["", "## Findings"] + [f"- **{f['pattern']}** ({f['mitre']}): {f['summary']}" for f in r["findings"]]
    L += ["", "## Risk score breakdown"] + [f"- {b['component']}: {b['contribution']} ({b['rule']})" for b in r["risk_breakdown"]]
    L += ["", "## Framework context"] + [f"- **{c['source']} {c['ref']} – {c['title']}**: {c['text']}" for c in r["framework_context"]]
    L += ["", "## Containment"] + ([f"- {'Active' if c['active'] else 'Lifted'}: {c['type']} **{c['entity']}** blocked by {c['by']} "
                                     f"since {c['since']}; {c['blocked_attempts']} blocked attempt(s) since. Reason: {c['reason']}"
                                     for c in r["containment"]] or ["- none"])
    L += ["", "## Investigation actions"] + [f"- {a['time']} **{a['type']}** by {a['analyst']}: {a['notes']}"
                                             for a in r["investigation_actions"]] or ["- none"]
    L += ["", "## Audit trail"] + [f"- {a['time']} {a['field']}: {a['old']} -> {a['new']} by {a['by']}" for a in r["audit_trail"]]
    return "\n".join(L)


def to_html(r: dict, integrity: dict | None = None, approvals: list[dict] | None = None) -> str:
    """Printable standalone HTML incident report (use browser Print -> Save as PDF)."""
    import html as _h
    esc = lambda x: _h.escape("" if x is None else str(x))
    sev_color = {"Critical": "#b91c1c", "High": "#c2410c", "Medium": "#b45309", "Low": "#15803d"}.get(r["severity"], "#334155")
    tl_rows = "".join(
        f"<tr><td>{t['step']}</td><td>{esc(t['time'])}</td><td>{esc(t['category'])}</td>"
        f"<td>{esc(t['user'] or '-')}</td><td>{esc(t['host'])}</td><td>{esc(t['source_ip'] or '-')}</td>"
        f"<td>{t['risk']}</td><td>{esc(t['detail'])}</td></tr>"
        for t in r["timeline"]
    )
    risk_rows = "".join(
        f"<tr><td>{esc(b['component'])}</td><td style='width:45%'><div style='background:#e2e8f0;border-radius:4px;height:10px'>"
        f"<div style='background:{sev_color};height:10px;border-radius:4px;width:{min(100, max(2, b['contribution']))}%'></div></div></td>"
        f"<td><b>{b['contribution']}</b></td><td class='mut'>{esc(b['rule'])}</td></tr>"
        for b in r["risk_breakdown"]
    )
    cont_rows = "".join(
        f"<tr><td>{esc(c['type'])}</td><td><b>{esc(c['entity'])}</b></td><td>{'Active' if c['active'] else 'Lifted'}</td>"
        f"<td>{esc(c['by'])}</td><td>{esc(c['since'])}</td><td>{c['blocked_attempts']}</td><td>{esc(c['reason'])}</td></tr>"
        for c in r["containment"]
    ) or "<tr><td colspan='7' class='mut'>No containment actions recorded.</td></tr>"
    appr_rows = "".join(
        f"<tr><td>#{a['approval_id']}</td><td>{esc(a['entity_type'])}: {esc(a['entity_value'])}</td>"
        f"<td>{esc(a['status'])}</td><td>{esc(a['requested_by_name'])}</td><td>{esc(a['decided_by_name'] or '-')}</td>"
        f"<td>{esc(a['decision_notes'] or a['reason'])}</td></tr>"
        for a in (approvals or [])
    )
    audit_rows = "".join(
        f"<tr><td>{esc(a['time'])}</td><td>{esc(a['field'])}</td><td>{esc(a['old'] or '-')}</td>"
        f"<td>{esc(a['new'] or '-')}</td><td>{esc(a['by'])}</td></tr>"
        for a in r["audit_trail"]
    ) or "<tr><td colspan='5' class='mut'>No audit entries.</td></tr>"
    integ = integrity or {}
    integ_badge = (
        f"<span class='badge' style='background:#15803d'>VERIFIED ({integ.get('verified', 0)}/{integ.get('checked', 0)} events)</span>"
        if integ.get("TAMPERED", 0) == 0 and integ.get("missing", 0) == 0
        else f"<span class='badge' style='background:#b91c1c'>ALERT: {integ.get('TAMPERED', 0)} tampered, {integ.get('missing', 0)} missing</span>"
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Incident Report #{r['incident_id']}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #0f172a; margin: 2rem auto; max-width: 980px; padding: 0 1rem; line-height: 1.45; }}
  h1 {{ margin: 0 0 .25rem; font-size: 1.5rem; }} h2 {{ font-size: 1.05rem; margin-top: 1.5rem; border-bottom: 1px solid #cbd5e1; padding-bottom: .25rem; }}
  .meta {{ color: #475569; font-size: .9rem; margin-bottom: 1rem; }} .mut {{ color: #64748b; font-size: .85rem; }}
  .badge {{ display: inline-block; color: #fff; padding: .15rem .55rem; border-radius: 999px; font-size: .78rem; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .83rem; margin-top: .5rem; }}
  th, td {{ border: 1px solid #cbd5e1; padding: .38rem .5rem; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: .75rem; margin: .75rem 0; }}
  .box {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: .6rem .75rem; background: #f8fafc; }}
  .noprint {{ margin-bottom: 1rem; }}
  .btn {{ background: #0f172a; color: #fff; border: 0; padding: .45rem .9rem; border-radius: 6px; cursor: pointer; font-weight: 600; }}
  @media print {{ .noprint {{ display: none; }} body {{ margin: 0; max-width: none; }} }}
</style></head><body>
<div class="noprint"><button class="btn" onclick="window.print()">Print / Save as PDF</button></div>
<h1>Incident Report #{r['incident_id']}: {esc(r['title'])}</h1>
<div class="meta">
  <span class="badge" style="background:{sev_color}">{esc(r['severity'])}</span>
  &nbsp;<b>Risk:</b> {r['risk_score']}/100 &nbsp;|&nbsp; <b>Status:</b> {esc(r['status'])}
  &nbsp;|&nbsp; <b>Analyst:</b> {esc(r['analyst'] or 'Unassigned')} &nbsp;|&nbsp; <b>Generated:</b> {esc(r['generated_at'])}
</div>
<div class="box"><b>Executive Summary</b> ({esc(r['summary_source'])})<br>{esc(r['executive_summary'])}</div>
<div class="grid">
  <div class="box"><b>Affected Users</b><br>{esc(', '.join(r['affected']['users']) or 'n/a')}</div>
  <div class="box"><b>Affected Devices</b><br>{esc(', '.join(r['affected']['devices']) or 'n/a')}</div>
  <div class="box"><b>Source IPs</b><br>{esc(', '.join(r['affected']['ip_addresses']) or 'n/a')}</div>
</div>
<h2>Raw Log Hash-Chain Integrity</h2>
<p>{integ_badge} &nbsp;<span class="mut">SHA-256 re-computed against ingest hash.</span></p>
<h2>Risk Score Breakdown</h2>
<table><thead><tr><th>Component</th><th>Weight</th><th>Score</th><th>Rule</th></tr></thead><tbody>{risk_rows}</tbody></table>
<h2>Event Timeline ({len(r['timeline'])} events)</h2>
<table><thead><tr><th>#</th><th>Time ({config.ORG_TZ_LABEL})</th><th>Category</th><th>User</th><th>Host</th><th>Source IP</th><th>Risk</th><th>Detail</th></tr></thead><tbody>{tl_rows}</tbody></table>
<h2>Containment Actions</h2>
<table><thead><tr><th>Type</th><th>Entity</th><th>State</th><th>By</th><th>Since</th><th>Blocked Attempts</th><th>Reason</th></tr></thead><tbody>{cont_rows}</tbody></table>
{"<h2>Four-Eyes Approvals</h2><table><thead><tr><th>ID</th><th>Entity</th><th>Status</th><th>Requested By</th><th>Decided By</th><th>Notes</th></tr></thead><tbody>" + appr_rows + "</tbody></table>" if appr_rows else ""}
<h2>Audit Trail</h2>
<table><thead><tr><th>Time ({config.ORG_TZ_LABEL})</th><th>Field</th><th>Old</th><th>New</th><th>By</th></tr></thead><tbody>{audit_rows}</tbody></table>
</body></html>"""
