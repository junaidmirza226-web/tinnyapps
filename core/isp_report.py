"""
NetGuardian ISP Proof Report generator (zero dependencies)

Produces a timestamped, self-contained HTML report that a customer can attach
to a support ticket. Every number in it comes from measured telemetry or the
SQLite history - nothing is estimated or invented.

Key principle: the report must be honest enough that an ISP engineer reading it
cannot dismiss it. That means showing raw sample counts, percentiles, the exact
measurement window, and explicitly separating "your home network" from "our
network" so the burden of proof lands in the right place.
"""

import html
import time
from typing import Dict, Any, List, Optional

from core.history import get_history, analyze_window

REPORT_VERSION = "1.0"


def _fmt(value, unit: str = "", digits: int = 1) -> str:
    if value is None:
        return "—"
    try:
        return f"{round(float(value), digits)}{unit}"
    except (TypeError, ValueError):
        return "—"


def _esc(text: Any) -> str:
    return html.escape(str(text if text is not None else ""), quote=True)


def _classify_stage(hop1: Optional[float], hop2: Optional[float],
                    hop3: Optional[float], hop4: Optional[float]) -> Dict[str, Any]:
    """
    Splits the path into home-owned vs ISP-owned, which is the whole point of
    the report: a support agent must be able to see whether the fault is theirs.
    """
    home_problems: List[str] = []
    isp_problems: List[str] = []

    if hop1 is not None and hop1 > 40:
        home_problems.append(f"Wi-Fi / local link is slow ({_fmt(hop1, ' ms')})")
    if hop2 is not None and hop2 > 30:
        home_problems.append(f"Home sub-router/bridge is slow ({_fmt(hop2, ' ms')})")
    if hop3 is not None and hop3 > 120:
        isp_problems.append(f"ISP peering node latency is high ({_fmt(hop3, ' ms')})")
    if hop4 is not None and hop4 > 150:
        isp_problems.append(f"Global internet latency is high ({_fmt(hop4, ' ms')})")

    # No numbers at all is not a clean bill of health - say so explicitly.
    if all(v is None for v in (hop1, hop2, hop3, hop4)):
        return {
            "verdict": "INSUFFICIENT DATA TO ATTRIBUTE FAULT",
            "tone": "unknown",
            "home_problems": [],
            "isp_problems": [],
        }

    if isp_problems and not home_problems:
        verdict = "FAULT LIKELY WITHIN ISP NETWORK"
        tone = "bad"
    elif home_problems and not isp_problems:
        verdict = "FAULT LIKELY INSIDE THE HOME NETWORK"
        tone = "home"
    elif home_problems and isp_problems:
        verdict = "MULTIPLE FAULTS (home and ISP)"
        tone = "mixed"
    else:
        verdict = "ALL STAGES HEALTHY AT TIME OF REPORT"
        tone = "ok"

    return {
        "verdict": verdict,
        "tone": tone,
        "home_problems": home_problems,
        "isp_problems": isp_problems,
    }


def build_report_data(context: Dict[str, Any],
                      now: Optional[float] = None) -> Dict[str, Any]:
    """
    Assembles the report model. `context` carries live telemetry:
      relay_stages, wifi, bandwidth, router_info, plan_mbps, device_count
    """
    now = now if now is not None else time.time()
    history = get_history()

    stages = (context or {}).get("relay_stages") or {}
    wifi = (context or {}).get("wifi") or {}
    router_info = (context or {}).get("router_info") or {}

    h1 = ((stages.get("hop1") or {}).get("ms"))
    h2 = ((stages.get("hop2") or {}).get("ms"))
    h3 = ((stages.get("hop3") or {}).get("ms"))
    h4 = ((stages.get("hop4") or {}).get("ms"))

    summary = history.get_summary(24)
    metrics = summary.get("metrics", {}) or {}

    day = analyze_window(history.get_history_samples(24), now - 24 * 3600, now)
    overnight = analyze_window(history.get_history_samples(24), now - 8 * 3600, now)

    classification = _classify_stage(h1, h2, h3, h4)

    return {
        "generated_at": int(now),
        "generated_at_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "report_version": REPORT_VERSION,
        "verdict": classification,
        "hops": {"hop1": h1, "hop2": h2, "hop3": h3, "hop4": h4},
        "metrics": metrics,
        "day": day,
        "overnight": overnight,
        "wifi": {
            "ssid": wifi.get("ssid"),
            "signal_percent": wifi.get("signal_percent"),
            "phy_type": wifi.get("phy_type"),
            "rx_mbps": wifi.get("rx_mbps"),
            "ceiling_mbps": wifi.get("calculated_ceiling_mbps"),
            "overhead_percent": wifi.get("overhead_percent"),
        },
        "router": {
            "model": router_info.get("model"),
            "vendor": router_info.get("vendor"),
            "gateway_ip": router_info.get("gateway_ip"),
        },
        "plan_mbps": (context or {}).get("plan_mbps"),
        "device_count": (context or {}).get("device_count"),
        "sample_count": summary.get("count", 0),
    }


def render_html(data: Dict[str, Any]) -> str:
    """Renders a clean, printable, self-contained HTML report."""
    v = data["verdict"]
    tone_class = {"bad": "#dc2626", "home": "#f59e0b", "mixed": "#f97316",
                  "ok": "#10b981", "unknown": "#64748b"}.get(v["tone"], "#64748b")
    hops = data["hops"]
    metrics = data["metrics"]
    day = data["day"]
    overnight = data["overnight"]
    wifi = data["wifi"]
    router = data["router"]

    def metric_row(label: str, key: str) -> str:
        m = metrics.get(key)
        if not m:
            return (f"<tr><td>{_esc(label)}</td><td colspan='4' class='muted'>"
                    f"no samples recorded</td></tr>")
        return (
            f"<tr><td>{_esc(label)}</td>"
            f"<td>{_fmt(m.get('avg'))}</td>"
            f"<td>{_fmt(m.get('p50'))}</td>"
            f"<td>{_fmt(m.get('p95'))}</td>"
            f"<td>{_fmt(m.get('max'))}</td></tr>"
        )

    problems_html = ""
    if v["home_problems"]:
        problems_html += "<div class='block home'><h3>Home network observations</h3><ul>"
        problems_html += "".join(f"<li>{_esc(p)}</li>" for p in v["home_problems"])
        problems_html += "</ul></div>"
    if v["isp_problems"]:
        problems_html += "<div class='block isp'><h3>ISP network observations</h3><ul>"
        problems_html += "".join(f"<li>{_esc(p)}</li>" for p in v["isp_problems"])
        problems_html += "</ul></div>"

    # Honesty: "0 outages" and "no data yet" are completely different claims and
    # must never render the same way.
    if day["samples"] == 0:
        outage_sentence = ("No history has been recorded yet, so no outage claim "
                           "can be made for this period. Leave NetGuardian running "
                           "to build evidence.")
    else:
        outage_sentence = (
            f"{day['outages']} outage window(s) across {day['outage_minutes']} "
            f"affected minute(s), measured over {day['samples']} minute-samples. "
            f"The most recent 8 hours contained {overnight['outages']} outage window(s)."
        )

    outage_html = ""
    if day["outages"]:
        outage_html = "<ul>"
        for r in day["outage_ranges"][:40]:
            start = time.strftime("%H:%M", time.localtime(r["start"]))
            end = time.strftime("%H:%M", time.localtime(r["end"]))
            outage_html += f"<li>{_esc(start)} – {_esc(end)}</li>"
        outage_html += "</ul>"
    elif day["samples"] > 0:
        outage_html = "<p class='muted'>No outages recorded in the last 24 hours.</p>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>NetGuardian Connectivity Report — {_esc(data['generated_at_text'])}</title>
<style>
  body {{ font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
         max-width: 820px; margin: 32px auto; padding: 0 20px; color: #0f172a;
         line-height: 1.55; }}
  h1 {{ font-size: 22px; margin-bottom: 4px; }}
  h2 {{ font-size: 15px; margin-top: 28px; text-transform: uppercase;
        letter-spacing: .06em; color: #475569;
        border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  h3 {{ font-size: 13px; margin: 0 0 6px; }}
  .meta {{ color: #64748b; font-size: 13px; margin-bottom: 18px; }}
  .verdict {{ background: {tone_class}1a; border-left: 4px solid {tone_class};
              padding: 12px 16px; border-radius: 6px; margin: 18px 0;
              font-weight: 600; color: {tone_class}; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th, td {{ text-align: left; padding: 7px 10px;
            border-bottom: 1px solid #e2e8f0; }}
  th {{ background: #f8fafc; font-size: 12px; color: #475569; }}
  .muted {{ color: #94a3b8; }}
  .block {{ background: #f8fafc; border-radius: 6px; padding: 12px 16px;
            margin: 10px 0; font-size: 13px; }}
  .block.home {{ border-left: 3px solid #f59e0b; }}
  .block.isp  {{ border-left: 3px solid #dc2626; }}
  ul {{ margin: 6px 0 0 18px; padding: 0; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px 24px;
           font-size: 13px; }}
  .kv b {{ color: #0f172a; }}
  footer {{ margin-top: 34px; padding-top: 14px; border-top: 1px solid #e2e8f0;
            font-size: 11px; color: #94a3b8; }}
  @media print {{ body {{ margin: 0; }} }}
</style></head><body>

<h1>Internet Connectivity Report</h1>
<div class="meta">
  Generated {_esc(data['generated_at_text'])} &nbsp;•&nbsp;
  {_esc(data['sample_count'])} minute-samples analysed &nbsp;•&nbsp;
  NetGuardian v{_esc(data['report_version'])}
</div>

<div class="verdict">{_esc(v['verdict'])}</div>

<h2>1. Current path latency (measured)</h2>
<table>
  <tr><th>Stage</th><th>Latency</th><th>Owner</th></tr>
  <tr><td>Hop 1 — PC → router</td><td>{_fmt(hops['hop1'], ' ms')}</td><td>Customer</td></tr>
  <tr><td>Hop 2 — router → bridge</td><td>{_fmt(hops['hop2'], ' ms')}</td><td>Customer</td></tr>
  <tr><td>Hop 3 — router → ISP peering</td><td>{_fmt(hops['hop3'], ' ms')}</td><td>ISP</td></tr>
  <tr><td>Hop 4 — ISP → global internet</td><td>{_fmt(hops['hop4'], ' ms')}</td><td>ISP</td></tr>
</table>

{problems_html}

<h2>2. 24-hour latency statistics</h2>
<table>
  <tr><th>Metric</th><th>Average</th><th>p50</th><th>p95</th><th>Worst</th></tr>
  {metric_row('Hop 1 (PC → router)', 'hop1')}
  {metric_row('Hop 2 (router → bridge)', 'hop2')}
  {metric_row('Hop 3 (ISP peering)', 'hop3')}
  {metric_row('Hop 4 (global internet)', 'hop4')}
</table>

<h2>3. Observed outages (last 24 hours)</h2>
<p class="muted">
  {outage_sentence}
</p>
{outage_html}

<h2>4. Home network context</h2>
<div class="grid">
  <div class="kv">Wi-Fi network: <b>{_esc(wifi.get('ssid') or '—')}</b></div>
  <div class="kv">Signal quality: <b>{_fmt(wifi.get('signal_percent'), '%', 0)}</b></div>
  <div class="kv">Radio protocol: <b>{_esc(wifi.get('phy_type') or '—')}</b></div>
  <div class="kv">Link rate: <b>{_fmt(wifi.get('rx_mbps'), ' Mbps')}</b></div>
  <div class="kv">Usable capacity after overhead:
    <b>{_fmt(wifi.get('ceiling_mbps'), ' Mbps')}</b></div>
  <div class="kv">Subscribed plan: <b>{_fmt(data.get('plan_mbps'), ' Mbps', 0)}</b></div>
  <div class="kv">Router: <b>{_esc(router.get('model') or '—')}</b></div>
  <div class="kv">Gateway: <b>{_esc(router.get('gateway_ip') or '—')}</b></div>
</div>

<footer>
  This report contains measurements taken by the customer's own device using
  native hardware counters. Latency figures are TCP connection round-trip times
  sampled once per minute. p95 means 95% of samples were at or below that value,
  which is the most useful indicator of real-world responsiveness.
  Generated by NetGuardian.
</footer>
</body></html>"""


def render_markdown(data: Dict[str, Any]) -> str:
    """Plain-text/Markdown twin of the HTML report, for pasting into a ticket."""
    v = data["verdict"]
    hops = data["hops"]
    metrics = data["metrics"]
    day = data["day"]
    wifi = data["wifi"]
    router = data["router"]

    def m(key: str) -> str:
        d = metrics.get(key)
        if not d:
            return "no samples"
        return (f"avg {_fmt(d.get('avg'))} · p95 {_fmt(d.get('p95'))} · "
                f"max {_fmt(d.get('max'))}")

    lines: List[str] = [
        f"# Internet Connectivity Report — {data['generated_at_text']}",
        "",
        f"**Verdict: {v['verdict']}**",
        "",
        "## Current path latency",
        "",
        "| Stage | Latency | Owner |",
        "|---|---|---|",
        f"| Hop 1 PC → router | {_fmt(hops['hop1'], ' ms')} | Customer |",
        f"| Hop 2 router → bridge | {_fmt(hops['hop2'], ' ms')} | Customer |",
        f"| Hop 3 ISP peering | {_fmt(hops['hop3'], ' ms')} | ISP |",
        f"| Hop 4 global internet | {_fmt(hops['hop4'], ' ms')} | ISP |",
        "",
        "## 24-hour statistics (ms unless noted)",
        "",
        f"- Hop 1: {m('hop1')}",
        f"- Hop 2: {m('hop2')}",
        f"- Hop 3: {m('hop3')}",
        f"- Hop 4: {m('hop4')}",
        "",
        f"## Outages (24h)",
        f"- {day['outages']} outage window(s), {day['outage_minutes']} minute(s) affected",
        f"- Last 8 hours: {day['outages']} window(s) recorded",
        "",
        "## Home network",
        f"- Wi-Fi: {wifi.get('ssid') or '—'} · signal {_fmt(wifi.get('signal_percent'), '%', 0)}"
        f" · {wifi.get('phy_type') or '—'}",
        f"- Usable capacity: {_fmt(wifi.get('ceiling_mbps'), ' Mbps')} "
        f"(after {_fmt(wifi.get('overhead_percent'), '%', 0)} radio overhead)",
        f"- Plan: {_fmt(data.get('plan_mbps'), ' Mbps', 0)}",
        f"- Router: {router.get('model') or '—'} ({router.get('gateway_ip') or '—'})",
        "",
        "---",
        "Measured on the customer's device using native hardware counters. "
        "p95 = 95% of samples were at or below this value.",
    ]
    if v["isp_problems"]:
        lines.insert(5, "**ISP-side observations:** " +
                     "; ".join(v["isp_problems"]) + "\n")
    if v["home_problems"]:
        lines.insert(5, "**Home-side observations:** " +
                     "; ".join(v["home_problems"]) + "\n")
    return "\n".join(lines)
