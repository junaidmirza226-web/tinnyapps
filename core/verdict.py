"""
NetGuardian plain-English verdict engine (Sprint 8a, zero dependencies)

Turns the raw measurements we already collect into ONE sentence a non-technical
person can act on, plus the evidence that produced it.

DESIGN RULES
------------
1. Every clause must be backed by a number we actually measured. If a signal is
   missing, the sentence gets vaguer - it is never filled in with a plausible
   guess. (Past failure: `idle_ping + 12` invented a bufferbloat grade.)
2. `confidence` tells the UI how much to claim:
       high   - several independent signals agree
       medium - one solid signal
       low    - only a weak signal, so the wording stays deliberately vague
3. The verdict never names a culprit device. A single PC on a switched Wi-Fi
   network cannot see other stations' traffic; claiming otherwise would be a
   fabricated diagnosis. It proves WHERE the delay is, not WHO caused it.

The physical basis for the "busy Wi-Fi" branch: 802.11 is a shared half-duplex
medium. When another station uses the air heavily, our own throughput falls well
below the link rate we negotiated, even though hop 1 is still reachable. That
gap - negotiated link rate vs actual goodput - is a real, measurable symptom of
contention. It is evidence, not proof of a specific culprit, and the wording
says so.
"""

from typing import Any, Dict, List, Optional

# Thresholds must match core/network_telemetry.get_relay_stages().
H1_WARN = 40.0      # PC -> router
H2_WARN = 30.0      # router -> bridge
H3_WARN = 120.0     # router -> ISP peering
H4_WARN = 150.0     # ISP -> global internet

# A device using less than this fraction of its own usable ceiling while the
# air is contended counts as "idle" - i.e. not the one causing the load.
IDLE_UTILISATION = 0.15

# Below this signal quality the link itself explains slowness on its own.
WEAK_SIGNAL = 55


def _num(value: Any) -> Optional[float]:
    """Returns a float, or None when the value is missing/not a real number."""
    if value is None or isinstance(value, bool):
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f


def _fmt_ms(value: Optional[float]) -> str:
    return f"{int(round(value))} ms" if value is not None else "unknown"


def usable_ceiling_mbps(wifi: Dict[str, Any]) -> Optional[float]:
    """
    Best available estimate of the throughput this link can actually deliver.
    Prefers the ceiling model (which deducts protocol overhead) and falls back
    to a conservative fraction of the raw PHY rate. Returns None when the Wi-Fi
    layer gave us nothing - callers must then skip utilisation analysis.
    """
    ceiling = _num((wifi or {}).get("calculated_ceiling_mbps"))
    if ceiling and ceiling > 0:
        return ceiling
    rx = _num((wifi or {}).get("rx_mbps"))
    if rx and rx > 0:
        # No PHY code to model with: assume half the raw rate is usable.
        return rx * 0.5
    return None


def _idle_by_own_traffic(bandwidth: Dict[str, Any], wifi: Dict[str, Any]) -> Optional[bool]:
    """
    True  -> this PC is barely using a link that is nonetheless misbehaving,
             so the load is plausibly elsewhere.
    False -> this PC is busy enough to explain the delay by itself.
    None  -> not enough information to say.
    """
    ceiling = usable_ceiling_mbps(wifi)
    if not ceiling:
        return None
    # The telemetry field is named *_bps but holds BYTES per second.
    total_mbps = ((_num(bandwidth.get("download_bps")) or 0.0) +
                  (_num(bandwidth.get("upload_bps")) or 0.0)) * 8 / 1e6
    if total_mbps <= 0.0 and (_num(bandwidth.get("download_bps")) is None):
        return None      # counters not reporting yet - do not guess
    return (total_mbps / ceiling) < IDLE_UTILISATION


def _evidence_line(label: str, value: str) -> Dict[str, str]:
    return {"label": label, "value": value}


def _build_core(stages: Dict[str, Any],
                  bandwidth: Dict[str, Any],
                  wifi: Dict[str, Any]) -> Dict[str, Any]:
    """
    Returns {headline, detail, tone, confidence, evidence[], remedy, blame, nodes}.

    blame: "pc" | "wifi" | "isp" | "none" | "unknown" - which leg of
    This PC -> Your Wi-Fi -> Internet Company the evidence points at.
    nodes: {"pc"|"wifi"|"isp": "ok"|"slow"|"unknown"} for the 3-box strip.
    A leg is only "ok" when a measurement supports it; otherwise "unknown".

    tone: good | warn | bad | neutral   (drives UI colour)
    remedy: an object the UI can turn into one button, or None.
    """
    stages = stages or {}
    bandwidth = bandwidth or {}
    wifi = wifi or {}

    hop1 = _num((stages.get("hop1") or {}).get("ms"))
    hop2 = _num((stages.get("hop2") or {}).get("ms"))
    hop3 = _num((stages.get("hop3") or {}).get("ms"))
    hop4 = _num((stages.get("hop4") or {}).get("ms"))
    h2_active = (stages.get("hop2") or {}).get("status") != "bypassed"

    signal = _num(wifi.get("signal_percent"))
    ssid = (wifi.get("ssid") or "").strip()
    ceiling = usable_ceiling_mbps(wifi)
    down_bps = _num(bandwidth.get("download_bps"))
    up_bps = _num(bandwidth.get("upload_bps"))
    down_mbps = (down_bps or 0.0) * 8 / 1e6      # bytes/s -> megabits/s

    evidence: List[Dict[str, str]] = [
        _evidence_line("Wi-Fi signal", f"{int(signal)}%" if signal is not None else "unknown"),
        _evidence_line("PC → router", _fmt_ms(hop1)),
        _evidence_line("Router → internet", _fmt_ms(hop4)),
        _evidence_line("Link ceiling", f"{ceiling:.0f} Mbps" if ceiling else "unknown"),
        _evidence_line("This PC now",
                       f"↓ {down_mbps:.1f} Mbps" if down_bps is not None else "unavailable"),
    ]

    # ---------------------------------------------------------------- #
    #  1. Nothing reachable at all
    # ---------------------------------------------------------------- #
    if hop1 is None and hop4 is None:
        return {
            "headline": "You're offline.",
            "detail": "NetGuardian can't reach your router or the internet. "
                      "Check Wi-Fi is connected, then try again.",
            "tone": "bad",
            "confidence": "high",
            "evidence": evidence,
            "blame": "unknown",
            "remedy": None,
        }

    # ---------------------------------------------------------------- #
    #  2. Router reachable, internet not -> definitely not "our fault"
    # ---------------------------------------------------------------- #
    if hop4 is None:
        return {
            "headline": "Your router is fine, but the internet is down.",
            "detail": f"Your PC reaches the router in {_fmt_ms(hop1)}, so the problem is "
                      f"upstream of your home. This is worth reporting to your ISP.",
            "tone": "bad",
            "confidence": "high",
            "evidence": evidence,
            "blame": "isp",
            "remedy": {"kind": "isp_report", "label": "📄 Make an ISP report"},
        }

    # ---------------------------------------------------------------- #
    #  3. Wi-Fi link is genuinely weak (signal alone explains slowness)
    # ---------------------------------------------------------------- #
    if signal is not None and signal < WEAK_SIGNAL and hop1 is not None and hop1 > H1_WARN:
        return {
            "headline": "Your Wi-Fi signal is too weak.",
            "detail": f"Signal is {int(signal)}% and your PC needs {_fmt_ms(hop1)} to reach "
                      f"the router. Moving closer, or switching to 5 GHz, will help more "
                      f"than anything else.",
            "tone": "warn",
            "confidence": "high",
            "evidence": evidence,
            "blame": "wifi",
            "remedy": {"kind": "wifi_tips", "label": "📶 How to fix weak signal"},
        }

    # ---------------------------------------------------------------- #
    #  4. Home network is healthy -> blame the ISP, honestly
    # ---------------------------------------------------------------- #
    if h2_active and hop2 is not None and hop2 > H2_WARN:
        return {
            "headline": "Your home network is fine; a second router is lagging.",
            "detail": f"The link to your sub-router/bridge takes {_fmt_ms(hop2)}. "
                      f"Check the cable or Wi-Fi link between the two routers.",
            "tone": "warn",
            "confidence": "high",
            "evidence": evidence,
            "blame": "wifi",
            "remedy": None,
        }

    if hop1 is not None and hop1 <= H1_WARN and hop3 is not None and hop3 > H3_WARN:
        return {
            "headline": f"Your Wi-Fi is fast; the ISP is slow ({_fmt_ms(hop3)}).",
            "detail": f"Your home network answers in {_fmt_ms(hop1)}, so this delay is "
                      f"outside your house. Nothing you change at home will fix it.",
            "tone": "bad",
            "confidence": "high",
            "evidence": evidence,
            "blame": "isp",
            "remedy": {"kind": "isp_report", "label": "📄 Make an ISP report"},
        }

    if hop1 is not None and hop1 <= H1_WARN and hop4 > H4_WARN:
        return {
            "headline": f"Your Wi-Fi is fast; your internet line is slow ({_fmt_ms(hop4)}).",
            "detail": f"Inside your home everything answers in {_fmt_ms(hop1)}. The delay "
                      f"starts at your ISP, which is outside your control.",
            "tone": "bad",
            "confidence": "high",
            "evidence": evidence,
            "blame": "isp",
            "remedy": {"kind": "isp_report", "label": "📄 Make an ISP report"},
        }

    # ---------------------------------------------------------------- #
    #  5. Hop 1 is slow. Distinguish "busy air" from "bad signal".
    #     Evidence: our link rate is healthy but our own throughput is far
    #     below what that link should deliver -> the air is shared/contended.
    # ---------------------------------------------------------------- #
    if hop1 is not None and hop1 > H1_WARN:
        idle = _idle_by_own_traffic(bandwidth, wifi)

        if ceiling and idle is True and down_mbps < ceiling * IDLE_UTILISATION:
            return {
                "headline": "Your line is fine; the Wi-Fi air is busy.",
                "detail": ("Your PC is barely using the network, yet reaching the router "
                           f"takes {_fmt_ms(hop1)}. That usually means other devices are "
                           "using the same Wi-Fi channel. Trying the 5 GHz network or "
                           "pausing big downloads elsewhere will help."),
                "tone": "warn",
                "confidence": "medium",
                "evidence": evidence,
                "blame": "wifi",
                "remedy": {"kind": "wifi_tips", "label": "📶 What to do about it"},
            }

        if idle is False:
            return {
                "headline": "This PC is using the Wi-Fi heavily.",
                "detail": (f"The delay to your router ({_fmt_ms(hop1)}) comes while this PC "
                           "is busy on the network. Stop the busiest app listed below and the "
                           "lag should drop."),
                "tone": "warn",
                "confidence": "high",
                "evidence": evidence,
                "blame": "pc",
                "remedy": {"kind": "apps", "label": "🔥 Show the busiest apps"},
            }

        # We cannot attribute the delay: say only what we know.
        return {
            "headline": f"Your Wi-Fi is slow to reach the router ({_fmt_ms(hop1)}).",
            "detail": ("Your connection works, but every packet to the router is delayed. "
                       "This is either weak signal or a busy channel. NetGuardian can't "
                       "tell which without more measurements."),
            "tone": "warn",
            "confidence": "low",
            "evidence": evidence,
            "blame": "wifi",
            "remedy": {"kind": "wifi_tips", "label": "📶 What to try"},
        }

    # ---------------------------------------------------------------- #
    #  6. Everything measured is healthy
    # ---------------------------------------------------------------- #
    if hop1 is not None and hop4 is not None and hop1 <= H1_WARN and hop4 <= H4_WARN:
        extra = []
        if ssid:
            extra.append(f"on {ssid}")
        if ceiling:
            extra.append(f"up to {ceiling:.0f} Mbps available")
        suffix = (" — " + ", ".join(extra)) if extra else ""
        return {
            "headline": "Everything looks healthy.",
            "detail": (f"Your Wi-Fi answers in {_fmt_ms(hop1)} and the internet in "
                       f"{_fmt_ms(hop4)}{suffix}. No delay found in your home or on your "
                       f"line."),
            "tone": "good",
            "confidence": "high",
            "evidence": evidence,
            "blame": "none",
            "remedy": None,
        }

    # ---------------------------------------------------------------- #
    #  7. Partial data: never dress it up as healthy
    # ---------------------------------------------------------------- #
    return {
        "headline": "Still measuring your connection.",
        "detail": "NetGuardian needs a few more seconds of data before it can tell you "
                  "where the delay is.",
        "tone": "neutral",
        "confidence": "low",
        "evidence": evidence,
        "blame": "unknown",
        "remedy": None,
    }


def _leg_status(blame: str, stages: Dict[str, Any], bandwidth: Dict[str, Any],
                wifi: Dict[str, Any]) -> Dict[str, str]:
    """Per-box status for the 3-box strip. "ok" needs a supporting measurement."""
    stages = stages or {}
    hop1 = _num((stages.get("hop1") or {}).get("ms"))
    hop3 = _num((stages.get("hop3") or {}).get("ms"))
    hop4 = _num((stages.get("hop4") or {}).get("ms"))

    # Wi-Fi box: the PC -> router leg.
    if blame == "wifi":
        wifi_s = "slow"
    elif hop1 is None:
        wifi_s = "unknown"
    else:
        wifi_s = "ok" if hop1 <= H1_WARN else "unknown"

    # Internet company box: router -> world.
    if blame == "isp":
        isp_s = "slow"
    elif hop4 is None:
        isp_s = "unknown"
    elif hop4 <= H4_WARN and (hop3 is None or hop3 <= H3_WARN):
        isp_s = "ok"
    else:
        isp_s = "unknown"

    # This PC box: not the cause unless the verdict says so.
    if blame == "pc":
        pc_s = "slow"
    elif hop1 is not None and hop1 <= H1_WARN:
        pc_s = "ok"
    elif hop1 is not None and _idle_by_own_traffic(bandwidth or {}, wifi or {}) is True:
        pc_s = "ok"
    else:
        pc_s = "unknown"
    return {"pc": pc_s, "wifi": wifi_s, "isp": isp_s}


def build_verdict(stages: Dict[str, Any],
                  bandwidth: Dict[str, Any],
                  wifi: Dict[str, Any]) -> Dict[str, Any]:
    """Public entry point: the verdict plus blame/nodes for the main screen."""
    result = _build_core(stages, bandwidth, wifi)
    result["nodes"] = _leg_status(result.get("blame", "unknown"), stages, bandwidth, wifi)
    return result
