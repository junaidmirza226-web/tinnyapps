"""
NetGuardian Router Rate Calibration (zero dependencies)

WHY THIS MODULE EXISTS
----------------------
Tenda's `getOnlineList` reports a live per-client `uploadSpeed` /
`downloadSpeed`. That is the router's own measurement of real traffic - exactly
the number a monitoring app wants. But Tenda never documents the UNIT.

Guessing is not acceptable: if those fields are KB/s and we print them as
bytes/s, an idle phone reads as 4.6 MB/s and the user is lied to. If they are
bytes/s and we print KB/s, every device looks almost idle.

So the unit is MEASURED, not assumed:

    * the router reports its figure for THIS PC;
    * Windows reports this PC's real octets for the same second;
    * the ratio of the two IS the unit.

If the router says 512 while the network card moved 524288 bytes that second,
the factor is 1024 bytes per router unit. The factor is empirical, so it stays
correct even for firmware that deviates from the "nice" 1000 or 1024.

The result is only trusted when several samples agree. Nothing else is stored.
"""

import time
from typing import Any, Dict, List, Optional, Tuple

# A ratio must land within this fraction of a canonical factor to be accepted.
TOLERANCE = 0.18

# Canonical units a router could plausibly be using, smallest first.
CANDIDATES: Tuple[Tuple[str, float], ...] = (
    ("B/s", 1.0),
    ("KB/s", 1000.0),
    ("KiB/s", 1024.0),
    ("MB/s", 1_000_000.0),
)

# Below this the sample is noise: a quiet link produces ratio garbage.
MIN_MEASURED_BPS = 200_000.0      # ~200 KB/s
MIN_SAMPLES = 3
MIN_AGREEMENT = 0.75              # 75% of samples must pick the same unit


def _median(values: List[float]) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def classify_ratio(ratio: Optional[float]) -> Optional[Tuple[str, float]]:
    """
    Maps a measured ratio to the nearest canonical unit.

    Returns (unit_label, bytes_per_unit) or None when the ratio is not close to
    any plausible unit. None means "we do not know", which callers must render
    as unavailable rather than as a number.
    """
    if ratio is None or ratio <= 0:
        return None
    best: Optional[Tuple[str, float]] = None
    best_error = None
    for label, factor in CANDIDATES:
        error = abs(ratio - factor) / factor
        if error <= TOLERANCE and (best_error is None or error < best_error):
            best, best_error = (label, factor), error
    return best


class RateCalibration:
    """
    Accumulates (router_value, measured_bps) pairs and decides the unit.

    Deliberately stateful and side-effect free: it never talks to a router or a
    network card, so it is fully testable off-Windows.
    """

    def __init__(self) -> None:
        self.samples: List[Dict[str, Any]] = []

    # -- sampling ------------------------------------------------------- #
    def add_sample(self, raw_value: Optional[float], measured_bps: Optional[float],
                   when: Optional[float] = None) -> bool:
        """
        Records one observation. Returns True when the sample was usable.

        Unusable samples (no traffic, router reporting 0, noise) are DROPPED, not
        zero-filled - a quiet second must never vote on the unit.
        """
        if raw_value is None or measured_bps is None:
            return False
        if raw_value <= 0 or measured_bps < MIN_MEASURED_BPS:
            return False
        ratio = measured_bps / raw_value
        self.samples.append({
            "raw": float(raw_value),
            "measured_bps": float(measured_bps),
            "ratio": ratio,
            "at": when if when is not None else time.time(),
        })
        return True

    # -- decision ------------------------------------------------------- #
    def result(self) -> Dict[str, Any]:
        """
        Returns the honest verdict.

            confirmed   True only when enough samples agree on one unit
            factor      bytes per router unit (None when unconfirmed)
            unit        human label ("KB/s", ...) or None
            samples     how many usable observations backed the decision
            reason      plain-English explanation, shown in the UI
        """
        if len(self.samples) < MIN_SAMPLES:
            return {
                "confirmed": False, "factor": None, "unit": None,
                "samples": len(self.samples),
                "median_ratio": _median([s["ratio"] for s in self.samples]),
                "reason": (f"Only {len(self.samples)} usable sample(s); "
                           f"{MIN_SAMPLES} are needed while traffic is flowing."),
            }

        votes: Dict[str, int] = {}
        for sample in self.samples:
            classified = classify_ratio(sample["ratio"])
            if classified:
                votes[classified[0]] = votes.get(classified[0], 0) + 1

        if not votes:
            median = _median([s["ratio"] for s in self.samples])
            return {
                "confirmed": False, "factor": None, "unit": None,
                "samples": len(self.samples), "median_ratio": median,
                "reason": ("The router's figure did not match any known unit "
                           "(the numbers disagreed every time)."),
            }

        winner = max(votes, key=lambda k: votes[k])
        agreement = votes[winner] / len(self.samples)
        factor = dict(CANDIDATES)[winner]

        if agreement < MIN_AGREEMENT:
            return {
                "confirmed": False, "factor": None, "unit": None,
                "samples": len(self.samples),
                "median_ratio": _median([s["ratio"] for s in self.samples]),
                "reason": ("Samples disagreed on the unit, so no figure will be "
                           "shown. Try again while one device downloads steadily."),
            }

        return {
            "confirmed": True, "factor": factor, "unit": winner,
            "samples": len(self.samples),
            "median_ratio": _median([s["ratio"] for s in self.samples]),
            "agreement": round(agreement, 2),
            "reason": (f"Confirmed: 1 router unit = {int(factor)} bytes "
                       f"({winner}), from {len(self.samples)} matching samples."),
        }


def to_bytes_per_second(raw_value: Optional[float],
                        factor: Optional[float]) -> Optional[float]:
    """
    Converts a router figure to bytes/s using a CONFIRMED factor.

    Returns None when the factor is unknown - callers must render '—'. This
    single function is the only place a Tenda speed becomes a byte rate, so a
    missing calibration can never leak a number into the UI.
    """
    if raw_value is None or factor is None or factor <= 0:
        return None
    try:
        return float(raw_value) * float(factor)
    except Exception:
        return None


def run_probe(read_raw, read_octets, local_ip: str, duration: float = 24.0,
              interval: float = 2.0, sleep=time.sleep, clock=time.time,
              on_sample=None) -> Dict[str, Any]:
    """
    Performs the one-time speed check.

    For each interval:
      * `read_raw(local_ip)` gives the router's OWN figure for this PC;
      * `read_octets()` gives (in_octets, out_octets) from this PC's adapter;
      * bytes actually moved / seconds elapsed is the truth to compare against.

    Both numbers describe the same PC over the same window, so their ratio is a
    measurement of the router's unit - not an assumption about it.

    Returns the calibration verdict. Never raises: a probe that cannot measure
    reports confirmed=False with a plain reason.
    """
    cal = RateCalibration()
    started = clock()
    prev = read_octets()
    prev_when = clock()
    prev_raw = read_raw(local_ip)
    blocked_reason = None

    while (clock() - started) < duration:
        sleep(interval)
        now = clock()
        cur = read_octets()
        cur_raw = read_raw(local_ip)
        if cur is None or prev is None:
            blocked_reason = "Could not read this PC's network counters."
            break
        if cur_raw is None or prev_raw is None:
            blocked_reason = ("The router did not report a speed for this PC. "
                              "Make sure this PC is connected to the router "
                              "being checked.")
            break

        elapsed = max(0.5, now - prev_when)
        moved = (max(0, cur[0] - prev[0]) + max(0, cur[1] - prev[1]))
        measured_bps = moved / elapsed
        raw_avg = (float(prev_raw) + float(cur_raw)) / 2.0

        cal.add_sample(raw_avg, measured_bps, when=now)
        if on_sample:
            try:
                on_sample(len(cal.samples), measured_bps)
            except Exception:
                pass

        prev, prev_when, prev_raw = cur, now, cur_raw

        verdict = cal.result()
        if verdict.get("confirmed"):
            return verdict

    verdict = cal.result()
    if not verdict.get("confirmed") and blocked_reason:
        verdict["reason"] = blocked_reason
    return verdict
