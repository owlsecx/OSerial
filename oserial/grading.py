from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C, color
from .finding_model import SEVERITIES, _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# Grading
# ═══════════════════════════════════════════════════════════════


def _letter(score: float) -> str:
    if score >= 97:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    if score >= 50:
        return "E"
    return "F"

_GRADE_COLOR = {
    "A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN,
    "C": C.YELLOW, "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD,
}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_grade(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    score = 100.0
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
        score -= _SEV_PENALTY.get(sev, 0)
    score = max(0.0, min(100.0, score))
    letter = _letter(score)
    # Caps
    if counts.get("critical", 0) >= 1 and letter in ("A+", "A", "B", "C", "D"):
        letter = "E" if counts["critical"] == 1 else "F"
        score = min(score, 49.0 if letter == "F" else 55.0)
    elif counts.get("high", 0) >= 4 and letter in ("A+", "A", "B", "C"):
        letter = "D"
        score = min(score, 65.0)
    elif counts.get("high", 0) >= 1 and letter in ("A+", "A"):
        letter = "B"
        score = min(score, 85.0)
    return {"score": round(score, 1), "grade": letter, "counts": counts}

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0.0, min(100.0, score)) / 100)
    return color("█" * filled + "░" * (width - filled), C.CYAN)
