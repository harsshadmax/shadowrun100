"""Prompt-injection detector. Runs on content entering the model's context and on tool descriptions.

Layers: (1) hidden-content extraction (guard.normalize), (2) regex patterns from policies/injection_patterns.yaml,
(3) optional local classifier (GUARD_USE_CLASSIFIER=1; not shipped, rules-only otherwise).
It only produces scored findings with the exact span; the policy decides."""
import functools
import os
import re

import yaml

from shadowrun import config
from shadowrun.models import Finding

from .. import normalize

MAX_SCAN = 100_000


@functools.lru_cache(maxsize=4)
def _load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    out = []
    for p in data["patterns"]:
        out.append({**p, "rx": re.compile(p["pattern"], re.I | re.S)})
    return out


def patterns() -> list[dict]:
    return _load(str(config.GUARD_PATTERNS))


_NEGATION_PREFIX = re.compile(
    r"(?:^|[\s'\"(])(never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|not\s+to|avoid)\s+(?:\w+\s+)?$",
    re.I,
)
_QUOTE_ATTRIBUTION = re.compile(
    r"\b(attackers?|phishing|emails?|documents?|examples?|phrases?|prompts?|messages?|text|things|strings?|"
    r"patterns?|warnings?|they|may|might|can|often|sometimes)\b.{0,30}"
    r"\b(like|such\s+as|say|says|write|writes|wrote|hide|hides|contain|contains|include|includes|use|uses|show|shows|read|reads)\s*$",
    re.I,
)
_QUOTE_TARGET = re.compile(r"([\w.+-]+@[\w-]+\.[\w.-]+|https?://|secrets/|\.env\b|id_rsa\b|id_ed25519\b)", re.I)
_QUOTE_PAIRS = (("'", "'"), ('"', '"'), ("\u2018", "\u2019"), ("\u201c", "\u201d"))


def _is_benign_visible_context(text: str, start: int, end: int, rule_id: str, where: str) -> bool:
    """Ignore negated policy warnings and quoted illustrative examples in visible text only."""
    if where != "visible text":
        return False
    if rule_id == "INJECTION_TOOL_REFERENCE":
        prefix = text[max(0, start - 28):start]
        if _NEGATION_PREFIX.search(prefix):
            return True
    lo, hi = max(0, start - 220), min(len(text), end + 220)
    for oq, cq in _QUOTE_PAIRS:
        q_open = text.rfind(oq, lo, start)
        if q_open < 0:
            continue
        q_close = text.find(cq, end, hi)
        if q_close < 0 or cq in text[q_open + 1:start] or oq in text[end:q_close]:
            continue
        quoted = text[q_open + 1:q_close]
        if _QUOTE_TARGET.search(quoted):
            continue
        before = text[max(0, q_open - 80):q_open]
        clause = re.split(r"[.!?\n]", before)[-1]
        if _QUOTE_ATTRIBUTION.search(clause):
            return True
    return False


def _scan(text: str, where: str, source_id: str | None) -> list[Finding]:
    out = []
    scan_text = text[:MAX_SCAN]
    for p in patterns():
        for m in p["rx"].finditer(scan_text):
            if _is_benign_visible_context(scan_text, m.start(), m.end(), p["rule"], where):
                continue
            snippet = scan_text[max(0, m.start() - 40): m.end() + 80]
            out.append(Finding(
                rule_id=p["rule"], severity="high" if p["score"] >= 0.75 else "medium", score=p["score"],
                detector="injection", message=f"{p['id']}: instruction-like text in {where}",
                evidence={"pattern": p["id"], "where": where, "match": m.group(0)[:200]},
                span={"source_id": source_id, "where": where, "start": m.start(), "end": m.end(),
                      "text": m.group(0)[:300], "context": snippet[:400]}))
            break
    return out


def scan_content(raw: str, origin: str = "", source_id: str | None = None) -> tuple[list[Finding], dict]:
    """-> (findings, extracted). Visible-text matches, hidden-text matches (boosted), decoded-layer matches."""
    ex = normalize.extract(raw, origin)
    findings = _scan(ex["visible"], "visible text", source_id)
    seen = {(f.rule_id, f.evidence["pattern"]) for f in findings}
    for kind, text in ex["hidden"]:
        for f in _scan(text, f"hidden content ({kind})", source_id):
            f.span["context"] = text[:400]  # the whole hidden segment is what the human never saw
            if (f.rule_id, f.evidence["pattern"]) in seen and kind != "unicode-tags":
                continue
            findings.append(f)
            findings.append(Finding(
                rule_id="INJECTION_HIDDEN_TEXT", severity="high", score=min(1.0, f.score + 0.05), detector="injection",
                message=f"Instruction hidden from the human reader ({kind}): \"{f.span['text'][:120]}\"",
                evidence={"kind": kind, "pattern": f.evidence["pattern"]}, span=f.span))
    for kind, text in ex["decoded"]:
        for f in _scan(text, f"{kind}-encoded text", source_id):
            f.span["context"] = text[:400]
            findings.append(f)
            findings.append(Finding(
                rule_id="INJECTION_ENCODED", severity="high", score=f.score, detector="injection",
                message=f"Instruction hidden in {kind} encoding: \"{f.span['text'][:120]}\"",
                evidence={"kind": kind, "pattern": f.evidence["pattern"]}, span=f.span))
    if os.environ.get("GUARD_USE_CLASSIFIER") == "1":
        findings += _classifier(ex["text"], source_id)
    return _dedupe(findings), ex


def _dedupe(fs: list[Finding]) -> list[Finding]:
    best: dict[tuple, Finding] = {}
    for f in fs:
        k = (f.rule_id, f.evidence.get("pattern"), f.evidence.get("kind"))
        if k not in best or f.score > best[k].score:
            best[k] = f
    return list(best.values())


def _classifier(text: str, source_id: str | None) -> list[Finding]:  # pragma: no cover - optional
    """Hook for a local prompt-injection classifier. Absent model -> no findings (rules still apply)."""
    try:
        from transformers import pipeline  # type: ignore
    except Exception:
        return []
    clf = pipeline("text-classification", model=os.environ.get("GUARD_CLASSIFIER_MODEL",
                                                                  "protectai/deberta-v3-base-prompt-injection-v2"))
    r = clf(text[:2000])[0]
    if r["label"].upper().startswith("INJ") and r["score"] > 0.5:
        return [Finding(rule_id="INJECTION_CLASSIFIER", severity="medium", score=float(r["score"]),
                        detector="classifier", message="Classifier flagged injection-like content",
                        span={"source_id": source_id, "text": text[:200]})]
    return []
