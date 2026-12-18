"""Label audit (D22, D28): find requests labelled benign that are attacks by intent.

A rule is a regular expression on the request's text after URL-decoding it twice and lowercasing it, so
`%252e%252e%252f` and `../` look the same. A rule is used only after a human review of a random sample of its
hits (at least 19 of 20 judged attacks, D28); the audited variant then **removes** the flagged benign requests
instead of relabelling them, so no label is written by rules that resemble the features.

This module checks labels; it never produces features. Its output decides which rows are kept, never what the
model sees about a row (D6: the features come from the Go featurizer only).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

import pandas as pd


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: str  # a regular expression, searched in `field`
    field: str = "target"  # target: decoded path + "?" + decoded query | path: decoded path | method: as sent


# Rule sets by dataset (DatasetSpec.audit). Every rule matches an attack signature or a scanner's fingerprint,
# never general "weirdness" (odd characters, invalid escapes): that is what the features measure, so such a rule
# would grade the model against itself (D30). What the rules miss is measured by reviewing a random sample.
# A8 was dropped before the review (2026-12-14): `{{ data.id }}` is WordPress's own client-side template
# syntax, which crawlers follow as links; 13,743 attack-labelled requests contain it too.
RULESETS: dict[str, list[Rule]] = {
    "srbh": [
        Rule("A1", "file disclosure", r"etc/passwd|boot\.ini|win\.ini"),
        Rule("A2", "path traversal", r"\.\./|\.\.\\|(?:^|/)c:[/\\]"),
        Rule("A3", "XSS", r"<script|onerror\s*=|javascript:"),
        Rule("A4", "Shellshock", r"\(\)\s*\{"),
        Rule("A5", "SQL injection", r"union\W.{0,40}select|'\s*or\s*'|sleep\(\d|benchmark\(|waitfor\s+delay"),
        Rule(
            "A6",
            "backup-file probe",
            r" - copy|copy of |backup|\.(?:orig|~bk|bak|old|swp|zip|7z|gz|tar|tgz|rar)(?:/|$)|~(?:/|$)",
            field="path",
        ),
        Rule("A7", "TRACE/TRACK method", r"^(?:TRACE|TRACK)$", field="method"),
        Rule(
            "A9",
            "command execution",
            # a shell separator, then a command name that ends where a shell word would; `sleep 15`; SSI exec
            r"(?:[;|`&\n]|\$\()\s*(?:sleep|ping|id|whoami|uname|cat|echo|nslookup|wget|curl|ls)(?=[\s$#;|&`'\")]|$)"
            r"|sleep\s+\d|<!--#\s*exec",
            field="path",
        ),
        Rule("A10", "PHP-CGI argument (CVE-2012-1823)", r"\?-[sd](?:\s|&|$)"),
        Rule("A11", "URL in the path", r"https?:[/\\]", field="path"),
        Rule("A12", "null byte", r"\x00"),
        Rule("A13", "scanner marker", r"zappx\d+ss|0w45pz4p|owasp\.org|thishouldnotexist"),
    ],
}


# The rules kept after the review (D28, D30): round 1 (A1-A7, Ivan, 2026-12-14) found all 140 samples to be
# attacks; Ivan accepted the round-2 rules (A2 and A6 extended, A9-A13) on 2026-12-14.
KEPT: dict[str, list[str]] = {"srbh": [r.id for r in RULESETS["srbh"]]}


def decode(s: str) -> str:
    """Decode twice and lowercase. `+` becomes a space in paths too: strictly it's a literal plus there, but
    SR-BH's scanner wrote spaces as `+` in paths (`/()+{+:;};+/bin/sleep+15/`), and the audit judges intent."""
    return unquote_plus(unquote_plus(s)).lower()


def texts(df: pd.DataFrame) -> pd.DataFrame:
    """The text each rule field looks at, one row per request."""
    path = df["path"].map(decode)
    target = path + "?" + df["query"].map(decode)
    return pd.DataFrame({"method": df["method"], "path": path, "target": target}, index=df.index)


def flags(df: pd.DataFrame, ruleset: str) -> pd.DataFrame:
    """One boolean column per rule: does it match the request? Computed for every row, benign or attack."""
    t = texts(df)
    return pd.DataFrame(
        {r.id: t[r.field].str.contains(r.pattern, regex=True) for r in RULESETS[ruleset]}, index=df.index
    )


def summary(df: pd.DataFrame, f: pd.DataFrame, ruleset: str) -> pd.DataFrame:
    """Per rule: hits among benign requests, hits only this rule finds, and hits among attack requests.
    In the "any" row, `only_this_rule` counts the benign requests exactly one rule flags.

    A rule that also fires on many attack-labelled requests describes what the dataset itself calls attacks.
    """
    benign = df["label"] == 0
    only = f[benign].sum(axis=1) == 1
    rows = []
    for r in RULESETS[ruleset]:
        hits = f[r.id] & benign
        rows.append({"rule": r.id, "name": r.name, "benign_hits": int(hits.sum()),
                     "only_this_rule": int((hits & only).sum()), "attack_hits": int((f[r.id] & ~benign).sum())})
    rows.append({"rule": "any", "name": "", "benign_hits": int(f[benign].any(axis=1).sum()),
                 "only_this_rule": int(only.sum()), "attack_hits": int(f[~benign].any(axis=1).sum())})
    return pd.DataFrame(rows).set_index("rule")


def sample(df: pd.DataFrame, f: pd.DataFrame, rule_id: str, ruleset: str, n: int = 20, seed: int = 0) -> pd.DataFrame:
    """`n` random benign hits of one rule for the review, with a snippet of the decoded text around the match."""
    rule = next(r for r in RULESETS[ruleset] if r.id == rule_id)
    hits = df[f[rule_id] & (df["label"] == 0)]
    picked = hits.sample(min(n, len(hits)), random_state=seed)
    text = texts(picked)["path" if rule.field == "method" else rule.field]  # a method rule shows the path
    pattern = r"^" if rule.field == "method" else rule.pattern

    def snippet(s: str) -> str:
        m = re.search(pattern, s)
        start = max(0, m.start() - 50)
        out = ("…" if start else "") + s[start : start + 110] + ("…" if len(s) > start + 110 else "")
        return out.replace("\x00", "\\0")  # make a null byte visible

    out = pd.DataFrame({"method": picked["method"], "text": text.map(snippet)})
    out.index = range(1, len(out) + 1)  # numbered 1..n for the review
    return out


def remove_flagged(df: pd.DataFrame, f: pd.DataFrame, rule_ids: list[str]) -> pd.DataFrame:
    """The audited variant (D28): drop benign requests that any of `rule_ids` flags. Attack rows always stay."""
    flagged = f[rule_ids].any(axis=1) & (df["label"] == 0)
    return df[~flagged]


def relabel_flagged(df: pd.DataFrame, f: pd.DataFrame, rule_ids: list[str]) -> pd.DataFrame:
    """P6's variant R1: the benign requests that any of `rule_ids` flags become attacks. For training only, and only
    where the test labels come from elsewhere (the lab, E7): SR-BH's own test rows would be graded by the rules."""
    return df.assign(label=df["label"].where(~f[rule_ids].any(axis=1), 1))


def leftovers(df: pd.DataFrame, f: pd.DataFrame, n: int = 40, seed: int = 0) -> pd.DataFrame:
    """`n` random benign requests that no rule flags, numbered 1..n: the sample that estimates what the rules miss."""
    rest = df[(df["label"] == 0) & ~f.any(axis=1)]
    picked = rest.sample(min(n, len(rest)), random_state=seed)
    text = texts(picked)["target"].str.replace("\x00", "\\0").str.slice(0, 130)
    out = pd.DataFrame({"method": picked["method"], "text": text})
    out.index = range(1, len(out) + 1)
    return out


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson interval for a share k/n: how sure a sample of n lets us be about the true share."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)
