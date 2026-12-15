"""E7 (P3 step 3.2): which ModSecurity 2025 requests an access-log model could catch at all.

The parser (internal/parse/modsec) writes every rule a request matched as `<rule id>@<variable>` in attack_type,
e.g. "930130@REQUEST_FILENAME 444444@REQUEST_HEADERS". This module sorts the distinct requests into three groups:

- "attack rule in the URL": an OWASP CRS attack rule (families 930-944) matched the method, path or query.
  These are the attacks a model reading access-log fields (D7) could see: recall is measured here.
- "attack rule elsewhere only": CRS attack rules matched only headers, cookies or the body. Invisible by design.
- "no attack rule": only non-attack rules matched (the server's bad-bot User-Agent rule, CRS protocol checks,
  scanner User-Agents). Mostly ordinary pages of the site; how often a model flags them is the closest thing to a
  false-alarm rate this attacks-only dataset has (their URLs could still hide an attack CRS missed).
"""

from __future__ import annotations

import re

import pandas as pd

from detector_ml.data import REQUEST

# CRS 3.2 attack families: the first three digits of the rule id.
FAMILIES = {
    "930": "file inclusion / restricted files",
    "931": "remote file inclusion",
    "932": "command execution",
    "933": "PHP injection",
    "934": "Node.js injection",
    "941": "XSS",
    "942": "SQL injection",
    "943": "session fixation",
    "944": "Java attacks",
}

# Variables that are part of the request line, so of an access log.
URL_VARIABLES = {"REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_LINE",
                 "QUERY_STRING", "ARGS_GET", "ARGS_GET_NAMES", "REQUEST_METHOD", "PATH_INFO"}
# ARGS covers query and body parameters alike: counted as URL-visible only when the request has a query and no body.
ARGS_VARIABLES = {"ARGS", "ARGS_NAMES"}

GROUPS = ["attack rule in the URL", "attack rule elsewhere only", "no attack rule"]

ANONYMIZED = re.compile(r"(?:^|/)d_[0-9a-f]{8}(?=/|$)")


def tokens(attack_type: str) -> list[tuple[str, str]]:
    """"930130@REQUEST_FILENAME 942100@ARGS" -> [("930130", "REQUEST_FILENAME"), ("942100", "ARGS")]."""
    return [tuple(t.split("@", 1)) for t in attack_type.split()] if attack_type else []


def visible_families(attack_type: str, query: str, has_body: bool) -> set[str]:
    """The CRS attack families that matched this request in its method, path or query."""
    found = set()
    for rule, variable in tokens(attack_type):
        family = rule[:3]
        if family not in FAMILIES:
            continue
        if variable in URL_VARIABLES or (variable in ARGS_VARIABLES and query != "" and not has_body):
            found.add(family)
    return found


def attack_families(attack_type: str) -> set[str]:
    """The CRS attack families that matched anywhere."""
    return {rule[:3] for rule, _ in tokens(attack_type) if rule[:3] in FAMILIES}


def scope(rows: pd.DataFrame, names: list[str]) -> pd.DataFrame:
    """One row per distinct request (method, path, query): its features, its group, the attack families seen in
    its URL over all its occurrences, whether its path has anonymized segments, and how often it occurred."""
    rows = rows[(rows[REQUEST] != "").any(axis=1)].copy()
    rows["visible"] = [visible_families(a, q, bool(b)) for a, q, b in
                       zip(rows["attack_type"], rows["query"], rows["has_body"])]
    rows["anywhere"] = [attack_families(a) for a in rows["attack_type"]]
    grouped = rows.groupby(REQUEST, sort=False)
    out = grouped[names].first()  # features depend on method, path and query only: equal within a group
    out["occurrences"] = grouped.size()
    out["families"] = grouped["visible"].agg(lambda s: sorted(set().union(*s)))
    any_attack = grouped["anywhere"].agg(lambda s: bool(set().union(*s)))
    out["group"] = [GROUPS[0] if f else GROUPS[1] if a else GROUPS[2] for f, a in zip(out["families"], any_attack)]
    out = out.reset_index()
    out["anonymized"] = out["path"].str.contains(ANONYMIZED)
    return out
