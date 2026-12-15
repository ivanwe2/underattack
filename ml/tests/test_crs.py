"""Tests for crs.py on invented requests (no dataset rows)."""

import pandas as pd

from detector_ml import crs


def test_tokens():
    assert crs.tokens("930130@REQUEST_FILENAME 901001@-") == [("930130", "REQUEST_FILENAME"), ("901001", "-")]
    assert crs.tokens("") == []


def test_visible_families():
    assert crs.visible_families("930130@REQUEST_FILENAME", "", False) == {"930"}
    assert crs.visible_families("942100@ARGS", "id=1", False) == {"942"}  # a GET parameter
    assert crs.visible_families("942100@ARGS", "", True) == set()  # a body parameter
    assert crs.visible_families("942100@ARGS", "id=1", True) == set()  # query and body: can't tell, not counted
    assert crs.visible_families("932100@REQUEST_COOKIES 941100@REQUEST_HEADERS", "a=1", False) == set()
    assert crs.visible_families("920440@REQUEST_URI 444444@REQUEST_HEADERS", "", False) == set()  # not attack rules


def frame(rows):
    names = ["f1"]
    df = pd.DataFrame(rows, columns=["f1", "attack_type", "has_body", "method", "path", "query"])
    return crs.scope(df, names)


def test_scope_groups_and_merges_occurrences():
    out = frame([
        [1.0, "444444@REQUEST_HEADERS", 0, "GET", "/robots.txt", ""],
        [2.0, "942100@ARGS", 1, "POST", "/login", ""],  # body only...
        [2.0, "930120@REQUEST_URI", 0, "POST", "/login", ""],  # ...but the same request also matched in the URL
        [3.0, "941100@REQUEST_HEADERS", 0, "GET", "/d_0123abcd/page", ""],
        [0.0, "", 0, "", "", ""],  # an empty request is dropped
    ])
    got = out.set_index("path")
    assert len(out) == 3
    assert got.loc["/robots.txt", "group"] == "no attack rule"
    assert got.loc["/login", "group"] == "attack rule in the URL" and got.loc["/login", "families"] == ["930"]
    assert got.loc["/login", "occurrences"] == 2
    assert got.loc["/d_0123abcd/page", "group"] == "attack rule elsewhere only"
    assert bool(got.loc["/d_0123abcd/page", "anonymized"]) and not bool(got.loc["/robots.txt", "anonymized"])
