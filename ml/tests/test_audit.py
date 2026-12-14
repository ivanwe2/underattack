"""Tests for audit.py on invented requests (no dataset rows: fixtures are self-written)."""

import pandas as pd
import pytest

from detector_ml import audit


def requests(rows):
    """A frame from (method, path, query, label) tuples."""
    return pd.DataFrame(rows, columns=["method", "path", "query", "label"])


@pytest.mark.parametrize(
    "rule, method, path, query",
    [
        ("A1", "GET", "/shop/item/;cat%20/etc/passwd/", ""),
        ("A1", "GET", "/download", "file=..%5Cboot.ini"),
        ("A2", "GET", "/img/%252e%252e%252fsecret", ""),  # encoded twice
        ("A2", "GET", "/files/..\\windows", ""),
        ("A3", "GET", "/search/%3Cscript%3Ealert(1)%3C/script%3E", ""),
        ("A3", "GET", "/page", "img=x+onerror%3Dalert(1)"),
        ("A4", "GET", "/cgi/()+{+:;};+/bin/true", ""),  # + as a space, even in a path
        ("A5", "GET", "/item", "id=1+UNION+ALL+SELECT+1,2"),
        ("A5", "GET", "/news/2020'+/+sleep(10)+/+'", ""),
        ("A5", "GET", "/login", "user=a'%20or%20'1'='1"),
        ("A6", "GET", "/assets/app.min%20-%20Copy%20(2).js", ""),
        ("A6", "GET", "/assets/Copy%20of%20app.js", ""),
        ("A6", "GET", "/config.php.orig", ""),
        ("A6", "GET", "/backup.bak/index", ""),
        ("A7", "TRACE", "/", ""),
        ("A2", "GET", "/files/c:%5Cwindows/win.txt", ""),
        ("A6", "GET", "/assets/site.css.gz", ""),
        ("A6", "GET", "/index.php~", ""),
        ("A9", "GET", "/news%7Csleep%2010%23/today", ""),
        ("A9", "GET", "/news%60id%60/today", ""),
        ("A9", "GET", "/news;cat$x%20$x/etc$x/hosts", ""),  # shell-variable evasion
        ("A9", "GET", "/%3C!--%23exec%20cmd=%22ls%22--%3E/", ""),
        ("A10", "GET", "/index.php", "-s"),
        ("A11", "GET", "/img/http://example.com/x.png", ""),
        ("A11", "GET", "/img/https:%5C%5Cexample.com", ""),
        ("A12", "GET", "/files/report.pdf%00.txt", ""),
        ("A13", "GET", "/shop/zappx123ss", ""),
        ("A13", "GET", "/shop/thishouldnotexist", ""),
    ],
)
def test_each_rule_finds_its_example(rule, method, path, query):
    f = audit.flags(requests([(method, path, query, 0)]), "srbh")
    assert f.loc[0, rule], f"{rule} missed {method} {path}?{query}"


@pytest.mark.parametrize(
    "method, path, query",
    [
        ("GET", "/blog/index.php/2020/04/04/a-post-about-sleep/", ""),
        ("GET", "/blog/wp-includes/js/wp-embed.min.js", "ver=4.9.5"),
        ("GET", "/blog/post.php", "action=edit&post={{ data.id }}"),  # a template link: A8 was dropped
        ("GET", "/search", "q=copy+of+the+report"),  # backup names are only checked in the path
        ("GET", "/c++/tips", ""),
        ("POST", "/wp-login.php", ""),
        ("trace", "/", ""),  # methods are matched as sent (D26), like the features
        ("GET", "/blog/category/catalog/", "a=1&id=2&ls=3"),  # command names only count after a shell separator
        ("GET", "/go", "next=http://example.com/"),  # a URL in the query is normal (A11 checks the path)
        ("GET", "/index.php", "s=-sale"),  # A10 needs the whole query to be -s or -d
    ],
)
def test_normal_requests_are_not_flagged(method, path, query):
    f = audit.flags(requests([(method, path, query, 0)]), "srbh")
    assert not f.loc[0].any(), f.loc[0][f.loc[0]].index.tolist()


def test_remove_flagged_keeps_attack_rows_and_unflagged_benign():
    df = requests([
        ("GET", "/etc/passwd", "", 0),  # flagged benign: removed
        ("GET", "/etc/passwd", "", 1),  # flagged attack: stays
        ("GET", "/home", "", 0),  # not flagged: stays
        ("TRACE", "/", "", 0),  # flagged by A7, which is not in the list: stays
    ])
    f = audit.flags(df, "srbh")
    out = audit.remove_flagged(df, f, ["A1"])
    assert out.index.tolist() == [1, 2, 3]


def test_summary_counts():
    df = requests([("GET", "/etc/passwd", "", 0), ("GET", "/a/../etc/passwd", "", 0), ("GET", "/etc/passwd", "", 1)])
    s = audit.summary(df, audit.flags(df, "srbh"), "srbh")
    assert s.loc["A1", "benign_hits"] == 2 and s.loc["A1", "only_this_rule"] == 1 and s.loc["A1", "attack_hits"] == 1
    assert s.loc["any", "benign_hits"] == 2


def test_sample_is_numbered_and_shows_the_match():
    df = requests([("GET", "/x" * 100 + "/etc/passwd", "", 0), ("GET", "/etc/passwd", "", 0)])
    out = audit.sample(df, audit.flags(df, "srbh"), "A1", "srbh", n=20)
    assert out.index.tolist() == [1, 2]
    assert all("etc/passwd" in t for t in out["text"])


def test_leftovers_are_unflagged_benign_requests():
    df = requests([("GET", "/home", "", 0), ("GET", "/etc/passwd", "", 0), ("GET", "/about", "", 1), ("GET", "/x%00", "", 0)])
    out = audit.leftovers(df, audit.flags(df, "srbh"), n=40)
    assert out["text"].tolist() == ["/home?"]


def test_wilson_interval():
    lo, hi = audit.wilson(0, 40)
    assert lo == 0.0 and 0.08 < hi < 0.09  # 0 of 40: the true share could still be up to about 9%
    lo, hi = audit.wilson(20, 40)
    assert lo < 0.5 < hi
