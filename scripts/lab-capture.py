#!/usr/bin/env python3
"""Captures one lab run (P5, D41): Traefik's access log, the run's sources, each Job's log, and a completeness check.

Usage, from ml-lab at the repo root, started BEFORE the commit that starts the run:

    python3 scripts/lab-capture.py s1

It only reads from the cluster (kubectl get/logs). Steps:
1. follows both Traefik pods' logs from now on (kubectl logs -f --prefix --timestamps) into traefik.log;
2. waits for the run's pods (label run=<id> in attack-lab) and then for all of them to finish;
3. writes sources.csv (pod, IP, source, start, end), each pod's log into jobs/, the attack-tools versions;
4. checks completeness: requests per source in the capture vs what the source itself reports, and writes run.json.
The output goes to data/lab/<run>/ (gitignored). Exit status 0 only if the run is complete.
"""

import argparse
import csv
import datetime as dt
import json
import pathlib
import re
import subprocess
import sys
import time

NAMESPACE = "attack-lab"
TRAEFIK = ["-n", "kube-system", "-l", "app.kubernetes.io/name=traefik"]
HOST = "juice-shop.homelab.internal"
SLACK = dt.timedelta(seconds=5)  # a source's requests count within its container's start and end, +- this
GRACE_SECONDS = 15  # after the last pod ends: Traefik writes a line when a request ends


def kubectl(*args):
    return subprocess.run(["kubectl", *args], check=True, capture_output=True, text=True).stdout


def kubectl_json(*args):
    return json.loads(kubectl(*args, "-o", "json"))


def parse_time(s):
    """Kubernetes and Traefik timestamps; Traefik's have nanoseconds, which Python can't parse."""
    s = s.rstrip("Z")
    if "." in s:
        whole, frac = s.split(".", 1)
        s = f"{whole}.{frac[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)


def log(msg):
    print(f"{dt.datetime.now(dt.timezone.utc):%H:%M:%S} {msg}", flush=True)


def run_pods(run):
    return kubectl_json("get", "pods", "-n", NAMESPACE, "-l", f"run={run}")["items"]


def traefik_pods():
    pods = kubectl_json("get", "pods", *TRAEFIK)["items"]
    return {p["metadata"]["name"]: sum(c.get("restartCount", 0) for c in p["status"].get("containerStatuses", []))
            for p in pods}


def wait_for_run(run, appear_timeout, run_timeout):
    """Waits for the run's pods to appear, then for all of them to finish. Returns the pods."""
    deadline = time.monotonic() + appear_timeout
    while not (pods := run_pods(run)):
        if time.monotonic() > deadline:
            sys.exit(f"no pods with run={run} after {appear_timeout} s: was the start commit pushed and synced?")
        time.sleep(5)
    log(f"run {run}: {len(pods)} pods: " + ", ".join(p["metadata"]["name"] for p in pods))
    deadline = time.monotonic() + run_timeout
    while True:
        pods = run_pods(run)
        phases = {p["metadata"]["name"]: p["status"].get("phase") for p in pods}
        if all(ph in ("Succeeded", "Failed") for ph in phases.values()):
            log(f"all finished: {phases}")
            return pods
        if time.monotonic() > deadline:
            sys.exit(f"run {run} still running after {run_timeout} s: {phases}")
        time.sleep(10)


def source_rows(pods):
    rows = []
    for p in pods:
        state = p["status"]["containerStatuses"][0]["state"].get("terminated", {})
        rows.append({
            "pod": p["metadata"]["name"],
            "ip": p["status"].get("podIP", ""),
            "source": p["metadata"]["labels"].get("source", ""),
            "start": state.get("startedAt", ""),
            "end": state.get("finishedAt", ""),
            "phase": p["status"].get("phase"),
            "exit_code": state.get("exitCode"),
            "image": p["status"]["containerStatuses"][0].get("imageID", ""),
        })
    return rows


def reported_requests(source, text):
    """How many requests a source says it sent, from its own log; None if it doesn't say.

    Three conventions, in this order (runs B-G, docs/runbook-runs.md):
    1. a line `reported N`, echoed by Jobs that count their own traffic (sqlmap counts its -t file,
       ffuf counts its JSON results);
    2. nikto's own summary line `+ N requests made in ... seconds`, which nikto prints only with
       `-Display V` and prefixes with a timestamp;
    3. one `status NNN` line per request, as tools-check and the curl loops print (000 = no answer,
       never reached Traefik, so it doesn't count).
    """
    if source == "trafficgen":
        for line in reversed(text.splitlines()):
            if '"msg":"finished"' in line:
                return json.loads(line)["requests"]
        return None
    m = re.search(r"^reported (\d+)$", text, re.M)
    if m:
        return int(m.group(1))
    m = re.search(r"\+ (\d+) requests made in", text)
    if m:
        return int(m.group(1))
    n = sum(1 for x in re.finditer(r"^status (\d{3})$", text, re.M) if x.group(1) != "000")
    if n or source == "tools-check":
        return n
    return None


def tolerance(source, text):
    """How many more captured lines than reported requests are fine: a request cut off at the run's end
    reaches Traefik but isn't counted by the source (trafficgen: at most one per user)."""
    if source == "trafficgen":
        for line in text.splitlines():
            if '"msg":"starting"' in line:
                return json.loads(line)["users"]
    return 1


def one_sided(source):
    """True when the source's own count is an upper bound, not an equality.
    nikto counts every request it writes to the socket, including probes with no usable Host
    header (bare `TRACE /`, `TRACK /`) that Traefik cannot match to the Ingress router: those get
    Traefik's default 404, are never access-logged and never reach Juice Shop, so they can never
    appear in the capture. Measured in run c1 (2026-12-17): reported 521, captured 331, and every
    captured line was a genuine nikto request. For such sources the check is one-sided: fail only
    if the capture shows MORE than reported (lines lost or from another source) or nothing at all."""
    return source == "nikto"


def read_traefik(path):
    """Yields (traefik pod, access-log entry) for every JSON line of the capture."""
    prefix = re.compile(r"^\[pod/([^/]+)/[^\]]+\] \S+ (\{.*)$")
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = prefix.match(line)
            if not m:
                continue  # Traefik's own (non-access-log) lines
            try:
                yield m.group(1), json.loads(m.group(2))
            except json.JSONDecodeError:
                continue


def check(out, rows, job_logs):
    spans = [(r, parse_time(r["start"]) - SLACK, parse_time(r["end"]) + SLACK) for r in rows if r["start"] and r["end"]]
    captured = {r["pod"]: 0 for r in rows}
    per_traefik = {r["pod"]: {} for r in rows}
    other_hosts, unmatched = 0, 0
    for tpod, e in read_traefik(out / "traefik.log"):
        if e.get("RequestHost") != HOST:
            other_hosts += 1
            continue
        t = parse_time(e["StartUTC"])
        for r, start, end in spans:
            if e.get("ClientHost") == r["ip"] and start <= t <= end:
                captured[r["pod"]] += 1
                per_traefik[r["pod"]][tpod] = per_traefik[r["pod"]].get(tpod, 0) + 1
                break
        else:
            unmatched += 1  # e.g. a browser on the LAN, or a request outside every source's time span
    results, complete = [], True
    for r in rows:
        text = job_logs[r["pod"]]
        rep, tol = reported_requests(r["source"], text), tolerance(r["source"], text)
        cap = captured[r["pod"]]
        if one_sided(r["source"]):
            ok = r["phase"] == "Succeeded" and rep is not None and 0 < cap <= rep + tol
        else:
            ok = r["phase"] == "Succeeded" and rep is not None and 0 <= cap - rep <= tol
        complete &= ok
        results.append({"pod": r["pod"], "source": r["source"], "phase": r["phase"], "reported": rep,
                        "captured": cap, "tolerance": tol, "per_traefik_pod": per_traefik[r["pod"]], "ok": ok})
    return complete, results, {"other_hosts": other_hosts, "juice_shop_unmatched": unmatched}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", help="run id, e.g. s1 (the run folder deploy/attack-lab/runs/<run>)")
    ap.add_argument("--appear-timeout", type=int, default=900, help="seconds to wait for the run's pods")
    ap.add_argument("--run-timeout", type=int, default=7200, help="seconds to wait for them to finish")
    args = ap.parse_args()
    run = args.run
    if not re.fullmatch(r"[a-z0-9]+", run):
        sys.exit("run id: lowercase letters and digits only")
    out = pathlib.Path("data/lab") / run
    if out.exists():
        sys.exit(f"{out} exists: a run is captured once (a rerun gets a new id)")
    if run_pods(run):
        sys.exit(f"pods with run={run} exist already: start the capture before the run")
    (out / "jobs").mkdir(parents=True)

    started = dt.datetime.now(dt.timezone.utc)
    traefik_before = traefik_pods()
    with open(out / "traefik.log", "w") as tlog:
        follow = subprocess.Popen(["kubectl", "logs", "-f", "--prefix", "--timestamps", "--tail=0",
                                   "--max-log-requests=4", *TRAEFIK], stdout=tlog, stderr=subprocess.PIPE, text=True)
        log(f"following Traefik {sorted(traefik_before)} into {out}/traefik.log; waiting for run {run}")
        try:
            pods = wait_for_run(run, args.appear_timeout, args.run_timeout)
            time.sleep(GRACE_SECONDS)
        finally:
            follow.terminate()
            err = follow.communicate(timeout=10)[1]
    # We stop it with SIGTERM: kubectl then exits 1 (seen in run s1) or -15. Anything else, or any error text,
    # may mean the stream broke during the run; the completeness check would then show the gap.
    if follow.returncode not in (0, 1, -15) or err.strip():
        log(f"kubectl logs -f ended with {follow.returncode}: {err.strip()[:300]}")
    traefik_after = traefik_pods()

    rows = source_rows(pods)
    with open(out / "sources.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["pod", "ip", "source", "start", "end"], extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    job_logs = {}
    for r in rows:
        job_logs[r["pod"]] = kubectl("logs", "-n", NAMESPACE, r["pod"])
        (out / "jobs" / f"{r['pod']}.log").write_text(job_logs[r["pod"]])
        m = re.search(r"--- versions ---\n(.*?)--- end versions ---", job_logs[r["pod"]], re.S)
        if m:
            (out / "versions.txt").write_text(m.group(1))

    complete, results, extra = check(out, rows, job_logs)
    juice = kubectl_json("get", "pods", "-n", NAMESPACE, "-l", "app.kubernetes.io/name=juice-shop")["items"]
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    info = {
        "run": run,
        "git_commit_at_capture": commit,
        "capture_start": started.isoformat(),
        "capture_end": dt.datetime.now(dt.timezone.utc).isoformat(),
        "sources": [{k: r[k] for k in ("pod", "ip", "source", "start", "end", "phase", "exit_code", "image")}
                    for r in rows],
        "traefik_pods": {"before": traefik_before, "after": traefik_after,
                         "unchanged": traefik_before == traefik_after},
        "juice_shop": [{"pod": p["metadata"]["name"],
                        "restarts": sum(c.get("restartCount", 0) for c in p["status"].get("containerStatuses", [])),
                        "run_annotation": p["metadata"].get("annotations", {}).get("underattack.dev/run")}
                       for p in juice],
        "completeness": results,
        "other_lines": extra,
    }
    complete &= info["traefik_pods"]["unchanged"]
    info["complete"] = complete
    (out / "run.json").write_text(json.dumps(info, indent=2) + "\n")

    for res in results:
        note = "ok" if res["ok"] else "GAP"
        if res["ok"] and one_sided(res["source"]) and res["captured"] < res["reported"]:
            note += f" (nikto-style upper bound: {res['reported'] - res['captured']} probes never reached the Ingress router, so they are not in the logs by design)"
        log(f"{res['source']:12s} reported {res['reported']}, captured {res['captured']} "
            f"(tolerance {res['tolerance']}), per Traefik pod {res['per_traefik_pod']}: {note}")
    log(f"other lines: {extra}; Traefik pods unchanged: {info['traefik_pods']['unchanged']}")
    log(f"run {run}: {'COMPLETE' if complete else 'INCOMPLETE: keep it out of the dataset'}; files in {out}")
    sys.exit(0 if complete else 1)


if __name__ == "__main__":
    main()
