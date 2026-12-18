#!/bin/sh
# Smoke test for the model service image, run by lab-images.yml before the push. The container runs locked down as in the
# cluster: non-root, read-only file system, no network at all (so it can't need the internet). It asks itself, over HTTP,
# for the scores of the known requests that came with the model.
#   sh images/model-service/smoke.sh <image>
set -eu
image="$1"
user="$(docker inspect --format '{{.Config.User}}' "$image")"
echo "image user: $user"
[ "$user" = "10001:10001" ]
name="smoke-model-service-$$"
trap 'docker logs "$name"; docker rm -f "$name" > /dev/null' EXIT
docker run -d --name "$name" --network none --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --memory 768m "$image" > /dev/null
docker exec -i "$name" python - <<'PY'
import json, time, urllib.error, urllib.request

def call(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request("http://127.0.0.1:8000" + path, data, {"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=10) as answer:
        return json.loads(answer.read())

for attempt in range(120):  # it listens once the model is loaded and checked
    try:
        call("/healthz")
        break
    except urllib.error.URLError:
        time.sleep(0.5)
else:
    raise SystemExit("the service didn't start within a minute")

info = call("/model")
known = json.load(open("/model/known_requests.json"))
answer = call("/predict", {"schema_version": info["schema_version"], "rows": [k["vector"] for k in known]})
worst = max(abs(got - k["p_attack"]) for got, k in zip(answer["p_attack"], known, strict=True))
print(info["model"], "threshold", info["threshold"], "| known requests:", len(known), "largest difference", worst)
assert worst < 1e-4
try:
    call("/predict", {"schema_version": "0", "rows": [known[0]["vector"]]})
    raise SystemExit("another schema version was accepted")
except urllib.error.HTTPError as e:
    assert e.code == 409, e.code
    print("another schema version:", e.code)
PY
docker stats --no-stream --format 'memory: {{.MemUsage}}' "$name"
