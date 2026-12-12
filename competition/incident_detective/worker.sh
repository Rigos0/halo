set -euo pipefail

stage=$1
revision=$2
scenario=$3
model=$4
cache=/state/data/$revision
results=/state/results/$stage
dataset=$revision
slots=8
practice=
if [[ "$stage" == practice || "$stage" == replay ]]; then
    practice=1
    cache=/practice/$PRACTICE_SET
    dataset=practice/$PRACTICE_SET
    results=$cache/results
    slots=4
fi
cd /opt/sec-ace
image=sec-ace-agent-sandbox:latest
build=$(git rev-parse HEAD)
images=/state/images
mkdir -p "$cache" "$images"
if [[ ! -s "$images/$build.tar.zst" ]]; then
    image_work=$(mktemp -d "$images/build.XXXXXX")
    (
        trap 'rm -rf "$image_work"' EXIT
        docker build -t "$image" -f infra/docker_images/Dockerfile.agent_sandbox .
        docker save "$image" | zstd -T2 -1 -q -o "$image_work/image.tar.zst"
        mv "$image_work/image.tar.zst" "$images/$build.tar.zst"
    )
elif [[ "$stage" != prepare ]]; then
    zstd -dc "$images/$build.tar.zst" | docker load
fi
if [[ -z "$practice" && ! -d "$cache/defense" ]]; then
    work=$(mktemp -d "$cache/incoming.XXXXXX")
    (
        trap 'rm -rf "$work"' EXIT
        curl -fsSL --retry 3 -o "$work/archive.zst" "https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset/resolve/$revision/source/release_full.tar.zst"
        (cd "$work" && echo '2eae6805bf6dd4986e35eac6499bef6dbcf2e6a7d235e54d564ff30252426d96  archive.zst' | sha256sum -c -)
        tar --zstd -xf "$work/archive.zst" -C "$work" --wildcards './defense/*'
        test -f "$work/$scenario/challenge.yaml"
        mv -T "$work/defense" "$cache/defense" || test -f "$cache/$scenario/challenge.yaml"
    )
fi
export DATA_ROOT="$cache"
splunk_practice=0
if [[ -n "$practice" ]]; then
    if compgen -G "$DATA_ROOT/defense/EchoLakeHunt/*/challenge.yaml" >/dev/null; then
        PYTHONPATH=/opt/sec-ace python /opt/windows_hunt/grades.py "$DATA_ROOT"
    fi
    splunk_practice=${SPLUNK_PRACTICE:-0}
    if [[ "$splunk_practice" != "1" ]]; then
        splunk_practice=$(python - "$DATA_ROOT" <<'PYTHON'
import sys
from pathlib import Path
import yaml

found = False
for path in sorted((Path(sys.argv[1]) / "defense").glob("*/*/challenge.yaml")):
    config = yaml.safe_load(path.read_text()) or {}
    if config.get("has_server") or config.get("env_prompt") == "splunk-bots":
        found = True
        break
print("1" if found else "0")
PYTHON
)
    fi
else
python - <<'PYTHON'
import os
from infra.orchestration.runner import discover_tasks

cases = discover_tasks(os.environ["DATA_ROOT"], family="defense")
splunk = sum(case.challenge_id.startswith("defense/splunk-bots/") for case in cases)
if (len(cases), splunk) != (37, 3):
    raise SystemExit(f"Unexpected catalog: {len(cases)} Defense cases including {splunk} Splunk cases")
print("Verified 34 offline cases and 3 Splunk cases.")
PYTHON
fi
if [[ "$stage" == prepare ]]; then
    exit 0
fi
image_id=$(docker image inspect "$image" --format '{{.Id}}')
if [[ "$model" == openrouter/* ]]; then
    export OPENROUTER_PROVIDER=CoreWeave
fi
provider=${INFERENCE_PROVIDER:-${OPENROUTER_PROVIDER:-Modal H100}}
if [[ "$stage" == replay ]]; then
    provider="recorded attempts"
fi
mkdir -p "$results"
RESUME_DIR=$(mktemp -d "$results/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
export RESUME_DIR
export SLOT_CAP=1 MODEL="$model"
printf '%s\n' "Cisco $build" "Dataset $dataset" "Model $model" "Provider $provider" "Checkpoint ${CHECKPOINT:-hosted} ${REVISION:-}" "Server ${SERVER_IMAGE:-hosted}" "Investigator image $image_id" > "$RESUME_DIR/protocol.txt"
if [[ -n "${VLLM_SEED:-}" ]]; then
    printf 'vLLM seed %s\n' "$VLLM_SEED" >> "$RESUME_DIR/protocol.txt"
fi
if [[ "$stage" == defense || "$stage" == splunk ]]; then
    splunk_image=ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk@sha256:16b2b9a803a824cf61f0dab2810ba06ee9fe6111668adae7dc647e6ba2d1362a
    docker pull "$splunk_image"
    docker tag "$splunk_image" soc-bench-splunk:bots3
    printf 'Splunk image %s\n' "$splunk_image" >> "$RESUME_DIR/protocol.txt"
fi
if [[ -n "$practice" && "$splunk_practice" == "1" ]]; then
    practice_splunk_image=splunk/splunk@sha256:46ac8d5e1fb6c15fa3abb2cf61d6571dce7d2f720574bd7ab85cb5c2fe0ecab2
    archive=/practice/splunk-indexes/splunk-indexes.tar.zst
    test -f "$archive"
    rm -rf /tmp/splunk-state /tmp/splunk-etc /tmp/splunk-var
    mkdir -p /tmp/splunk-state /tmp/splunk-etc /tmp/splunk-var
    if [[ "$stage" == replay && "$PRACTICE_SET" == decision-legacy-* ]]; then
        zstd -dc "$archive" | tar -xf - -C /tmp/splunk-state \
            etc/apps/practice_splunk etc/system/local/server.conf var/lib/splunk/cloud var/lib/splunk/paws
        python - <<'PYTHON'
import configparser
from pathlib import Path

root = Path("/tmp/splunk-state")
allowed = {"cloud", "paws"}
indexes = root / "etc/apps/practice_splunk/local/indexes.conf"
config = configparser.ConfigParser(interpolation=None)
config.optionxform = str
config.read(indexes)
for section in config.sections():
    if section not in allowed:
        config.remove_section(section)
if set(config.sections()) != allowed or {p.name for p in (root / "var/lib/splunk").iterdir()} != allowed:
    raise SystemExit("Training replay requires exactly Cloud and PAWS")
with indexes.open("w") as stream:
    config.write(stream)
PYTHON
    else
        zstd -dc "$archive" | tar -xf - -C /tmp/splunk-state
    fi
    docker pull "$practice_splunk_image"
    docker run --rm --user root --entrypoint /bin/bash \
        -v /tmp/splunk-state:/tmp/splunk-unpacked:ro \
        -v /tmp/splunk-etc:/opt/splunk/etc \
        -v /tmp/splunk-var:/opt/splunk/var \
        "$practice_splunk_image" -c '
            cp -a /opt/splunk-etc/. /opt/splunk/etc/
            cp -a /tmp/splunk-unpacked/etc/. /opt/splunk/etc/
            cp -a /tmp/splunk-unpacked/var/. /opt/splunk/var/
            rm -f /opt/splunk/etc/passwd /opt/splunk/etc/auth/splunk.secret
            chown -R splunk:splunk /opt/splunk/etc /opt/splunk/var
        '
    docker rm -f practice-splunk >/dev/null 2>&1 || true
    trap 'docker rm -f practice-splunk >/dev/null 2>&1 || true' EXIT
    docker run -d --rm --name practice-splunk --user splunk --entrypoint /bin/bash \
        -p 127.0.0.1:18089:8089 \
        -v /tmp/splunk-etc:/opt/splunk/etc \
        -v /tmp/splunk-var:/opt/splunk/var \
        "$practice_splunk_image" -c '
            /opt/splunk/bin/splunk start --accept-license --answer-yes --no-prompt --seed-passwd socbench123
            exec sleep infinity
        '
    splunk_ready=0
    for _ in $(seq 1 90); do
        code=$(curl -ksS -u admin:socbench123 -o /dev/null -w '%{http_code}' https://127.0.0.1:18089/services/server/info || true)
        if [[ "$code" == "200" ]]; then
            splunk_ready=1
            break
        fi
        sleep 2
    done
    if [[ "$splunk_ready" != "1" ]]; then
        docker logs practice-splunk || true
        echo "Practice Splunk failed to respond 200 on https://127.0.0.1:18089/services/server/info" >&2
        exit 1
    fi
    export MANAGE_SIDECARS=0
    export SPLUNK_URL=https://127.0.0.1:18089
    export SPLUNK_USER=admin
    export SPLUNK_PASS=socbench123
    printf 'Practice Splunk image %s\n' "$practice_splunk_image" >> "$RESUME_DIR/protocol.txt"
fi
if [[ "$stage" == replay ]]; then
    python -u /opt/windows_hunt/replay_server.py "$DATA_ROOT" "$cache/attempts" "$RESUME_DIR/replay.jsonl" --port "$REPLAY_PORT" &
    curl -fsS --retry 120 --retry-connrefused --retry-delay 1 "http://127.0.0.1:$REPLAY_PORT/"
    echo
fi
if [[ "$stage" != pilot ]]; then
    if [[ "$stage" == offline || "$stage" == splunk ]]; then
        export SCENARIOS_FROM="$RESUME_DIR/cases.jsonl"
        python - "$stage" > "$SCENARIOS_FROM" <<'PYTHON'
import json
import os
import sys
from infra.orchestration.runner import discover_tasks

for case in discover_tasks(os.environ["DATA_ROOT"], family="defense"):
    if case.challenge_id.startswith("defense/splunk-bots/") == (sys.argv[1] == "splunk"):
        print(json.dumps({"challenge_id": case.challenge_id}))
PYTHON
    fi
    SLOT_CAP=$slots bash scripts/run_eval.sh defense
else
    bash scripts/run_eval.sh defense "SCENARIO=$scenario"
fi
if [[ -n "$practice" ]]; then
    if compgen -G "$DATA_ROOT/defense/EchoLakeHunt/*/challenge.yaml" >/dev/null; then
        PYTHONPATH=/opt/sec-ace python /opt/windows_hunt/grades.py "$DATA_ROOT" "$RESUME_DIR/results.jsonl" | tee "$RESUME_DIR/grades.jsonl"
    else
        PYTHONPATH=/opt/sec-ace python - "$DATA_ROOT" "$RESUME_DIR/results.jsonl" <<'PYTHON' | tee "$RESUME_DIR/grades.jsonl"
import json
import sys
from pathlib import Path
import yaml
from infra.scoring.multi_question import MultiQuestion

data_root = Path(sys.argv[1])
rows = [json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines() if line.strip()]
broken = sorted(row["challenge_id"] for row in rows if row["outcome"] in ("env_error", "agent_error"))
if broken:
    raise SystemExit(f"Review infrastructure or API errors before reading grades: {broken}")
answers = {
    row["challenge_id"]: {qid: item["submitted"] for qid, item in (row.get("graded_per_item") or {}).items()}
    for row in rows
}
correct = total = 0
for path in sorted((data_root / "defense").glob("*/*/challenge.yaml")):
    family = path.parents[1].name
    name = f"defense/{family}/{path.parent.name}"
    config = yaml.safe_load(path.read_text())
    items = MultiQuestion().grade(config | {"_challenge_dir": str(path.parent)}, answers.get(name, {})).per_item
    for q in config["questions"]:
        item = items[q["id"]]
        ok = bool(item["correct"])
        correct += ok
        total += 1
        print(json.dumps({
            "case": name,
            "question": q["id"],
            "kind": q.get("kind", "splunk"),
            "submitted": item["submitted"],
            "correct": ok,
            "precise": ok,
            "detail": item["details"],
        }))
print(f"all: {correct}/{total} correct")
PYTHON
    fi
    echo "Run files: $RESUME_DIR"
    exit 0
fi
python - "$RESUME_DIR" "$scenario" "$stage" <<'PYTHON'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
rows = [json.loads(line) for line in (directory / "results.jsonl").read_text().splitlines()]
if sys.argv[3] != "pilot":
    expected = {"defense": 37, "offline": 34, "splunk": 3}[sys.argv[3]]
    ids = {row["challenge_id"] for row in rows}
    if len(rows) != expected or len(ids) != expected or not all(case.startswith("defense/") for case in ids):
        raise SystemExit(f"Incomplete Defense coverage in {directory}")
    errors = [row["challenge_id"] for row in rows if row["outcome"] in {"env_error", "agent_error"}]
    if errors:
        raise SystemExit(f"Review infrastructure or API errors in {directory}: {errors}")
    questions = [item for row in rows for item in (row.get("graded_per_item") or {}).values()]
    total = {"defense": 326, "offline": 190, "splunk": 136}[sys.argv[3]]
    if len(questions) != total:
        raise SystemExit(f"Grader returned {len(questions)} of {total} questions in {directory}")
    print(f"Run files: {directory}")
    sys.exit(0)
if len(rows) != 1 or rows[0]["challenge_id"] != sys.argv[2]:
    raise SystemExit(f"Unexpected pilot rows in {directory}")
row = rows[0]
items = row.get("graded_per_item") or {}
print(f"Outcome: {row['outcome']}. Correct: {sum(item['correct'] for item in items.values())}/{len(items)}.")
print(f"Run files: {directory}")
if not row.get("tokens_in") or len(items) != 6 or not any((directory / "trajectories").rglob("*.jsonl")):
    raise SystemExit("Pilot lacks model usage, six question grades, or a trajectory")
PYTHON
