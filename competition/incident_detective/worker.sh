set -euo pipefail

stage=$1
revision=$2
scenario=$3
model=$4
cache=/state/data/$revision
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
if [[ ! -d "$cache/defense" ]]; then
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
python - <<'PYTHON'
import os
from infra.orchestration.runner import discover_tasks

cases = discover_tasks(os.environ["DATA_ROOT"], family="defense")
splunk = sum(case.challenge_id.startswith("defense/splunk-bots/") for case in cases)
if (len(cases), splunk) != (37, 3):
    raise SystemExit(f"Unexpected catalog: {len(cases)} Defense cases including {splunk} Splunk cases")
print("Verified 34 offline cases and 3 Splunk cases.")
PYTHON
if [[ "$stage" == prepare ]]; then
    exit 0
fi
image_id=$(docker image inspect "$image" --format '{{.Id}}')
if [[ "$stage" == pilot ]]; then
    export OPENROUTER_PROVIDER=CoreWeave
fi
mkdir -p "/state/results/$stage"
RESUME_DIR=$(mktemp -d "/state/results/$stage/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
export RESUME_DIR
export SLOT_CAP=1 MODEL="$model"
printf '%s\n' "Cisco $build" "Dataset $revision" "Model $model" "Provider ${OPENROUTER_PROVIDER:-Modal H100}" "Checkpoint ${CHECKPOINT:-hosted} ${REVISION:-}" "Server ${SERVER_IMAGE:-hosted}" "Investigator image $image_id" > "$RESUME_DIR/protocol.txt"
if [[ "$stage" == defense || "$stage" == splunk ]]; then
    splunk_image=ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk@sha256:16b2b9a803a824cf61f0dab2810ba06ee9fe6111668adae7dc647e6ba2d1362a
    docker pull "$splunk_image"
    docker tag "$splunk_image" soc-bench-splunk:bots3
    printf 'Splunk image %s\n' "$splunk_image" >> "$RESUME_DIR/protocol.txt"
fi
if [[ "$stage" != pilot ]]; then
    if [[ "$stage" != defense ]]; then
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
    SLOT_CAP=8 bash scripts/run_eval.sh defense
else
    bash scripts/run_eval.sh defense "SCENARIO=$scenario"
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
    total = {"defense": 325, "offline": 189, "splunk": 136}[sys.argv[3]]
    if len(questions) != total:
        raise SystemExit(f"Grader returned {len(questions)} of {total} questions in {directory}")
    correct = sum(bool(item.get("correct")) for item in questions)
    print(f"{correct}/{total} correct across {expected} cases in {directory}")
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
