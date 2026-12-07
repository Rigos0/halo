# Rebuild the Splunk training data

The pilot uses four questions per capture from eight authentication fixtures in Splunk Attack Data. The source manifest pins the upstream revision, path and SHA-256 of each capture. The generator projects four fields from each event. It calculates the answers in Python, runs the reference queries in Splunk and checks that both agree.

From this directory, prepare the captures and reference queries in a scratch directory.

```bash
work=$(mktemp -d)
python prepare.py --cache "$work/raw" --cases "$work/cases.json"
```

To replay the pilot exactly, supply its saved observations. In the team workspace they are in the sibling directory shown below.

```bash
observations="$(git rev-parse --show-toplevel)/../incident-detective-data/splunk-recovery/observations.json"
python package.py --cases "$work/cases.json" --observations "$observations" --output "$work/sft"
```

The expected SHA-256 of `train.jsonl` is `07182d467294dae537cd2076421bbf8c14837e1a556619b10ab72fd06556b00a`. Each conversation contains assistant tool calls, the rows Splunk returned and the answer. The separate lineage file holds the source pointers. The audit file counts empty tool replies, supplied handovers, zero-count answers and cases where always choosing the top account gives the wrong answer.

To record new observations, start a disposable Splunk Enterprise instance with an empty main index and its management API on localhost port 8089. The pilot used image `splunk/splunk@sha256:46ac8d5e1fb6c15fa3abb2cf61d6571dce7d2f720574bd7ab85cb5c2fe0ecab2`. Set `PW` to that instance's temporary admin password in the environment. The recorder indexes rows on this instance and reads each query result.

```bash
python record.py --cases "$work/cases.json" --observations "$work/observations.json"
python package.py --cases "$work/cases.json" --observations "$work/observations.json" --output "$work/sft"
```

Splunk can return a different pair of examples for `head 2` after a fresh ingestion. These raw samples can change the training-file hash. The independently calculated answers must still match.
