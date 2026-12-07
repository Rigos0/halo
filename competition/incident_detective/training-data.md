# Training data for Sec-ACE Defense

The training set is about 1,800 rows. About 1,600 are graded attempts at questions written over public logs, and 200 are existing tool-use traces. None of it is built yet, so every question and attempt count below is a target. The licences and revisions were checked on 7 December 2026, and the last section says which sizes were counted.

Sec-ACE Defense runs each question as its own agent session on Cisco's tools, and no public dataset has rows in that format. Most sources therefore supply logs, and the rows are generated from them.

The base model, Nemotron 3.5 Lightning, scored 120 of 325 in one run (`20261206T191747Z.OnkTMe`). It lost 120 of the 136 Splunk questions, 75 of the 129 Windows hunt questions, 10 of the 30 phishing questions and none of the 30 network questions.

## How a source is used

- **As is** means the files are used unchanged, as training rows or as evidence loaded into a practice environment.
- **Source** means a script writes questions over the logs and computes each answer from the events. The model attempts each question with Cisco's public prompt and tool format, and an attempt the grader passes becomes a training row. Where the base model never passes a question, a stronger open model makes the attempt, and the manifest names that model.

## Training set

| Dataset | Use | Aim | Amount |
|---|---|---|---|
| EchoLake Atomic Red Team telemetry | Source | Windows hunt: detection queries that parse and run (5 of 25 passed), the right technique ID (15 of 30), exact processes, hosts and counts (34 of 74) | 1,654 runs, 3,983,202 events, 250 technique IDs; 200 IDs in training → about 700 questions → about 800 attempts |
| EchoLake cases PAWS Operation Yarn Ball and Cloud Data Exfiltration | Source; the logs go as is into one Splunk index | Splunk: scope each search by log type and time, then pivot to the right entity (41 baseline questions ended blank after a search timed out) | 1,295,883 and about 349,000 events → about 100 questions → about 250 attempts |
| Cisco Talos EvidenceForge | Source; a generator that renders a scenario file into logs and ground-truth files | More Splunk incidents than the two cases supply, with mail evidence among them | 4 scenarios, each rendered with several seeds → about 100 questions → about 250 attempts |
| panw-fw-samples | As is, as background events in the Splunk index | A search without a scope returns too many events to finish, so scoping is learned and graded | 900,000 synthetic firewall events, no questions |
| ExCyTIn-Bench training questions | As is for the questions, answers and database; the attempts are generated | Pivot from an alert to one exact answer in SQL | 6 of 8 incidents, 284 of 418 questions → about 280 attempts |
| Cloud-OpsBench and DataMind traces | As is | Hold general tool use steady for the judges' regression check | 200 rows sampled from 1,317 |

The 1,317 traces are the 778 Cloud-OpsBench demonstrations and the 539 replayed DataMind conversations in the team's data folder.

ExCyTIn stays only if the development score rises with it. Its authors report that fine-tuning on their own recorded runs lowered held-out scores, a result that was not rechecked here.

The PAWS manifest says the capture does not evidence credential dumping, lateral movement, encryption or log clearing. PAWS questions cover what it does hold: PowerShell staging, Defender exclusions, discovery, the scheduled task and the background activity of seven hosts.

## Development sets

These are never trained on. We pick the checkpoint on them and compare the model before and after training during development.

| Dataset | Amount |
|---|---|
| EchoLake Atomic Red Team telemetry, 50 technique IDs with every run of each | about 150 questions |
| EchoLake's four CTID micro-emulation captures and the 293 EVTX files of EVTX-to-MITRE-Attack | about 50 questions |
| EchoLake case Currentis Operation Black Start (about 172,000 events) and one EvidenceForge scenario | about 65 questions |
| ExCyTIn-Bench incidents 55 and 166, training and test questions | 100 questions sampled from them |

ExCyTIn's training and test files cover the same eight incidents, so the split is by incident.

Sec-ACE Defense is run only for the final comparison, three times per side.

## Sources left out

- Our 181 scripted Splunk rows, which include the 32 pilot rows. All 499 of their searches begin with `index=main source="rows_`, a prefix no Sec-ACE index has. The adapter trained on the 32 pilot rows scored 4 of 10 on held-out captures, the same as the base model.
- SigmaHQ rules and their regression samples. A GitHub code search of `rules/` on 7 December returned 31 hits for the ThreatHunter Playbook, 20 for OTRF and 12 for the APT29 detection hackathon. The licence of the samples is unclear.
- Atomic-EVTX (`arniki/atomic-evtx`) has no licence. EchoLake covers the same test scripts under CC0.
- The PAWS question set in `daveherrald/badactors` has no licence. Its answer key describes a run with attack stages that the published capture does not evidence, so it is a guide to what the capture contains and not an answer key.
- EchoLake's `bots` folder is Sec-ACE's own Splunk data. Its `splunk-detections` folder repackages Splunk's attack data and was not screened against OTRF.
- Network and phishing datasets such as IoT-23. The base model already answers 30 of 30 network questions, and phishing has 10 questions to gain.
- NL2KQL holds query pairs in another language and no data to run them against.
- COMISET holds about 250 million Windows events by its Zenodo record, which was not recounted. That is more than we can index before the cutoff, so panw-fw-samples supplies the background volume.

## Data that never enters training

- BOTS v1, v2 and v3 in any copy, with their questions and walkthroughs.
- OTRF Security-Datasets (Mordor) and ThreatHunter-Playbook, and anything derived from them. Cisco names its 32 Windows cases `OTRFThreatHunter` and `OTRFCompoundChains`.
- CSE-CIC-IDS2018 and the `ealvaradob` phishing dataset.
- Everything in Cisco's Sec-ACE release dataset.
- Our archived baseline transcripts, answers and grades, and the searches the model ran in them.

We do use Cisco's public prompt templates, tool signatures and grader code at the pinned harness revision, and the writeup says so.

## Checks before training

1. Compare the command lines in EchoLake's runs with Sec-ACE's OTRF captures and drop every run that matches. Both simulate the same ATT&CK techniques, in places with the same public tools.
2. Recompute every answer from the events. EchoLake's `ANALYSIS.md` files and manifests are leads to verify and not answer keys.
3. Keep at most three attempts per question, and render EvidenceForge scenarios with new seeds. The Splunk rows come from few incidents, and both limits make it harder to pass by memorising names.
4. Name two connections in the writeup. Cisco Talos publishes EvidenceForge and Cisco publishes Sec-ACE. EchoLake's author also published a BOTS v1 repository (`daveherrald/botsv1`).
5. Carry each licence notice into the published dataset.

## Size and training time

At an assumed 10,000 tokens per row, 1,800 rows hold 18 million tokens. The pilot measured 2,150 tokens per second on 32 rows over two epochs, with a rank-16 LoRA adapter on one H200. At that rate one epoch takes about 2.3 hours. The row length is the unmeasured part.

## Expected result

No run has tested this set. The estimate is 12 to 20 more Windows hunt questions and 10 to 25 more Splunk questions, which would move the score from 120 to between 142 and 165 of 325. One baseline run is all we have, and a difference under about 15 questions should be read as noise until three runs per side say otherwise.

## Sources

| Source | Licence | Revision |
|---|---|---|
| [EchoLake datasets](https://github.com/daveherrald/echolake-datasets/tree/38e19f60c366ef278e78f9c161c1248c812f7a4f/datasets): `art`, `paws-operation-yarn-ball`, `cloud-data-exfiltration`, `currentis-operation-black-start` and the four `ctid-*` folders | CC0-1.0 | `38e19f60c366ef278e78f9c161c1248c812f7a4f` |
| [EvidenceForge](https://github.com/Cisco-Talos/EvidenceForge/tree/89b3157a758a4f34de062f2b55e446bc44eb8b1d) | MIT | `89b3157a758a4f34de062f2b55e446bc44eb8b1d` |
| [panw-fw-samples](https://github.com/daveherrald/panw-fw-samples/tree/af2c323236f8470b5767a24df24a589cc102ed05) | MIT | `af2c323236f8470b5767a24df24a589cc102ed05` |
| [ExCyTIn-Bench](https://huggingface.co/datasets/anandmudgerikar/excytin-bench/tree/8bc9ce1f97f8a6880c815dfba76d88651ddb761a) | CDLA-Permissive-2.0 | `8bc9ce1f97f8a6880c815dfba76d88651ddb761a` |
| [Cloud-OpsBench](https://huggingface.co/datasets/LLM4Ops/Cloud-OpsBench/tree/6318b7dc500447628d4f4987c0a1685e36ff4b3f) | MIT | `6318b7dc500447628d4f4987c0a1685e36ff4b3f` |
| [DataMind-12K](https://huggingface.co/datasets/zjunlp/DataMind-12K/tree/b2f28adf6229c738174a0e947004ebf45fea3b70), replayed on [SynSQL-2.5M](https://huggingface.co/datasets/seeklhy/SynSQL-2.5M/tree/cca2c84cc3b41afa6b51534762a6a3a4a420baca) databases | MIT and Apache-2.0 | `b2f28adf6229c738174a0e947004ebf45fea3b70` and `cca2c84cc3b41afa6b51534762a6a3a4a420baca` |
| [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack/tree/474856008f037ccd42753f02a631b42690195829) | CC0-1.0 | `474856008f037ccd42753f02a631b42690195829` |

The EchoLake, EvidenceForge and panw-fw-samples event counts come from each repository's README and were not recounted. The 418 ExCyTIn questions and the 293 EVTX files were counted from the files.
