# Which log holds the field?

Lightning often found a relevant record and then filtered that source on fields stored elsewhere. On 14 training questions whose reference calculation used two sources, it got one exact result. Claude Opus 5.5 got all 14. On the other 36 questions Lightning got 19 and Claude got 34. We identified this split after the [plan test](results/contrast-rm-01/followup.json). It is a clue about the failure mode. Question type and difficulty also vary across the groups.

In one example Lightning grouped successful logins by branch. None of the 1,434 login records had a branch. All 80 directory records did. The calculation needed to attach a branch to each login by subject, then count devices. In another case the request ID identified an asset. Even after receiving a plan that named the asset, Lightning kept the original ID as a filter and ranked workers on that single request.

## What counts as a mistake

Of 60 next calls in the [earlier study](CONTRAST.md), 43 ran and one returned the correct value alone. We replayed the other 42 after validating all 60 references. Two contained the answer among other fields. One response had to be shortened for the retry prompt. A single-field rule measures whether the model can finish the calculation now. It does not measure whether each step helps.

Claude Opus 5.5 and Gemini 4 Carbon High classified 39 of 42 intermediate calls the same way. They agreed on 15 definite mistakes with an acceptable remedy. For ten we manually identified a field and verified its absence across the selected stream and its presence elsewhere in the same site's raw events. Three complete question pairs met that additional check. We kept these review records separate from supervised data.

## Does an example teach recovery?

We gave Lightning the prior evidence, its actual search and the displayed result. It got one more search. The worked examples came from different sites, matched by question vocabulary and answer category when available. Two entity cases lacked another site in that category. Each condition used the same single tool, temperature zero and a 3,072-token output cap.

| Other-site example | Exact / 42 | Both members / 17 | Including safe line breaks / 42 |
| --- | ---: | ---: | ---: |
| None | 3 | 1 | 5 |
| Successful calculation | 9 | 1 | 10 |
| Earlier evidence and calculation | 9 | 2 | 10 |
| Insufficient attempt and correction | 5 | 0 | 8 |

The correction condition needed at least four more exact results than each control and an advantage at three sites. It missed both targets. We chose the examples before the independent mistake audit. Some of the insufficient steps were reasonable exploration.

A separate check on the earlier studies replaced unquoted line endings with spaces, then reapplied the same scope and safety checks. All 59 eligible reformatted queries ran. In the 60-case compact study, the query-only control and the other-site example each rose from 10 to 12, while the paired example rose from 22 to 24. We kept the original counts.

## Can Lightning turn a good plan into SPL?

We reserved the other 50 approved training questions for this comparison. Claude saw only the scenario, question, previous searches and observations. Each member of a pair went in a separate request. Claude supplied a plain-English plan and a query. Lightning received only the plan in the relevant condition. The shorter note came from the approved demonstration. All 50 reference calculations passed.

| Condition | Exact / 50 | Both members / 25 | Including safe line breaks / 50 |
| --- | ---: | ---: | ---: |
| Lightning alone | 20 | 7 | 21 |
| Lightning with the short note | 23 | 9 | 24 |
| Lightning with Claude's plan | 22 | 7 | 24 |
| Claude's own calculation | 48 | 23 | 48 |

The plan gained eight answers and lost six against Lightning alone. It gained six and lost seven against the short note. We required a net gain of five answers, two more complete pairs and an advantage at three sites against both controls. No fit followed.

Claude had seen a paragraph describing the accepted syntax. We repeated all three Lightning conditions with that exact paragraph. Their scores fell to 13, 19 and 19. Excluded proposals fell from 18 to one, but responses with no tool call rose from 16 to 75 across 150 requests. Of those 75, 40 hit the output limit. The models still differ in interface, grouping and decoding budget. These are diagnostic comparisons.

## Can a generic pattern help?

We returned to the earlier 60 training questions and varied a fictional shipping example. One version stored lane and duration on a single record. The other linked a scan and a delivery by parcel ID. Both conditions used the same syntax guidance. The second example was longer.

| Source types in the verified calculation | Single-record example | Linked example | Gains | Losses |
| --- | ---: | ---: | ---: | ---: |
| One | 6 / 34 | 10 / 34 | 8 | 4 |
| Two or three | 2 / 26 | 5 / 26 | 4 | 1 |
| Total | 8 / 60 | 15 / 60 | 12 | 5 |

Only eight of the 26 linked-example proposals on multi-source questions reached execution. The other 18 produced no call. The gain of three fell short of the four additional multi-source answers specified before this test. A next curriculum could explicitly teach which source owns a field, which key connects records and which filters to release. Check that the model still issues a call and finishes an unfamiliar investigation before training at scale.

The follow-ups used $0.1953242775 in OpenRouter calls, bringing these studies to $1.1436099543. CPU replay, other inference services and subscriptions are separate. No run in this analysis updated weights. All 110 questions are training material.
