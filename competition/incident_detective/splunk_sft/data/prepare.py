import argparse
import hashlib
import json
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

manifest = Path(__file__).with_name("sources.json")
fields = {
    "aws": ("userName", "sourceIPAddress", "ConsoleLogin", "Failure"),
    "okta": ("alternateId", "ipAddress", "result", "FAILURE"),
    "o365": ("UserId", "ClientIP", "ResultStatus", "Failed"),
}


def projection(vendor, row):
    if vendor == "aws":
        return {
            "userName": row["userIdentity"].get("userName"),
            "sourceIPAddress": row.get("sourceIPAddress"),
            "ConsoleLogin": (row.get("responseElements") or {}).get("ConsoleLogin"),
            "eventName": row["eventName"],
        }
    if vendor == "okta":
        return {
            "alternateId": row["actor"]["alternateId"],
            "ipAddress": row["client"]["ipAddress"],
            "result": row["outcome"]["result"],
            "eventType": row["eventType"],
        }
    if vendor == "o365":
        return {k: row.get(k) for k in ("UserId", "ClientIP", "ResultStatus", "Operation")}
    raise ValueError(f"Unsupported training provider {vendor}")


def selected_captures(cache):
    cache.mkdir(parents=True, exist_ok=True)
    spec = json.loads(manifest.read_text())
    captures = []
    for key, source in sorted(spec["sources"].items()):
        path = cache / source["sha256"]
        if not path.exists():
            route = f"splunk/attack_data/{spec['revision']}/{source['file']}"
            with urllib.request.urlopen("https://raw.githubusercontent.com/" + route, timeout=30) as response:
                raw = response.read()
            if raw.startswith(b"version https://git-lfs"):
                with urllib.request.urlopen(
                    "https://media.githubusercontent.com/media/" + route, timeout=30
                ) as response:
                    raw = response.read()
        else:
            raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != source["sha256"]:
            raise ValueError(f"Upstream capture checksum mismatch for {key}")
        if not path.exists():
            path.write_bytes(raw)
        vendor = source["group"]
        events = [projection(vendor, json.loads(row)) for row in raw.splitlines() if row.strip()]
        if source["split"] != "train" or len(events) != source["events"]:
            raise ValueError(f"Bad training manifest for {key}")
        captures.append((key, source, events, *fields[vendor]))
    return captures


def task(pattern, question, queries, expected, answer, **metadata):
    return dict(
        pattern=pattern,
        question=question,
        queries=queries,
        expected=expected,
        answer=answer,
        recovery=pattern == "handover",
        **metadata,
    )


def build(captures):
    addresses = sorted({r[ip] for _, _, events, _, ip, _, _ in captures for r in events if r.get(ip)})
    account_names = sorted(
        {
            r[actor]
            for _, _, events, actor, _, _, _ in captures
            for r in events
            if r.get(actor) and r[actor] != "HIDDEN_DUE_TO_SECURITY_REASONS"
        }
    )
    used_nonwinning_leads = 0
    cases = []
    for i, (key, source, events, actor, ip, status, failure) in enumerate(captures):
        qualified = [
            r
            for r in events
            if r[status] == failure and r.get(actor) and r[actor] != "HIDDEN_DUE_TO_SECURITY_REASONS" and r.get(ip)
        ]
        by_ip = defaultdict(set)
        for event in qualified:
            by_ip[event[ip]].add(event[actor])
        frequency = Counter(r[ip] for r in qualified)
        best = min(by_ip, key=lambda a: (-len(by_ip[a]), a))
        present = {r[ip] for r in events if r.get(ip)}
        absent = next(a for a in addresses if a not in present)
        verify_lead = best if i % 2 == 0 else absent
        source_name = "rows_" + key
        base = f'index=main source="{source_name}" earliest=0 latest=now'
        raw = base + " | head 2 | table _raw"
        extracted = base + " | spath"
        selected = extracted + f' | search {status}="{failure}" | where isnotnull({actor}) AND isnotnull({ip})'
        if source["group"] == "aws":
            selected += f' | search {actor}!="HIDDEN_DUE_TO_SECURITY_REASONS"'
        failed_query = extracted + ' | search authentication_status="failed" | table _raw'
        profile = extracted + f" | stats count by {status} | sort 0 + str({status})"
        rank = (
            selected
            + f" | stats dc({actor}) as accounts by {ip} | sort 0 - accounts + str({ip}) | head 1 | rename {ip} as address | table address accounts"
        )
        rank_result = [{"address": best, "accounts": str(len(by_ip[best]))}]
        rank_value = f"{best}, {len(by_ip[best])}"
        histogram = Counter(str(r[status]) for r in events if r.get(status))
        profile_result = [{status: value, "count": str(histogram[value])} for value in sorted(histogram)]

        tasks = [
            task(
                "handover",
                "Which failure source reached the most distinct named accounts? Break ties by ascending IP string. Return the IP and distinct-account count.",
                [failed_query, raw, profile, rank],
                rank_result,
                rank_value,
            ),
            task(
                "attempts",
                "Find the failure source with the most distinct named accounts. Break ties by ascending IP string. How many failure events with a named account came from that source? Return the event count.",
                [raw, rank, selected + f' | search {ip}="{best}" | stats count as attempts'],
                [{"attempts": str(frequency[best])}],
                str(frequency[best]),
            ),
            task(
                "scope",
                f"How many failed events with a named account came from {verify_lead} in this capture? Return the count, including zero if the address has no matching event.",
                [raw, profile, selected + f' | search {ip}="{verify_lead}" | stats count as attempts'],
                [{"attempts": str(frequency[verify_lead])}],
                str(frequency[verify_lead]),
            ),
        ]
        accounts = Counter(r[actor] for r in qualified)
        ordered_accounts = sorted(accounts, key=lambda a: (-accounts[a], a))
        known = {r[actor] for r in events if r.get(actor)}
        missing = [a for a in account_names if a not in known and ("@" in a) == ("@" in ordered_accounts[0])]
        if len(ordered_accounts) > 1 and used_nonwinning_leads < 4:
            lead = ordered_accounts[-1]
            used_nonwinning_leads += 1
        else:
            lead = missing[i % len(missing)]
        chosen = lead if lead in accounts else ordered_accounts[0]
        lead_filter = f' | search {actor}="{lead}"'
        probe = selected + lead_filter + f" | head 1 | table {actor}"
        ranked_account = (
            selected
            + (lead_filter if lead in accounts else "")
            + f" | stats count as attempts by {actor} | sort 0 - attempts + str({actor}) | head 1 | rename {actor} as account | table account attempts"
        )
        answer = f"{chosen}, {accounts[chosen]}"
        expected = [{"account": chosen, "attempts": str(accounts[chosen])}]
        tasks.append(
            task(
                "pivot",
                f"The lead names account {lead}. If a failed event with a source IP names that account, report that account and its number of such failures. Otherwise report the account with the most such failures in this capture and its failure count. Break ties by ascending account string.",
                [raw, probe, ranked_account],
                expected,
                answer,
                empty_probe=(lead not in accounts),
                global_shortcut=f"{ordered_accounts[0]}, {accounts[ordered_accounts[0]]}",
            )
        )
        cases.append(
            {
                "key": key,
                "source": source,
                "events": events,
                "tasks": tasks,
                "profile_query": profile,
                "profile_result": profile_result,
            }
        )
    return cases


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Fetch and verify eight pinned authentication captures and build search references."
    )
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--cases", type=Path, required=True)
    args = parser.parse_args()
    args.cases.write_text(json.dumps(build(selected_captures(args.cache))))
