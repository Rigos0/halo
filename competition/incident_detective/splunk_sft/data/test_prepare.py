from competition.incident_detective.splunk_sft.data.prepare import build, fields


def test_named_accounts_exclude_redaction_and_pivot_follows_the_lead():
    def capture(key, users, address):
        records = [
            {"userName": user, "sourceIPAddress": address, "ConsoleLogin": "Failure", "eventName": "ConsoleLogin"}
            for user in users
        ]
        return (key, {"group": "aws"}, records, *fields["aws"])

    first, second = build(
        [
            capture("first", ["HIDDEN_DUE_TO_SECURITY_REASONS", "amy", "amy", "bob"], "192.0.2.1"),
            capture("second", ["carol"], "192.0.2.2"),
        ]
    )
    handover, attempts, _, pivot = first["tasks"]
    assert handover["answer"] == "192.0.2.1, 2"
    assert attempts["answer"] == "3"
    assert pivot["global_shortcut"] == "amy, 2"
    assert pivot["answer"] == "bob, 1"
    assert second["tasks"][-1]["empty_probe"]
