import unittest

from compare_splunk import compare, metrics


def run(key, source, replies, correct, answer):
    transcript = [{"role": "user", "content": "Count failed sign-ins."}]
    transcript.extend({"role": "tool", "content": reply} for reply in replies)
    transcript.append({"role": "assistant", "content": answer})
    return {"id": key, "source": source, "correct": correct, "tool_calls": len(replies), "transcript": transcript}


class TestSplunkComparison(unittest.TestCase):
    def test_pairs_show_regressions_even_when_the_total_stays_constant(self):
        yes = run("a", "log", ["[]", '[{"count":"3"}]'], True, "3")
        no = run("a", "log", ["[]", "Tool error"], False, "")
        report = compare({"a": yes, "b": no}, {"a": no, "b": yes})
        self.assertEqual((report["gained"], report["lost"], report["captures"]), (1, 1, 1))
        self.assertEqual(report["totals"]["base"]["found_rows_after_empty_and_correct"], 1)
        self.assertEqual(report["totals"]["trained"]["answered"], 1)

    def test_nonempty_results_before_the_miss_do_not_count_as_recovery(self):
        row = run("a", "log", ['[{"user":"a"}]', "[]"], True, "0")
        self.assertEqual(metrics(row)["found_rows_after_empty_and_correct"], 0)

    def test_changed_evidence_is_rejected(self):
        row = run("a", "log", [], True, "3")
        with self.assertRaisesRegex(ValueError, "source changed"):
            compare({"a": row}, {"a": {**row, "source": "other"}})
