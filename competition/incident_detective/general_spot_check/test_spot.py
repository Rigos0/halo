import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from score import compare, grade, math_score, read_rows, tool_score


def call(name, args):
    return {"type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def response(text, finish="stop"):
    return {"message": {"content": text}, "finish_reason": finish}


class SpotTests(unittest.TestCase):
    def test_math(self):
        self.assertEqual(math_score("An amount.\n#### 1,600", "1600"), (True, True))
        self.assertEqual(math_score("#### 1600.0", "1,600"), (True, True))
        self.assertEqual(math_score("1600", "1,600"), (False, True))
        self.assertEqual(math_score("#### 16000", "1,600"), (False, False))
        self.assertEqual(math_score("#### 16\n#### 7", "16"), (False, False))

    def test_single_letter(self):
        item = {"task": "MMLU", "answer": "B"}
        self.assertTrue(grade(item, response(" b. "))[0])
        for x in ("A", "AB", "The answer is B", ""):
            self.assertFalse(grade(item, response(x))[0])
        self.assertFalse(grade(item, response("B", "length"))[0])

    def test_instruction(self):
        item = next(
            r
            for r in read_rows()
            if r["task"] == "IFEval" and r["answer"]["instruction_id_list"] == ["punctuation:no_comma"]
        )
        self.assertTrue(grade(item, response("hello world"))[0])
        self.assertFalse(grade(item, response("hello, world"))[0])
        self.assertFalse(grade(item, response(""))[0])

    def test_abstain(self):
        self.assertTrue(tool_score([], [], "No suitable tool"))
        self.assertFalse(tool_score([], [], ""))
        self.assertFalse(tool_score([call("get", {})], [], ""))
        self.assertFalse(tool_score([], [], "<tool_call>unparsed"))

    def test_arguments(self):
        expected = [{"find": {"id": [1], "type": ["", "large"]}}, {"find": {"id": [2]}}]
        a = call("find", {"id": 1})
        b = call("find", {"id": 2})
        self.assertTrue(tool_score([b, a], expected, ""))
        for cs in [
            [a],
            [b, b],
            [a, b, a],
            [a, call("find", {"id": 2, "extra": 3})],
            [call("find", {"id": True}), b],
            [{}, b],
        ]:
            self.assertFalse(tool_score(cs, expected, ""))
        a["function"]["arguments"] = "{"
        self.assertFalse(tool_score([a, b], expected, ""))

    def test_tool_references(self):
        for row in read_rows():
            if row["task"] != "BFCL" or not row["answer"]:
                continue
            correct = []
            for ref in row["answer"]:
                name, args = next(iter(ref.items()))
                correct.append(call(name, {k: values[0] for k, values in args.items() if "" not in values}))
            self.assertTrue(tool_score(correct[::-1], row["answer"], ""), row["id"])

    def test_incomplete(self):
        with TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError):
                compare(Path(d))


if __name__ == "__main__":
    unittest.main()
