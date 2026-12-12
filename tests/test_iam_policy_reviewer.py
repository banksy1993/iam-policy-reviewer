import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from iam_policy_reviewer import ValidationError, html_report, json_report, load_policy, review_policy


ROOT = Path(__file__).resolve().parents[1]


def policy(**changes):
    statement = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/report.json"}
    statement.update(changes)
    return {"Version": "2012-10-17", "Statement": [statement]}


class PolicyReviewTests(unittest.TestCase):
    def codes(self, value):
        return [f["rule_id"] for f in review_policy(value)["findings"]]

    def test_explicit_scoped_allow_no_rules_is_not_safe_verdict(self):
        report = review_policy(policy())
        self.assertEqual(report["rule_match_count"], 0)
        self.assertIn("not a security verdict", html_report(report))
        self.assertTrue(any("does not mean" in item for item in report["limitations"]))

    def test_global_allow_is_high_and_resource_is_informational(self):
        findings = review_policy(policy(Action="*", Resource="*"))["findings"]
        self.assertEqual([(f["rule_id"], f["review_priority"]) for f in findings], [("IAM001", "high"), ("IAM004", "informational")])

    def test_service_and_partial_wildcards_are_separate(self):
        self.assertEqual(self.codes(policy(Action=["s3:*", "iam:Get*", "ec2:Describe?", "S3:ListBucket"])), ["IAM002", "IAM003"])

    def test_exact_values_and_condition_preserved_without_suppression(self):
        value = policy(Sid="Example", Action=["S3:*"], Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})
        finding = review_policy(value)["findings"][0]
        self.assertEqual(finding["matched_values"], ["S3:*"])
        self.assertEqual(finding["statement_context"], value["Statement"][0])
        self.assertEqual(finding["statement_sid"], "Example")
        self.assertEqual(finding["statement_index"], 0)

    def test_string_and_list_forms_have_same_rules(self):
        self.assertEqual(self.codes(policy(Action="s3:*", Resource="*")), self.codes(policy(Action=["s3:*"], Resource=["*"])))

    def test_deny_wildcards_do_not_trigger_allow_rules(self):
        result = review_policy(policy(Effect="Deny", Action="*", Resource="*"))
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["deny_statement_count"], 1)

    def test_deny_does_not_suppress_allow_findings(self):
        value = policy(Action="*", Resource="*")
        value["Statement"].append({"Effect": "Deny", "Action": "*", "Resource": "*"})
        self.assertIn("IAM001", self.codes(value))

    def test_notaction_allow_and_deny_review_priorities(self):
        for effect, expected in (("Allow", "medium"), ("Deny", "informational")):
            value = policy(Effect=effect, NotAction="iam:*")
            del value["Statement"][0]["Action"]
            findings = review_policy(value)["findings"]
            self.assertEqual(findings[0]["rule_id"], "IAM005")
            self.assertEqual(findings[0]["review_priority"], expected)

    def test_notresource_allow_and_deny_review_priorities(self):
        for effect, expected in (("Allow", "high"), ("Deny", "informational")):
            value = policy(Effect=effect, NotResource="arn:aws:s3:::amzn-s3-demo-bucket")
            del value["Statement"][0]["Resource"]
            finding = review_policy(value)["findings"][0]
            self.assertEqual((finding["rule_id"], finding["review_priority"]), ("IAM006", expected))

    def test_resource_prefix_wildcard_is_not_all_resources_token(self):
        self.assertEqual(self.codes(policy(Resource="arn:aws:s3:::amzn-s3-demo-bucket/*")), [])

    def test_mutually_exclusive_elements_rejected(self):
        for change in ({"NotAction": "iam:*"}, {"NotResource": "*"}):
            with self.assertRaisesRegex(ValidationError, "exactly one"):
                review_policy(policy(**change))

    def test_missing_action_or_resource_rejected(self):
        for name in ("Action", "Resource"):
            value = policy()
            del value["Statement"][0][name]
            with self.assertRaises(ValidationError):
                review_policy(value)

    def test_principal_and_unknown_fields_rejected(self):
        for change in ({"Principal": "*"}, {"NotPrincipal": "*"}, {"Actions": "*"}):
            with self.assertRaises(ValidationError):
                review_policy(policy(**change))
        value = policy()
        value["Id"] = "unsupported"
        with self.assertRaises(ValidationError):
            review_policy(value)

    def test_legacy_or_missing_version_rejected(self):
        for version in ("2008-10-17", None, 20121017):
            value = policy()
            value["Version"] = version
            with self.assertRaises(ValidationError):
                review_policy(value)

    def test_empty_and_nonobject_statements_rejected(self):
        for statements in ([], None, "bad", [3], [None]):
            with self.assertRaises(ValidationError):
                review_policy({"Version": "2012-10-17", "Statement": statements})

    def test_single_statement_object_is_supported(self):
        value = policy(Action="*")
        value["Statement"] = value["Statement"][0]
        self.assertEqual(review_policy(value)["statement_count"], 1)

    def test_invalid_actions_and_types_rejected(self):
        for action in ([], 3, ["s3:*", None], "bad", " s3:*", "s3:", "*:GetObject", "s3:Bad Action"):
            with self.subTest(action=action), self.assertRaises(ValidationError):
                review_policy(policy(Action=action))

    def test_invalid_condition_shapes_rejected(self):
        for condition in ([], {}, {"Bool": []}, {"Bool": {}}, {"Bool": {"key": []}}, {"Bool": {"key": {"nested": "bad"}}}, {"Bool": {"key": None}}):
            with self.subTest(condition=condition), self.assertRaises(ValidationError):
                review_policy(policy(Condition=condition))

    def test_condition_scalar_types_are_retained(self):
        condition = {"UnknownOperator": {"custom:key": ["", 2, 1.5, True]}}
        self.assertEqual(review_policy(policy(Condition=condition))["policy_context"]["Statement"][0]["Condition"], condition)

    def test_duplicate_keys_and_nonstandard_numbers_rejected(self):
        for text in ('{"Version":"2012-10-17","Version":"2012-10-17"}', '{"x":NaN}', '{"x":Infinity}', '{"x":-Infinity}'):
            with self.assertRaises(ValidationError):
                load_policy(text)

    def test_html_escapes_all_user_text(self):
        value = policy(Sid='<script>alert("x")</script>', Action="*", Resource='<img src=x onerror=alert(1)>', Condition={"StringEquals": {"custom:key": "</pre><script>bad</script>"}})
        rendered = html_report(review_policy(value))
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("<img", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("&lt;img", rendered)

    def test_inputs_unchanged_and_output_is_independent_copy(self):
        value = policy(Action="*")
        before = copy.deepcopy(value)
        report = review_policy(value)
        self.assertEqual(value, before)
        report["findings"][0]["statement_context"]["Action"] = "changed"
        self.assertEqual(value, before)

    def test_output_deterministic_for_object_key_order(self):
        value = policy(Action="*", Resource="*")
        reordered = {"Statement": [{k: v for k, v in reversed(list(value["Statement"][0].items()))}], "Version": value["Version"]}
        self.assertEqual(json_report(review_policy(value)), json_report(review_policy(reordered)))
        self.assertEqual(html_report(review_policy(value)), html_report(review_policy(reordered)))

    def test_findings_sort_by_priority_then_statement_then_rule(self):
        value = policy(Action="s3:*", Resource="*")
        value["Statement"].append({"Effect": "Allow", "Action": "*", "Resource": "*"})
        actual = [(f["statement_index"], f["rule_id"]) for f in review_policy(value)["findings"]]
        self.assertEqual(actual, [(1, "IAM001"), (0, "IAM002"), (0, "IAM004"), (1, "IAM004")])


class CliTests(unittest.TestCase):
    def run_cli(self, source, output):
        return subprocess.run([sys.executable, str(ROOT / "iam_policy_reviewer.py"), str(source), "--output-dir", str(output)], capture_output=True, text=True)

    def test_cli_risky_example_writes_expected_reports(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "reports"
            result = self.run_cli(ROOT / "examples/risky-policy.json", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads((output / "review.json").read_text())
            self.assertEqual(report["rule_match_count"], 8)
            self.assertEqual(report["statement_count"], 4)
            self.assertTrue((output / "review.html").read_text().startswith("<!doctype html>"))
            before = (output / "review.json").read_bytes()
            self.assertEqual(self.run_cli(ROOT / "examples/risky-policy.json", output).returncode, 0)
            self.assertEqual(before, (output / "review.json").read_bytes())

    def test_invalid_input_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "bad.json"
            source.write_text('{"bad": true}')
            output = folder / "reports"
            output.mkdir()
            (output / "review.json").write_text("original")
            result = self.run_cli(source, output)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Error:", result.stderr)
            self.assertEqual((output / "review.json").read_text(), "original")
            self.assertFalse((output / "review.html").exists())

    def test_missing_input_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            result = self.run_cli(folder / "missing.json", folder / "reports")
            self.assertEqual(result.returncode, 2)
            self.assertFalse((folder / "reports").exists())

    def test_input_output_collision_preserves_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for name in ("review.json", "review.html"):
                source = folder / name
                original = json.dumps(policy(Action="*"))
                source.write_text(original)
                result = self.run_cli(source, folder)
                self.assertEqual(result.returncode, 2)
                self.assertIn("must not be one of the output", result.stderr)
                self.assertEqual(source.read_text(), original)
                source.unlink()

    def test_invalid_json_readable_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "bad.json"
            source.write_text('{"Statement":')
            result = self.run_cli(source, folder / "reports")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Invalid JSON at line", result.stderr)
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
