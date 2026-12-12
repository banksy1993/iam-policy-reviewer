# IAM Policy Reviewer

[![Tests](https://github.com/banksy1993/iam-policy-reviewer/actions/workflows/tests.yml/badge.svg)](https://github.com/banksy1993/iam-policy-reviewer/actions/workflows/tests.yml)

An offline Python CLI that turns selected IAM policy patterns into an explainable review queue.

It helps a reviewer find broad action grants, all-resource scopes, and exclusion logic while keeping the original statement and conditions visible. It makes no AWS calls and never modifies a policy. The project uses only the Python standard library.

For a security consulting team, it provides a repeatable first-pass checklist before an analyst discusses policy scope with an application owner. The HTML can support that discussion, while JSON keeps exact source context available for follow-up.

## Use it

Requires Python 3.11 or newer. From the repository directory:

```sh
python iam_policy_reviewer.py examples/risky-policy.json --output-dir reports/risky
python iam_policy_reviewer.py examples/scoped-policy.json --output-dir reports/scoped
```

Open `reports/risky/review.html` locally. The same run writes `review.json`, which can be used in a manual review workflow. Omit `--output-dir` to write to `reports/`.

Both examples are synthetic and refer only to fictional demonstration resources. The risky example produces **8 rule matches from 4 statements**. The scoped example produces **0 rule matches from 2 statements**; that is not a claim that the policy is safe or suitable for deployment. Download the bundled [example HTML](docs/example-output/review.html) to view the report, or inspect its [JSON output](docs/example-output/review.json).

## What it checks

| Rule | Trigger | Review priority |
| --- | --- | --- |
| IAM001 | `Allow` with exact `Action: "*"` | High |
| IAM002 | `Allow` with a service-wide action pattern, such as `s3:*` | Medium |
| IAM003 | `Allow` with another action wildcard, such as `iam:Get*` or `ec2:Describe?` | Medium |
| IAM004 | `Allow` with exact `Resource: "*"` | Informational |
| IAM005 | `NotAction` | Medium for Allow; informational for Deny |
| IAM006 | `NotResource` | High for Allow; informational for Deny |

These priorities are project-defined review order, **not vulnerability severity or measured risk**. One statement can match multiple rules. Rule matches are sorted by priority, zero-based statement index, and rule ID. Values and statement order remain as supplied.

`Resource: "*"` is sometimes necessary because some actions do not support resource-level permissions. This rule asks the analyst to check support; it does not recommend blindly replacing the wildcard. Resource patterns inside ARNs, such as a single bucket's object prefix, do not trigger IAM004.

The report retains each match's exact statement, its `Sid` when present, and all supplied conditions. `Deny` wildcard statements do not trigger Allow rules. Conditions and Deny statements do not suppress matches because this program does not evaluate their effect. See [rule rationale and AWS references](docs/rules.md).

## Supported input

Supply an identity-based JSON policy document with:

- `Version: "2012-10-17"` and a nonempty `Statement` object or list.
- `Effect` set to `Allow` or `Deny`.
- Exactly one of `Action` / `NotAction`, and exactly one of `Resource` / `NotResource`, in each statement.
- Action/resource values as nonempty strings or nonempty lists of strings. The supported action syntax is `*` or a service namespace followed by an action name/pattern.
- Optional nonempty `Sid`, and optional `Condition` objects containing operator-to-key mappings and scalar or nonempty scalar-list values.

Duplicate JSON keys, unknown fields, invalid supported shapes, missing/legacy versions, nonstandard numbers, and statements with `Principal` or `NotPrincipal` are rejected. Resource values and condition operators are checked for shape only, not AWS validity. The tool intentionally does not accept every policy AWS might accept.

## Validation and errors

```sh
python -m unittest discover -s tests -v
```

Local validation: **29 tests passed on Python 3.12.16**. [GitHub Actions](https://github.com/banksy1993/iam-policy-reviewer/actions/runs/49012859041) passed all 29 tests and sample report generation on Python 3.11, 3.12, and 3.13. Tests cover exclusions, Deny handling, conditions, malformed input, duplicate keys, action wildcard types, HTML escaping, ordering, input/output collisions, and command-line behavior.

Exit code `0` means the report was generated, including when review items exist. Exit code `2` means a usage, validation, read, or write error. Invalid input is fully checked before output creation, so it does not replace an existing report. Each output file is replaced atomically, but the pair is not a transaction: a write error can leave JSON and HTML from different runs. Inspect both files after any error, or choose a fresh output directory.

## Boundaries

This is a portfolio prototype for manual review, not AWS IAM Access Analyzer, an IAM simulator, or a security assessment. It does not evaluate effective permissions, resolve policy variables, verify actions/ARNs against AWS, test condition applicability, or combine policies. Resource policies, trust policies, SCPs, RCPs, permissions boundaries, and session-policy evaluation are out of scope.

Reports include the entire supplied policy. Keep real policies and their reports private; `.gitignore` excludes `private-data/` and `reports/` as a convenience, not as a prevention control. No network requests, credentials, external assets, or deployment are needed to run the examples.

Built with AI assistance and checked with automated tests. The examples demonstrate implemented behavior; no customer deployment or business savings are claimed. [Next steps](docs/next_steps.md) lists focused extensions.
