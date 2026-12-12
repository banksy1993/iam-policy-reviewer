# Rule rationale and review boundaries

The following AWS primary documentation was reviewed on December 12, 2026. The code does not download these pages or depend on a live service catalog.

| Rule | Why the pattern is shown | Primary reference |
| --- | --- | --- |
| IAM001–IAM003 | Action values can use `*` and `?`, including inside an action name. A broad pattern deserves context-specific review rather than an automatic administrator-access conclusion. | [Action element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html) |
| IAM004 | Exact `Resource: "*"` applies broadly but can be required when resource-level permissions are unavailable. Action-specific service documentation determines whether narrowing is appropriate. | [Resource element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) |
| IAM005 | `NotAction` represents excluded actions. Its complement depends on applicable resources and the statement effect. A Deny exclusion does not itself allow an action. | [NotAction element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html) |
| IAM006 | `NotResource` represents excluded resources. An Allow with this form warrants careful review; a Deny has a different meaning and does not grant access. | [NotResource element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html) |
| Input checks | Action/NotAction and Resource/NotResource are mutually exclusive pairs. Full policy checks require more than this program's supported shape validation. | [Policy element reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html) |

## Why this is triage

The six rules are small enough to explain and test individually. Their priorities are local review conventions. A high-priority match means “look here early,” not “a high-severity vulnerability has been established.” A wildcard used for a legitimate requirement can still appear in the queue.

The program deliberately avoids cross-statement reasoning. A Deny elsewhere in the document might change real access; it does not erase a broad Allow from this report. Likewise, a condition might be an effective constraint or might not apply as intended. It is copied verbatim rather than interpreted. This keeps the report auditable without pretending to simulate AWS.

All statements are retained in `policy_context`; each finding additionally carries `statement_context`. Zero-based indexes identify statements even when `Sid` is absent or repeated. Match arrays preserve input spelling and order. Keys are sorted during serialization, and no wall-clock timestamp is inserted, so identical input produces identical output bytes.

## Reviewing a match

1. Establish the actual identity, intended business operation, and policy type.
2. Read the matching values together with resources and conditions.
3. Consult the relevant service's current authorization reference and validate with AWS tooling in an authorized environment.
4. Assess all applicable policies and request context before deciding whether to change access.
5. Test any proposed change with its owner before deployment.

This project performs none of steps 3–5 automatically. It cannot tell whether an explicit action exists, whether a resource string is a valid ARN, or whether the policy grants usable access. It also accepts some condition/operator and `Sid` strings for review that AWS might reject. A successful run only establishes that the input fits this program's documented subset.

## Output handling

All values are HTML-escaped, including source context. There are no executable scripts or clickable source references in the HTML report. Input validation and report rendering finish before writes begin. Each file uses a temporary file followed by replacement; replacing two files cannot be treated as one transaction.
