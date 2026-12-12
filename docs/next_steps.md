# Useful next steps

These are proposed extensions, not implemented features.

1. Add a versioned optional service-catalog snapshot with provenance, so reviewers can distinguish actions requiring `Resource: "*"` from those supporting scoped resources. Preserve an offline mode and report the snapshot date.
2. Add a policy comparison mode that shows newly introduced broad patterns with stable statement matching and tests for reordered statements.
3. Add an analyst decision file for “accepted with rationale,” “investigate,” and “change proposed,” keeping that decision separate from the source policy and automated findings.
4. Add a documented adapter to Security Evidence Pipeline after defining a careful mapping between review priority and analyst-assigned severity. Do not equate those concepts automatically.

Before presenting this project, run both examples, explain why the Deny statement does not trigger an Allow rule, and explain why an all-resource token is only an informational review item.
