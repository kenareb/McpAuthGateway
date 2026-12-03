# METADATA
# title: McpAuthGateway demo policy (OPA)
# description: >-
#   The demo rights matrix of policies/demo-policy.json, written in Rego. It answers in the gateway's neutral PDP wire
#   format (see AuthAdapters.Template), so the OPA adapter only wraps the request in {"input": ...}.
#   Semantics are identical to the InMemory reference PDP; tests/McpAuthGateway.AuthAdapters.Tests checks the parity.
package mcpgw

# Reported as "policyVersion"; the gateway's decision cache is keyed by it. Bump it on every change, or derive it
# from the bundle revision when the policy is distributed as an OPA bundle.
policy_version := "demo-2026-12-03.1"

roles := {
	"hr": {
		"actions": {
			"employee:list", "employee:read", "employee:read_internal", "employee:read_sensitive",
			"article:list", "article:read",
		},
		"rows": {},
	},
	"hr_uk": {
		"actions": {
			"employee:list", "employee:read", "employee:read_internal", "employee:read_sensitive",
			"article:list", "article:read",
		},
		"rows": {"Employees": {"property": "Country", "eq": "UK"}},
	},
	"sales": {
		"actions": {
			"customer:list", "customer:read", "customer:read_internal", "customer:read_contact",
			"article:list", "article:read", "article:read_stock",
			"price:list", "price:read",
		},
		"rows": {},
	},
	"viewer": {
		"actions": {"article:list", "article:read"},
		"rows": {"Products": {"property": "Discontinued", "eq": false}},
	},
}

# Single decision: POST /v1/data/mcpgw/decision with {"input": <request>}.
decision := evaluate(input)

# Batch: POST /v1/data/mcpgw/decisions with {"input": {"requests": [<request>, ...]}}; one answer per request, in order.
decisions := [evaluate(request) | some request in input.requests]

evaluate(request) := {"decision": "deny", "reason": "action_denied", "policyVersion": policy_version} if {
	count(granting_roles(request)) == 0
} else := {
	"decision": "deny",
	"reason": "attribute_denied",
	"deniedAttributes": denied,
	"policyVersion": policy_version,
} if {
	denied := denied_attributes(request)
	count(denied) > 0
} else := {
	"decision": "permit",
	"constraints": constraints(granting_roles(request)),
	"policyVersion": policy_version,
}

# Roles of the subject that grant the requested action; unknown roles are ignored.
granting_roles(request) := [role |
	some name in request.subject.roles
	role := roles[name]
	request.action in role.actions
]

# Every attribute's required action must be granted by any role of the subject.
denied_attributes(request) := [{"entity": attribute.entity, "property": attribute.property} |
	some attribute in request.attributes
	not attribute_granted(request, attribute)
]

attribute_granted(request, attribute) if {
	some name in request.subject.roles
	attribute.action in roles[name].actions
}

# Row constraints come only from granting roles. Per entity type: one predicate as is, several combined with "or";
# a granting role without a predicate for that entity type lifts the restriction.
constraints(granting) := [{"entity": entity, "predicate": combine([role.rows[entity] | some role in granting])} |
	some entity in {entity | some role in granting; some entity, _ in role.rows}
	every role in granting {
		role.rows[entity]
	}
]

combine(predicates) := predicates[0] if {
	count(predicates) == 1
} else := {"or": predicates}
