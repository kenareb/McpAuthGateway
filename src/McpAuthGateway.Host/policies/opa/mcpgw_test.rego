# Unit tests for mcpgw.rego: opa test src/McpAuthGateway.Host/policies/opa -v
package mcpgw_test

import data.mcpgw

request(roles, action, attributes) := {
	"subject": {"issuer": "https://idp.test/", "id": "u1", "roles": roles},
	"action": action,
	"resource": {"type": "Test"},
	"attributes": attributes,
}

price := {"entity": "Products", "property": "UnitPrice", "usage": "Selected", "action": "price:read"}

name := {"entity": "Products", "property": "ProductName", "usage": "Selected", "action": "article:read"}

test_unknown_subject_is_denied if {
	d := mcpgw.decision with input as request([], "article:list", [])
	d.decision == "deny"
	d.reason == "action_denied"
}

test_unknown_role_is_ignored if {
	d := mcpgw.decision with input as request(["admin"], "article:list", [])
	d.decision == "deny"
}

test_unknown_action_is_denied if {
	d := mcpgw.decision with input as request(["sales"], "unknown:action", [])
	d.decision == "deny"
}

test_sales_lists_articles_without_constraints if {
	d := mcpgw.decision with input as request(["sales"], "article:list", [name, price])
	d.decision == "permit"
	d.constraints == []
	d.policyVersion == mcpgw.policy_version
}

test_viewer_is_denied_prices if {
	d := mcpgw.decision with input as request(["viewer"], "article:list", [name, price])
	d.decision == "deny"
	d.reason == "attribute_denied"
	d.deniedAttributes == [{"entity": "Products", "property": "UnitPrice"}]
}

test_viewer_gets_row_constraint if {
	d := mcpgw.decision with input as request(["viewer"], "article:list", [name])
	d.decision == "permit"
	d.constraints == [{"entity": "Products", "predicate": {"property": "Discontinued", "eq": false}}]
}

test_unrestricted_granting_role_lifts_constraint if {
	d := mcpgw.decision with input as request(["sales", "viewer"], "article:list", [name])
	d.constraints == []
}

test_hr_uk_restricted_to_uk if {
	d := mcpgw.decision with input as request(["hr_uk"], "employee:list", [])
	d.constraints == [{"entity": "Employees", "predicate": {"property": "Country", "eq": "UK"}}]
}

test_non_granting_role_does_not_add_constraints if {
	# viewer does not grant employee:list, so its Products constraint must not appear.
	d := mcpgw.decision with input as request(["hr", "viewer"], "employee:list", [])
	d.decision == "permit"
	d.constraints == []
}

test_several_restricted_roles_are_combined_with_or if {
	d2 := mcpgw.evaluate(request(["a", "b"], "x:list", [])) with mcpgw.roles as {
		"a": {"actions": {"x:list"}, "rows": {"E": {"property": "P", "eq": 1}}},
		"b": {"actions": {"x:list"}, "rows": {"E": {"property": "P", "eq": 2}}},
	}
	d2.constraints == [{"entity": "E", "predicate": {"or": [{"property": "P", "eq": 1}, {"property": "P", "eq": 2}]}}]
}

test_batch_answers_in_order if {
	ds := mcpgw.decisions with input as {"requests": [
		request([], "article:list", []),
		request(["viewer"], "article:list", []),
		request(["viewer"], "unknown:action", []),
	]}
	[d.decision | some d in ds] == ["deny", "permit", "deny"]
}

test_missing_roles_are_denied if {
	d := mcpgw.decision with input as {"subject": {"id": "u1"}, "action": "article:list", "attributes": []}
	d.decision == "deny"
}
