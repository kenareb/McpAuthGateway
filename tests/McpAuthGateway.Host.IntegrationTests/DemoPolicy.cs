using System.Collections.Generic;
using System.Linq;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>
/// The demo rights matrix of plan section 10.5 as a plain rule table for the scenario tests
/// (stand-in until the reference PDP of phase 5 evaluates the same matrix from its policy file).
/// </summary>
internal static class DemoPolicy
{
    private static readonly string[] Hr = ["employee:list", "employee:read", "employee:read_internal", "employee:read_sensitive", "article:list", "article:read"];

    private static readonly Dictionary<string, (string[] Actions, RowConstraint[] Constraints)> Roles = new()
    {
        ["hr"] = (Hr, []),
        ["hr_uk"] = (Hr, [new RowConstraint("Employees", new ComparisonPredicate("Country", ComparisonOperator.Eq, ["UK"]))]),
        ["sales"] = (["customer:list", "customer:read", "customer:read_internal", "customer:read_contact", "article:list", "article:read", "article:read_stock", "price:list", "price:read"], []),
        ["viewer"] = (["article:list", "article:read"], [new RowConstraint("Products", new ComparisonPredicate("Discontinued", ComparisonOperator.Eq, [false]))]),
    };

    public static AuthorizationDecision Decide(AuthorizationRequest request)
    {
        var roles = request.Subject.Roles.Where(Roles.ContainsKey).Select(r => Roles[r]).ToList();
        var actions = roles.SelectMany(r => r.Actions).ToHashSet();
        if (!actions.Contains(request.Action))
        {
            return Deny.Because("action_denied");
        }

        var denied = request.Attributes.Where(a => !actions.Contains(a.RequiredAction)).ToList();
        if (denied.Count > 0)
        {
            return new Deny("attribute_denied", denied);
        }

        // Single-role demo users: the role's constraints apply as they are.
        return new Permit(roles.Where(r => r.Actions.Contains(request.Action)).SelectMany(r => r.Constraints).ToList());
    }
}
