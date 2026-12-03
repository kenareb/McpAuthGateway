using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Tools;

namespace McpAuthGateway.ApiConnectors.Northwind;

/// <summary>
/// The seven typed Northwind tools. Parameter names mirror the OData system query options without <c>$</c>
/// (<c>filter</c> → <c>$filter</c> …), so OData stays recognizable for the model and for readers of the repo.
/// </summary>
public sealed class NorthwindTools : IToolCatalogContributor
{
    public IEnumerable<ToolDescriptor> GetTools()
    {
        yield return Query("employees_query", "QueryEmployees", "employee:list", NorthwindModel.Employees,
            "List employees of Northwind (OData: GET Employees).", "Country eq 'UK'", expandable: false);
        yield return Get("employee_get", "GetEmployee", "employee:read", NorthwindModel.Employees,
            "Get one employee by EmployeeID (OData: GET Employees(id)).", new JsonObject { ["type"] = "integer", ["description"] = "EmployeeID, e.g. 5" });
        yield return Query("customers_query", "QueryCustomers", "customer:list", NorthwindModel.Customers,
            "List customers of Northwind (OData: GET Customers).", "Country eq 'Germany'", expandable: false);
        yield return Get("customer_get", "GetCustomer", "customer:read", NorthwindModel.Customers,
            "Get one customer by CustomerID (OData: GET Customers('id')).", new JsonObject { ["type"] = "string", ["pattern"] = "^[A-Z]{5}$", ["description"] = "CustomerID (five capital letters), e.g. ALFKI" });
        yield return Query("articles_query", "QueryProducts", "article:list", NorthwindModel.Products,
            "List articles (products) of Northwind (OData: GET Products). Prices need price permissions.", "UnitPrice gt 50", expandable: true);
        yield return Get("article_get", "GetProduct", "article:read", NorthwindModel.Products,
            "Get one article by ProductID (OData: GET Products(id)).", new JsonObject { ["type"] = "integer", ["description"] = "ProductID, e.g. 11" });
        yield return Query("prices_query", "QueryOrderDetails", "price:list", NorthwindModel.OrderDetails,
            "List order line prices, quantities and discounts (OData: GET Order_Details).", "Quantity ge 50", expandable: false);
    }

    private static ToolDescriptor Query(string name, string operation, string action, string entitySet, string description, string filterExample, bool expandable)
    {
        var policy = NorthwindModel.Slice.Policy(entitySet);
        var properties = new JsonObject
        {
            ["filter"] = Text($"OData $filter on the fields {Fields(policy)}. Example: {filterExample}"),
            ["select"] = Text($"OData $select: comma-separated fields. Default: {string.Join(",", policy.DefaultSelect)}"),
            ["orderby"] = Text($"OData $orderby, e.g. {policy.DefaultSelect[^1]} desc"),
            ["top"] = new JsonObject { ["type"] = "integer", ["minimum"] = 1, ["maximum"] = NorthwindModel.Slice.Limits.MaxTop, ["description"] = $"OData $top (default {NorthwindModel.Slice.Limits.DefaultTop})" },
            ["skip"] = new JsonObject { ["type"] = "integer", ["minimum"] = 0, ["description"] = "OData $skip" },
            ["count"] = new JsonObject { ["type"] = "boolean", ["description"] = "OData $count: include the total number of matches" },
            ["cursor"] = Text("Cursor of the next page as returned in a previous result; pass the same other arguments."),
        };
        if (expandable)
        {
            properties["expand"] = Text(ExpandDescription(policy));
        }

        return Descriptor(name, operation, action, entitySet, description, properties, required: []);
    }

    private static ToolDescriptor Get(string name, string operation, string action, string entitySet, string description, JsonObject idSchema)
    {
        var policy = NorthwindModel.Slice.Policy(entitySet);
        var properties = new JsonObject
        {
            ["id"] = idSchema,
            ["select"] = Text($"OData $select on the fields {Fields(policy)}. Default: {string.Join(",", policy.DefaultSelect)}"),
        };
        if (policy.Navigations.Count > 0)
        {
            properties["expand"] = Text(ExpandDescription(policy));
        }

        return Descriptor(name, operation, action, entitySet, description, properties, required: ["id"]);
    }

    private static ToolDescriptor Descriptor(string name, string operation, string action, string entitySet, string description, JsonObject properties, string[] required)
    {
        var schema = new JsonObject
        {
            ["type"] = "object",
            ["properties"] = properties,
            ["additionalProperties"] = false,
        };
        if (required.Length > 0)
        {
            schema["required"] = new JsonArray(required.Select(r => (JsonNode)r).ToArray());
        }

        return new ToolDescriptor(
            name,
            description,
            JsonSerializer.SerializeToElement(schema),
            new PermissionRequirement(action, entitySet),
            new ODataQueryGuard(NorthwindModel.Slice, NorthwindModel.Operations[operation]),
            NorthwindModel.ConnectorName,
            operation);
    }

    private static JsonObject Text(string description) => new() { ["type"] = "string", ["description"] = description };

    private static string Fields(ODataEntitySetPolicy policy) => string.Join(", ", policy.Properties.Keys);

    private static string ExpandDescription(ODataEntitySetPolicy policy) =>
        "OData $expand of related entities with optional $select, e.g. "
        + string.Join("; ", policy.Navigations.Select(n => $"{n.Name}($select={string.Join(",", NorthwindModel.Slice.Policy(n.TargetEntitySet).DefaultSelect.Take(3))})"));
}
