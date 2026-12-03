using System;
using System.Collections.Generic;
using System.Linq;
using McpAuthGateway.ApiConnectors.OData;

namespace McpAuthGateway.ApiConnectors.Northwind;

/// <summary>The Northwind slice: EDM snapshot, allowlists and attribute classification (plan section 10.5).</summary>
public static class NorthwindModel
{
    public const string ConnectorName = "northwind";

    public const string Employees = "Employees";
    public const string Customers = "Customers";
    public const string Products = "Products";
    public const string OrderDetails = "Order_Details";

    private static readonly Lazy<ODataSlice> LazySlice = new(CreateSlice);

    public static ODataSlice Slice => LazySlice.Value;

    /// <summary>Operation name (as used in the tool descriptors) → entity set and kind.</summary>
    public static IReadOnlyDictionary<string, ODataToolBinding> Operations { get; } = new Dictionary<string, ODataToolBinding>(StringComparer.Ordinal)
    {
        ["QueryEmployees"] = new(Employees, ODataOperationKind.Query),
        ["GetEmployee"] = new(Employees, ODataOperationKind.GetByKey),
        ["QueryCustomers"] = new(Customers, ODataOperationKind.Query),
        ["GetCustomer"] = new(Customers, ODataOperationKind.GetByKey),
        ["QueryProducts"] = new(Products, ODataOperationKind.Query),
        ["GetProduct"] = new(Products, ODataOperationKind.GetByKey),
        ["QueryOrderDetails"] = new(OrderDetails, ODataOperationKind.Query),
    };

    private static ODataSlice CreateSlice()
    {
        using var csdl = typeof(NorthwindModel).Assembly.GetManifestResourceStream("McpAuthGateway.ApiConnectors.Northwind.Northwind.csdl.xml")
            ?? throw new InvalidOperationException("Embedded Northwind CSDL snapshot is missing.");
        return ODataSlice.FromCsdl(csdl, Policies());
    }

    private static IEnumerable<ODataEntitySetPolicy> Policies()
    {
        yield return new ODataEntitySetPolicy
        {
            EntitySet = Employees,
            Properties = Classify(
                ("employee:read", ["EmployeeID", "FirstName", "LastName", "Title"]),
                ("employee:read_internal", ["City", "Country", "Extension", "ReportsTo"]),
                ("employee:read_sensitive", ["BirthDate", "HireDate", "HomePhone", "Address", "PostalCode", "Notes"])),
            DefaultSelect = ["EmployeeID", "FirstName", "LastName", "Title"],
        };
        yield return new ODataEntitySetPolicy
        {
            EntitySet = Customers,
            Properties = Classify(
                ("customer:read", ["CustomerID", "CompanyName", "ContactTitle", "Country"]),
                ("customer:read_internal", ["City", "Region"]),
                ("customer:read_contact", ["ContactName", "Address", "PostalCode", "Phone", "Fax"])),
            DefaultSelect = ["CustomerID", "CompanyName", "ContactTitle", "Country"],
            KeyPattern = "^[A-Z]{5}$",
        };
        yield return new ODataEntitySetPolicy
        {
            EntitySet = Products,
            Properties = Classify(
                ("article:read", ["ProductID", "ProductName", "QuantityPerUnit", "Discontinued"]),
                ("article:read_stock", ["UnitsInStock", "UnitsOnOrder", "ReorderLevel"]),
                ("price:read", ["UnitPrice"])),
            DefaultSelect = ["ProductID", "ProductName", "QuantityPerUnit", "Discontinued"],

            // Following the navigation needs price:list; the Order_Details fields add price:read (no escalation via $expand).
            Navigations = [new ODataNavigationPolicy("Order_Details", OrderDetails, "price:list")],
        };
        yield return new ODataEntitySetPolicy
        {
            EntitySet = OrderDetails,
            Properties = Classify(
                ("price:list", ["OrderID", "ProductID"]),
                ("price:read", ["UnitPrice", "Quantity", "Discount"])),
            DefaultSelect = ["OrderID", "ProductID", "UnitPrice", "Quantity", "Discount"],
        };
    }

    private static Dictionary<string, string> Classify(params (string Action, string[] Properties)[] groups) =>
        groups.SelectMany(g => g.Properties.Select(p => (p, g.Action))).ToDictionary(x => x.p, x => x.Action, StringComparer.Ordinal);
}
