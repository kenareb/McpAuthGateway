using Microsoft.OData.Edm;
using Microsoft.OData.ModelBuilder;

namespace McpAuthGateway.Samples.NorthwindApi.Data;

/// <summary>The four entity sets of the gateway's Northwind slice, with the names and types of the public service.</summary>
public static class NorthwindEdm
{
    public static IEdmModel Model { get; } = Build();

    private static IEdmModel Build()
    {
        var builder = new ODataConventionModelBuilder { Namespace = "NorthwindModel", ContainerName = "NorthwindEntities" };
        builder.EntitySet<Employee>("Employees").EntityType.HasKey(e => e.EmployeeID);
        builder.EntitySet<Customer>("Customers").EntityType.HasKey(c => c.CustomerID);
        builder.EntitySet<Product>("Products").EntityType.HasKey(p => p.ProductID);
        builder.EntitySet<OrderDetail>("Order_Details").EntityType.HasKey(d => new { d.OrderID, d.ProductID });
        return builder.GetEdmModel();
    }
}
