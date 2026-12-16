using System;
using System.Collections.Generic;

namespace McpAuthGateway.Samples.NorthwindApi.Data;

public sealed record Employee
{
    public int EmployeeID { get; init; }

    public required string LastName { get; init; }

    public required string FirstName { get; init; }

    public string? Title { get; init; }

    public DateTimeOffset? BirthDate { get; init; }

    public DateTimeOffset? HireDate { get; init; }

    public string? Address { get; init; }

    public string? City { get; init; }

    public string? PostalCode { get; init; }

    public string? Country { get; init; }

    public string? HomePhone { get; init; }

    public string? Extension { get; init; }

    public string? Notes { get; init; }

    public int? ReportsTo { get; init; }
}

public sealed record Customer
{
    public required string CustomerID { get; init; }

    public required string CompanyName { get; init; }

    public string? ContactName { get; init; }

    public string? ContactTitle { get; init; }

    public string? Address { get; init; }

    public string? City { get; init; }

    public string? Region { get; init; }

    public string? PostalCode { get; init; }

    public string? Country { get; init; }

    public string? Phone { get; init; }

    public string? Fax { get; init; }
}

public sealed record Product
{
    public int ProductID { get; init; }

    public required string ProductName { get; init; }

    public string? QuantityPerUnit { get; init; }

    public decimal? UnitPrice { get; init; }

    public short? UnitsInStock { get; init; }

    public short? UnitsOnOrder { get; init; }

    public short? ReorderLevel { get; init; }

    public bool Discontinued { get; init; }

    /// <summary>Filled per request, with the rows the caller may see.</summary>
    public IReadOnlyList<OrderDetail> Order_Details { get; init; } = [];
}

public sealed record OrderDetail
{
    public int OrderID { get; init; }

    public int ProductID { get; init; }

    public decimal UnitPrice { get; init; }

    public short Quantity { get; init; }

    public float Discount { get; init; }
}
