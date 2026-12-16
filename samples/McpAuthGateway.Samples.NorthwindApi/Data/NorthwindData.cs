using System;
using System.Collections.Generic;

namespace McpAuthGateway.Samples.NorthwindApi.Data;

/// <summary>
/// A small in-memory excerpt in the shape of Northwind, ordered by key. Contact details are made up. Employees from
/// the UK and the USA and discontinued products make the row constraints of the demo policy visible.
/// </summary>
public static class NorthwindData
{
    public static IReadOnlyList<Employee> Employees { get; } =
    [
        Employee(1, "Davolio", "Nancy", "Sales Representative", "Seattle", "USA", 1968, 2),
        Employee(2, "Fuller", "Andrew", "Vice President, Sales", "Tacoma", "USA", 1952, null),
        Employee(3, "Leverling", "Janet", "Sales Representative", "Kirkland", "USA", 1963, 2),
        Employee(4, "Peacock", "Margaret", "Sales Representative", "Redmond", "USA", 1958, 2),
        Employee(5, "Buchanan", "Steven", "Sales Manager", "London", "UK", 1955, 2),
        Employee(6, "Suyama", "Michael", "Sales Representative", "London", "UK", 1963, 5),
        Employee(7, "King", "Robert", "Sales Representative", "London", "UK", 1960, 5),
        Employee(8, "Callahan", "Laura", "Inside Sales Coordinator", "Seattle", "USA", 1958, 2),
        Employee(9, "Dodsworth", "Anne", "Sales Representative", "London", "UK", 1969, 5),
    ];

    public static IReadOnlyList<Customer> Customers { get; } =
    [
        Customer("ALFKI", "Alfreds Futterkiste", "Maria Anders", "Sales Representative", "Berlin", null, "Germany"),
        Customer("ANATR", "Ana Trujillo Emparedados y helados", "Ana Trujillo", "Owner", "México D.F.", null, "Mexico"),
        Customer("AROUT", "Around the Horn", "Thomas Hardy", "Sales Representative", "London", null, "UK"),
        Customer("BERGS", "Berglunds snabbköp", "Christina Berglund", "Order Administrator", "Luleå", null, "Sweden"),
        Customer("BLAUS", "Blauer See Delikatessen", "Hanna Moos", "Sales Representative", "Mannheim", null, "Germany"),
        Customer("BONAP", "Bon app'", "Laurence Lebihan", "Owner", "Marseille", null, "France"),
        Customer("BOTTM", "Bottom-Dollar Markets", "Elizabeth Lincoln", "Accounting Manager", "Tsawassen", "BC", "Canada"),
        Customer("GREAL", "Great Lakes Food Market", "Howard Snyder", "Marketing Manager", "Eugene", "OR", "USA"),
    ];

    public static IReadOnlyList<Product> Products { get; } =
    [
        Product(1, "Chai", "10 boxes x 20 bags", 18.00m, 39, 0, 10, false),
        Product(2, "Chang", "24 - 12 oz bottles", 19.00m, 17, 40, 25, false),
        Product(3, "Aniseed Syrup", "12 - 550 ml bottles", 10.00m, 13, 70, 25, false),
        Product(4, "Chef Anton's Cajun Seasoning", "48 - 6 oz jars", 22.00m, 53, 0, 0, false),
        Product(5, "Chef Anton's Gumbo Mix", "36 boxes", 21.35m, 0, 0, 0, true),
        Product(9, "Mishi Kobe Niku", "18 - 500 g pkgs.", 97.00m, 29, 0, 0, true),
        Product(11, "Queso Cabrales", "1 kg pkg.", 21.00m, 22, 30, 30, false),
        Product(17, "Alice Mutton", "20 - 1 kg tins", 39.00m, 0, 0, 0, true),
        Product(18, "Carnarvon Tigers", "16 kg pkg.", 62.50m, 42, 0, 0, false),
        Product(38, "Côte de Blaye", "12 - 75 cl bottles", 263.50m, 17, 0, 15, false),
    ];

    public static IReadOnlyList<OrderDetail> OrderDetails { get; } =
    [
        OrderDetail(10248, 11, 14.00m, 12, 0f),
        OrderDetail(10249, 1, 14.40m, 9, 0f),
        OrderDetail(10250, 1, 14.40m, 35, 0.15f),
        OrderDetail(10251, 5, 16.80m, 15, 0.05f),
        OrderDetail(10252, 9, 77.60m, 40, 0.05f),
        OrderDetail(10253, 38, 210.80m, 20, 0f),
        OrderDetail(10254, 18, 50.00m, 15, 0.15f),
        OrderDetail(10255, 2, 15.20m, 20, 0f),
        OrderDetail(10256, 17, 31.20m, 15, 0f),
        OrderDetail(10257, 38, 210.80m, 6, 0.25f),
    ];

    private static Employee Employee(int id, string last, string first, string title, string city, string country, int born, int? reportsTo) => new()
    {
        EmployeeID = id,
        LastName = last,
        FirstName = first,
        Title = title,
        BirthDate = new DateTimeOffset(born, 3, 15, 0, 0, 0, TimeSpan.Zero),
        HireDate = new DateTimeOffset(1992 + (id % 3), 5, 1, 0, 0, 0, TimeSpan.Zero),
        Address = FormattableString.Invariant($"{id} Example Street"),
        City = city,
        PostalCode = FormattableString.Invariant($"{10000 + id}"),
        Country = country,
        HomePhone = FormattableString.Invariant($"555-01{id:00}"),
        Extension = FormattableString.Invariant($"{4000 + id}"),
        Notes = $"Notes about {first}.",
        ReportsTo = reportsTo,
    };

    private static Customer Customer(string id, string company, string contact, string contactTitle, string city, string? region, string country) => new()
    {
        CustomerID = id,
        CompanyName = company,
        ContactName = contact,
        ContactTitle = contactTitle,
        Address = "1 Example Street",
        City = city,
        Region = region,
        PostalCode = "12345",
        Country = country,
        Phone = "555-0199",
    };

    private static Product Product(int id, string name, string quantityPerUnit, decimal price, short stock, short onOrder, short reorder, bool discontinued) => new()
    {
        ProductID = id,
        ProductName = name,
        QuantityPerUnit = quantityPerUnit,
        UnitPrice = price,
        UnitsInStock = stock,
        UnitsOnOrder = onOrder,
        ReorderLevel = reorder,
        Discontinued = discontinued,
    };

    private static OrderDetail OrderDetail(int orderId, int productId, decimal price, short quantity, float discount) => new()
    {
        OrderID = orderId,
        ProductID = productId,
        UnitPrice = price,
        Quantity = quantity,
        Discount = discount,
    };
}
