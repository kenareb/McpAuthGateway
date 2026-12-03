using System;
using System.Collections.Generic;
using System.Linq;

namespace McpAuthGateway.TestKit.OData;

/// <summary>A row of the fake service: property name → typed value.</summary>
public sealed class FakeRow : Dictionary<string, object?>
{
    public FakeRow()
        : base(StringComparer.Ordinal)
    {
    }
}

/// <summary>
/// Fixture data in the shape of the Northwind slice. Employees contain UK and USA rows, products contain
/// discontinued and active articles, and every employee carries a <c>Salary</c> field that is not in the model.
/// </summary>
public sealed class FakeNorthwindData
{
    public Dictionary<string, List<FakeRow>> Sets { get; } = new(StringComparer.Ordinal);

    public List<FakeRow> Employees => Sets["Employees"];

    public List<FakeRow> Customers => Sets["Customers"];

    public List<FakeRow> Products => Sets["Products"];

    public List<FakeRow> OrderDetails => Sets["Order_Details"];

    public static FakeNorthwindData Create()
    {
        var data = new FakeNorthwindData();
        data.Sets["Employees"] =
        [
            Employee(1, "Davolio", "Nancy", "Sales Representative", "Seattle", "USA", 1948, "(206) 555-9857", 2),
            Employee(2, "Fuller", "Andrew", "Vice President, Sales", "Tacoma", "USA", 1952, "(206) 555-9482", null),
            Employee(3, "Leverling", "Janet", "Sales Representative", "Kirkland", "USA", 1963, "(206) 555-3412", 2),
            Employee(4, "Peacock", "Margaret", "Sales Representative", "Redmond", "USA", 1937, "(206) 555-8122", 2),
            Employee(5, "Buchanan", "Steven", "Sales Manager", "London", "UK", 1955, "(71) 555-4848", 2),
            Employee(6, "Suyama", "Michael", "Sales Representative", "London", "UK", 1963, "(71) 555-7773", 5),
            Employee(7, "King", "Robert", "Sales Representative", "London", "UK", 1960, "(71) 555-5598", 5),
            Employee(8, "Callahan", "Laura", "Inside Sales Coordinator", "Seattle", "USA", 1958, "(206) 555-1189", 2),
            Employee(9, "Dodsworth", "Anne", "Sales Representative", "London", "UK", 1966, "(71) 555-4444", 5),
        ];
        data.Sets["Customers"] =
        [
            Customer("ALFKI", "Alfreds Futterkiste", "Maria Anders", "Sales Representative", "Berlin", null, "Germany", "030-0074321"),
            Customer("ANATR", "Ana Trujillo Emparedados y helados", "Ana Trujillo", "Owner", "México D.F.", null, "Mexico", "(5) 555-4729"),
            Customer("AROUT", "Around the Horn", "Thomas Hardy", "Sales Representative", "London", null, "UK", "(171) 555-7788"),
            Customer("BERGS", "Berglunds snabbköp", "Christina Berglund", "Order Administrator", "Luleå", null, "Sweden", "0921-12 34 65"),
            Customer("BLAUS", "Blauer See Delikatessen", "Hanna Moos", "Sales Representative", "Mannheim", null, "Germany", "0621-08460"),
            Customer("BONAP", "Bon app'", "Laurence Lebihan", "Owner", "Marseille", null, "France", "91.24.45.40"),
        ];
        data.Sets["Products"] =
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
            Product(24, "Guaraná Fantástica", "12 - 355 ml cans", 4.50m, 20, 0, 0, true),
            Product(29, "Thüringer Rostbratwurst", "50 bags x 30 sausgs.", 123.79m, 0, 0, 0, true),
            Product(38, "Côte de Blaye", "12 - 75 cl bottles", 263.50m, 17, 0, 15, false),
        ];
        data.Sets["Order_Details"] =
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
        return data;
    }

    public IEnumerable<FakeRow> Related(string entitySet, FakeRow row, string navigation) => (entitySet, navigation) switch
    {
        ("Products", "Order_Details") => OrderDetails.Where(d => Equals(d["ProductID"], row["ProductID"])),
        ("Order_Details", "Product") => Products.Where(p => Equals(p["ProductID"], row["ProductID"])),
        _ => [],
    };

    private static FakeRow Employee(int id, string last, string first, string title, string city, string country, int birthYear, string phone, int? reportsTo) => new()
    {
        ["EmployeeID"] = id,
        ["LastName"] = last,
        ["FirstName"] = first,
        ["Title"] = title,
        ["BirthDate"] = new DateTimeOffset(birthYear, 3, 15, 0, 0, 0, TimeSpan.Zero),
        ["HireDate"] = new DateTimeOffset(1992 + (id % 3), 5, 1, 0, 0, 0, TimeSpan.Zero),
        ["Address"] = $"{id} Fake Street",
        ["City"] = city,
        ["PostalCode"] = $"{10000 + id}",
        ["Country"] = country,
        ["HomePhone"] = phone,
        ["Extension"] = $"{4000 + id}",
        ["Notes"] = $"Notes about {first}.",
        ["ReportsTo"] = reportsTo,
        ["Salary"] = 50_000 + (id * 1_000),
    };

    private static FakeRow Customer(string id, string company, string contact, string contactTitle, string city, string? region, string country, string phone) => new()
    {
        ["CustomerID"] = id,
        ["CompanyName"] = company,
        ["ContactName"] = contact,
        ["ContactTitle"] = contactTitle,
        ["Address"] = $"{company} Street 1",
        ["City"] = city,
        ["Region"] = region,
        ["PostalCode"] = "12345",
        ["Country"] = country,
        ["Phone"] = phone,
        ["Fax"] = null,
    };

    private static FakeRow Product(int id, string name, string quantityPerUnit, decimal price, short stock, short onOrder, short reorder, bool discontinued) => new()
    {
        ["ProductID"] = id,
        ["ProductName"] = name,
        ["QuantityPerUnit"] = quantityPerUnit,
        ["UnitPrice"] = price,
        ["UnitsInStock"] = stock,
        ["UnitsOnOrder"] = onOrder,
        ["ReorderLevel"] = reorder,
        ["Discontinued"] = discontinued,
    };

    private static FakeRow OrderDetail(int orderId, int productId, decimal price, short quantity, float discount) => new()
    {
        ["OrderID"] = orderId,
        ["ProductID"] = productId,
        ["UnitPrice"] = price,
        ["Quantity"] = quantity,
        ["Discount"] = discount,
    };
}
