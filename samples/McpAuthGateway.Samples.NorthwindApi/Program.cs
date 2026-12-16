using System;
using McpAuthGateway.Samples.NorthwindApi.Data;
using McpAuthGateway.Samples.NorthwindApi.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.OData;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddTokenValidation(builder.Configuration);
builder.Services.AddHttpClient<OpaClient>(client =>
{
    client.BaseAddress = new Uri(builder.Configuration.GetValue("Northwind:Opa:BaseUrl", "http://localhost:8181/"));
    client.Timeout = TimeSpan.FromSeconds(2);
});
builder.Services.AddHealthChecks();
builder.Services.AddControllers().AddOData(o => o
    .EnableQueryFeatures(maxTopValue: 1000)
    .AddRouteComponents("odata", NorthwindEdm.Model));

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapHealthChecks("/healthz");
app.MapControllers();
app.Run();
