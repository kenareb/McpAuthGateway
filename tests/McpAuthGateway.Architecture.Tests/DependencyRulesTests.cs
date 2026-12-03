using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using NetArchTest.Rules;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Architecture.Tests;

public sealed class DependencyRulesTests
{
    private const string Core = "McpAuthGateway.Core";
    private const string Host = "McpAuthGateway.Host";
    private const string IdentityAdapters = "McpAuthGateway.IdentityAdapters";
    private const string AuthAdapters = "McpAuthGateway.AuthAdapters";
    private const string ApiConnectors = "McpAuthGateway.ApiConnectors";
    private const string ODataConnector = "McpAuthGateway.ApiConnectors.OData";

    private const string McpSdk = "ModelContextProtocol";
    private const string AspNetCore = "Microsoft.AspNetCore";
    private const string OData = "Microsoft.OData";

    private static readonly string[] SrcAssemblies =
    [
        Core,
        Host,
        "McpAuthGateway.IdentityAdapters.Keycloak",
        "McpAuthGateway.IdentityAdapters.Auth0",
        "McpAuthGateway.IdentityAdapters.TokenExchange",
        "McpAuthGateway.AuthAdapters.InMemory",
        "McpAuthGateway.AuthAdapters.Template",
        ODataConnector,
        "McpAuthGateway.ApiConnectors.Northwind",
    ];

    public static TheoryData<string, string[]> Rules()
    {
        var data = new TheoryData<string, string[]>
        {
            { Core, [McpSdk, AspNetCore, OData, Host, IdentityAdapters, AuthAdapters, ApiConnectors] },
        };

        foreach (var assembly in SrcAssemblies.Where(a => a.StartsWith(IdentityAdapters + ".", StringComparison.Ordinal)))
        {
            data.Add(assembly, [Host, AuthAdapters, ApiConnectors]);
        }

        foreach (var assembly in SrcAssemblies.Where(a => a.StartsWith(AuthAdapters + ".", StringComparison.Ordinal)))
        {
            data.Add(assembly, [Host, IdentityAdapters, ApiConnectors]);
        }

        foreach (var assembly in SrcAssemblies.Where(a => a.StartsWith(ApiConnectors + ".", StringComparison.Ordinal)))
        {
            data.Add(assembly, [Host, IdentityAdapters, AuthAdapters]);
        }

        foreach (var assembly in SrcAssemblies.Where(a => a != Host))
        {
            data.Add(assembly, [McpSdk, AspNetCore]);
        }

        foreach (var assembly in SrcAssemblies.Where(a => a != ODataConnector))
        {
            data.Add(assembly, [OData]);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Rules))]
    public void Assembly_does_not_depend_on_forbidden_namespaces(string assemblyName, string[] forbidden)
    {
        var assembly = Assembly.Load(new AssemblyName(assemblyName));

        var result = Types.InAssembly(assembly)
            .ShouldNot()
            .HaveDependencyOnAny(forbidden)
            .GetResult();

        IEnumerable<string> offenders = result.FailingTypeNames ?? [];
        result.IsSuccessful.ShouldBeTrue($"{assemblyName} hängt ab von [{string.Join(", ", forbidden)}]: {string.Join(", ", offenders)}");
    }
}
