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
    private const string AuthTemplate = "McpAuthGateway.AuthAdapters.Template";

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
        "McpAuthGateway.AuthAdapters.Opa",
        "McpAuthGateway.AuthAdapters.OpenFga",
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

        // Within the PDP family only the template (wire format, transport) is shared; PDP adapters are interchangeable.
        var pdpAdapters = SrcAssemblies.Where(a => a.StartsWith(AuthAdapters + ".", StringComparison.Ordinal) && a != AuthTemplate).ToList();
        foreach (var assembly in pdpAdapters)
        {
            data.Add(assembly, pdpAdapters.Where(other => other != assembly).Select(other => other + ".").ToArray());
        }

        data.Add(AuthTemplate, pdpAdapters.Select(other => other + ".").ToArray());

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
        result.IsSuccessful.ShouldBeTrue($"{assemblyName} depends on [{string.Join(", ", forbidden)}]: {string.Join(", ", offenders)}");
    }
}
