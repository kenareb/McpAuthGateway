using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using McpAuthGateway.Core.Audit;
using McpAuthGateway.Core.Connectors;
using NetArchTest.Rules;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Architecture.Tests;

/// <summary>Rules of plan section 4.2 about the caller's raw token and downstream credentials.</summary>
public sealed class CredentialRulesTests
{
    private static readonly string[] SrcAssemblies =
    [
        "McpAuthGateway.Core",
        "McpAuthGateway.Host",
        "McpAuthGateway.IdentityAdapters.Keycloak",
        "McpAuthGateway.IdentityAdapters.Auth0",
        "McpAuthGateway.IdentityAdapters.TokenExchange",
        "McpAuthGateway.AuthAdapters.InMemory",
        "McpAuthGateway.AuthAdapters.Template",
        "McpAuthGateway.AuthAdapters.Opa",
        "McpAuthGateway.AuthAdapters.OpenFga",
        "McpAuthGateway.ApiConnectors.OData",
        "McpAuthGateway.ApiConnectors.Northwind",
    ];

    [Fact]
    public void Subject_token_accessor_is_used_only_by_the_token_exchange_credential_provider()
    {
        // Besides the provider: the port itself, its HTTP implementation and the composition root that wires them.
        AssertOnlyAllowedTypesDependOn(
            typeof(ISubjectTokenAccessor).FullName!,
            [
                typeof(ISubjectTokenAccessor).FullName!,
                "McpAuthGateway.IdentityAdapters.TokenExchange.TokenExchangeCredentialProvider",
                "McpAuthGateway.Host.Authentication.HttpSubjectTokenAccessor",
                "McpAuthGateway.Host.GatewayHost",
            ]);

        // Positive control: the rule must actually see the provider's dependency.
        Types.InAssembly(Load("McpAuthGateway.IdentityAdapters.TokenExchange")).That().HaveDependencyOn(typeof(ISubjectTokenAccessor).FullName!).GetTypes()
            .Select(t => t.Name).ShouldContain("TokenExchangeCredentialProvider");
    }

    [Fact]
    public void Downstream_credentials_are_obtained_only_by_connectors()
    {
        // Ports and providers live in Core.Connectors and IdentityAdapters.TokenExchange; connectors consume them;
        // only the composition root wires them. Pipeline, PDP adapters and identity profiles never see credentials.
        string[] allowed =
        [
            "McpAuthGateway.Core.Connectors.",
            "McpAuthGateway.IdentityAdapters.TokenExchange.",
            "McpAuthGateway.ApiConnectors.",
            "McpAuthGateway.Host.GatewayHost",
        ];

        foreach (var type in new[] { typeof(IConnectorCredentialProvider), typeof(ConnectorCredential), typeof(ITokenExchangeClient), typeof(ExchangedToken) })
        {
            AssertOnlyAllowedTypesDependOn(type.FullName!, allowed);
        }

        Types.InAssembly(Load("McpAuthGateway.ApiConnectors.OData")).That().HaveDependencyOn(typeof(IConnectorCredentialProvider).FullName!).GetTypes()
            .ShouldNotBeEmpty();
    }

    [Fact]
    public void Odata_base_library_does_not_depend_on_service_connectors()
    {
        var result = Types.InAssembly(Load("McpAuthGateway.ApiConnectors.OData"))
            .ShouldNot()
            .HaveDependencyOn("McpAuthGateway.ApiConnectors.Northwind")
            .GetResult();

        result.IsSuccessful.ShouldBeTrue(string.Join(", ", result.FailingTypeNames ?? []));
    }

    [Fact]
    public void Audit_events_cannot_carry_secrets()
    {
        var auditTypes = typeof(AuditEvent).Assembly.GetTypes().Where(t => t.Namespace == typeof(AuditEvent).Namespace);

        var offenders = auditTypes
            .SelectMany(t => t.GetProperties(BindingFlags.Public | BindingFlags.Instance), (t, p) => (Type: t, Property: p))
            .Where(x => x.Property.PropertyType == typeof(SecretString) || x.Property.Name.Contains("Token", StringComparison.OrdinalIgnoreCase))
            .Select(x => $"{x.Type.Name}.{x.Property.Name}")
            .ToList();

        offenders.ShouldBeEmpty();
    }

    private static void AssertOnlyAllowedTypesDependOn(string dependency, IReadOnlyList<string> allowedPrefixes)
    {
        var offenders = new List<string>();
        foreach (var assembly in SrcAssemblies.Select(Load))
        {
            var dependents = Types.InAssembly(assembly).That().HaveDependencyOn(dependency).GetTypes();
            offenders.AddRange(dependents
                .Select(t => t.FullName!)
                .Where(name => !allowedPrefixes.Any(prefix => name.StartsWith(prefix, StringComparison.Ordinal))));
        }

        offenders.ShouldBeEmpty($"Types depending on {dependency} outside the allowlist.");
    }

    private static Assembly Load(string name) => Assembly.Load(new AssemblyName(name));
}
