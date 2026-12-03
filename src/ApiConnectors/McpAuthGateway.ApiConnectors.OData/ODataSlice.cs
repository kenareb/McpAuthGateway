using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml;
using Microsoft.OData.Edm;
using Microsoft.OData.Edm.Csdl;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>A navigation that may be used in <c>$expand</c>, with the action required to follow it.</summary>
public sealed record ODataNavigationPolicy(string Name, string TargetEntitySet, string RequiredAction);

/// <summary>Allowlist and attribute classification of one entity set.</summary>
public sealed class ODataEntitySetPolicy
{
    public required string EntitySet { get; init; }

    /// <summary>Queryable properties and the action each one requires (attribute classification).</summary>
    public required IReadOnlyDictionary<string, string> Properties { get; init; }

    /// <summary>Fields returned when the caller gives no <c>select</c>; never "all properties".</summary>
    public required IReadOnlyList<string> DefaultSelect { get; init; }

    public IReadOnlyList<ODataNavigationPolicy> Navigations { get; init; } = [];

    /// <summary>Regular expression a string key must match before it is used (e.g. <c>^[A-Z]{5}$</c>).</summary>
    public string? KeyPattern { get; init; }
}

/// <summary>Limits enforced by the query guard and the response guard.</summary>
public sealed record ODataLimits
{
    public int DefaultTop { get; init; } = 20;

    public int MaxTop { get; init; } = 50;

    public int MaxSkip { get; init; } = 10_000;

    public int MaxFilterNodes { get; init; } = 50;

    public int MaxOrderBy { get; init; } = 3;

    public int MaxExpandDepth { get; init; } = 1;

    public int MaxArgumentLength { get; init; } = 2_000;

    public int MaxResponseBytes { get; init; } = 1_048_576;
}

/// <summary>
/// The part of an OData service the gateway exposes: the EDM snapshot plus the allowlists and classifications of
/// the exposed entity sets. Validated against the model on construction (fail fast on configuration errors).
/// </summary>
public sealed class ODataSlice
{
    private readonly Dictionary<string, ODataEntitySetPolicy> _policies;

    public ODataSlice(IEdmModel model, IEnumerable<ODataEntitySetPolicy> policies, ODataLimits? limits = null)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(policies);
        Model = model;
        Limits = limits ?? new ODataLimits();
        _policies = policies.ToDictionary(p => p.EntitySet, StringComparer.Ordinal);
        foreach (var policy in _policies.Values)
        {
            Validate(policy);
        }
    }

    public IEdmModel Model { get; }

    public ODataLimits Limits { get; }

    public IReadOnlyCollection<ODataEntitySetPolicy> Policies => _policies.Values;

    /// <summary>Creates a slice from a CSDL snapshot, so service connectors need no OData library types.</summary>
    public static ODataSlice FromCsdl(Stream csdl, IEnumerable<ODataEntitySetPolicy> policies, ODataLimits? limits = null) =>
        new(LoadModel(csdl), policies, limits);

    /// <summary>Loads a CSDL document (e.g. an embedded <c>$metadata</c> snapshot).</summary>
    public static IEdmModel LoadModel(Stream csdl)
    {
        using var reader = XmlReader.Create(csdl, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        if (!CsdlReader.TryParse(reader, out var model, out var errors))
        {
            throw new InvalidOperationException("Invalid CSDL snapshot: " + string.Join("; ", errors.Select(e => e.ErrorMessage)));
        }

        return model;
    }

    public ODataEntitySetPolicy Policy(string entitySet) =>
        _policies.TryGetValue(entitySet, out var policy)
            ? policy
            : throw new InvalidOperationException($"Entity set '{entitySet}' is not part of the slice.");

    public bool TryGetPolicy(string entitySet, out ODataEntitySetPolicy policy) => _policies.TryGetValue(entitySet, out policy!);

    /// <summary>Whether a row constraint on <paramref name="entitySet"/>.<paramref name="property"/> can be enforced (used to validate policies at load).</summary>
    public bool IsConstraintTarget(string entitySet, string property) =>
        _policies.ContainsKey(entitySet) && EntitySet(entitySet).EntityType.FindProperty(property) is IEdmStructuralProperty structural && structural.Type.IsPrimitive();

    public IEdmEntitySet EntitySet(string name) =>
        Model.EntityContainer.FindEntitySet(name) ?? throw new InvalidOperationException($"Entity set '{name}' is not in the model.");

    private void Validate(ODataEntitySetPolicy policy)
    {
        var set = EntitySet(policy.EntitySet);
        var type = set.EntityType;
        foreach (var property in policy.Properties.Keys)
        {
            if (type.FindProperty(property) is not IEdmStructuralProperty)
            {
                throw new InvalidOperationException($"Property '{policy.EntitySet}.{property}' is not a structural property of the model.");
            }
        }

        var unknownDefault = policy.DefaultSelect.Where(p => !policy.Properties.ContainsKey(p)).ToList();
        var unclassifiedKey = type.Key().Select(k => k.Name).Where(k => !policy.Properties.ContainsKey(k)).ToList();
        if (unknownDefault.Count > 0 || unclassifiedKey.Count > 0 || policy.DefaultSelect.Count == 0)
        {
            throw new InvalidOperationException($"Entity set '{policy.EntitySet}': default select must be non-empty and use classified properties; keys must be classified.");
        }

        foreach (var navigation in policy.Navigations)
        {
            if (type.FindProperty(navigation.Name) is not IEdmNavigationProperty edmNavigation
                || set.FindNavigationTarget(edmNavigation) is not IEdmEntitySet target
                || target.Name != navigation.TargetEntitySet
                || !_policies.ContainsKey(target.Name))
            {
                throw new InvalidOperationException($"Navigation '{policy.EntitySet}/{navigation.Name}' does not lead to the slice entity set '{navigation.TargetEntitySet}'.");
            }
        }
    }
}

/// <summary>What a tool does with its entity set.</summary>
public enum ODataOperationKind
{
    /// <summary><c>GET EntitySet?$filter=…</c></summary>
    Query,

    /// <summary><c>GET EntitySet(key)</c>, executed as a collection query on the key (so row constraints apply).</summary>
    GetByKey,
}

public sealed record ODataToolBinding(string EntitySet, ODataOperationKind Kind);

/// <summary>Rejection of tool arguments; the message is safe to show to the model.</summary>
public sealed class ODataQueryException : Exception
{
    public ODataQueryException()
    {
    }

    public ODataQueryException(string message)
        : base(message)
    {
    }

    public ODataQueryException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>A model-level problem the gateway must fail closed on (unknown constraint property, malformed response, …).</summary>
public sealed class ODataEnforcementException : Exception
{
    public ODataEnforcementException()
    {
    }

    public ODataEnforcementException(string message)
        : base(message)
    {
    }

    public ODataEnforcementException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
