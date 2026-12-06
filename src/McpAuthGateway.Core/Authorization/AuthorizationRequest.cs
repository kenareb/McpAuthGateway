using System.Collections.Generic;
using McpAuthGateway.Core.Identity;

namespace McpAuthGateway.Core.Authorization;

public sealed record ResourceRef(string Type, string? Id, string? TenantId);

public enum AttributeUsage
{
    Selected,
    Filtered,
    Sorted,
    Expanded,

    /// <summary>
    /// Not named by the caller: a key field the connector reads to page through a list (sort tie-breaker, the
    /// service's skip token in the cursor). Listing therefore needs read access to the key.
    /// </summary>
    Paged,
}

/// <param name="RequiredAction">Action classified by the connector, e.g. <c>article:read_price</c>.</param>
public sealed record AttributeRef(string EntityType, string Property, AttributeUsage Usage, string RequiredAction);

/// <param name="Resource"><c>null</c> means type/action level (coarse check).</param>
/// <param name="Attributes">Empty for the coarse check.</param>
public sealed record AuthorizationRequest(
    Subject Subject,
    string Action,
    ResourceRef? Resource,
    IReadOnlyList<AttributeRef> Attributes,
    IReadOnlyDictionary<string, string> Context)
{
    private static readonly Dictionary<string, string> EmptyContext = [];

    public static AuthorizationRequest Coarse(Subject subject, string action, string resourceType) =>
        new(subject, action, new ResourceRef(resourceType, null, subject.TenantId), [], EmptyContext);

    public static AuthorizationRequest Fine(Subject subject, string action, ResourceRef resource, IReadOnlyList<AttributeRef> attributes) =>
        new(subject, action, resource, attributes, EmptyContext);
}
