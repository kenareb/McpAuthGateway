using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Pipeline;
using McpAuthGateway.Core.Tools;
using McpAuthGateway.Host.Configuration;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;

namespace McpAuthGateway.Host.Mcp;

/// <summary>
/// Maps core results to MCP responses. Business rejections are tool execution errors (<c>isError</c>), never JSON-RPC errors.
/// Unknown and denied tools produce the identical neutral message to prevent enumeration.
/// </summary>
public sealed class McpResultMapper(IOptions<GatewayOptions> options)
{
    public const string UnavailableMessage = "The tool is not available.";

    public static Tool ToMcpTool(ToolDescriptor tool) => new()
    {
        Name = tool.Name,
        Description = tool.Description,
        InputSchema = tool.InputSchema,
    };

    public CallToolResult Map(ToolInvocationResult result) => result switch
    {
        ToolSucceeded succeeded => new CallToolResult { Content = [new TextContentBlock { Text = succeeded.Content.GetRawText() }] },
        ToolNotFound => Error(UnavailableMessage),
        ToolDenied denied when options.Value.ExposeDeniedAttributes && denied.DeniedAttributes.Count > 0 => Error(DeniedMessage(denied.DeniedAttributes)),
        ToolDenied => Error(UnavailableMessage),
        ToolValidationFailed invalid => Error("Invalid arguments: " + invalid.Message),
        ToolUpstreamFailed upstream => Error($"{upstream.Message} Correlation ID: {Activity.Current?.TraceId.ToHexString() ?? "n/a"}"),
    };

    /// <summary>
    /// Fields the caller named can be removed from the query; key fields read only for paging
    /// (<see cref="AttributeUsage.Paged"/>) cannot, so they get their own hint.
    /// </summary>
    private static string DeniedMessage(IReadOnlyList<AttributeRef> denied)
    {
        static string Name(AttributeRef a) => $"{a.EntityType}.{a.Property}";

        var named = denied.Where(a => a.Usage != AttributeUsage.Paged).Select(Name).Distinct().ToList();
        var paging = denied.Where(a => a.Usage == AttributeUsage.Paged).Select(Name).Distinct().Except(named).ToList();
        var parts = new List<string>();
        if (named.Count > 0)
        {
            parts.Add($"Access denied to: {string.Join(", ", named)}. Remove these fields from select, filter, orderby and expand.");
        }

        if (paging.Count > 0)
        {
            parts.Add($"Listing requires read access to the key field(s) {string.Join(", ", paging)}, which are used for sorting and paging.");
        }

        return string.Join(" ", parts);
    }

    private static CallToolResult Error(string message) => new()
    {
        IsError = true,
        Content = [new TextContentBlock { Text = message }],
    };
}
