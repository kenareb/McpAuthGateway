using System.Diagnostics;
using System.Linq;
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
        ToolDenied denied when options.Value.ExposeDeniedAttributes && denied.DeniedAttributes.Count > 0 =>
            Error("Access denied to: " + string.Join(", ", denied.DeniedAttributes.Select(a => $"{a.EntityType}.{a.Property}").Distinct()) +
                  ". Remove these fields from select, filter, orderby and expand."),
        ToolDenied => Error(UnavailableMessage),
        ToolValidationFailed invalid => Error("Invalid arguments: " + invalid.Message),
        ToolUpstreamFailed upstream => Error($"{upstream.Message} Correlation ID: {Activity.Current?.TraceId.ToHexString() ?? "n/a"}"),
    };

    private static CallToolResult Error(string message) => new()
    {
        IsError = true,
        Content = [new TextContentBlock { Text = message }],
    };
}
