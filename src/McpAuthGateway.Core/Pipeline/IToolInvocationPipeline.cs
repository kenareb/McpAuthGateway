using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.Core.Tools;

namespace McpAuthGateway.Core.Pipeline;

/// <summary>Protocol-independent pipeline: authenticate → authorize coarsely → analyze → authorize finely → execute → audit.</summary>
public interface IToolInvocationPipeline
{
    ValueTask<IReadOnlyList<ToolDescriptor>> ListAsync(Subject subject, CancellationToken ct);

    ValueTask<ToolInvocationResult> InvokeAsync(Subject subject, string toolName, JsonElement arguments, CancellationToken ct);
}
