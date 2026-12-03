using System;

namespace McpAuthGateway.Core.Connectors;

/// <summary>Secret value that never appears in plain text in logs, audit events or serialized output.</summary>
public sealed class SecretString
{
    private readonly string _value;

    public SecretString(string value)
    {
        ArgumentException.ThrowIfNullOrEmpty(value);
        _value = value;
    }

    public string Reveal() => _value;

    public override string ToString() => "***";
}
