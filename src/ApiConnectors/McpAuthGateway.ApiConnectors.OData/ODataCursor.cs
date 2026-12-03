using System;
using System.Buffers.Text;
using System.Text;
using System.Text.RegularExpressions;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>
/// Opaque paging cursor that carries only the server's <c>$skiptoken</c>, never a URL. The query (including row
/// constraints) is rebuilt on every page, so a cursor cannot widen what the caller sees.
/// </summary>
public static partial class ODataCursor
{
    private const string Prefix = "v1:";

    public static string Encode(string skipToken) =>
        IsValidToken(skipToken)
            ? Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Prefix + skipToken))
            : throw new ODataEnforcementException("The downstream service returned an unsupported skip token.");

    public static bool TryDecode(string cursor, out string skipToken)
    {
        skipToken = string.Empty;
        if (string.IsNullOrEmpty(cursor) || cursor.Length > 400)
        {
            return false;
        }

        try
        {
            var text = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(cursor));
            if (!text.StartsWith(Prefix, StringComparison.Ordinal) || !IsValidToken(text[Prefix.Length..]))
            {
                return false;
            }

            skipToken = text[Prefix.Length..];
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>Key values as used by OData services: digits, letters, quotes, commas, dashes, dots, underscores.</summary>
    public static bool IsValidToken(string token) => TokenPattern().IsMatch(token);

    [GeneratedRegex("^[A-Za-z0-9',._-]{1,200}$", RegexOptions.CultureInvariant)]
    private static partial Regex TokenPattern();
}
