using System;
using System.Buffers.Text;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>Decoded paging cursor: the server's <c>$skiptoken</c> and the <c>$top</c>/<c>$skip</c> of its next link.</summary>
/// <param name="SkipToken">The server's <c>$skiptoken</c>.</param>
/// <param name="Top">
/// <c>$top</c> of the next link. Servers differ: some repeat the original value (the token counts from the start of
/// the query), others send only what is left (the public Northwind service: 50 becomes 30 after a page of 20).
/// </param>
/// <param name="Skip"><c>$skip</c> of the next link; servers that already account for it in the token omit it.</param>
public sealed record ODataPage(string SkipToken, long? Top, long? Skip);

/// <summary>
/// Opaque paging cursor that carries only the server's paging state (<c>$skiptoken</c>, <c>$top</c>, <c>$skip</c> of
/// the next link), never a URL. The query (including row constraints) is rebuilt on every page, so a cursor cannot
/// widen what the caller sees: its <c>$top</c> can only lower the caller's, and <c>$skip</c> only moves within the
/// already permitted query.
/// </summary>
public static partial class ODataCursor
{
    private const string Prefix = "v2:";
    private const int MaxNumberDigits = 9;

    public static string Encode(string skipToken, long? top = null, long? skip = null) =>
        IsValidToken(skipToken) && IsValidNumber(top) && IsValidNumber(skip)
            ? Base64Url.EncodeToString(Encoding.UTF8.GetBytes(FormattableString.Invariant($"{Prefix}{top}:{skip}:{skipToken}")))
            : throw new ODataEnforcementException("The downstream service returned an unsupported paging state.");

    public static bool TryDecode(string cursor, out string skipToken)
    {
        var ok = TryDecodePage(cursor, out var page);
        skipToken = page?.SkipToken ?? string.Empty;
        return ok;
    }

    public static bool TryDecodePage(string cursor, out ODataPage? page)
    {
        page = null;
        if (string.IsNullOrEmpty(cursor) || cursor.Length > 400)
        {
            return false;
        }

        string text;
        try
        {
            text = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(cursor));
        }
        catch (FormatException)
        {
            return false;
        }

        // v2:<top>:<skip>:<token>; the token cannot contain ':'.
        var parts = text.StartsWith(Prefix, StringComparison.Ordinal) ? text[Prefix.Length..].Split(':') : [];
        if (parts.Length != 3 || !TryParseNumber(parts[0], out var top) || !TryParseNumber(parts[1], out var skip) || !IsValidToken(parts[2]))
        {
            return false;
        }

        page = new ODataPage(parts[2], top, skip);
        return true;
    }

    /// <summary>Key values as used by OData services: digits, letters, quotes, commas, dashes, dots, underscores.</summary>
    public static bool IsValidToken(string token) => TokenPattern().IsMatch(token);

    /// <summary>Parses a <c>$top</c>/<c>$skip</c> value of a next link: empty for absent, otherwise a non-negative integer.</summary>
    public static bool TryParseNumber(string? text, out long? value)
    {
        value = null;
        if (string.IsNullOrEmpty(text))
        {
            return true;
        }

        if (text.Length > MaxNumberDigits || !NumberPattern().IsMatch(text))
        {
            return false;
        }

        value = long.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture);
        return true;
    }

    private static bool IsValidNumber(long? value) => value is null || (value >= 0 && value.Value.ToString(CultureInfo.InvariantCulture).Length <= MaxNumberDigits);

    [GeneratedRegex("^[A-Za-z0-9',._-]{1,200}$", RegexOptions.CultureInvariant)]
    private static partial Regex TokenPattern();

    [GeneratedRegex("^[0-9]+$", RegexOptions.CultureInvariant)]
    private static partial Regex NumberPattern();
}
