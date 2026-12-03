using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.Template;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.OpenFga;

/// <summary>Settings of <see cref="OpenFgaDecisionPoint"/> (<c>Gateway:Authorization:OpenFga</c>).</summary>
public sealed class OpenFgaDecisionPointOptions
{
    /// <summary>Base address of the OpenFGA HTTP API, e.g. <c>http://localhost:8081/</c>.</summary>
    public Uri? ApiUrl { get; set; }

    /// <summary>Store id. If empty, the store is looked up by <see cref="StoreName"/>.</summary>
    public string? StoreId { get; set; }

    public string? StoreName { get; set; }

    /// <summary>
    /// Pinned authorization model id (recommended in production). If empty, the latest model of the store is used and
    /// re-read every <see cref="RefreshSeconds"/>.
    /// </summary>
    public string? AuthorizationModelId { get; set; }

    /// <summary>How long the resolved store and model ids (and so the policy version) are reused.</summary>
    public int RefreshSeconds { get; set; } = 5;

    /// <summary>JSON file with the row filter predicates (<see cref="OpenFgaRowFilters"/>).</summary>
    public string? RowFiltersFile { get; set; }

    /// <summary><c>MINIMIZE_LATENCY</c> (OpenFGA default) or <c>HIGHER_CONSISTENCY</c>; empty leaves it to the server.</summary>
    public string? Consistency { get; set; }

    /// <summary>Checks per <c>batch-check</c> call; must not exceed the server's <c>maxChecksPerBatchCheck</c> (default 50).</summary>
    public int MaxChecksPerBatch { get; set; } = 50;

    /// <summary>Additional attempts after a transient failure (network error, 5xx, 429).</summary>
    public int Retries { get; set; } = 1;

    /// <summary>Pre-shared key for OpenFGA's <c>authn-method=preshared</c>; set it from user secrets or the environment.</summary>
    public string? ApiToken { get; set; }
}

/// <summary>
/// PDP adapter for OpenFGA (relationship-based access control). The model is
/// <c>src/McpAuthGateway.Host/policies/openfga/model.fga</c>:
/// <list type="bullet">
/// <item>Roles come from the caller's token and are checked as usersets: is <c>role:&lt;r&gt;#assignee</c>
/// <c>granted</c> on <c>action:&lt;a&gt;</c>? Only role and action names reach OpenFGA, never user ids or tokens.</item>
/// <item>The semantics match the InMemory reference PDP: the action needs a granting role, every attribute's required
/// action any role of the subject. Row constraints come from the granting roles: OpenFGA lists the
/// <c>row_filter</c> objects that <c>applies_to</c> each granting role; their predicates come from the row filter file.
/// Several filters of one role on the same entity type are combined with <c>and</c>, filters of several roles with
/// <c>or</c>, and a granting role without a filter for an entity type lifts the restriction.</item>
/// <item>All checks of a request or a batch (<c>tools/list</c>) go to OpenFGA's <c>batch-check</c>.</item>
/// <item>Fail closed: transport errors, per-check errors, unknown row filter ids and unexpected answers make the
/// affected decisions <see cref="Indeterminate"/>.</item>
/// <item>Policy version: <c>openfga:&lt;store&gt;/&lt;model&gt;</c>. Tuple changes do not change it; they take effect
/// once cached decisions expire (<c>Gateway:Authorization:DecisionCacheSeconds</c>).</item>
/// </list>
/// </summary>
public sealed class OpenFgaDecisionPoint : IAuthorizationDecisionPoint
{
    public const string ProviderName = "OpenFga";
    public const string ActionDenied = "action_denied";
    public const string AttributeDenied = "attribute_denied";

    private const string RoleType = "role";
    private const string RoleRelation = "assignee";
    private const string ActionType = "action";
    private const string ActionRelation = "granted";
    private const string FilterType = "row_filter";
    private const string FilterRelation = "applies_to";

    private readonly HttpClient _http;
    private readonly OpenFgaDecisionPointOptions _options;
    private readonly OpenFgaRowFilters _rowFilters;
    private readonly TimeProvider _time;
    private readonly Uri _api;
    private Target? _target;

    public OpenFgaDecisionPoint(HttpClient http, OpenFgaDecisionPointOptions options, OpenFgaRowFilters rowFilters, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(rowFilters);
        var api = options.ApiUrl ?? throw new InvalidOperationException("Gateway:Authorization:OpenFga:ApiUrl is not configured.");
        if (string.IsNullOrWhiteSpace(options.StoreId) && string.IsNullOrWhiteSpace(options.StoreName))
        {
            throw new InvalidOperationException("Gateway:Authorization:OpenFga needs a StoreId or a StoreName.");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxChecksPerBatch, 1);
        _http = http;
        _options = options;
        _rowFilters = rowFilters;
        _time = time ?? TimeProvider.System;
        _api = api.AbsoluteUri.EndsWith('/') ? api : new Uri(api.AbsoluteUri + "/");
    }

    public async ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        return (await CheckBatchAsync([request], ct).ConfigureAwait(false))[0];
    }

    public async ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(requests);
        if (requests.Count == 0)
        {
            return [];
        }

        Target target;
        try
        {
            target = await ResolveAsync(ct).ConfigureAwait(false);
        }
        catch (OpenFgaUnavailableException ex)
        {
            return requests.Select(_ => (AuthorizationDecision)new Indeterminate(ex.Message)).ToList();
        }

        // 1. Which (role, action) pairs are granted? One batch-check for all requests.
        var plans = requests.Select(Plan).ToList();
        var pairs = plans.SelectMany(p => p.Roles.SelectMany(role => p.Actions.Select(action => (role, action)))).Distinct().ToList();
        var granted = await CheckPairsAsync(target, pairs, ct).ConfigureAwait(false);

        // 2. Row filters of every role that grants a requested action.
        var decisions = new AuthorizationDecision?[requests.Count];
        var granting = new List<string>?[requests.Count];
        for (var i = 0; i < requests.Count; i++)
        {
            decisions[i] = Evaluate(plans[i], granted, out granting[i]);
        }

        var filterRoles = granting.Where(g => g is not null).SelectMany(g => g!).Distinct(StringComparer.Ordinal).ToList();
        var filters = new Dictionary<string, IReadOnlyList<OpenFgaRowFilter>?>(StringComparer.Ordinal);
        var lists = await Task.WhenAll(filterRoles.Select(role => ListFiltersAsync(target, role, ct))).ConfigureAwait(false);
        for (var i = 0; i < filterRoles.Count; i++)
        {
            filters[filterRoles[i]] = lists[i];
        }

        // 3. Permit with the combined constraints.
        for (var i = 0; i < requests.Count; i++)
        {
            if (decisions[i] is null)
            {
                decisions[i] = granting[i]!.Any(role => filters[role] is null)
                    ? new Indeterminate("pdp_invalid_row_filter")
                    : new Permit(Constraints(granting[i]!.Select(role => filters[role]!).ToList()));
            }
        }

        return decisions.Select(d => d!.Value).ToList();
    }

    /// <summary><c>openfga:&lt;store&gt;/&lt;model&gt;</c>; throws if OpenFGA cannot be reached, which bypasses the cache.</summary>
    public async ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct) => (await ResolveAsync(ct).ConfigureAwait(false)).Version;

    private static RequestPlan Plan(AuthorizationRequest request)
    {
        // Roles OpenFGA cannot store grant nothing; an action it cannot store is never granted.
        var roles = request.Subject.Roles.Order(StringComparer.Ordinal)
            .Select(r => FgaIds.TryEncode(r, out var id) ? id : null)
            .OfType<string>()
            .Distinct(StringComparer.Ordinal)
            .ToList();
        var action = FgaIds.TryEncode(request.Action, out var actionId) ? actionId : null;
        var attributes = request.Attributes
            .Select(a => (Attribute: a, Action: FgaIds.TryEncode(a.RequiredAction, out var id) ? id : null))
            .ToList();
        var actions = attributes.Select(a => a.Action).Append(action).OfType<string>().Distinct(StringComparer.Ordinal).ToList();
        return new RequestPlan(request, roles, action, attributes, actions);
    }

    private static AuthorizationDecision? Evaluate(RequestPlan plan, Dictionary<(string Role, string Action), bool?> granted, out List<string>? granting)
    {
        granting = null;
        bool? Granted(string role, string? action) => action is null ? false : granted.GetValueOrDefault((role, action));

        var actionChecks = plan.Roles.Select(role => (role, allowed: Granted(role, plan.Action))).ToList();
        var attributeChecks = plan.Attributes.Select(a => plan.Roles.Select(role => Granted(role, a.Action)).ToList()).ToList();
        if (actionChecks.Any(c => c.allowed is null) || attributeChecks.Any(c => c.Any(allowed => allowed is null)))
        {
            return new Indeterminate("pdp_check_failed");
        }

        granting = actionChecks.Where(c => c.allowed == true).Select(c => c.role).ToList();
        if (granting.Count == 0)
        {
            granting = null;
            return Deny.Because(ActionDenied);
        }

        var denied = plan.Attributes.Where((_, i) => !attributeChecks[i].Contains(true)).Select(a => a.Attribute).ToList();
        if (denied.Count > 0)
        {
            granting = null;
            return new Deny(AttributeDenied, denied);
        }

        return null;
    }

    private static List<RowConstraint> Constraints(List<IReadOnlyList<OpenFgaRowFilter>> filtersPerGrantingRole)
    {
        var constraints = new List<RowConstraint>();
        foreach (var entity in filtersPerGrantingRole.SelectMany(f => f).Select(f => f.EntityType).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var perRole = filtersPerGrantingRole.Select(f => f.Where(x => x.EntityType == entity).OrderBy(x => x.Id, StringComparer.Ordinal).ToList()).ToList();
            if (perRole.Any(f => f.Count == 0))
            {
                continue;
            }

            var predicates = perRole.Select(f => f.Count == 1 ? f[0].Predicate : new AndPredicate(f.Select(x => x.Predicate).ToList())).ToList();
            constraints.Add(new RowConstraint(entity, predicates.Count == 1 ? predicates[0] : new OrPredicate(predicates)));
        }

        return constraints;
    }

    /// <returns>Per pair <c>true</c>/<c>false</c>, or <c>null</c> if OpenFGA could not answer it.</returns>
    private async Task<Dictionary<(string Role, string Action), bool?>> CheckPairsAsync(Target target, List<(string Role, string Action)> pairs, CancellationToken ct)
    {
        var result = new Dictionary<(string Role, string Action), bool?>();
        foreach (var chunk in pairs.Chunk(_options.MaxChecksPerBatch))
        {
            var body = new Dictionary<string, object?>
            {
                ["authorization_model_id"] = target.ModelId,
                ["checks"] = chunk.Select((pair, i) => new
                {
                    tuple_key = new { user = Userset(pair.Role), relation = ActionRelation, @object = $"{ActionType}:{pair.Action}" },
                    correlation_id = i.ToString(CultureInfo.InvariantCulture),
                }).ToList(),
            };
            AddConsistency(body);

            using var response = await PdpHttpTransport.SendAsync(_http, HttpMethod.Post, StoreUri(target, "batch-check"), body, _options.Retries, ct).ConfigureAwait(false);
            JsonElement answers = default;
            var ok = response.Document?.RootElement is { ValueKind: JsonValueKind.Object } root
                && root.TryGetProperty("result", out answers) && answers.ValueKind == JsonValueKind.Object;
            for (var i = 0; i < chunk.Length; i++)
            {
                bool? allowed = null;
                if (ok && answers.TryGetProperty(i.ToString(CultureInfo.InvariantCulture), out var answer)
                    && answer.ValueKind == JsonValueKind.Object && !answer.TryGetProperty("error", out _)
                    && answer.TryGetProperty("allowed", out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    allowed = value.GetBoolean();
                }

                result[chunk[i]] = allowed;
            }
        }

        return result;
    }

    /// <returns>The filters applying to the role, or <c>null</c> on failure or an unknown filter id.</returns>
    private async Task<IReadOnlyList<OpenFgaRowFilter>?> ListFiltersAsync(Target target, string role, CancellationToken ct)
    {
        var body = new Dictionary<string, object?>
        {
            ["authorization_model_id"] = target.ModelId,
            ["type"] = FilterType,
            ["relation"] = FilterRelation,
            ["user"] = Userset(role),
        };
        AddConsistency(body);

        using var response = await PdpHttpTransport.SendAsync(_http, HttpMethod.Post, StoreUri(target, "list-objects"), body, _options.Retries, ct).ConfigureAwait(false);
        if (response.Document?.RootElement is not { ValueKind: JsonValueKind.Object } root
            || !root.TryGetProperty("objects", out var objects) || objects.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var filters = new List<OpenFgaRowFilter>();
        foreach (var item in objects.EnumerateArray())
        {
            var value = item.ValueKind == JsonValueKind.String ? item.GetString()! : string.Empty;
            if (!value.StartsWith(FilterType + ":", StringComparison.Ordinal)
                || !_rowFilters.Filters.TryGetValue(value[(FilterType.Length + 1)..], out var filter))
            {
                return null;
            }

            filters.Add(filter);
        }

        return filters;
    }

    private async ValueTask<Target> ResolveAsync(CancellationToken ct)
    {
        var now = _time.GetUtcNow();
        if (Volatile.Read(ref _target) is { } cached && cached.ExpiresAt > now)
        {
            return cached;
        }

        var store = string.IsNullOrWhiteSpace(_options.StoreId) ? await FindStoreAsync(ct).ConfigureAwait(false) : _options.StoreId;
        var model = string.IsNullOrWhiteSpace(_options.AuthorizationModelId) ? await LatestModelAsync(store, ct).ConfigureAwait(false) : _options.AuthorizationModelId;
        var target = new Target(store, model, now + TimeSpan.FromSeconds(Math.Max(0, _options.RefreshSeconds)));
        Volatile.Write(ref _target, target);
        return target;
    }

    private async ValueTask<string> FindStoreAsync(CancellationToken ct)
    {
        using var response = await GetAsync("stores?name=" + Uri.EscapeDataString(_options.StoreName!), ct).ConfigureAwait(false);
        var stores = response.RootElement.TryGetProperty("stores", out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Where(s => s.ValueKind == JsonValueKind.Object && s.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String).ToList()
            : [];

        // Ambiguity is an error: picking one of several stores with the same name could pick the wrong policy.
        return stores.Count == 1 ? stores[0].GetProperty("id").GetString()! : throw new OpenFgaUnavailableException(stores.Count == 0 ? "openfga_store_not_found" : "openfga_store_ambiguous");
    }

    private async ValueTask<string> LatestModelAsync(string store, CancellationToken ct)
    {
        using var response = await GetAsync($"stores/{Uri.EscapeDataString(store)}/authorization-models?page_size=1", ct).ConfigureAwait(false);
        return response.RootElement.TryGetProperty("authorization_models", out var models) && models.ValueKind == JsonValueKind.Array
            && models.GetArrayLength() > 0 && models[0].TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String
                ? id.GetString()!
                : throw new OpenFgaUnavailableException("openfga_model_not_found");
    }

    private async ValueTask<JsonDocument> GetAsync(string relative, CancellationToken ct)
    {
        var response = await PdpHttpTransport.SendAsync(_http, HttpMethod.Get, new Uri(_api, relative), null, _options.Retries, ct).ConfigureAwait(false);
        if (response.Document is not { RootElement.ValueKind: JsonValueKind.Object } document)
        {
            response.Dispose();
            throw new OpenFgaUnavailableException(response.Error ?? "pdp_invalid_response");
        }

        return document;
    }

    private void AddConsistency(Dictionary<string, object?> body)
    {
        if (!string.IsNullOrWhiteSpace(_options.Consistency))
        {
            body["consistency"] = _options.Consistency;
        }
    }

    private Uri StoreUri(Target target, string operation) => new(_api, $"stores/{Uri.EscapeDataString(target.StoreId)}/{operation}");

    private static string Userset(string role) => $"{RoleType}:{role}#{RoleRelation}";

    private sealed record RequestPlan(
        AuthorizationRequest Request,
        IReadOnlyList<string> Roles,
        string? Action,
        IReadOnlyList<(AttributeRef Attribute, string? Action)> Attributes,
        IReadOnlyList<string> Actions);

    private sealed record Target(string StoreId, string ModelId, DateTimeOffset ExpiresAt)
    {
        public string Version => $"openfga:{StoreId}/{ModelId}";
    }
}

/// <summary>OpenFGA cannot be used: unreachable, store or model not found. The message is an error code.</summary>
public sealed class OpenFgaUnavailableException : Exception
{
    public OpenFgaUnavailableException()
    {
    }

    public OpenFgaUnavailableException(string message)
        : base(message)
    {
    }

    public OpenFgaUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
