using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.RateLimiting;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.AuthAdapters.Opa;
using McpAuthGateway.AuthAdapters.OpenFga;
using McpAuthGateway.Core.Audit;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Diagnostics;
using McpAuthGateway.Core.Pipeline;
using McpAuthGateway.Core.Tools;
using McpAuthGateway.Host.Authentication;
using McpAuthGateway.Host.Configuration;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.Host.Observability;
using McpAuthGateway.IdentityAdapters.Auth0;
using McpAuthGateway.IdentityAdapters.Keycloak;
using McpAuthGateway.IdentityAdapters.TokenExchange;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using OpenTelemetry;
using Polly;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace McpAuthGateway.Host;

/// <summary>Composition root of the gateway.</summary>
public static class GatewayHost
{
    public const string McpPath = "/mcp";
    private const string RateLimitPolicy = "mcp";

    public static WebApplicationBuilder AddGateway(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        var section = builder.Configuration.GetSection(GatewayOptions.Section);
        var gateway = section.Get<GatewayOptions>() ?? new GatewayOptions();

        services.AddOptions<GatewayOptions>().Bind(section).ValidateOnStart();
        services.AddSingleton<IValidateOptions<GatewayOptions>, GatewayOptionsValidator>();
        services.AddHttpContextAccessor();
        services.TryAddSingleton(TimeProvider.System);

        services.AddGatewayAuthentication(gateway);
        services.AddAuthorization();
        services.AddSingleton(KeycloakIdentityProfile.Registration);
        services.AddSingleton(Auth0IdentityProfile.Registration);
        services.AddSingleton<IdentityProfiles>();
        services.AddSingleton<ISubjectTokenAccessor, HttpSubjectTokenAccessor>();

        services.AddSingleton(new AuthorizationProviderRegistration(InMemoryDecisionPoint.ProviderName, CreateInMemoryDecisionPoint));
        services.AddSingleton(new AuthorizationProviderRegistration(OpaDecisionPoint.ProviderName, CreateOpaDecisionPoint));
        services.AddSingleton(new AuthorizationProviderRegistration(OpenFgaDecisionPoint.ProviderName, CreateOpenFgaDecisionPoint));
        AddPdpHttpClient(services, OpaDecisionPoint.ProviderName, o => o.Opa.ApiToken);
        AddPdpHttpClient(services, OpenFgaDecisionPoint.ProviderName, o => o.OpenFga.ApiToken);
        services.AddSingleton<IAuthorizationDecisionPoint>(CreateDecisionPoint);
        services.AddHostedService<DecisionPointWarmup>();
        services.AddSingleton<IToolCatalog, ToolCatalog>();
        services.AddSingleton<IToolInvocationPipeline, ToolInvocationPipeline>();
        services.TryAddSingleton<IAuditSink, LoggingAuditSink>();
        services.AddSingleton<McpResultMapper>();
        AddNorthwind(services, builder.Configuration.GetSection(NorthwindOptions.Section));
        AddDownstreamAuth(services, builder.Configuration.GetSection(TokenEndpointOptions.Section));

        services.AddMcpServer(o => o.ServerInfo = new Implementation { Name = "McpAuthGateway", Version = typeof(GatewayHost).Assembly.GetName().Version?.ToString() ?? "0.0.0" })
            .WithHttpTransport(o => o.Stateless = true)
            .WithListToolsHandler(McpToolHandlers.ListAsync)
            .WithCallToolHandler(McpToolHandlers.CallAsync);

        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.AddPolicy(RateLimitPolicy, context => PartitionFor(context, gateway.RateLimit));
        });

        services.AddHealthChecks()
            .AddCheck<PdpReadinessCheck>("pdp", tags: ["ready"])
            .AddCheck<IdentityProviderReadinessCheck>("identity-providers", tags: ["ready"]);

        var telemetry = services.AddOpenTelemetry()
            .ConfigureResource(r => r.AddService(GatewayTelemetry.Name))
            .WithTracing(t => t.AddSource(GatewayTelemetry.Name).AddAspNetCoreInstrumentation().AddHttpClientInstrumentation())
            .WithMetrics(m => m.AddMeter(GatewayTelemetry.Name).AddAspNetCoreInstrumentation().AddHttpClientInstrumentation());
        if (!string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
        {
            telemetry.UseOtlpExporter();
        }

        return builder;
    }

    public static WebApplication UseGateway(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseAuthentication();
        app.UseWhen(c => c.Request.Path.StartsWithSegments(McpPath), branch => branch.UseMiddleware<SubjectResolutionMiddleware>());
        app.UseAuthorization();
        app.UseRateLimiter();

        app.MapHealthChecks("/healthz", new HealthCheckOptions { Predicate = _ => false });
        app.MapHealthChecks("/readyz", new HealthCheckOptions { Predicate = c => c.Tags.Contains("ready") });
        app.MapMcp(McpPath).RequireAuthorization().RequireRateLimiting(RateLimitPolicy);
        return app;
    }

    private static void AddNorthwind(IServiceCollection services, IConfigurationSection section)
    {
        services.AddOptions<NorthwindOptions>()
            .Bind(section)
            .Validate(o => Uri.TryCreate(o.BaseUrl, UriKind.Absolute, out _) && o.BaseUrl.EndsWith('/'), "Northwind BaseUrl must be an absolute URI ending with '/'.")
            .Validate(o => o.TimeoutSeconds > 0, "Northwind TimeoutSeconds must be positive.")
            .Validate(o => o.Credential == DownstreamAuthMode.None || !string.IsNullOrWhiteSpace(o.DownstreamToken.Audience), "Northwind DownstreamToken:Audience is required unless Credential is None.")
            .ValidateOnStart();

        services.AddHttpClient(NorthwindModel.ConnectorName, (sp, client) =>
            {
                var options = sp.GetRequiredService<IOptions<NorthwindOptions>>().Value;
                client.BaseAddress = new Uri(options.BaseUrl);
                client.Timeout = Timeout.InfiniteTimeSpan; // bounded by the resilience pipeline below
            })
            .AddResilienceHandler("northwind", (pipeline, context) =>
            {
                // Read-only GETs: total timeout → one retry on transient errors → circuit breaker → attempt timeout.
                var options = context.ServiceProvider.GetRequiredService<IOptions<NorthwindOptions>>().Value;
                var total = TimeSpan.FromSeconds(options.TimeoutSeconds);
                pipeline.AddTimeout(total);
                pipeline.AddRetry(new HttpRetryStrategyOptions { MaxRetryAttempts = 1, Delay = TimeSpan.FromMilliseconds(200), BackoffType = DelayBackoffType.Constant, UseJitter = true });
                pipeline.AddCircuitBreaker(new HttpCircuitBreakerStrategyOptions
                {
                    FailureRatio = 0.5,
                    MinimumThroughput = 10,
                    SamplingDuration = TimeSpan.FromSeconds(30),
                    BreakDuration = TimeSpan.FromSeconds(15),
                });
                pipeline.AddTimeout(total / 2);
            });

        services.AddSingleton<IApiConnector>(sp =>
        {
            var options = sp.GetRequiredService<IOptions<NorthwindOptions>>().Value;
            var auth = options.Credential == DownstreamAuthMode.None
                ? ODataConnectorAuth.Anonymous
                : new ODataConnectorAuth(options.Credential, sp.GetRequiredService<IConnectorCredentialProvider>());
            var factory = sp.GetRequiredService<IHttpClientFactory>();
            return NorthwindConnector.Create(
                () => factory.CreateClient(NorthwindModel.ConnectorName),
                auth,
                sp.GetRequiredService<ILoggerFactory>().CreateLogger("McpAuthGateway.Connectors.Northwind"));
        });
        services.AddSingleton<IToolCatalogContributor, NorthwindTools>();
    }

    /// <summary>
    /// Downstream credentials (modes ClientCredentials and TokenExchange). Created only when a connector needs them;
    /// the token endpoint settings come from <c>Gateway:DownstreamAuth</c>, the client secret from user secrets or the environment.
    /// </summary>
    private static void AddDownstreamAuth(IServiceCollection services, IConfigurationSection section)
    {
        const string httpClientName = "token-endpoint";
        services.AddOptions<TokenEndpointOptions>().Bind(section);
        services.AddHttpClient(httpClientName);
        services.TryAddSingleton<IConnectorCredentialProvider>(sp =>
        {
            var endpoint = sp.GetRequiredService<IOptions<TokenEndpointOptions>>().Value;
            var time = sp.GetRequiredService<TimeProvider>();
            var factory = sp.GetRequiredService<IHttpClientFactory>();
            HttpClient Http() => factory.CreateClient(httpClientName);
            var connectors = new Dictionary<string, DownstreamTokenOptions>(StringComparer.OrdinalIgnoreCase)
            {
                [NorthwindModel.ConnectorName] = sp.GetRequiredService<IOptions<NorthwindOptions>>().Value.DownstreamToken,
            };

            return new CredentialProviderRouter(new Dictionary<DownstreamAuthMode, IConnectorCredentialProvider>
            {
                [DownstreamAuthMode.TokenExchange] = new TokenExchangeCredentialProvider(
                    sp.GetRequiredService<ISubjectTokenAccessor>(), new Rfc8693TokenExchangeClient(Http, endpoint, time), connectors, time),
                [DownstreamAuthMode.ClientCredentials] = new ClientCredentialsCredentialProvider(
                    new ClientCredentialsTokenClient(Http, endpoint, time), connectors, time),
            });
        });
    }

    private static IAuthorizationDecisionPoint CreateDecisionPoint(IServiceProvider services)
    {
        var settings = services.GetRequiredService<IOptions<GatewayOptions>>().Value.Authorization;
        var registration = services.GetServices<AuthorizationProviderRegistration>()
            .First(r => string.Equals(r.Name, settings.Provider, StringComparison.OrdinalIgnoreCase));

        // Order: cache → circuit breaker → timeout → PDP. Cache hits never reach a failing PDP; timeouts count as failures.
        IAuthorizationDecisionPoint pdp = new TimeoutDecisionPoint(registration.Create(services), TimeSpan.FromMilliseconds(settings.TimeoutMs));
        if (settings.CircuitBreakerFailures > 0)
        {
            pdp = new CircuitBreakerDecisionPoint(pdp, settings.CircuitBreakerFailures, TimeSpan.FromSeconds(settings.CircuitBreakerSeconds), services.GetRequiredService<TimeProvider>());
        }

        if (settings.DecisionCacheSeconds > 0)
        {
            pdp = new CachingDecisionPoint(pdp, TimeSpan.FromSeconds(settings.DecisionCacheSeconds), services.GetRequiredService<TimeProvider>());
        }

        return pdp;
    }

    /// <summary>Loads the policy file; constraint targets are validated against the Northwind slice, so a bad policy stops the start.</summary>
    private static InMemoryDecisionPoint CreateInMemoryDecisionPoint(IServiceProvider services)
    {
        var settings = services.GetRequiredService<IOptions<GatewayOptions>>().Value.Authorization.InMemory;
        var contentRoot = services.GetRequiredService<IHostEnvironment>().ContentRootPath;
        var path = ResolvePath(settings.PolicyFile, contentRoot);
        var policy = InMemoryPolicy.Load(path, NorthwindModel.Slice.IsConstraintTarget);
        return new InMemoryDecisionPoint(policy, settings.Fault, TimeSpan.FromMilliseconds(settings.FaultDelayMs));
    }

    /// <summary>
    /// HTTP client of an external PDP. No resilience handler: the adapters retry transient failures themselves and the
    /// host bounds every call with <c>Gateway:Authorization:TimeoutMs</c> and the circuit breaker.
    /// </summary>
    private static void AddPdpHttpClient(IServiceCollection services, string name, Func<AuthorizationSettings, string?> apiToken) =>
        services.AddHttpClient("pdp-" + name, (sp, client) =>
        {
            client.Timeout = Timeout.InfiniteTimeSpan;
            var token = apiToken(sp.GetRequiredService<IOptions<GatewayOptions>>().Value.Authorization);
            if (!string.IsNullOrWhiteSpace(token))
            {
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }
        });

    private static OpaDecisionPoint CreateOpaDecisionPoint(IServiceProvider services) => new(
        services.GetRequiredService<IHttpClientFactory>().CreateClient("pdp-" + OpaDecisionPoint.ProviderName),
        services.GetRequiredService<IOptions<GatewayOptions>>().Value.Authorization.Opa,
        services.GetRequiredService<TimeProvider>());

    /// <summary>Row filter targets are validated against the Northwind slice, so a bad file stops the start.</summary>
    private static OpenFgaDecisionPoint CreateOpenFgaDecisionPoint(IServiceProvider services)
    {
        var settings = services.GetRequiredService<IOptions<GatewayOptions>>().Value.Authorization.OpenFga;
        var rowFilters = string.IsNullOrWhiteSpace(settings.RowFiltersFile)
            ? OpenFgaRowFilters.Empty
            : OpenFgaRowFilters.Load(ResolvePath(settings.RowFiltersFile, services.GetRequiredService<IHostEnvironment>().ContentRootPath), NorthwindModel.Slice.IsConstraintTarget);
        return new OpenFgaDecisionPoint(
            services.GetRequiredService<IHttpClientFactory>().CreateClient("pdp-" + OpenFgaDecisionPoint.ProviderName),
            settings,
            rowFilters,
            services.GetRequiredService<TimeProvider>());
    }

    private static string ResolvePath(string path, string contentRoot)
    {
        if (Path.IsPathRooted(path))
        {
            return path;
        }

        var fromContentRoot = Path.Combine(contentRoot, path);
        return File.Exists(fromContentRoot) ? fromContentRoot : Path.Combine(AppContext.BaseDirectory, path);
    }

    private static RateLimitPartition<string> PartitionFor(HttpContext context, RateLimitSettings settings)
    {
        if (settings.PermitLimit <= 0)
        {
            return RateLimitPartition.GetNoLimiter("unlimited");
        }

        // The limiter runs after authentication and authorization, and /mcp requires an authenticated caller, so every
        // request here carries a validated token. Requests without a valid token are answered with 401 before, at
        // little cost (no PDP or downstream call); flooding with them is left to the ingress (see the threat model).
        var user = context.User;
        var key = $"{user.FindFirst("iss")?.Value}|{user.FindFirst("sub")?.Value}|{user.FindFirst("azp")?.Value ?? user.FindFirst("client_id")?.Value}";

        return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = settings.PermitLimit,
            Window = TimeSpan.FromSeconds(settings.WindowSeconds),
            QueueLimit = 0,
        });
    }
}
