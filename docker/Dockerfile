# Multi-stage build of the gateway. Build context is the repository root:
#   docker build -f docker/Dockerfile -t mcp-auth-gateway .

FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src

# Restore first (locked) so the layer is cached as long as no project or lock file changes.
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/McpAuthGateway.Core/*.csproj src/McpAuthGateway.Core/packages.lock.json src/McpAuthGateway.Core/
COPY src/McpAuthGateway.Host/*.csproj src/McpAuthGateway.Host/packages.lock.json src/McpAuthGateway.Host/
COPY src/IdentityAdapters/McpAuthGateway.IdentityAdapters.Keycloak/*.csproj src/IdentityAdapters/McpAuthGateway.IdentityAdapters.Keycloak/packages.lock.json src/IdentityAdapters/McpAuthGateway.IdentityAdapters.Keycloak/
COPY src/IdentityAdapters/McpAuthGateway.IdentityAdapters.Auth0/*.csproj src/IdentityAdapters/McpAuthGateway.IdentityAdapters.Auth0/packages.lock.json src/IdentityAdapters/McpAuthGateway.IdentityAdapters.Auth0/
COPY src/IdentityAdapters/McpAuthGateway.IdentityAdapters.TokenExchange/*.csproj src/IdentityAdapters/McpAuthGateway.IdentityAdapters.TokenExchange/packages.lock.json src/IdentityAdapters/McpAuthGateway.IdentityAdapters.TokenExchange/
COPY src/AuthAdapters/McpAuthGateway.AuthAdapters.InMemory/*.csproj src/AuthAdapters/McpAuthGateway.AuthAdapters.InMemory/packages.lock.json src/AuthAdapters/McpAuthGateway.AuthAdapters.InMemory/
COPY src/AuthAdapters/McpAuthGateway.AuthAdapters.Template/*.csproj src/AuthAdapters/McpAuthGateway.AuthAdapters.Template/packages.lock.json src/AuthAdapters/McpAuthGateway.AuthAdapters.Template/
COPY src/AuthAdapters/McpAuthGateway.AuthAdapters.Opa/*.csproj src/AuthAdapters/McpAuthGateway.AuthAdapters.Opa/packages.lock.json src/AuthAdapters/McpAuthGateway.AuthAdapters.Opa/
COPY src/AuthAdapters/McpAuthGateway.AuthAdapters.OpenFga/*.csproj src/AuthAdapters/McpAuthGateway.AuthAdapters.OpenFga/packages.lock.json src/AuthAdapters/McpAuthGateway.AuthAdapters.OpenFga/
COPY src/ApiConnectors/McpAuthGateway.ApiConnectors.OData/*.csproj src/ApiConnectors/McpAuthGateway.ApiConnectors.OData/packages.lock.json src/ApiConnectors/McpAuthGateway.ApiConnectors.OData/
COPY src/ApiConnectors/McpAuthGateway.ApiConnectors.Northwind/*.csproj src/ApiConnectors/McpAuthGateway.ApiConnectors.Northwind/packages.lock.json src/ApiConnectors/McpAuthGateway.ApiConnectors.Northwind/
RUN dotnet restore src/McpAuthGateway.Host/McpAuthGateway.Host.csproj --locked-mode

COPY src/ src/
RUN dotnet publish src/McpAuthGateway.Host/McpAuthGateway.Host.csproj -c Release -o /app --no-restore -p:ContinuousIntegrationBuild=true

FROM mcr.microsoft.com/dotnet/aspnet:11.0 AS runtime
WORKDIR /app
COPY --from=build /app ./
ENV ASPNETCORE_HTTP_PORTS=8080 \
    DOTNET_gcServer=0
EXPOSE 8080
# Non-root user provided by the official .NET images; the file system can be mounted read-only (see docker-compose.yml).
USER $APP_UID
ENTRYPOINT ["dotnet", "McpAuthGateway.Host.dll"]
