# The protected Northwind sample service. Build context is the repository root:
#   docker build -f docker/northwind-api.Dockerfile -t northwind-api .

FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY samples/McpAuthGateway.Samples.NorthwindApi/*.csproj samples/McpAuthGateway.Samples.NorthwindApi/packages.lock.json samples/McpAuthGateway.Samples.NorthwindApi/
RUN dotnet restore samples/McpAuthGateway.Samples.NorthwindApi --locked-mode

COPY samples/ samples/
RUN dotnet publish samples/McpAuthGateway.Samples.NorthwindApi -c Release -o /app --no-restore -p:ContinuousIntegrationBuild=true

FROM mcr.microsoft.com/dotnet/aspnet:11.0 AS runtime
WORKDIR /app
COPY --from=build /app ./
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["dotnet", "McpAuthGateway.Samples.NorthwindApi.dll"]
