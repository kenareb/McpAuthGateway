# Spike 0 – Befunde (Stand 2026-12-02)

Status: **weitgehend abgeschlossen**, offen ist nur Auth0 (braucht Tenant-Zugang).
Umgebungen: Linux-VM (erste Runde) und Windows 10 lokal mit .NET SDK 11.0.100 (winget), Docker 29.2.1, Keycloak 26.4.7.

| Frage (Plan 16.3) | Befund | Auswirkung |
|---|---|---|
| .NET-11-SDK / NuGet / Docker | SDK 11.0.100 auf Linux (`dotnet-install.sh`) und Windows (winget) installiert, NuGet erreichbar, Docker lokal verfügbar. | Build, Tests und Keycloak laufen lokal. |
| `Microsoft.OData.Core` / `Edm` unter net11.0 | Version 9.0.0 restored, baut und läuft. | Risiko 7 entschärft. |
| AST-basierte Filterverknüpfung | `uri.Filter = new FilterClause(new BinaryOperatorNode(And, userFilter, constraint), rangeVariable)` und `uri.BuildUri(...)` erzeugen `(Country eq 'DE' or LastName eq 'X') and Country eq 'UK'`; die Klammern setzt der Builder selbst. | ADR-010/012: Fallback nicht nötig. **Plankorrektur:** Neuaufbau über die Erweiterung `ODataUri.BuildUri`, nicht über eine Klasse `ODataUriBuilder`. |
| C# 15 Union Types | `public union AuthorizationDecision(Permit, Deny, Indeterminate);` kompiliert. Ein `switch` über alle Fälle ist warnungsfrei; fehlt ein Fall, meldet der Compiler **CS8509** mit dem Namen des fehlenden Falls. Mit `TreatWarningsAsErrors` ist das ein Build-Fehler. | ADR-004: Union Types verwenden, kein Fallback auf `abstract record` nötig. |
| MCP-SDK 2.4.0 – Erweiterungspunkte | Paket liefert `lib/net10.0` (läuft unter net11.0). Geprüft mit Minimalserver und echtem SDK-Client (`spikes/Spike2`): `WithListToolsHandler`/`WithCallToolHandler` ersetzen die Attribut-Registrierung vollständig; `RequestContext.User` liefert den `ClaimsPrincipal`, `RequestContext.Services` den Request-Scope (`IHttpContextAccessor` funktioniert). Zusätzlich gibt es Request-Filter (`WithRequestFilters` → `AddListToolsFilter`/`AddCallToolFilter`). Fachliche Ablehnung als `CallToolResult { IsError = true }` kommt beim Client als Tool-Fehler an. | ADR-002: Handler-Ansatz wie geplant; Pipeline hängt an den beiden Handlern. |
| MCP-SDK – Auth und Resource Metadata | `AddAuthentication().AddJwtBearer().AddMcp(o => o.ResourceMetadata = …)` mit `DefaultChallengeScheme = McpAuthenticationDefaults.AuthenticationScheme`: Ohne Token kommt **401** mit `WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource/mcp"` (pfadbezogen nach RFC 9728). Die Metadaten enthalten `resource` und beide `authorization_servers`. | Eigener Metadaten-Endpunkt entfällt; Multi-Issuer-Policy-Scheme muss nur als Authenticate-Scheme davor (nicht im Spike geprüft, Standard-ASP.NET-Core). |
| MCP-SDK – Stateless und Hybridmodus | `WithHttpTransport(o => o.Stateless = true)`: Client mit Revision **2026-07-28** und mit **2025-11-25** funktionieren beide, jeweils ohne Session-ID; Tool-Filterung je Rolle wirkt in beiden Versionen. | Risiko 10 entschärft; Kompatibilitätstest in Phase 2 übernehmen. |
| Rollen-Claims Keycloak | Keycloak 26.4.7: `sub` = UUID, `azp` = MCP-Client, `scope` enthält `mcp:tools`, Rollen unter `realm_access.roles` (zusätzlich `default-roles-<realm>`, `offline_access`, `uma_authorization`). | Mapping wie Plan 9.3; Standardrollen beim Mapping ignorieren oder im PDP bedeutungslos lassen. |
| Keycloak – Audience | Client-Scope mit `oidc-audience-mapper` setzt `aud` zuverlässig (`included.client.audience` und `included.custom.audience`). Der Parameter `resource` (RFC 8707) allein wurde **ignoriert** (`aud` nur `account`; geprüft mit Password Grant). | Audience wie geplant per Mapper erzwingen (Risiko 4 bestätigt). |
| Keycloak – Standard Token Exchange V2 | Funktioniert mit `standard.token.exchange.enabled=true`. **Bedingung:** Die Client-ID des tauschenden Gateways muss im `aud` des Eingangstokens stehen; sonst `access_denied: Client is not within the token audience`. Lösung: **Client-ID des Gateway-Clients = `CanonicalUri`**. Ergebnis-Token: `sub` des Nutzers, `aud = northwind-api`, `azp = Gateway`, Scope `odata.read` (plus Default-Scopes `profile email`), Rollen bleiben erhalten. **Kein `act`-Claim.** | ADR-012 bestätigt (Keycloak-Pfad umsetzbar). Realm-Import: Gateway-Client mit ID = kanonische URI; Default-Scopes am Gateway-Client entfernen, damit nur minimale Scopes im getauschten Token stehen. Delegation (`act`) nicht verfügbar. |
| Auth0 (Claims, Resource-Profil, Custom Token Exchange) | nicht geprüft – braucht Zugang zum vorhandenen Tenant. | offen; lokal bei dir nach Checkliste |

Code:
- Die Wegwerf-Prototypen (OData, Union Types, MCP-SDK) wurden nach der Auswertung gelöscht; die Befunde oben sind maßgeblich und fließen in Phase 1 und 2 in den echten Code ein.
- `tools/keycloak-probe.ps1` und `tools/auth0-probe.ps1` bleiben als wiederholbare IdP-Prüfungen (siehe `tools/README.md`).

## Auswirkungen auf Plan und ADRs
- ADR-002: Handler (`WithListToolsHandler`/`WithCallToolHandler`) + `AddMcp`-Authentifizierung, Stateless-Betrieb.
- ADR-004: C# 15 Union Types.
- ADR-010: Neuaufbau über `ODataUri.BuildUri`.
- ADR-012: bestätigt; Keycloak-Token-Exchange in Phase 5 umsetzbar, mit Client-ID = `CanonicalUri` und ohne `act`.
- Plantext 5.x/10.4: `ODataUriBuilder` → `ODataUri.BuildUri`.
