# IdP-Prüfskripte

Lokale Skripte, mit denen die Annahmen zu den Identity Providern geprüft werden (Befunde in `docs/spike0-findings.md`). Tokens und Secrets werden nicht ausgegeben.

| Skript | Zweck |
|---|---|
| `keycloak-probe.ps1` | Startet Keycloak im Docker (Container `mcp-kc-spike`), legt Realm, Scopes, Clients und Testnutzer an, prüft Claims, Audience, `resource` und Standard Token Exchange. Passwörter werden zufällig erzeugt. Container danach mit `docker rm -f mcp-kc-spike` entfernen. |
| `auth0-probe.ps1` | Prüft im vorhandenen Tenant Metadaten, Resource Parameter Compatibility Profile, Claim-Formen und Custom Token Exchange. Ergebnis in `tools/out/auth0-findings.json` (git-ignoriert). |

# Auth0

Das Skript läuft lokal. Du meldest dich im Browser selbst an.

## Tenant vorbereiten

1. **API** anlegen: Identifier = `http://localhost:5199` (CanonicalUri des Spikes).
   - RBAC aktivieren, „Add Permissions in the Access Token“ aktivieren.
   - Permissions anlegen, z. B. `employee:list`, `article:list`.
2. **Tenant-Settings → Advanced**: „Resource Parameter Compatibility Profile“ und „Include Issuer in Authorization Responses“ aktivieren.
3. **Application** für den MCP-Client: Typ *Native*, Allowed Callback URL `http://localhost:8765/callback`, Grant „Authorization Code“.
4. **Rolle** `hr` mit den Permissions der API, **Testnutzer** (z. B. alice) mit der Rolle.
5. Optional für Custom Token Exchange:
   - Downstream-API, z. B. Identifier `https://northwind-api.example.com` mit Scope `odata.read`.
   - Gateway-App (Regular Web App/M2M) mit Zugriff auf die Downstream-API.
   - Custom Token Exchange Profile mit eigenem `subject_token_type` (z. B. `urn:mcp-gateway:access-token`) und zugehöriger Action. Falls Plan oder Release-Stufe das nicht erlauben, ist genau das der Befund.

## Ausführen

```powershell
$env:AUTH0_DOMAIN = 'DEIN-TENANT.eu.auth0.com'
$env:AUTH0_CLIENT_ID = '<Client-ID der Native App>'
$env:AUTH0_AUDIENCE = 'http://localhost:5199'
# optional, Custom Token Exchange:
$env:AUTH0_GATEWAY_CLIENT_ID = '<Client-ID Gateway-App>'
$env:AUTH0_GATEWAY_CLIENT_SECRET = '<Secret, nur lokal setzen>'
$env:AUTH0_CTE_SUBJECT_TOKEN_TYPE = 'urn:mcp-gateway:access-token'
$env:AUTH0_DOWNSTREAM_AUDIENCE = 'https://northwind-api.example.com'
$env:AUTH0_DOWNSTREAM_SCOPE = 'odata.read'
.\tools\auth0-probe.ps1
```

Es öffnen sich nacheinander zwei Anmeldungen: zuerst mit `resource=`, dann mit `audience=`. Die zweite läuft meist ohne erneute Eingabe durch die bestehende Sitzung.

## Was geprüft wird

| Prüfung | Woran man es sieht |
|---|---|
| Resource-Profil aktiv | `login_resource.access_token_claims.aud` enthält die CanonicalUri (ohne Profil: kein JWT bzw. falsche Audience) |
| Issuer im Callback | `login_resource.iss_in_callback` ist gesetzt |
| Claim-Pfade | `sub` (`auth0|…`), `azp`, `scope`, `permissions`, ggf. `namespaced` Rollen-Claim |
| Token Exchange angeboten | `metadata.token_exchange_advertised` |
| Custom Token Exchange | `token_exchange[*].claims` bzw. `error` (Plan, Profil, Action) |
| DCR / CIMD | `metadata.registration_endpoint`, `metadata.client_id_metadata_document_supported` |

Schick mir danach den Inhalt von `tools/out/auth0-findings.json`, dann trage ich die Befunde in `docs/spike0-findings.md` ein. Die Datei enthält nur Claims, keine Tokens. Die `sub`-Werte sind IDs deiner Testnutzer.
