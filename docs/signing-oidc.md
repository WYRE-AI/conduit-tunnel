# Windows Authenticode signing (OIDC)

The Release workflow (`.github/workflows/release.yml`) Authenticode-signs
`conduit-tunnel-windows-amd64.exe` with Azure Artifact Signing when repo
variable `SIGNING_CERT_PROFILE` is set (value: `conduit-connector`).

## Resources (MCPP)

| What | Value |
|------|--------|
| Entra app | `conduit-connector-signing` |
| Artifact Signing account | `wyre-signing` |
| Resource group | `rg-wyre-signing` |
| Certificate profile | `conduit-connector` |
| Endpoint | `https://eus.codesigning.azure.net/` |
| Subscription | MCPP `d1fd92e8-6084-4dae-83dd-6a9a705f4a1d` |

## Entra federated credential (required before merge / cutover)

Bots have no MCPP Entra access — Aaron adds this on the
`conduit-connector-signing` app registration:

| Field | Value |
|-------|--------|
| **Issuer** | `https://token.actions.githubusercontent.com` |
| **Subject** | `repo:WYRE-AI/conduit-tunnel:environment:artifact-signing` |
| **Audience** | `api://AzureADTokenExchange` |

**Why that subject:** the `sign-windows` job sets
`environment: artifact-signing`. Releases are triggered by `v*` tag pushes;
an Environment subject stays stable across tags (a tag-ref subject would be
`repo:WYRE-AI/conduit-tunnel:ref:refs/tags/<exact-tag>` and would need a new
federated credential per release).

Also create the GitHub Environment `artifact-signing` on this repo
(Settings → Environments). No required reviewers are needed for signing.

## GitHub secrets

| Secret | Required | Notes |
|--------|----------|--------|
| `AZURE_CLIENT_ID` | yes | App (client) ID of `conduit-connector-signing` |
| `AZURE_TENANT_ID` | yes | MCPP Entra tenant ID |
| `AZURE_SUBSCRIPTION_ID` | yes | MCPP subscription owning `rg-wyre-signing` |
| `AZURE_CLIENT_SECRET` | **remove after OIDC verify** | Legacy static secret; do not keep once a signed release succeeds under OIDC |

## Cutover

1. Add the Entra federated credential (table above).
2. Ensure `AZURE_SUBSCRIPTION_ID` is set; keep client/tenant IDs.
3. Merge the OIDC workflow PR.
4. Cut a test/real `v*` tag (or re-run a signing-capable release) and confirm
   `sign-windows` succeeds with OIDC (azure/login + artifact-signing-action).
5. Delete repo secret `AZURE_CLIENT_SECRET`, then revoke/delete the matching
   client secret on the Entra app registration (expires 2028-07-04 if left).

**Do not merge the OIDC workflow before step 1** if `SIGNING_CERT_PROFILE` is
already set: the next tagged release would fail `azure/login` and block
publish.
