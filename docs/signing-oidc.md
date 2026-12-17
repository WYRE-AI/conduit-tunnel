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
| **Subject** | `repo:WYRE-AI@288510302/conduit-tunnel@1287831933:environment:artifact-signing` |
| **Audience** | `api://AzureADTokenExchange` |

**Why that subject:** this repo has `use_immutable_subject=true`, so the OIDC
`sub` uses owner/repo numeric IDs (`WYRE-AI@288510302` /
`conduit-tunnel@1287831933`), not the bare name form. The
`sign-windows` job sets `environment: artifact-signing`, which keeps the
subject stable across `v*` tag pushes (a tag-ref subject would be per-tag).

## GitHub Environment `artifact-signing` (required)

The Entra FIC authorizes **solely on the environment name**. Without a
deployment restriction, any write-access user or bot that runs a workflow with
`environment: artifact-signing` and `id-token: write` can mint an Azure OIDC
token and Authenticode-sign arbitrary binaries with WYRE's Public Trust cert.

Create the environment (Settings → Environments → New environment →
`artifact-signing`), then **required**:

1. Under **Deployment branches and tags**, choose **Selected branches and tags**.
2. Add **only** a tag rule with pattern `v*` (do **not** allow any branches).
3. No required reviewers are needed for signing itself.

**Recommended:** add a repository ruleset that restricts `v*` tag
create/update to admins or a dedicated release role, so only intended release
tags can enter the environment.

## GitHub secrets

| Secret | Required | Notes |
|--------|----------|--------|
| `AZURE_CLIENT_ID` | yes | App (client) ID of `conduit-connector-signing` |
| `AZURE_TENANT_ID` | yes | MCPP Entra tenant ID |
| `AZURE_SUBSCRIPTION_ID` | yes | MCPP subscription owning `rg-wyre-signing` |
| `AZURE_CLIENT_SECRET` | **remove after OIDC verify** | Legacy static secret; do not keep once a signed **published** release succeeds under OIDC |

## Cutover

1. Add the Entra federated credential (table above).
2. Create the `artifact-signing` GitHub Environment with **Deployment branches
   and tags → Selected → tag pattern `v*` only** (see above). Prefer a `v*`
   tag ruleset for create/update.
3. Ensure `AZURE_SUBSCRIPTION_ID` is set; keep client/tenant IDs.
4. Merge the OIDC workflow PR.
5. **Verify with a new `v*` tag whose commit includes this OIDC workflow**
   (do not re-run a pre-cutover release — GitHub keeps the original workflow
   SHA, which still expects `AZURE_CLIENT_SECRET`). A rerun is only valid when
   the original run already used `azure/login` + OIDC.
6. Confirm both `sign-windows` **and** `publish` succeed, and the GitHub
   Release for that tag has a downloadable signed `.exe`.
7. Only then delete repo secret `AZURE_CLIENT_SECRET` and revoke the matching
   client secret on the Entra app registration (expires 2028-07-04 if left).

**Do not merge the OIDC workflow before steps 1–3** if `SIGNING_CERT_PROFILE`
is already set: the next tagged release would fail `azure/login` (or would
sign from an unrestricted environment) and block a safe publish.

**Do not use a throwaway test tag that you intend to leave as `latest`.**
Any successful `v*` tag publishes a normal (non-draft) release that installers
may pick up. Prefer the next real semver tag, or delete/unpublish a deliberate
prerelease tag after verification if you must use one.
