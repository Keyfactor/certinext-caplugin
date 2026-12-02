# CERTInext Integration Tests — Setup and Running

This project contains xUnit integration tests that exercise the CERTInext plugin against the
live CERTInext REST API (V1 and V2). Every test skips automatically when credentials are absent,
so the project is safe to include in CI pipelines that have no API access. Tests that place
orders, publish DNS records, or cancel orders are additionally gated behind opt-in environment
flags. For the list of tests and what each checks, see [TESTING.md](TESTING.md).

---

## Prerequisites

- .NET 10 SDK (the test project targets `net8.0`)
- Access to a CERTInext account (a sandbox account is recommended)
- For V1 tests: an API Access Key from the CERTInext portal under **Integrations → APIs**
- For V2 tests: an OAuth-mode credential (client ID and secret) from the same page
- For DNS-01 DCV tests: a Cloudflare API token and zone ID for a domain you control

---

## Credential Setup

### V1: `~/.env_certinext`

> **V1 live tests are off by default.** The V1 API is no longer functional on the sandbox (ordering
> and the product catalog), so every V1 test skips with that reason. Export
> `CERTINEXT_RUN_V1_TESTS=1` in the shell to run them against a legacy V1 deployment.

```sh
# CERTInext V1 API credentials
CERTINEXT_API_URL=https://sandbox-us-api.certinext.io/emSignHub-API/
CERTINEXT_ACCESS_KEY=your-access-key-here
CERTINEXT_ACCOUNT_NUMBER=your-account-number
CERTINEXT_GROUP_NUMBER=your-group-number
CERTINEXT_ORG_NUMBER=your-org-number
CERTINEXT_PRODUCT_CODE=842
CERTINEXT_REQUESTOR_EMAIL=you@example.com
CERTINEXT_REQUESTOR_NAME=Your Name
```

| Variable | Required | Description |
|----------|----------|-------------|
| `CERTINEXT_API_URL` | Yes | V1 base URL, including the `/emSignHub-API` path segment |
| `CERTINEXT_ACCESS_KEY` | Yes | REST API Access Key from the CERTInext portal |
| `CERTINEXT_ACCOUNT_NUMBER` | Yes | Your CERTInext account number (numeric string) |
| `CERTINEXT_GROUP_NUMBER` | No | Group number for order placement and `GetProductDetails`; some accounts need it for the product list to be non-empty |
| `CERTINEXT_ORG_NUMBER` | No | Pre-vetted organization number for OV/EV order placement |
| `CERTINEXT_PRODUCT_CODE` | For order-placing tests | Numeric product code for your account. **Product codes are per account** — find yours with `make get-product-details-group` or `make probe-products` |
| `CERTINEXT_REQUESTOR_EMAIL`, `CERTINEXT_REQUESTOR_NAME` | For order-placing tests | Requestor submitted with test orders; the email must be registered in the account |
| `CERTINEXT_CF_API_TOKEN`, `CERTINEXT_CF_ZONE_ID` | For DNS-01 DCV tests | Cloudflare token with DNS edit permission on the zone, and the zone ID |
| `CERTINEXT_DCV_DOMAIN` | For DNS-01 DCV tests | A domain inside that zone that test orders use |
| `CERTINEXT_ORDER_ID` | For `SmokeTests` order lookups | An existing order number |

| Environment | V1 `CERTINEXT_API_URL` |
|-------------|------------------------|
| Sandbox (US) | `https://sandbox-us-api.certinext.io/emSignHub-API/` |
| Production (US) | `https://us-api.certinext.io/emSignHub-API/` |
| Production (Global/India) | `https://api.certinext.io/emSignHub-API/` |

### V2: `~/.env_certinext_v2`

The V2 tests read this file themselves.

```sh
# CERTInext V2 API credentials
CERTINEXT_API_URL=https://sandbox-us-api.certinext.io      # V2 base URL: no /emSignHub-API suffix
CERTINEXT_CLIENT_ID=your-oauth-client-id
CERTINEXT_CLIENT_SECRET=your-oauth-client-secret
CERTINEXT_USE_V2_API=1                                     # any non-empty value enables the V2 tests
CERTINEXT_PRODUCT_CODE=842                                 # optional; V2 catalog code, default 842
```

The V2 file reuses key names from the V1 file (`CERTINEXT_API_URL`, `CERTINEXT_PRODUCT_CODE`, the
Cloudflare keys, `CERTINEXT_DCV_DOMAIN`) with V2 values, so source only `~/.env_certinext` into
your shell and never `~/.env_certinext_v2`. The V2 test classes never write those shared keys
into the process environment.

### File format

- Lines starting with `#` and blank lines are ignored.
- Each line is `KEY=VALUE`. One pair of matching surrounding single or double quotes is stripped from the value.
- Real environment variables override values from the V1 file, which makes CI injection easy.
- The V1 fixture fails fast, with an actionable message, if the resolved `CERTINEXT_API_URL` lacks
  `/emSignHub-API`, which indicates a V2 URL leaked into the V1 side.
- When running from a shell that needs the opt-in flags below, load the V1 file with
  `set -a; . ~/.env_certinext; set +a`.

---

## Running the Tests

```sh
# all integration tests (live tests skip when credentials are absent)
dotnet test CERTInext.IntegrationTests/CERTInext.IntegrationTests.csproj -c Release --verbosity normal

# or via the Makefile
make integration-test

# a single class
dotnet test CERTInext.IntegrationTests/ --filter "FullyQualifiedName~LifecycleTests" -v normal

# from the solution root, including the unit tests
dotnet test certinext-caplugin.sln --verbosity normal
```

The DCV test classes compile into the default build; no build flag is needed.

### V2: pinned and unpinned ("V2 template") runs

Every V2 test that enrolls a product runs twice, mirroring the two gateway template sets that
`scripts/register/` registers (see [scripts/register/README.md](../scripts/register/README.md)):

| Row (`mode:`) | `ProductID` | `ProductCode` parameter | Plugin sends `X-Product-Code` |
|---|---|---|---|
| `Pinned` | product name, e.g. `DV SSL` | the product's code | yes |
| `V2Template` (unpinned) | same product name | none | no, CERTInext resolves the product |

Select a set with `--filter "DisplayName~Pinned"` or `--filter "DisplayName~V2Template"`. Pinned
codes default to the sandbox catalog (DV SSL 842, DV Wildcard 843, DV UCC 844, DV Wildcard UCC 845,
OV 846-849 in the same order, EV SSL 850, EV UCC 851); override with `CERTINEXT_PRODUCT_CODE` (DV SSL
only) or `CERTINEXT_PRODUCT_CODE_MAP_JSON` (for example `{"OV SSL":"900"}`). On the sandbox the
unpinned DV product currently resolves to a product that rejects the CSR at submit, so `V2Template`
rows that issue are expected to fail until CERTInext fixes the account; that is a product finding, not
a test bug. Tests handed an existing order through an env variable (`CERTINEXT_V2_ORDER_ID`,
`CERTINEXT_V2_ISSUED_ORDER_ID`) do not enroll, so only their `Pinned` row runs.

---

## Skip Behaviour

- **V1 tests** call `IntegrationSkip.IfNotConfigured(fixture)` first. When `~/.env_certinext` is
  absent, or `CERTINEXT_API_URL` or `CERTINEXT_ACCESS_KEY` is empty, the test is reported as
  **Skipped**, not failed.
- **V2 tests** skip unless `CERTINEXT_USE_V2_API`, `CERTINEXT_API_URL`, `CERTINEXT_CLIENT_ID`, and
  `CERTINEXT_CLIENT_SECRET` are all set (in `~/.env_certinext_v2` or the environment).
- **DCV tests** additionally skip unless the Cloudflare token and zone ID are set.
- Some tests skip when the account lacks the state they need, such as no existing orders or an
  order that has not yet reached an issued state.

### Opt-in flags

Tests that place real orders, publish DNS records, or cancel orders only run when you export the
matching flag in your shell. These flags are deliberately **not** read from `~/.env_certinext` or
`~/.env_certinext_v2`, so a flag left in a file can't arm them on every run.

| Flag | Arms |
|------|------|
| `CERTINEXT_RUN_V1_TESTS=1` | Every V1 live test (`ConnectivityTests`, `ProductTests`, `OrderReportTests`, `PluginSmokeTests`, `SmokeTests`, `LifecycleTests`, `DcvLifecycleTests`, `AlgorithmMatrixTests`, `PendingDvDiagnosticsTests`, `OrderDateFormatProbeTests`). Off by default; the other V1 flags below also need it |
| `CERTINEXT_ALGO_MATRIX=1` | `AlgorithmMatrixTests.Enroll_AcceptsKeyAlgorithm` — one sandbox order per key algorithm |
| `CERTINEXT_ALGO_MATRIX_DCV=1` | `DcvLifecycleTests.EnrollWithDcvOn_IssuesPerKeyAlgorithm` (also needs Cloudflare) |
| `CERTINEXT_RUN_BULK_TEST=1` | `DcvLifecycleTests.BulkDvEnrollment_AllOrdersIssue_AndPaginationWorks` (also needs Cloudflare); tune with `CERTINEXT_BULK_TEST_COUNT` and `CERTINEXT_BULK_TEST_PARALLEL` |
| `CERTINEXT_COMPLETE_PENDING=1` | `DcvLifecycleTests.CompleteAllPendingDvOrders` (also needs Cloudflare) — repeated full syncs until no DV order is pending |
| `CERTINEXT_V2_ALGO_MATRIX=1` | `V2DcvLifecycleTests.EnrollWithDcvOn_V2_IssuesPerKeyAlgorithm` (also needs Cloudflare) |
| `CERTINEXT_V2_RUN_BULK_TEST=1` | `V2DcvLifecycleTests.BulkV2Enrollment_AllOrdersIssue_AndPaginationWorks` (also needs Cloudflare); tune with `CERTINEXT_V2_BULK_TEST_COUNT` and `CERTINEXT_V2_BULK_TEST_PARALLEL` |
| `CERTINEXT_V2_LIFECYCLE_DV_UCC=1`, `_OV=1`, `_OV_UCC=1`, `_EV=1`, `_WILDCARD_DV=1`, `_RENEW_REISSUE=1` | The matching `V2FullLifecycleTests` method; the OV and OV UCC tests also need `CERTINEXT_ORG_NUMBER`, and the EV test needs its own pre-vetted `CERTINEXT_EV_ORG_NUMBER` |
| `CERTINEXT_V2_LIFECYCLE_FRESH_DCV=1` | `V2FreshDomainDcvLifecycleTests` (also needs Cloudflare and `CERTINEXT_V2_FRESH_DCV_PARENT`, the parent domain that fresh subdomains are created under) |
| `CERTINEXT_ALT_ENV_ENROLL=1` | `V2AltEnvEnrollTests` order-placing tests, against the account in `CERTINEXT_ALT_ENV_FILE` (a separate env file, not `~/.env_certinext[_v2]`). Also needs `CERTINEXT_ALT_ENV_DOMAIN`; optional `CERTINEXT_ALT_ENV_WILDCARD=1`, `CERTINEXT_ALT_ENV_EXTRA_SANS` (UCC), `CERTINEXT_ALT_ENV_VARIANT=ov|ev` with `CERTINEXT_ALT_ENV_ORG_NUMBER` (direct API test only), `CERTINEXT_ALT_ENV_GROUP_NUMBER` / `CERTINEXT_ALT_ENV_OMIT_GROUP=1`, `CERTINEXT_ALT_ENV_PRODUCT_CODE`, `CERTINEXT_ALT_ENV_ORDER_ID`. Orders are not revoked. The catalog and groups probes need only `CERTINEXT_ALT_ENV_FILE`; the read-only incremental-sync test also needs `CERTINEXT_ALT_ENV_SYNC_ORDER_IDS` (comma-separated issued orders; optional `CERTINEXT_ALT_ENV_SYNC_LAST_HOURS`, default 1) |
| `CERTINEXT_V2_INLINE_CSR=0` | Not a test gate: runs the V2 enrollment tests (`V2LifecycleTests`, `V2FullLifecycleTests`, `V2DcvLifecycleTests`, `V2FreshDomainDcvLifecycleTests`, `PrivatePkiV2LiveTests`) with the `V2InlineCsr` connector setting off (SSL/TLS two-call: create, then submit CSR). Unset runs the default single-call flow; run the suite once in each mode. Private PKI stays two-call either way |
| `CERTINEXT_PRIVATE_PKI_LIVE=1` | `PrivatePkiV2LiveTests.PrivatePki_V2_EnrollIntranetSsl_ThenRevoke_Live`; override the product code and CN with `CERTINEXT_PRIVATE_PKI_PRODUCT_CODE` and `CERTINEXT_PRIVATE_PKI_CN`, the variant with `CERTINEXT_PRIVATE_PKI_VARIANT`, and set `CERTINEXT_PRIVATE_PKI_LEAVE_PENDING=1` (process env) to leave an unissued order pending for manual approval |
| `CERTINEXT_V2_OPS_TESTS=1` | `V2OrderWindowSweepTests` — see below |

Further variables select existing orders for specific tests: `CERTINEXT_PENDING_ORDER_ID`
(`DcvLifecycleTests.GetSingleRecord_DrivesDcvForPendingOrder`), `CERTINEXT_V2_PENDING_ORDER_ID`,
`CERTINEXT_V2_ORDER_ID`, `CERTINEXT_V2_ISSUED_ORDER_ID`, and `CERTINEXT_REVOKE_ORDER_ID` (V2
lifecycle and revoke tests), and `CERTINEXT_V2_FULL_SYNC_TEST` (any value enables the V2 full-history
sync test, which can be slow on a shared account).

### Operations and diagnostic tests

Two opt-in tests are maintenance tools rather than checks:

- **`V2OrderWindowSweepTests`** lists every V2 order in a date window and can cancel specific
  orders. It needs `CERTINEXT_V2_OPS_TESTS=1`, `CERTINEXT_V2_SWEEP_FROM` and `CERTINEXT_V2_SWEEP_TO`
  (UTC ISO-8601 timestamps), and is read-only unless `CERTINEXT_V2_SWEEP_CANCEL_IDS` lists order
  IDs, in which case it cancels exactly those orders if they are found in the window and not already
  in a terminal state.
- **`PendingDvDiagnosticsTests`** dumps the DCV state of pending V1 orders. It needs
  `CERTINEXT_DIAG_ORDER_IDS="orderId|domain,orderId|domain"` and makes read-only calls.

### Completing pending DV orders

To drive every pending DV order on a sandbox account to issuance (needs a DNS provider, so the
Cloudflare variables):

```sh
set -a; . ~/.env_certinext; set +a
export CERTINEXT_RUN_V1_TESTS=1 CERTINEXT_COMPLETE_PENDING=1
dotnet test CERTInext.IntegrationTests/CERTInext.IntegrationTests.csproj -c Release \
  --filter "FullyQualifiedName~CompleteAllPendingDvOrders" \
  --logger "console;verbosity=detailed" > /tmp/dvrun.log 2>&1
```

xUnit buffers test output until the test ends, so read the per-pass report at the end of the log.
Run only one full-history synchronization at a time against a shared account; full syncs are
slow.

`CompleteAllPendingDvOrders` builds a **V1** plugin (it sets `UseV2Api = false`), so it syncs and
runs DCV through V1, and it sweeps every pending DV order in the account. For one **V2** order, use
`V2DcvLifecycleTests.GetSingleRecord_V2_DrivesDcvForPendingOrder` with
`CERTINEXT_V2_PENDING_ORDER_ID=<orderId>`. That test writes the plugin's log to the test output.

---

## Authentication

V1 uses the AccessKey digest the plugin computes for every request:

```
authKey = SHA256(accessKey + ts + txn)   (lowercase hex)
```

`accessKey` is `CERTINEXT_ACCESS_KEY`, `ts` is the current ISO 8601 timestamp, and `txn` is a random
numeric transaction ID. The client computes this itself, and the raw access key is never transmitted.
V2 tests authenticate with OAuth2 `client_credentials` using `CERTINEXT_CLIENT_ID` and
`CERTINEXT_CLIENT_SECRET`.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| All tests skipped | Missing or empty `~/.env_certinext` (V1) or `~/.env_certinext_v2` (V2) | Create the file with the required variables |
| V1 fixture throws about `/emSignHub-API` | A V2 `CERTINEXT_API_URL` leaked into the shell | Run `unset CERTINEXT_API_URL`, or open a fresh shell, and source only `~/.env_certinext` |
| `Ping` fails with 401/403 | Wrong `CERTINEXT_ACCESS_KEY` | Regenerate the key under Integrations → APIs |
| `Ping` fails with a timeout or 404 | Wrong `CERTINEXT_API_URL` | Check the URL against your account's region (V1 needs the `/emSignHub-API` path) |
| V2 token request fails with 401 | Wrong client ID or secret | Check `CERTINEXT_CLIENT_ID` and `CERTINEXT_CLIENT_SECRET` |
| V2 token request fails with 403 | Key not generated in OAuth mode | Create a new OAuth-mode key in the portal |
| `Enroll` fails with "Invalid Product Code" (EMS-1162) | `CERTINEXT_PRODUCT_CODE` isn't provisioned for the account | Run `make probe-products` and use a code the account accepts |
| `GetProductDetails` returns an empty list | `CERTINEXT_GROUP_NUMBER` not set | Add your group number; some accounts need it |
| `Enroll` fails with "Invalid Organization Number" (EMS-1073) | OV/EV order with an unregistered organization | Use a DV product for automated tests, or register and approve the organization |
| Revoke step skips with "not GENERATED" | A sandbox DV order needs domain validation before it is issued | Expected without DCV; run the DCV tests with Cloudflare configured, or approve the order in the portal |
| `OrderReportTests` skip | The account has no orders | Run `LifecycleTests` first to place one |

## Triaging live V2 failures

Sandbox behaviour changes without notice, and several CERTInext errors look like plugin bugs. Check
these before changing code.

**Get the plugin's own log first.** `TestOutputLogging.RouteTo(_output)` routes `LogHandler` to the test
output; `V2LifecycleTests.Enroll_V2_ReturnsCARequestID` and
`V2DcvLifecycleTests.GetSingleRecord_V2_DrivesDcvForPendingOrder` already do. Set
`CERTINEXT_TEST_LOG_LEVEL=Trace` to add the redacted request and response payloads. Without this, a
test that "passes" with the order still pending tells you nothing.

| Symptom | Likely cause | How to confirm |
|---|---|---|
| Order `issued` but Download Certificate returns 422 `EMS-1165`, and stays that way | The CA approved the order but hasn't generated the certificate (`certificateState: "Approved by System"`). This normally clears in about 20 s; on the sandbox it stalled from 2026-10-13. | Track Order shows `certificateState`. `GET /reports/orders?status=issued` lists only orders whose certificate was actually generated ("Certificate Downloaded"); if the newest is old, generation has stopped CA-side. |
| No `X-Product-Code`: two-call CSR submit returns 422 "PFX based certificate orders are not allowed" | CERTInext resolved the product to one that doesn't take a client CSR (on the sandbox, DV resolves to `917`, not `842`) | The create response's `resolvedProductCode` (logged as `ResolvedProductCode=`). Pin `ProductCode` on the template. |
| No `X-Product-Code`: `GET .../dcv` returns 422 `EMS-1164 Domain Name is not matching`, and `certificateState` is "System Error" | Same product resolution as the row above. It isn't the domain or its letter case. | Pin 842 on the same domain shape; the order issues. |
| Two-call, pinned: `PUT .../csr` returns 422 "Something went Wrong." | The domain is already validated, so the create came back `issued` with `csrSubmitted: false` and the order won't accept a CSR | Trace payloads show the create response. Use `V2InlineCsr=true`, the default since 2.0. |
| `V2 OAuth2 token acquisition failed: no HTTP response after 3 attempt(s)` (enroll, sync, or config save returns 500 "could not connect to CERTInext") | A transport failure to the token endpoint that outlasted the plugin's two retries (1 s, 3 s). The line's `TransportDetail=` names the error, such as connection reset, TLS, or DNS. Builds before issue 0095 logged only `HttpStatus=0` and didn't retry. | Retry once. From a gateway pod, test with `curl --cacert /etc/pki/tls/certs/ca-bundle.crt` (the lab pod's `SSL_CERT_FILE` trusts only the lab CA, so plain curl fails TLS even when .NET works). |
| Unpinned (`V2Template`) rows fail while pinned rows pass | Expected on the sandbox until CERTInext changes how it resolves DV | See the 917 rows above. |

Before blaming the plugin, separate CA-side from plugin-side failures: run the same request **pinned**,
on a **fresh** name under the validated parent zone, and with the CSR **inline**. Change one variable
at a time. Record confirmed spec-vs-live discrepancies as dated Findings in the CERTInext
support-questions list kept with the maintainers.

## V2 spec follow-up probes (issues 0094/0095)

`V2SpecFollowupsLiveTests` holds one opt-in test per follow-up, each on top of `CERTINEXT_USE_V2_API=1`:

| Flag | Test | Touches |
|---|---|---|
| `CERTINEXT_V2_SSLCOM_DCV_PROBE=1` | `SslComDomainDcv_LookupAndShape_Probe` | Read-only |
| `CERTINEXT_V2_UNRESOLVED_STATUS_PROBE=1` | `Sync_UnresolvedReportStatuses_Probe` | Read-only |
| `CERTINEXT_V2_REVOKE_PRIVILEGE_WITHDRAWN=1` | `Revoke_PrivilegeWithdrawn_OwnOrder_ReportsCaAcceptance` | Places and revokes its own order |
| `CERTINEXT_V2_REVOKE_REASON_PROBE_ORDER_ID=<own order>` | `Revoke_ReasonAcceptance_OwnOrder_Probe` | Sends each revoke reason to that order |
| `CERTINEXT_V2_FULL_SYNC_PROBE=1` | `Sync_V2_FullSync_Summary_Probe` | Read-only (downloads issued certificates) |
| `CERTINEXT_V2_LIFECYCLE_REISSUE_ENDPOINT=1` + `CERTINEXT_V2_REISSUE_SOURCE_ORDER_ID=<issued order>` | `Reissue_V2_ReissueEndpoint_DerivedOrder_Report` | Creates a derived order, then cleans it up |

On a sandbox that has stopped generating certificates, the cleanup of an order the test created can fail with "Certificate Request still being processed". Clean such orders up later with `CERTINEXT_V2_CLEANUP_ORDERS`.

