## Architecture

This document describes how the CERTInext AnyCA Gateway REST plugin integrates with Keyfactor Command and the CERTInext certificate authority. It covers the primary certificate lifecycle operations — synchronization, enrollment, domain control validation, and revocation — through the CERTInext V2 API. The deprecated V1 API's flows are described under [Legacy V1 API (Deprecated)](#legacy-v1-api-deprecated).

### Component Overview

```text
┌─────────────────────────────────────────────────────────┐
│                  Keyfactor Command                      │
│                                                         │
│   Certificate Enrollment  ·  Revocation  ·  Sync Jobs   │
└────────────────────────────┬────────────────────────────┘
                             │
                    AnyCA Gateway REST
                    (plugin host process)
                             │
┌────────────────────────────▼────────────────────────────┐
│            CERTInext AnyCA Gateway Plugin               │
│                                                         │
│   Translates Keyfactor operations into CERTInext API    │
│   calls, maps responses back to Command's data model,   │
│   publishes DNS-01 validation records through the       │
│   gateway's DNS provider plugin, and logs every         │
│   operation.                                            │
└────────────────────────────┬────────────────────────────┘
                             │  HTTPS · OAuth2 bearer token          
                             │
┌────────────────────────────▼────────────────────────────┐
│             CERTInext REST API (eMudhra)                │
│                                                         │
│ V2  POST /oauth/token · GET /auth/me                    │
│     GET  /catalog/products · GET /reports/orders        │
│     POST /{family}                 create order         │
│     PUT  /{family}/{id}/csr   (two-call; Private PKI)   │
│     GET  /{family}/{id}            track order          │
│     GET  /{family}/{id}/certificate                     │
│     GET  /ssl-certificates/{id}/dcv                     │
│     POST /ssl-certificates/{id}/dcv/verify              │
│     POST /{family}/{id}/revoke · POST .../cancel        │
└─────────────────────────────────────────────────────────┘
```

`{family}` is `ssl-certificates`, `private-pki-certificates`, or `signature-certificates` (see the [API Endpoint Reference](#api-endpoint-reference)).

### Request Authentication

Every call carries an `Authorization: Bearer` header. The token comes from `POST {ApiUrl}/oauth/token` (`client_credentials`, form-encoded) with `OAuthClientId` and `OAuthClientSecret`. The plugin caches it until 60 seconds before the expiry the token endpoint reports (minimum 30 seconds), and refreshes it thread-safely.

### Certificate Identifiers

CERTInext returns a single `orderId` when the order is created, and the plugin stores it unchanged as the `CARequestID`. Order IDs are numeric (reissues return derived IDs such as `1984857369R001`); see [Behavioral Differences After Migrating](#behavioral-differences-after-migrating).

### Gateway Startup

When the AnyCA Gateway process starts, it loads each configured CA connector. For CERTInext, this step reads the connector settings, checks that the API URL is acceptable, and builds the API client. Credentials are validated when an administrator saves the connector (see [Connector Validation](#connector-validation)) and exercised again by each gateway Ping.

```mermaid
sequenceDiagram
    participant GW as AnyCA Gateway
    participant Plugin as CERTInext Plugin
    participant API as CERTInext API

    GW->>Plugin: Initialize with the CA connector configuration
    Plugin->>Plugin: Require ApiUrl and reject http unless the host is loopback
    Plugin->>Plugin: Build the API client
    Plugin->>Plugin: Log which credential fields are populated<br/>(values are never logged)
    opt DcvEnabled is true but no DNS provider factory was injected
        Plugin->>Plugin: Log a warning: DCV will be skipped
    end
    opt LogSensitiveRequestData is true
        Plugin->>Plugin: Log a warning that personal data<br/>and request payloads will be logged
    end
    GW->>Plugin: Ping
    alt Connector disabled
        Plugin-->>GW: Skipped, connector is disabled
    else Enabled
        Plugin->>API: GET /auth/me (after obtaining a bearer token)
        API-->>Plugin: Account details
        Plugin-->>GW: Connector ready
    end
```

### Synchronization

Keyfactor Command periodically synchronizes its certificate inventory with CERTInext. The plugin retrieves orders page by page and feeds them into Command's database. Synchronization can be a full refresh or incremental.

#### V2 synchronization

Synchronize pages through V2 `/reports/orders` (at most 100 rows per page, scoped to `GroupNumber` when set). An incremental sync asks for orders from `V2SyncLookbackHours` (default 72) before the last sync date, because the report's date filter may bracket either the order date or the issuance date and a slow order must not be missed.

```mermaid
sequenceDiagram
    participant GW as AnyCA Gateway
    participant Plugin as CERTInext Plugin
    participant API as CERTInext V2 API

    GW->>Plugin: Synchronize (full or incremental)
    Plugin->>Plugin: Compute the start date<br/>(none for a full sync, last sync minus V2SyncLookbackHours otherwise)

    loop Each page of /reports/orders
        Plugin->>API: Request the next page
        API-->>Plugin: Up to 100 order rows

        loop Each order row
            opt Report status strings not recognized
                Plugin->>API: Track the order for its live status
            end

            alt Skipped: expired with IgnoreExpired on, too recent, or not found
                Plugin->>Plugin: Skip the row
            else Cancelled or rejected
                opt Gateway still holds the order as pending
                    Plugin->>GW: Add the record to the buffer, once, as failed
                end
            else Pending, issued, or revoked
                opt Pending, DCV enabled, DNS provider available, inside the age window and per-pass cap
                    Plugin->>API: Run DNS-01 DCV, then track the order again
                end
                alt Issued
                    Plugin->>API: Download the certificate chain
                else Revoked
                    Plugin->>API: Track the order for the revocation date and reason
                end
                Plugin->>GW: Add the record to the buffer
            end
        end
    end

    Plugin->>GW: Signal completion
```

How each order is handled:

| Order at CERTInext | What the sync does |
|---|---|
| Expired certificate, with `IgnoreExpired` on | Skipped. A missing or unparseable expiry date is never treated as expired |
| Pending or issued, created within `SyncRecentOrderGraceSeconds` | Held back and imported by the next pass, so the sync can't insert a row for an enrollment that is still saving |
| Listed by the report, but Track Order finds it in no product family | Skipped for this pass and counted as `UntrackableListedOrders` |
| Cancelled or rejected | Skipped, unless the gateway still holds it as pending. Then it is emitted once as failed (`FailedPropagated`) |
| Pending | Runs DNS-01 DCV when it is enabled, a DNS provider is available, and the order is inside `DcvSyncMaxOrderAgeHours` and under `DcvSyncMaxPerPass` (see [Domain Control Validation](#domain-control-validation)). A pending SSL/TLS order that CERTInext is holding for the Subscriber Agreement has it accepted, at most once per pass (see [Subscriber agreement fallback](#subscriber-agreement-fallback)). Emitted as pending, or as issued if DCV finished it |
| Issued | The certificate chain is downloaded and emitted. If CERTInext says the certificate isn't generated yet (422 `EMS-1165`), see [Issued but not generated yet](#issued-but-not-generated-yet) |
| Revoked | The revocation date and reason are looked up live. Emitted as revoked only if the gateway already holds the certificate body, as failed if it has a row without a body, and skipped if it has no row |

The report carries display strings rather than the status enum. Recognized strings are mapped directly, and any other combination falls back to a live Track Order call. [V2 Order Lifecycle](#v2-order-lifecycle) has the mapping and the full sync rules.

A failure on one row is logged and counted, and doesn't stop the pass. If more than 25% of the records processed so far have failed (after at least 50), the sync aborts and the next cycle retries. The gateway buffer is always marked complete, even when the sync aborts.

### Single-Record Retrieval

When Command asks for one order (`GetSingleRecord`), for example to refresh a pending certificate, the plugin looks the order up and, if it is still pending, tries to advance it through DNS-01 DCV first.

| Step | Behavior |
|---|---|
| Look up the order | Find the product family that owns the order, then track it |
| Pending order | Run DCV when the order lists a domain, bounded by `DcvTimeoutMinutes`, then track again (a DCV failure is logged and ignored) |
| Issued order | Download the chain, leaf first (a failed download is logged and the record is returned without a body; a 422 `EMS-1165` right after `issued` means "not generated yet" and is logged at Information, not as a warning) |
| Revoked order with no certificate body | Returned as revoked only if the gateway already holds the certificate body; otherwise returned as failed |

The last row is the body-less revoked guard. CERTInext does not serve the body of a revoked order, and a body-less revoked record would break Command's revoked-certificate scans for the whole CA. `Synchronize` applies the same guard but skips the order when the gateway has no row for it, whereas `GetSingleRecord` must return something and so returns failed.

### Domain Control Validation

DNS-01 domain control validation (DCV) proves control of each domain on an order by publishing a TXT record that CERTInext then checks. The plugin publishes and removes the record through the DNS provider plugin the gateway resolves for the domain (`DcvEnabled`, on by default).

- **Where DCV runs.** Inline during `Enroll`, during `Synchronize` for pending orders, and during `GetSingleRecord` for a pending order.
- **Where it never runs.** For an order that is already issued, revoked, cancelled, or rejected, and for Private PKI and Document Signer orders, which have no DCV step.
- **Record name.** The TXT record is published at `DcvTxtRecordTemplate` (default `_emsign-validation.{0}`), with `{0}` replaced by the domain. Domains that SSL.com validates are the exception: the plugin publishes SSL.com's own record name and value (see [SSL.com-validated domains](#sslcom-validated-domains-v2)).
- **Wildcards.** The `*.` label is stripped, so the record is published at the base domain, and a wildcard and its apex on the same order share one record.
- **Which domains.** Every domain on the order that is not yet verified.
- **Skip and continue.** A domain that can't be staged (no DNS provider resolves it, the provider fails, or CERTInext returns no token) is logged and skipped so the other domains can still be validated. The order stays pending until the skipped domain is resolved.
- **Time bounds.** The whole flow for one order is bounded by `DcvTimeoutMinutes`. TXT records are always removed afterward, each removal bounded separately at 60 seconds.

#### V2 DCV

```mermaid
sequenceDiagram
    participant Plugin as CERTInext Plugin
    participant API as CERTInext API (V2)
    participant DNS as DNS Provider Plugin

    Note over Plugin: Runs when the SSL/TLS order is pending, DcvEnabled is true,<br/>and a DNS provider is available
    loop Each domain not yet VERIFIED (the primary domain only, if the order lists no per-domain state)
        Plugin->>API: GET /ssl-certificates/{id}/dcv (per domain when the order lists several)
        API-->>Plugin: Validation token (EMS-1080 means already verified)
        Plugin->>DNS: Publish TXT record (token)
    end
    Plugin->>Plugin: Wait DcvPropagationDelaySeconds once for all domains
    loop Each staged domain
        Plugin->>API: POST /ssl-certificates/{id}/dcv/verify (domain, method dns-txt)
        API-->>Plugin: overallStatus
    end
    loop Every 3 s until validated or DcvTimeoutMinutes elapses
        Plugin->>API: GET /ssl-certificates/{id}
        API-->>Plugin: Order status and per-domain dcvStatus
    end
    Plugin->>DNS: Remove TXT records
```

For an order that lists per-domain verification state (a multi-domain order, for example), every domain that is not yet `VERIFIED` is staged, with one propagation wait for the whole batch, and the poll waits until each verified domain shows `VERIFIED` (or `REJECTED`). For a single-domain order the poll waits for the status to leave `pending-dcv`, and if `verify` doesn't report `VERIFIED` the plugin removes the record and leaves the order pending. Either way, the next sync or `GetSingleRecord` call retries only the domains that are still unverified.

##### SSL.com-validated domains (V2)

Before it requests a challenge for a pending domain, the V2 flow looks the domain up (`GET /domains?search={domain}&exactMatch=true`). Each sync pass, and each `Enroll` or single-record DCV attempt, looks a domain up once and reuses the answer, including "no row", for every other order on that domain. A failed lookup isn't reused, so the next order on that domain tries again. A domain whose row says `validatedBy: SSLCOM` uses the domain-level DCV endpoints instead of the order-level ones:

1. `GET /domains/{domainId}/dcv` returns SSL.com's record. If SSL.com reports the domain `VALIDATED`, step 2 is skipped.
2. The plugin picks a `dns-txt` option, preferring the selected one, then one for exactly this name. It publishes that `recordName` and `recordValue` through the DNS provider plugin and ignores `DcvTxtRecordTemplate`. `dns-cname` and `http-url` options are not used, because the DNS provider interface (`IAnyCAPlugin` 3.3) can only publish TXT records.
3. After `DcvPropagationDelaySeconds`, `POST /domains/{domainId}/dcv/verify` is sent with that option's `optionId`. SSL.com waits about 15 seconds before answering.
4. The record is removed.

If no `dns-txt` option is offered, the plugin can't publish anything. If SSL.com can't be reached (502 on either call), or verify answers 422 with `caStatus` `PENDING`, `UNDER_REVIEW`, `FAILED` or `EXPIRED`, the plugin logs a warning with SSL.com's status and reason. In every one of these cases the order stays pending, the next sync or `GetSingleRecord` call retries, and the order is never cancelled. Record values are never logged.

A failed lookup, or a domain with no row, takes the order-level flow above, as before. On a multi-domain order, each domain takes the flow its own row selects. **This path is built from the V2 spec and unit-tested, but has not been verified live:** the sandbox account has no SSL.com-validated domains.

### Certificate Enrollment

When a requester submits a certificate request through Keyfactor Command, the plugin translates the request into a CERTInext order and returns the result. It places a new order for every enrollment type except an SSL/TLS reissue, which uses the reissue endpoint ([V2 reissue](#v2-reissue)).

#### V2 enrollment flow

Enrollment follows one of three flows: an SSL/TLS order, a Private PKI order, or an SSL/TLS reissue. The diagrams show the main path; failure handling is in the notes after them. Every flow starts with local checks, so a template or request that can never succeed is rejected before any order is placed.

##### SSL/TLS

```mermaid
sequenceDiagram
    participant CMD as Keyfactor Command
    participant Plugin as CERTInext Plugin
    participant API as CERTInext V2 API
    participant DNS as DNS Provider

    CMD->>Plugin: Enroll (CSR, template, SANs)
    Plugin->>Plugin: Check the request locally

    opt OV or EV order
        Plugin->>API: Check SSL.com organization validation (advisory)
    end

    alt V2InlineCsr on (the default)
        Plugin->>API: Create the order with the CSR inline
    else V2InlineCsr off
        Plugin->>API: Create the order without a CSR
        Plugin->>API: Submit the CSR
    end
    API-->>Plugin: Order ID

    Plugin->>API: Track the order

    opt Order pending DCV, DCV enabled, DNS provider available
        Plugin->>API: Get the DCV challenge
        Plugin->>DNS: Publish the TXT record
        Plugin->>API: Verify DCV
        Plugin->>DNS: Remove the TXT record
        Plugin->>API: Track the order
    end

    opt Not issued yet, and DCV did not already wait in this call
        loop PickupRetries × PickupDelay
            Plugin->>API: Track the order, download the chain once issued
        end
    end

    alt Issued
        Plugin-->>CMD: Issued, PEM chain returned
    else Rejected, cancelled, or revoked before delivery
        Plugin-->>CMD: Failed
    else Still pending
        Plugin-->>CMD: Pending, the next sync picks it up
    end
```

##### Private PKI

Private PKI has no DCV, organization, or subscriber agreement step, and always uses the two-call create.

```mermaid
sequenceDiagram
    participant CMD as Keyfactor Command
    participant Plugin as CERTInext Plugin
    participant API as CERTInext V2 API

    CMD->>Plugin: Enroll (CSR, hostname, SANs, Private PKI variant)
    Plugin->>Plugin: Check the request locally

    Plugin->>API: Create the order without a CSR<br/>(hostname, DNS and IP SANs as additionalHosts)
    API-->>Plugin: Order ID
    Plugin->>API: Submit the CSR

    Plugin->>API: Track the order

    opt Not issued yet
        loop PickupRetries × PickupDelay
            Plugin->>API: Track the order, download the chain once issued
        end
    end

    alt Issued
        Plugin-->>CMD: Issued, PEM chain returned
    else Rejected, cancelled, or revoked before delivery
        Plugin-->>CMD: Failed
    else Still pending
        Plugin-->>CMD: Pending, the next sync picks it up
    end
```

##### SSL/TLS reissue

An SSL/TLS `Reissue`, or a `RenewOrReissue` outside the renewal window, reissues the prior order instead of creating a new one. See [V2 reissue](#v2-reissue) for the details.

```mermaid
sequenceDiagram
    participant CMD as Keyfactor Command
    participant Plugin as CERTInext Plugin
    participant DB as Gateway Database
    participant API as CERTInext V2 API

    CMD->>Plugin: Enroll (Reissue or RenewOrReissue, new CSR, PriorCertSN)
    Plugin->>Plugin: Check the request locally
    Plugin->>DB: Find the prior order from PriorCertSN
    DB-->>Plugin: Prior order ID and expiry

    alt Reissue, or the prior certificate expires after the renewal window
        Plugin->>API: Reissue the prior order<br/>(mode rekey, new CSR, optional revokePrevious)
        alt Derived order created
            API-->>Plugin: New order ID (for example 1984857369R001)
        else CERTInext answers 404 or 422
            Plugin->>API: Place a new order instead (SSL/TLS flow)
            API-->>Plugin: New order ID
        else 5xx or no response
            Plugin-->>CMD: Failed, do not resubmit<br/>(the derived order may exist, the next sync imports it)
        end
    else No PriorCertSN, no matching order, or inside the renewal window
        Plugin->>API: Place a new order (SSL/TLS flow)
        API-->>Plugin: New order ID
    end

    Note over Plugin,API: Unless the reissue failed, the order continues as in the SSL/TLS flow:<br/>track, DCV, pickup, then Issued, Failed, or Pending to Command
```

Notes on the V2 flow:

- **Local checks.** The plugin rejects a request that can't succeed before any CA call: the family must be `ssl` or `private-pki`, a CSR must be present, `SignerPlace` must be set for SSL/TLS, a Private PKI template needs a `ProductVariant` of `intranet-ssl` or `igtf-host`, an OV or EV order needs `OrganizationNumber`, and the subscription and notification settings must be valid.
- **Failures after the order exists.**
  - **Create call.** A create the CA rejects with HTTP 4xx fails the enrollment and no order exists. A 5xx, timeout, or lost response fails it with a do-not-resubmit message, because the order may exist and may issue; the next sync imports it.
  - **Submit CSR (two-call flow).** A rejection with HTTP 4xx cancels the orphaned order once and returns failed with the order ID. After a transport error or timeout, the plugin tracks the order first and cancels it only if it is still `pending-csr`. If tracking fails too, it returns pending without cancelling.
  - **Tracking after create.** If the track call fails, the plugin returns pending with the order ID, and the next sync resolves it.
- **Pickup poll.** It runs `PickupRetries` × `PickupDelay`, and is skipped when DCV already waited inside the call. The result is issued if the poll found the certificate, failed if the order was rejected or cancelled, and otherwise pending, picked up by the next sync.
- **Product code.** The spec makes `X-Product-Code` an optional override: CERTInext picks the catalog product itself from the variant, whether the domain is a wildcard (starts with `*.`), and whether `additionalDomains` is non-empty. CERTInext advises sending only the variant, so the plugin sends the header only when the template sets `ProductCode` (or the deprecated `ProfileId`), and sends it as given. The connector's `DefaultProductCode` doesn't affect V2 orders. The create response's `resolvedProductCode` is logged at Information level.
  - **No product-code pre-check.** Enrollment never reads the catalog, with or without `ProductCode`; CERTInext rejects a code it can't use. The order is a wildcard when the domain starts with `*.`. It is multi-domain when the selected product is a UCC product, or when the gateway's SAN list has DNS names beyond the primary domain (its `www.` variant, and a wildcard's bare apex, don't count); those names go out as `additionalDomains`, which is what makes CERTInext choose a UCC product. Command's SAN list is authoritative: a name only in the CSR is ignored (the CSR is still sent unchanged), and the CSR's SANs are used only when the gateway passes no SAN list. This matches the other Keyfactor CA plugins that build a SAN list for their CA.
- **SSL.com organization validation (OV/EV).** Just before the create call, an OV or EV SSL/TLS order reads the organization's SSL.com validation status, refreshes it once if the order's level isn't validated, and, only when `SslComSubmitOrganization` is on and the organization is ready, submits it (accepting SSL.com's subscriber agreement on its behalf, audit-logged). This step is advisory: any failure or not-validated result logs a warning and the order is placed anyway. See [SSL.com organization validation](#sslcom-organization-validation).
- **Multi-domain products.** DNS SANs other than the primary domain are sent as `additionalDomains`, and non-DNS SANs are left off the order with a warning. Private PKI sends DNS and IP SANs as `additionalHosts`.
- **CSR delivery (`V2InlineCsr`).** By default (`V2InlineCsr = true`, SSL/TLS) the CSR is sent inline in the create body exactly as Command supplied it, and there is no Submit CSR step (a `PUT .../csr` after an inline CSR is rejected with HTTP 422). The create call then often holds about 20 seconds until the certificate is issued, and the order ID is known only once it returns. If that call fails with a 5xx or times out, the order may still exist and issue: the failure message says so, the plugin doesn't cancel the order, and the next sync imports it. Private PKI ignores the setting and always uses two calls, because CERTInext rejects an inline CSR on the Private PKI create (HTTP 422). With `V2InlineCsr = false` the plugin creates the order without a CSR and then submits it with `PUT .../csr`, cancelling the orphaned order once if that submit is rejected. That two-call flow fails for a domain the account has already validated: CERTInext reports the order `issued` at create, before any CSR, and then rejects the submit with HTTP 422 "Something went Wrong". A blank CSR is rejected before any CA call.
- **Idempotency.** Order-create, revoke, and cancel calls carry a fresh `Idempotency-Key` UUID. The V2 spec documents that header only for Verify DCV and Domains, as parsed but not yet enforced. On order create, a same-key retry was observed to create a second order behind an HTTP 500, so the plugin never retries an order-create call, and the AnyCA Gateway doesn't retry a timed-out `Enroll`. If an operator resubmits after an order-create error, check the CERTInext portal for an order that was created anyway.
- **Revoked before delivery.** An order CERTInext reports as revoked before any certificate was delivered is returned as failed, never as a revoked record with no certificate.
- **Full certificate chain.** The V2 `/certificate` endpoint returns the leaf in `certificatePem` and intermediates in `chainPem[]`. The plugin concatenates them, leaf first, into one PEM.

### Status Mapping

CERTInext statuses map to the Keyfactor statuses Command understands as follows. This applies to enrollment, synchronization, single-record retrieval, and revocation pre-checks. The status strings are listed under [V2 Order Lifecycle](#v2-order-lifecycle).

| CERTInext | Command status |
|---|---|
| Issued, or expired but not revoked | Issued (an expired certificate stays in inventory) |
| Any pending state (approval, validation, CSR, agreement, documents, `unknown`) | Pending external validation |
| Revoked | Revoked |
| Rejected, cancelled, or an unrecognized status | Failed |

### Revocation

When a certificate is revoked in Keyfactor Command, the plugin verifies the certificate's current state before calling the CERTInext revocation endpoint. This prevents unnecessary API calls for certificates that are already revoked or in a non-revokable state.

```mermaid
sequenceDiagram
    participant CMD as Keyfactor Command
    participant Plugin as CERTInext Plugin
    participant API as CERTInext API

    CMD->>Plugin: Revoke (order number, serial number, reason code)
    Plugin->>Plugin: Log the revocation intent before any API call<br/>(order number, serial, reason)

    Plugin->>API: Retrieve the current order status<br/>(find which product family owns the order)
    API-->>Plugin: Current status

    alt Certificate is already revoked
        Plugin->>Plugin: Log a warning, already revoked
        Plugin-->>CMD: Confirmed revoked, no request sent
    else Certificate is not in an issued state
        Plugin->>Plugin: Log an error, cannot revoke
        Plugin-->>CMD: Error, certificate is not revokable
    else Certificate is issued
        Plugin->>API: Revoke (order number, reason, remarks)
        opt Reason has a substitute and CERTInext rejects it with a 422
            Plugin->>API: Revoke again, once, with the substitute reason
        end
        API-->>Plugin: Revocation confirmed
        Plugin->>Plugin: Log the outcome (order number, serial, reason)
        Plugin-->>CMD: Certificate revoked
    end
```

- **Idempotency.** If Command retries a revocation (for example after a timeout), the plugin sees the certificate is already revoked and returns success without a duplicate request to CERTInext.
- **Audit trail.** The revocation intent is written to the gateway log *before* the API call, so it is recorded even if the call fails.
- **Not revokable.** A 404 from the revoke endpoint means the order was not found or is not in a revokable state. The plugin has already located the order's product family, so it reports that plainly instead of probing the other families.
- **Note field.** CERTInext rejects a semicolon (`;`) in the revoke `note` (audit remarks) with a separate 422, "Invalid Revoke Remarks." Commas, periods, slashes, and parentheses are accepted. The plugin's generated notes avoid semicolons.

#### Revocation Reason Codes

The plugin translates the RFC 5280 code Command supplies into a kebab-case `reason` string.

| Command reason (CRL code) | Sent as | If CERTInext rejects it |
|---|---|---|
| Unspecified (0) | `unspecified` | Rejected; retried once as `cessation-of-operation` |
| Key compromise (1) | `key-compromise` | Accepted |
| CA compromise (2) | `ca-compromise` | Rejected; retried once as `key-compromise` |
| Affiliation changed (3) | `affiliation-changed` | Accepted |
| Superseded (4) | `superseded` | Accepted |
| Cessation of operation (5) | `cessation-of-operation` | Accepted |
| Certificate hold (6) | `certificate-hold` | Rejected; retried once as `cessation-of-operation` |
| Privilege withdrawn (9) | `privilege-withdrawn` | Rejected on SSL/TLS since 2026-11-13 (the 2.0.0 spec no longer lists it); retried once as `cessation-of-operation` |
| AA compromise (10) | `aa-compromise` | Rejected; retried once as `key-compromise` |
| Any other code (for example 8, `removeFromCRL`) | `unspecified` | Same as Unspecified |

- **What CERTInext accepts.** On SSL/TLS: key compromise (1), affiliation changed (3), superseded (4), and cessation of operation (5). Privilege withdrawn (9) was accepted until CERTInext began rejecting it (seen 2026-11-13); the plugin still sends it first, and only a rejection triggers the substitute.
- **Rejection wording.** CERTInext has answered a rejected reason with 422 "Invalid Revoke Reason ID" and, more recently, 422 "Revocation reason {reason} is not allowed." Both trigger the retry.
- **V2 spec versus live behavior.** The 2.0.0 spec's SSL/TLS revoke enum has 9 values: `unspecified`, `key-compromise`, `ca-compromise`, `affiliation-changed`, `superseded`, `cessation-of-operation`, `certificate-hold`, `remove-from-crl`, and `aa-compromise`. It doesn't list `privilege-withdrawn`. Live rejects `unspecified`, `ca-compromise`, `certificate-hold`, and `aa-compromise`, and, since 2026-11-13, `privilege-withdrawn`.
- **Retry rule.** The plugin retries a rejected reason once with the substitute in the table; any other revoke failure is surfaced as-is.
- **Why `cessation-of-operation`.** It substitutes for `unspecified` and `certificate-hold` because neither implies a key compromise, and `key-compromise` carries the V2 spec's Baseline Requirements §4.9.1.1 24-hour CRL-turnaround obligation, which would misrepresent the revoke. `unspecified` is Command's default reason, so it is the most common revoke case. `privilege-withdrawn` gets the same substitute for the same reason.

### Connector Validation

When an administrator saves or edits a CERTInext CA connector in the Keyfactor Command Management Portal, the gateway validates the configuration and performs a live connectivity check.

```mermaid
flowchart TD
    A([Save connector configuration]) --> B{Connector<br/>marked as disabled?}
    B -- Yes --> C(["Saved without validation<br/>Connector will not process requests"])
    B -- No --> D{"ApiUrl present, and https<br/>or a loopback host?"}
    D -- No --> E(["Validation error shown to administrator"])
    D -- Yes --> G{"OAuthClientId, OAuthClientSecret,<br/>and SignerPlace present?"}
    G -- No --> E
    G -- Yes --> I["Build a temporary API client<br/>from the supplied settings"]
    I --> J["Send a test request<br/>(token, then GET /auth/me)"]
    J --> K{API accepted<br/>the credentials?}
    K -- No --> L(["Connection test failed<br/>Check credentials and API URL"])
    K -- Yes --> M(["Connector saved and active"])
```

**Disabled connectors:** setting `Enabled` to `false` allows the connector record to be created and saved before credentials are available. The live connectivity test is skipped, so no credentials are required at save time.

The same https-or-loopback check runs again at gateway startup, so a connector saved with an `http` URL before the check existed fails to start until its URL is corrected.

#### Template validation

When an administrator saves a certificate template, the gateway asks the plugin to validate its product settings:

- an explicit `ProductCode` is optional and isn't checked against the catalog (CERTInext rejects a code it can't use when the order is placed);
- an SSL template's `ProductVariant` must agree with the selected product;
- a Private PKI template needs a Private PKI `ProductVariant`;
- `OrgRepresentative*` parameters must follow CERTInext's rules (OV only, `OrganizationNumber` set, name and email together, a valid email and phone).

Any failure is shown to the administrator with the field to fix.

### API Endpoint Reference

The table below maps each Keyfactor Command operation to the CERTInext API endpoint it calls.

| Operation | V2 endpoint |
|---|---|
| Obtain Bearer token | `POST /oauth/token` |
| Test connection | `GET /api/certinext/v2/auth/me` |
| Create order | `POST /api/certinext/v2/{family}` (carries the CSR inline for SSL/TLS by default, `V2InlineCsr`) |
| Submit CSR | `PUT /api/certinext/v2/{family}/{orderId}/csr` (two-call flow: always for Private PKI, and SSL/TLS with `V2InlineCsr = false`) |
| Check order status | `GET /api/certinext/v2/{family}/{orderId}` |
| Get DCV challenge (SSL/TLS only) | `GET /api/certinext/v2/ssl-certificates/{orderId}/dcv` (with `?domain=` per domain) |
| Verify DCV (SSL/TLS only) | `POST /api/certinext/v2/ssl-certificates/{orderId}/dcv/verify` |
| Download certificate | `GET /api/certinext/v2/{family}/{orderId}/certificate` |
| Reissue (SSL/TLS only) | `POST /api/certinext/v2/ssl-certificates/{orderId}/reissue` |
| Accept the Subscriber Agreement (SSL/TLS only) | `POST /api/certinext/v2/ssl-certificates/{orderId}/agreement` |
| Look up a domain; SSL.com domain DCV | `GET /api/certinext/v2/domains`, `GET /api/certinext/v2/domains/{domainId}/dcv`, `POST /api/certinext/v2/domains/{domainId}/dcv/verify` |
| SSL.com organization validation (OV/EV) | `GET` and `POST /api/certinext/v2/organizations/{orgNumber}/ca-validations/sslcom`, `POST .../sslcom/sync` |
| Revoke certificate | `POST /api/certinext/v2/{family}/{orderId}/revoke` |
| Cancel an orphaned order | `POST /api/certinext/v2/{family}/{orderId}/cancel` |
| List available products | `GET /api/certinext/v2/catalog/products` |
| Synchronize inventory | `GET /api/certinext/v2/reports/orders` (paginated) |

`{family}` is `ssl-certificates`, `private-pki-certificates`, or `signature-certificates`. The plugin finds the family that owns an existing order by tracking it in each family in that order.

{% include 'v1-legacy.md' %}
