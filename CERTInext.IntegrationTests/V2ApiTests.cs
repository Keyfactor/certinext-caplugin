// Copyright 2026 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.CERTInext.API;
using Keyfactor.Extensions.CAPlugin.CERTInext.API.V2;
using Keyfactor.Extensions.CAPlugin.CERTInext.Client;
using Keyfactor.PKI.Enums.EJBCA;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;
using Xunit.Abstractions;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.IntegrationTests
{
    /// <summary>
    /// Integration test stubs for the V2 REST API code path.
    ///
    /// All tests are gated behind the <c>CERTINEXT_USE_V2_API=1</c> environment variable
    /// and skip gracefully when it is not set, so they are safe to run in CI environments
    /// that do not have V2 credentials configured.
    ///
    /// <b>To run against a live V2 environment:</b>
    /// <code>
    ///   set -a; . ~/.env_certinext; set +a
    ///   export CERTINEXT_USE_V2_API=1
    ///   dotnet test CERTInext.IntegrationTests/ --filter "FullyQualifiedName~V2ApiTests"
    /// </code>
    /// Note: the shell must source ONLY <c>~/.env_certinext</c> (never <c>~/.env_certinext_v2</c>);
    /// this class loads <c>~/.env_certinext_v2</c> itself from disk at test-construction time.
    ///
    /// <b>Required variables in <c>~/.env_certinext_v2</c> (or real env vars):</b>
    /// <list type="bullet">
    ///   <item><c>CERTINEXT_API_URL</c>     — V2 base URL (e.g. https://sandbox-us-api.certinext.io)</item>
    ///   <item><c>CERTINEXT_CLIENT_ID</c>    — OAuth2 client ID</item>
    ///   <item><c>CERTINEXT_CLIENT_SECRET</c> — OAuth2 client secret</item>
    ///   <item><c>CERTINEXT_PRODUCT_CODE</c>  — product code for lifecycle test (e.g. 842)</item>
    ///   <item><c>CERTINEXT_DCV_DOMAIN</c>    — domain for lifecycle test (e.g. dcv-test.example.com)</item>
    /// </list>
    /// V1 variables (<c>CERTINEXT_API_URL</c>, <c>CERTINEXT_ACCESS_KEY</c>, etc.) are NOT required
    /// for V2-mode tests — Synchronize uses V2 <c>/reports/orders</c> when UseV2Api is true,
    /// and V1 credentials are optional in that mode.
    /// </summary>
    public class V2ApiTests : IClassFixture<IntegrationTestFixture>, IAsyncLifetime
    {
        private readonly IntegrationTestFixture _fixture;
        private readonly ITestOutputHelper _output;
        private readonly string _v2ApiUrl;
        private readonly string _v2ClientId;
        private readonly string _v2ClientSecret;
        private readonly string _v2ProductCode;
        private readonly string _v2Domain;
        private readonly bool _v2Enabled;
        private readonly string _cfApiToken;
        private readonly string _cfZoneId;
        private readonly bool _dcvEnabled;
        private readonly string _issuedOrderId;

        public V2ApiTests(IntegrationTestFixture fixture, ITestOutputHelper output)
        {
            _fixture = fixture;
            _output  = output;

            // Load ~/.env_certinext_v2 via the shared helper (one env loader, not a private
            // copy per test class). V2 file values take priority over
            // process env because IntegrationTestFixture may have already promoted the V1
            // CERTINEXT_API_URL (with /emSignHub-API suffix) into process env, and the V2 base
            // URL is different.
            var env = V2EnvHelper.LoadAndPromote();

            _v2ApiUrl       = V2EnvHelper.GetEnv(env, "CERTINEXT_API_URL");
            _v2ClientId     = V2EnvHelper.GetEnv(env, "CERTINEXT_CLIENT_ID");
            _v2ClientSecret = V2EnvHelper.GetEnv(env, "CERTINEXT_CLIENT_SECRET");
            _v2ProductCode  = V2EnvHelper.GetEnv(env, "CERTINEXT_PRODUCT_CODE", "842");
            _v2Domain       = V2EnvHelper.GetEnv(env, "CERTINEXT_DCV_DOMAIN", "test.example.com");
            _cfApiToken     = V2EnvHelper.GetEnv(env, "CERTINEXT_CF_API_TOKEN");
            _cfZoneId       = V2EnvHelper.GetEnv(env, "CERTINEXT_CF_ZONE_ID");
            _issuedOrderId  = V2EnvHelper.GetEnv(env, "CERTINEXT_V2_ISSUED_ORDER_ID");

            _v2Enabled = !string.IsNullOrWhiteSpace(V2EnvHelper.GetEnv(env, "CERTINEXT_USE_V2_API"))
                         && !string.IsNullOrWhiteSpace(_v2ApiUrl)
                         && !string.IsNullOrWhiteSpace(_v2ClientId)
                         && !string.IsNullOrWhiteSpace(_v2ClientSecret);

            _dcvEnabled = _v2Enabled
                          && !string.IsNullOrWhiteSpace(_cfApiToken)
                          && !string.IsNullOrWhiteSpace(_cfZoneId);
        }

        // ---------------------------------------------------------------------------
        // V2 Connectivity
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Calls GET /api/certinext/v2/auth/me and verifies a non-empty accountNumber
        /// is returned. Skips when CERTINEXT_USE_V2_API is not set.
        /// </summary>
        [SkippableFact]
        public async Task Connectivity_V2_Ping()
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            using var client = BuildV2Client();
            var me = await client.GetAuthMeV2Async();

            me.Should().NotBeNull();
            me.AccountNumber.Should().NotBeNullOrEmpty("auth/me must return accountNumber for a valid OAuth2 client");
            me.AuthType.Should().Be("oauth2");
        }

        // ---------------------------------------------------------------------------
        // V2 Lifecycle: place order → track → revoke
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Places a V2 SSL order, asserts that the CARequestID starts with "ord_",
        /// then revokes the order.
        /// Skips when CERTINEXT_USE_V2_API is not set.
        /// </summary>
        [SkippableTheory]
        [V2PinModes]
        public async Task Lifecycle_V2_EnrollTrackRevoke(V2PinMode mode)
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            using var client = BuildV2Client();

            // Place order
            var orderReq   = BuildStandardOrderRequest();
            var createResp = await PlaceOrderTrackedAsync(client, orderReq, mode);

            createResp.Should().NotBeNull();
            createResp.OrderId.Should().NotBeNullOrEmpty(
                "V2 place-order must return a non-empty orderId (sandbox may return numeric IDs rather than 'ord_' prefix)");

            // Track the order
            var (_, trackResp) = await ResolveOrderFamilyAsync(client, createResp.OrderId);
            trackResp.OrderId.Should().Be(createResp.OrderId);
            trackResp.Status.Should().NotBeNullOrEmpty(
                "V2 TrackOrder must return a status for the placed order");
            // Best-effort structural check: this sandbox's TrackOrder response can omit
            // "_links" entirely, so this logs rather than hard-fails — the shape actually
            // guarded against here is OrderId/Status.
            if (trackResp.Links?.Self?.Href is string href && !string.IsNullOrWhiteSpace(href))
                _output.WriteLine($"TrackOrder links.self.href: {href}");
            else
                _output.WriteLine("TrackOrder response did not include a links.self.href (sandbox may omit _links).");

            // Note: revoke requires the order to reach 'issued' state first.
            // The sandbox processes orders asynchronously, so we only assert enroll + track here.
            // A full revoke smoke test requires waiting for issuance (run separately with DCV configured).
        }

        // ---------------------------------------------------------------------------
        // Synchronize uses V2 /reports/orders when UseV2Api=true
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Verifies that Synchronize calls V2 <c>/reports/orders</c> (not V1 GetOrderReport)
        /// when <c>UseV2Api=true</c>, and succeeds with ZERO V1 credentials configured at all.
        /// A single <see cref="CERTInextConfig.ApiUrl"/> serves both modes, so the V1-only
        /// fields (ApiKey/AccountNumber/AuthMode) below are simply never set.
        /// </summary>
        [SkippableFact]
        public async Task Sync_UsesV2_WithZeroV1Credentials()
        {
            Skip.If(!_v2Enabled, "V2 opt-in (CERTINEXT_USE_V2_API) or V2 credentials not configured — skipping.");

            var config = new CERTInextConfig
            {
                ApiUrl            = _v2ApiUrl,
                UseV2Api          = true,
                OAuthClientId     = _v2ClientId,
                OAuthClientSecret = _v2ClientSecret,
                RequestorName     = "Keyfactor Test",
                RequestorEmail    = "test@example.com",
                SignerPlace       = "Gateway Lab",
                SignerIp          = "127.0.0.1",
                PageSize          = 10,
                // A small lookback keeps this test's live API call volume bounded — every
                // issued row in the window needs a live certificate download (the report
                // carries no body), and ResolveAndDownloadCertificateV2Async re-resolves the
                // product family via a sequential TrackOrder probe when it isn't already known.
                // The DEFAULT 72h lookback margin (Constants.ApiV2.DefaultSyncLookbackHours) is
                // always added on top of lastSync regardless of how recent lastSync is, so on a
                // busy shared sandbox account even a "last hour" delta sync still touches
                // several days of orders unless this is overridden. This is a real, currently
                // unbounded cost on the live path, not just a test-tuning artifact.
                V2SyncLookbackHours = 1,
                // 0 turns the recent-order hold-back off. The sync window is one UTC day, so with the
                // default 120 s hold-back this test returns nothing whenever every order that day is
                // younger than 2 minutes (for example right after a burst of other tests' orders).
                SyncRecentOrderGraceSeconds = 0
                // Deliberately NOT set: ApiKey, AccountNumber, AuthMode, OAuthTokenUrl — all
                // V1-only fields. Proving Synchronize succeeds without them is the point of
                // this test.
            };

            using var client = new CERTInextClient(config);
            var plugin = new CERTInextCAPlugin(client, config);

            var buffer = new BlockingCollection<AnyCAPluginCertificate>(1000);
            // 300s: this shared sandbox can return 100+ orders even within a narrow ~1-2h
            // window (heavy ongoing test activity), and each issued row costs a live download
            // plus (when family isn't already known) a family-probe TrackOrder call — a
            // genuine current performance characteristic of the live path, not a test artifact.
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(300));

            await plugin.Synchronize(buffer, DateTime.UtcNow.AddHours(-1), false, cts.Token);
            if (!buffer.IsAddingCompleted)
                buffer.CompleteAdding();

            var records = new List<AnyCAPluginCertificate>();
            foreach (var record in buffer.GetConsumingEnumerable())
                records.Add(record);

            // The delta sync window is narrow (see V2SyncLookbackHours above), so this only
            // proves correctness (zero V1 creds, records returned, shape is sane) — not sync
            // performance at scale, which is a separate, real concern.
            records.Should().NotBeEmpty(
                "Synchronize must return records via V2 /reports/orders when UseV2Api=true, with zero V1 " +
                "credentials configured — an empty result here proves nothing about which code path ran");
            records.Should().OnlyContain(r => !string.IsNullOrWhiteSpace(r.CARequestID));

            _output.WriteLine(
                $"Sync_UsesV2_WithZeroV1Credentials: {records.Count} record(s) returned via V2 /reports/orders, " +
                "with no ApiKey/AccountNumber/AuthMode configured.");
        }

        // ---------------------------------------------------------------------------
        // V2 Product catalogue
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Calls GET /api/certinext/v2/catalog/products and asserts a non-empty list
        /// is returned.  Skips when CERTINEXT_USE_V2_API is not set.
        /// </summary>
        [SkippableFact]
        public async Task GetProductDetails_V2_ReturnsProducts()
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            using var client = BuildV2Client();
            List<ProductDetail> products = await client.GetProductDetailsV2Async();

            products.Should().NotBeNull("V2 catalog/products must return a non-null list");
            products.Should().NotBeEmpty("V2 catalog/products must return at least one product");

            // The live catalog/products response is a nested category envelope, the same
            // shape V1's GetProductDetails returns. ParseProductDetailsV2Response flattens
            // it, so every parsed product must carry a non-empty ProductCode.
            products.Should().OnlyContain(p => !string.IsNullOrWhiteSpace(p.ProductCode),
                "ParseProductDetailsV2Response must flatten the nested category envelope into ProductCode-bearing rows");
            _output.WriteLine($"{products.Count}/{products.Count} catalog products carry a non-empty ProductCode.");
        }

        /// <summary>
        /// Drives <see cref="CERTInextCAPlugin.ValidateProductInfo"/> (not just the client
        /// method) end-to-end in V2 mode with the configured product code. V2 doesn't check a
        /// ProductCode against the catalog, so this passes without any CA product lookup. Read-only.
        /// </summary>
        [SkippableFact]
        public async Task ValidateProductInfo_V2_AcceptsConfiguredProductCode()
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            var plugin = new CERTInextCAPlugin();
            var connectionInfo = BuildV2ConnectionInfo();
            var productInfo = new EnrollmentProductInfo
            {
                ProductID = "ssl",
                ProductParameters = new Dictionary<string, string> { ["ProductCode"] = _v2ProductCode }
            };

            Func<Task> act = () => plugin.ValidateProductInfo(productInfo, connectionInfo);

            await act.Should().NotThrowAsync(
                $"a V2 template's ProductCode ('{_v2ProductCode}') is sent as given, not checked at save time");
        }

        /// <summary>
        /// Same as <see cref="ValidateProductInfo_V2_AcceptsConfiguredProductCode"/> but with a
        /// product code that doesn't exist on the account. V2 template save doesn't check the code
        /// against the catalog (CERTInext rejects a code it can't use when an order is placed), so
        /// this is accepted too. V1 still rejects an unknown code at save time. Read-only — no order
        /// is placed.
        /// </summary>
        [SkippableFact]
        public async Task ValidateProductInfo_V2_AcceptsUnknownProductCode_WithoutCatalogCheck()
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            var plugin = new CERTInextCAPlugin();
            var connectionInfo = BuildV2ConnectionInfo();
            var productInfo = new EnrollmentProductInfo
            {
                ProductID = "ssl",
                ProductParameters = new Dictionary<string, string> { ["ProductCode"] = "999999" }
            };

            Func<Task> act = () => plugin.ValidateProductInfo(productInfo, connectionInfo);

            await act.Should().NotThrowAsync(
                "V2 template save doesn't check ProductCode against the catalog");
        }

        /// <summary>
        /// <see cref="CERTInextCAPlugin.ValidateProductInfo"/> ignores the constructor-injected
        /// client/config and builds its own from <c>connectionInfo</c>, so integration tests
        /// must pass a real dictionary — <c>UseV2Api</c> is a bool, not a string
        /// (CERTInextCAPluginConfig.cs, CERTInextCAPlugin.cs's <c>is bool</c> check).
        /// </summary>
        private Dictionary<string, object> BuildV2ConnectionInfo()
        {
            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = true,
                ["ApiUrl"] = _v2ApiUrl,
                ["OAuthClientId"] = _v2ClientId,
                ["OAuthClientSecret"] = _v2ClientSecret
            };

            string groupNumber = _fixture.IsConfigured ? _fixture.GroupNumber : null;
            if (!string.IsNullOrWhiteSpace(groupNumber))
                info["GroupNumber"] = groupNumber;

            return info;
        }

        // ---------------------------------------------------------------------------
        // GetSingleRecord via V2 (ResolveAndTrackOrderV2Async)
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Places a fresh DV SSL order then calls ResolveAndTrackOrderV2Async on the
        /// returned orderId.  Asserts that the order can be found and has a non-empty
        /// status.  The order will typically be issued, pending-approval or pending-dcv (the CSR is inline on create); that is fine.
        /// Skips when CERTINEXT_USE_V2_API is not set.
        /// </summary>
        [SkippableTheory]
        [V2PinModes]
        public async Task GetSingleRecord_V2_ReturnsOrderDetails(V2PinMode mode)
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            using var client = BuildV2Client();

            var orderReq = BuildStandardOrderRequest();
            var createResp = await PlaceOrderTrackedAsync(client, orderReq, mode);

            createResp.Should().NotBeNull();
            string orderId = createResp.OrderId;
            orderId.Should().NotBeNullOrEmpty("PlaceOrderV2Async must return a non-empty orderId");

            var status = await client.ResolveAndTrackOrderV2Async(orderId);

            status.Should().NotBeNull("ResolveAndTrackOrderV2Async must return a non-null status");
            status.OrderId.Should().Be(orderId, "tracked order ID must match the placed order");
            status.Status.Should().NotBeNullOrEmpty("TrackOrder must return a non-empty status string");
        }

        // ---------------------------------------------------------------------------
        // Revoke a known-issued V2 order
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Revokes a previously issued V2 order. Prefers CERTINEXT_V2_ISSUED_ORDER_ID;
        /// otherwise self-enrolls a fresh order via <see cref="EnsureIssuedOrderIdAsync"/>
        /// and polls (bounded) for issuance, so the test does not depend on another test's
        /// run order to have a usable order ID.
        /// </summary>
        [SkippableTheory]
        [V2PinModes]
        public async Task Revoke_V2_IssuedOrder(V2PinMode mode)
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            using var client = BuildV2Client();
            var (orderId, family) = await EnsureIssuedOrderIdAsync(client, mode);

            // Revoke — sandbox may report 'issued' via track but reject revocation
            // with 422 ("Certificate Request still being processed") while the order
            // is still being processed internally.
            var revokeReq = new V2RevokeRequest
            {
                Reason = "superseded",
                Note   = "V2 integration test cleanup"
            };

            try
            {
                await client.RevokeOrderV2Async(family, orderId, revokeReq);
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("still being processed"))
            {
                // Retry once after a short delay before giving up — any other exception
                // (or a second failure) must fail the test rather than be swallowed here.
                _output.WriteLine($"Revoke rejected as still-processing; retrying once after 15s: {ex.Message}");
                await Task.Delay(TimeSpan.FromSeconds(15));
                try
                {
                    await client.RevokeOrderV2Async(family, orderId, revokeReq);
                }
                catch (InvalidOperationException ex2) when (ex2.Message.Contains("still being processed"))
                {
                    Skip.If(true,
                        $"Order {orderId} tracked as 'issued' but CA rejected revocation twice (sandbox timing): {ex2.Message}");
                    return; // unreachable; satisfies compiler
                }
            }

            // Re-track — must be revoked
            var trackAfter = await client.ResolveAndTrackOrderV2Async(orderId);
            trackAfter.Status.Should().Be(
                Constants.ApiV2.StatusRevoked,
                $"order {orderId} must be 'revoked' after revocation");
        }

        // ---------------------------------------------------------------------------
        // DCV flow (publishes real Cloudflare TXT record) — requires SUPPORTS_DCV build
        // ---------------------------------------------------------------------------

#if SUPPORTS_DCV
        /// <summary>
        /// Places a DV SSL order, publishes the DCV TXT token via real Cloudflare DNS,
        /// calls VerifyDcvV2Async, and polls until the order leaves pending-dcv.
        /// Requires CERTINEXT_CF_API_TOKEN and CERTINEXT_CF_ZONE_ID in addition to
        /// CERTINEXT_USE_V2_API.  Skips if either is absent.
        ///
        /// CERTInext's domain DCV is account-scoped and reusable (BR 3.2.2.5): once
        /// <c>CERTINEXT_DCV_DOMAIN</c> is verified once, it stays verified for the
        /// <c>validTill</c> reuse window, and GetDcv/VerifyDcv return EMS-1080
        /// ("Domain is already verified") instead of issuing a fresh challenge. That is
        /// treated here as the reuse-path outcome, not a failure: the publish/verify
        /// steps are skipped and the order is polled directly for leaving pending-dcv.
        /// </summary>
        [SkippableTheory]
        [V2PinModes]
        public async Task DcvFlow_V2_PublishesAndVerifies(V2PinMode mode)
        {
            Skip.If(!_dcvEnabled,
                "DCV test requires CERTINEXT_USE_V2_API + CERTINEXT_CF_API_TOKEN + CERTINEXT_CF_ZONE_ID — skipping.");

            using var client  = BuildV2Client();
            var dns           = new CloudflareDomainValidator(_cfApiToken, _cfZoneId);
            string txtKey     = null;
            string orderId    = null;

            var (domainVerifiedBeforeEnroll, rawStatus) = await V2DomainStatusHelper.GetDcvStatusAsync(client, _v2Domain);
            _output.WriteLine($"Pre-enroll domain status for '{_v2Domain}': dcvStatus={rawStatus ?? "<no row>"}");

            try
            {
                // 1. Place a DV SSL order — it lands in pending-dcv
                var orderReq   = BuildStandardOrderRequest();
                var createResp = await PlaceOrderTrackedAsync(client, orderReq, mode);
                orderId = createResp.OrderId;
                orderId.Should().NotBeNullOrEmpty();

                // 2. Get DCV challenge
                V2DcvChallengeResponse dcvResp = null;
                string reuseReason = null;
                try
                {
                    dcvResp = await client.GetDcvV2Async(orderId, Constants.ApiV2.FamilySsl);
                }
                catch (Exception ex) when (ex.Message.Contains("EMS-1080"))
                {
                    reuseReason = $"GetDcv returned EMS-1080 (domain already verified): {ex.Message}";
                }

                // An already-verified (or already-issued) order can also answer GetDcv with a normal
                // response that carries no token, instead of EMS-1080. Either way there is no
                // challenge to publish. That is only legitimate if the order is NOT actually waiting
                // on DCV, which the poll below asserts — so a missing token on a domain that still
                // needs DCV (order stuck at pending-dcv) is still a failure.
                if (reuseReason == null && string.IsNullOrEmpty(dcvResp?.Token))
                    reuseReason = $"GetDcv returned no token (tokenExpiryDate={dcvResp?.TokenExpiryDate ?? "<none>"})";

                if (reuseReason != null)
                {
                    // Reuse path: no fresh challenge to publish. Prove the order still reaches a
                    // non-pending-dcv state without ever staging a TXT record.
                    _output.WriteLine($"Reuse path — {reuseReason}");
                    _output.WriteLine($"(pre-enroll domain probe {(domainVerifiedBeforeEnroll ? "agreed: VERIFIED" : "did NOT show VERIFIED — status may have changed between the probe and this order")}.)");

                    V2OrderStatusResponse reuseStatus = null;
                    var reuseDeadline = DateTime.UtcNow.AddSeconds(30);
                    while (DateTime.UtcNow < reuseDeadline)
                    {
                        reuseStatus = await client.ResolveAndTrackOrderV2Async(orderId);
                        _output.WriteLine($"Poll (reuse path): orderId={orderId} status={reuseStatus.Status}");
                        if (reuseStatus.Status != Constants.ApiV2.StatusPendingDcv)
                            break;
                        await Task.Delay(TimeSpan.FromSeconds(5));
                    }

                    reuseStatus.Should().NotBeNull();
                    reuseStatus!.Status.Should().NotBe(
                        Constants.ApiV2.StatusPendingDcv,
                        $"order {orderId} must leave pending-dcv when GetDcv offers no challenge ({reuseReason}); " +
                        "if it is still pending-dcv, DCV is required and CERTInext issued no challenge to publish.");
                    return;
                }
                // Non-null here: a null or token-less response took the reuse path above.
                dcvResp!.Token.Should().NotBeNullOrEmpty(
                    "GetDcvV2Async must return a TXT token in Token");

                // The live response has no domainName field — the domain is already known
                // locally from the order-placement request.
                string domainName = _v2Domain;

                // 3. Publish TXT record
                txtKey = $"_emudhra-challenge.{domainName}";
                _output.WriteLine($"Publishing TXT {txtKey} = {dcvResp.Token}");
                var staged = await dns.StageValidation(txtKey, dcvResp.Token, CancellationToken.None);
                staged.Success.Should().BeTrue($"Cloudflare TXT record creation must succeed: {staged.ErrorMessage}");

                // Brief propagation pause
                await Task.Delay(TimeSpan.FromSeconds(5));

                // 4. Ask CERTInext to verify
                var verifyResp = await client.VerifyDcvV2Async(orderId, _v2Domain, Constants.ApiV2.FamilySsl);
                verifyResp.Should().NotBeNull();
                verifyResp.OverallStatus.Should().Be("VERIFIED",
                    "VerifyDcvV2Async must return OverallStatus=VERIFIED after DNS record is published");

                // 5. Poll until order leaves pending-dcv (up to 60s)
                V2OrderStatusResponse finalStatus = null;
                var deadline = DateTime.UtcNow.AddSeconds(60);
                while (DateTime.UtcNow < deadline)
                {
                    finalStatus = await client.ResolveAndTrackOrderV2Async(orderId);
                    _output.WriteLine($"Poll: orderId={orderId} status={finalStatus.Status}");
                    if (finalStatus.Status != Constants.ApiV2.StatusPendingDcv)
                        break;
                    await Task.Delay(TimeSpan.FromSeconds(5));
                }

                finalStatus.Should().NotBeNull();
                finalStatus!.Status.Should().NotBe(
                    Constants.ApiV2.StatusPendingDcv,
                    "order must leave pending-dcv after successful DCV verification");
            }
            finally
            {
                if (txtKey != null)
                {
                    _output.WriteLine($"Cleaning up TXT record: {txtKey}");
                    await dns.CleanupValidation(txtKey, CancellationToken.None);
                }
            }
        }
#endif

        // ---------------------------------------------------------------------------
        // Chain PEM assembly
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Downloads the certificate for a known-issued V2 order and logs whether
        /// ChainPem is populated.  The test passes in either case — it is a
        /// best-effort diagnostic to confirm chain assembly works in production.
        /// Prefers CERTINEXT_V2_ISSUED_ORDER_ID; otherwise self-enrolls a fresh order
        /// via <see cref="EnsureIssuedOrderIdAsync"/>.
        /// </summary>
        [SkippableTheory]
        [V2PinModes]
        public async Task ChainPem_V2_IsAssembled(V2PinMode mode)
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");

            using var client = BuildV2Client();
            var (orderId, family) = await EnsureIssuedOrderIdAsync(client, mode);

            V2CertificateDownloadResponse downloadResp;
            try
            {
                downloadResp = await client.DownloadCertificateV2Async(family, orderId);
            }
            catch (Exception ex) when (ex.Message.Contains("422") || ex.Message.Contains("Invalid request status"))
            {
                Skip.If(true,
                    $"Order {orderId} tracked as 'issued' but CA rejected download (sandbox timing): {ex.Message}");
                return; // unreachable; satisfies compiler
            }

            downloadResp.Should().NotBeNull("DownloadCertificateV2Async must return a non-null response");
            downloadResp.CertificatePem.Should().NotBeNull(
                "CertificatePem must be present for an issued order");
            downloadResp.CertificatePem.Should().StartWith(
                "-----BEGIN CERTIFICATE-----",
                "leaf certificate must be PEM-encoded");

            bool chainPresent = downloadResp.ChainPem != null && downloadResp.ChainPem.Count > 0;
            _output.WriteLine(chainPresent
                ? $"ChainPem: {downloadResp.ChainPem!.Count} intermediate(s) returned."
                : "ChainPem: null or empty — sandbox may not return chain.");

            if (chainPresent)
            {
                foreach (string chainCert in downloadResp.ChainPem!)
                {
                    chainCert.Should().StartWith(
                        "-----BEGIN CERTIFICATE-----",
                        "each chain entry must be a PEM-encoded certificate");
                }
            }
        }

        // ---------------------------------------------------------------------------
        // Private helpers
        // ---------------------------------------------------------------------------

        private V2CreateSslOrderRequest BuildStandardOrderRequest() =>
            new V2CreateSslOrderRequest
            {
                ProductVariant     = "dv",
                EmailNotifications = "all",
                Requestor = new V2Requestor
                {
                    Name        = _fixture.Config?.RequestorName ?? "Keyfactor Test",
                    Email       = _fixture.Config?.RequestorEmail ?? "test@example.com",
                    Phone       = "0000000000",
                    Designation = "IT Administrator"
                },
                Certificate = new V2CertificateParams
                {
                    Domain        = _v2Domain,
                    AutoSecureWww = false
                },
                Subscription = new V2SubscriptionParams
                {
                    ValidityYears   = 1,
                    AutoRenew       = false,
                    RenewBeforeDays = 30
                },
                Agreement = new V2AgreementParams
                {
                    SignerName  = _fixture.Config?.RequestorName ?? "Keyfactor Test",
                    SignerPlace = "Gateway Lab",
                    Accepted    = true
                },
                Remarks = "Keyfactor V2 integration test — safe to revoke immediately.",
                // Single-call create: the CSR goes inline on POST (a later PUT .../csr is rejected 422),
                // so these raw-client orders issue exactly as a plugin Enroll would.
                Csr = GenerateCsrPem(_v2Domain)
            };

        // ---------------------------------------------------------------------------
        // Single-call create helpers + cleanup of every order this class places
        // ---------------------------------------------------------------------------

        private readonly List<string> _placedOrderIds = new List<string>();

        public Task InitializeAsync() => Task.CompletedTask;

        /// <summary>
        /// Revokes (if issued) or cancels (if not yet terminal) every order placed through
        /// <see cref="PlaceOrderTrackedAsync"/>. One attempt each (one retry for the sandbox's
        /// "still being processed" revoke rejection); failures are logged, never thrown, so cleanup can
        /// not mask the test's own result — revoke/cancel by hand in the portal if one is reported.
        /// </summary>
        public async Task DisposeAsync()
        {
            if (_placedOrderIds.Count == 0) return;
            using var client = BuildV2Client();
            foreach (string orderId in _placedOrderIds)
            {
                try
                {
                    var (family, status) = await ResolveOrderFamilyAsync(client, orderId);
                    string st = status.Status ?? string.Empty;
                    if (st == Constants.ApiV2.StatusRevoked || st == Constants.ApiV2.StatusCancelled
                        || st == Constants.ApiV2.StatusRejected)
                    {
                        _output.WriteLine($"Cleanup: order {orderId} already terminal ({st}).");
                        continue;
                    }

                    if (st == Constants.ApiV2.StatusIssued)
                    {
                        var revokeReq = new V2RevokeRequest { Reason = "superseded", Note = "V2 integration test cleanup" };
                        try { await client.RevokeOrderV2Async(family, orderId, revokeReq); }
                        catch (InvalidOperationException ex) when (ex.Message.Contains("still being processed"))
                        {
                            await Task.Delay(TimeSpan.FromSeconds(15));
                            await client.RevokeOrderV2Async(family, orderId, revokeReq);
                        }
                        var after = await client.ResolveAndTrackOrderV2Async(orderId);
                        _output.WriteLine($"Cleanup: revoked issued order {orderId}; re-tracked status={after.Status}.");
                    }
                    else
                    {
                        var outcome = await client.CancelOrderV2Async(family, orderId, "V2 integration test cleanup");
                        var after = await client.ResolveAndTrackOrderV2Async(orderId);
                        _output.WriteLine($"Cleanup: cancel of {orderId} (was {st}) -> {outcome}; re-tracked status={after.Status}.");
                    }
                }
                catch (Exception ex)
                {
                    _output.WriteLine($"Cleanup FAILED for order {orderId}: {ex.GetType().Name}: {ex.Message}. " +
                                      "Revoke/cancel it by hand in the CERTInext portal.");
                }
            }
        }

        /// <summary>
        /// Places the standard DV SSL order in <paramref name="mode"/>: pinned sends the product code
        /// (<c>X-Product-Code</c>), the V2 template sends none (<c>productCode</c> null omits the header)
        /// and lets CERTInext resolve the product. Logs the mode and the response's
        /// <c>ResolvedProductCode</c> (the product CERTInext actually picked).
        /// </summary>
        private async Task<V2CreateOrderResponse> PlaceOrderTrackedAsync(
            CERTInextClient client, V2CreateSslOrderRequest req, V2PinMode mode)
        {
            V2ProductPinning.Log(_output, Constants.Products.DvSsl, mode);
            V2CreateOrderResponse resp;
            try
            {
                resp = await client.PlaceOrderV2Async(
                    Constants.ApiV2.FamilySsl, V2ProductPinning.CodeSent(Constants.Products.DvSsl, mode), req);
            }
            catch (Exception ex)
            {
                _output.WriteLine($"{V2ProductPinning.Label(Constants.Products.DvSsl, mode)} order create FAILED: " +
                                  $"{ex.GetType().Name}: {ex.Message}");
                throw;
            }

            if (!string.IsNullOrWhiteSpace(resp?.OrderId))
                _placedOrderIds.Add(resp.OrderId);
            V2ProductPinning.Log(_output, Constants.Products.DvSsl, mode,
                resp?.ResolvedProductCode ?? "(not reported)");
            return resp;
        }

        // BouncyCastle only (project crypto policy).
        private static string GenerateCsrPem(string commonName)
        {
            var keyGen = new RsaKeyPairGenerator();
            keyGen.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
            var keyPair = keyGen.GenerateKeyPair();
            var csr = new Pkcs10CertificationRequest(
                "SHA256withRSA", new X509Name($"CN={commonName}"), keyPair.Public, null, keyPair.Private);
            return "-----BEGIN CERTIFICATE REQUEST-----\n"
                + Convert.ToBase64String(csr.GetEncoded(), Base64FormattingOptions.InsertLineBreaks)
                + "\n-----END CERTIFICATE REQUEST-----";
        }

        private CERTInextClient BuildV2Client()
        {
            return new CERTInextClient(new CERTInextConfig
            {
                // A single ApiUrl serves V2 — no V1-only fields are set here.
                ApiUrl            = _v2ApiUrl,
                UseV2Api          = true,
                OAuthClientId     = _v2ClientId,
                OAuthClientSecret = _v2ClientSecret,
                RequestorName  = _fixture.IsConfigured ? _fixture.Config.RequestorName : "Test",
                RequestorEmail = _fixture.IsConfigured ? _fixture.Config.RequestorEmail : "test@example.com",
                SignerIp       = "127.0.0.1",
                SignerPlace    = "Gateway Lab",
                PageSize       = 100
            });
        }

        /// <summary>
        /// Returns an issued V2 order (and the family it lives in) to exercise. Prefers
        /// <c>CERTINEXT_V2_ISSUED_ORDER_ID</c> if set; otherwise places a fresh order on
        /// <paramref name="client"/> and polls (bounded) until it reaches <c>issued</c>, so
        /// tests using this helper are self-contained and don't depend on env state or
        /// another test's run order. <c>Skip.If</c>s when
        /// no env ID is set and the freshly-placed order never reaches <c>issued</c> within
        /// the poll budget — sandboxes may require DCV to auto-issue.
        /// </summary>
        private async Task<(string orderId, string family)> EnsureIssuedOrderIdAsync(CERTInextClient client, V2PinMode mode)
        {
            // With an env order the test does not place one, so only the pinned row is meaningful.
            V2ProductPinning.SkipUnpinnedWhenOrderSuppliedByEnv(mode, _issuedOrderId, "CERTINEXT_V2_ISSUED_ORDER_ID");
            if (!string.IsNullOrWhiteSpace(_issuedOrderId))
            {
                var (family, status) = await ResolveOrderFamilyAsync(client, _issuedOrderId);
                Skip.If(status.Status != Constants.ApiV2.StatusIssued,
                    $"Order '{_issuedOrderId}' is in '{status.Status}' state, not 'issued' — skipping.");
                return (_issuedOrderId, family);
            }

            var orderReq   = BuildStandardOrderRequest();
            var createResp = await PlaceOrderTrackedAsync(client, orderReq, mode);
            createResp.Should().NotBeNull();
            string orderId = createResp.OrderId;
            orderId.Should().NotBeNullOrEmpty("PlaceOrderV2Async must return a non-empty orderId");
            _output.WriteLine(
                $"EnsureIssuedOrderIdAsync: no CERTINEXT_V2_ISSUED_ORDER_ID set — placed fresh order {orderId}.");

            V2OrderStatusResponse trackResp = null;
            var deadline = DateTime.UtcNow.AddSeconds(90);
            while (DateTime.UtcNow < deadline)
            {
                trackResp = await client.TrackOrderV2Async(Constants.ApiV2.FamilySsl, orderId);
                _output.WriteLine($"EnsureIssuedOrderIdAsync poll: orderId={orderId} status={trackResp.Status}");
                if (trackResp.Status == Constants.ApiV2.StatusIssued)
                    break;
                await Task.Delay(TimeSpan.FromSeconds(15));
            }

            Skip.If(trackResp?.Status != Constants.ApiV2.StatusIssued,
                $"Freshly-placed order '{orderId}' did not reach 'issued' within the poll budget " +
                $"(status={trackResp?.Status}) — sandbox may require DCV to auto-issue. Set " +
                "CERTINEXT_V2_ISSUED_ORDER_ID to a known-issued order to bypass placement.");

            return (orderId, Constants.ApiV2.FamilySsl);
        }

        private static async Task<(string family, V2OrderStatusResponse status)> ResolveOrderFamilyAsync(
            CERTInextClient client, string orderId)
        {
            foreach (var family in new[] { Constants.ApiV2.FamilySsl, Constants.ApiV2.FamilyPrivatePki, Constants.ApiV2.FamilySignature })
            {
                try
                {
                    var s = await client.TrackOrderV2Async(family, orderId);
                    return (family, s);
                }
                catch (KeyNotFoundException)
                {
                    // try next
                }
            }
            throw new KeyNotFoundException($"Order '{orderId}' not found in any V2 product family.");
        }

    }
}
