// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.CERTInext.API;
using Keyfactor.Extensions.CAPlugin.CERTInext.Client;
using Keyfactor.PKI.Enums.EJBCA;
using Moq;
using WireMock.RequestBuilders;
using WireMock.ResponseBuilders;
using WireMock.Server;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Tests
{
    /// <summary>
    /// Unit tests for <see cref="CERTInextCAPlugin"/> IAnyCAPlugin logic.
    /// <see cref="ICERTInextClient"/> is mocked with Moq so no network calls are made.
    /// </summary>
    public class CERTInextCAPluginTests
    {
        // ---------------------------------------------------------------------------
        // Helpers
        // ---------------------------------------------------------------------------

        // Pickup is disabled by default in the broad fixture (PickupRetries=0) — mirroring how
        // DcvConfig defaults its wait budgets to 0 — so tests that don't care about the
        // synchronous pickup don't pay its real Task.Delay-based poll. Tests that DO exercise
        // pickup opt in via BuildPluginWithPickup.
        private static CERTInextCAPlugin BuildPlugin(ICERTInextClient client) =>
            new CERTInextCAPlugin(client, new CERTInextConfig { UseV2Api = false, PickupRetries = 0 });

        // Pickup-enabled fixture for the synchronous-pickup tests. PickupDelay is clamped to a
        // 1s floor and the loop adds a fixed 5s initial delay, so these tests are intentionally
        // a few seconds each.
        private static CERTInextCAPlugin BuildPluginWithPickup(
            ICERTInextClient client, int retries, int delaySeconds = 1) =>
            new CERTInextCAPlugin(client,
                new CERTInextConfig { UseV2Api = false, PickupRetries = retries, PickupDelayInSeconds = delaySeconds });

        private static Mock<ICERTInextClient> NewMock() => new Mock<ICERTInextClient>(MockBehavior.Strict);

        private static EnrollmentProductInfo MakeProductInfo(
            string profileId = MockCertificateData.ProfileIdTls,
            Dictionary<string, string> extras = null)
        {
            var parameters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["ProfileId"] = profileId
            };
            if (extras != null)
                foreach (var kv in extras)
                    parameters[kv.Key] = kv.Value;

            return new EnrollmentProductInfo
            {
                ProductID = profileId,
                ProductParameters = parameters
            };
        }

        /// <summary>Builds an async enumerable from a list for use in Moq setups.</summary>
        private static async IAsyncEnumerable<LegacyGetCertificateResponse> AsyncEnum(
            IEnumerable<LegacyGetCertificateResponse> items)
        {
            foreach (var item in items)
            {
                await Task.Yield();
                yield return item;
            }
        }

        // ---------------------------------------------------------------------------
        // Ping
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Ping_Succeeds_WhenClientPingAsyncDoesNotThrow()
        {
            var mock = NewMock();
            mock.Setup(c => c.PingAsync(It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            var plugin = BuildPlugin(mock.Object);

            await plugin.Ping();

            mock.Verify(c => c.PingAsync(It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Ping_Rethrows_WhenClientPingThrows()
        {
            var mock = NewMock();
            mock.Setup(c => c.PingAsync(It.IsAny<CancellationToken>()))
                .ThrowsAsync(new Exception("Connection refused"));

            var plugin = BuildPlugin(mock.Object);

            Func<Task> act = () => plugin.Ping();

            await act.Should().ThrowAsync<Exception>()
                .WithMessage("*CERTInext*Connection refused*");
        }

        // ---------------------------------------------------------------------------
        // GetProductIds
        // ---------------------------------------------------------------------------

        [Fact]
        public void GetProductIds_ReturnsStaticProductList()
        {
            // GetProductIds returns a hardcoded static list — no API call is made.
            // The list is static because IAnyCAPlugin.GetProductIds() is synchronous and
            // the doc-tool requires a known list at reflection time.
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);
            var ids = plugin.GetProductIds();

            ids.Should().NotBeEmpty();
            ids.Should().Contain(Constants.Products.DvSsl);
            ids.Should().Contain(Constants.Products.OvSsl);
            ids.Should().Contain(Constants.Products.EvSsl);
            // Ten products total (DV/OV/EV × single/wildcard/UCC variants)
            ids.Should().HaveCount(10);
            mock.VerifyNoOtherCalls();
        }

        // ---------------------------------------------------------------------------
        // ValidateCAConnectionInfo
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenApiUrlMissing()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["AuthMode"] = "ApiKey",
                ["ApiKey"] = "some-key"
                // No ApiUrl
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*ApiUrl*required*");
        }

        [Theory]
        [InlineData("_emsign-validation.{0}", true)]   // the default
        [InlineData("_acme.{0}.", true)]
        [InlineData("", true)]                          // blank falls back to the default
        [InlineData("   ", true)]
        [InlineData(null, true)]
        [InlineData("_x.{domain}", false)]
        [InlineData("_x.{", false)]
        [InlineData("_x.{1}", false)]
        [InlineData("_x.{0}.{1}", false)]
        [InlineData("_x.example.com", false)]          // no placeholder
        [InlineData("_x.{0}}", false)]
        public void IsValidDcvTxtRecordTemplate_Cases(string template, bool expected)
        {
            CERTInextCAPlugin.IsValidDcvTxtRecordTemplate(template).Should().Be(expected);
        }

        [Theory]
        [InlineData("_x.{domain}")]
        [InlineData("_x.{")]
        [InlineData("_x.{1}")]
        [InlineData("_x.example.com")]
        public async Task ValidateCAConnectionInfo_Throws_WhenDcvTxtRecordTemplateIsMalformed(string template)
        {
            var plugin = BuildPlugin(NewMock().Object);
            var info = new Dictionary<string, object>
            {
                ["AuthMode"] = "ApiKey",
                ["ApiKey"] = "some-key",
                ["DcvTxtRecordTemplate"] = template
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*'DcvTxtRecordTemplate' must be a .NET format string that uses {0} for the domain name.*");
        }

        [Theory]
        [InlineData("_emsign-validation.{0}")]
        [InlineData("")]
        public async Task ValidateCAConnectionInfo_AcceptsValidOrBlankDcvTxtRecordTemplate(string template)
        {
            // ApiUrl is missing so validation still fails, but not on the template.
            var plugin = BuildPlugin(NewMock().Object);
            var info = new Dictionary<string, object>
            {
                ["AuthMode"] = "ApiKey",
                ["ApiKey"] = "some-key",
                ["DcvTxtRecordTemplate"] = template
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            var ex = await act.Should().ThrowAsync<AnyCAValidationException>();
            ex.Which.Message.Should().NotContain("DcvTxtRecordTemplate");
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenApiUrlIsNotUri()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "not-a-url",
                ["AuthMode"] = "ApiKey",
                ["ApiKey"] = "some-key"
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*valid absolute URI*");
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenApiUrlIsHttp_NonLoopback()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "http://ca.example.com",
                ["AuthMode"] = "ApiKey",
                ["ApiKey"] = "some-key"
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*ApiUrl*https*");
        }

        [Theory]
        [InlineData("http://localhost:8080")]
        [InlineData("http://127.0.0.1:8080")]
        [InlineData("http://[::1]:8080")]
        public async Task ValidateCAConnectionInfo_AllowsHttp_ForLoopbackHosts(string apiUrl)
        {
            // Loopback http is allowed (e.g. a local WireMock/mock server in tests); this test
            // only confirms the scheme check doesn't reject it — ApiKey mode fails on the next
            // field it's missing (ApiKey), which still proves the ApiUrl check itself passed.
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = apiUrl,
                ["AuthMode"] = "ApiKey",
                ["ApiKey"] = "some-key"
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            // No exception about ApiUrl specifically — any failure must come from the live
            // connectivity check (NewMock's PingAsync is unstubbed under MockBehavior.Strict),
            // not from the https scheme guard.
            var ex = await act.Should().ThrowAsync<Exception>();
            ex.Which.Message.Should().NotContain("ApiUrl");
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenApiKeyMissingForApiKeyMode()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "https://ca.example.com",
                ["AuthMode"] = "ApiKey"
                // No ApiKey
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*ApiKey*required*");
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenAuthModeIsBasicOrOtherUnsupported()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "https://ca.example.com",
                ["AccountNumber"] = "12345",
                ["AuthMode"] = "Basic"
                // Basic auth is not supported by the real CERTInext API
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*AuthMode*must be one of*");
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenOAuthFieldsMissing()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "https://ca.example.com",
                ["AccountNumber"] = "12345",
                ["AuthMode"] = "OAuth"
                // Missing OAuthTokenUrl, OAuthClientId, OAuthClientSecret
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*OAuthTokenUrl*required*");
        }

        // M2 compliance fix: OAuthTokenUrl receives the OAuth client secret on every token
        // refresh (CERTInextClient.GetOrRefreshTokenAsync POSTs it there) — it must be held to
        // the same https-or-loopback rule as ApiUrl, not just a non-empty check.
        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenOAuthTokenUrlIsHttp_NonLoopback()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "https://ca.example.com",
                ["AccountNumber"] = "12345",
                ["AuthMode"] = "OAuth",
                ["OAuthTokenUrl"] = "http://token.example.com",
                ["OAuthClientId"] = "my-client",
                ["OAuthClientSecret"] = "my-secret"
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            var ex = await act.Should().ThrowAsync<AnyCAValidationException>();
            ex.Which.Message.Should().Contain("OAuthTokenUrl").And.Contain("https");
            mock.VerifyNoOtherCalls();
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenOAuthTokenUrlIsNotUri()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "https://ca.example.com",
                ["AccountNumber"] = "12345",
                ["AuthMode"] = "OAuth",
                ["OAuthTokenUrl"] = "not-a-url",
                ["OAuthClientId"] = "my-client",
                ["OAuthClientSecret"] = "my-secret"
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            var ex = await act.Should().ThrowAsync<AnyCAValidationException>();
            ex.Which.Message.Should().Contain("OAuthTokenUrl").And.Contain("valid absolute URI");
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_AllowsHttp_ForLoopbackOAuthTokenUrl()
        {
            // Full round trip through a loopback WireMock server standing in for both the
            // OAuth token endpoint (OAuthTokenUrl is used as-is, no path appended — see
            // CERTInextClient.GetOrRefreshTokenAsync) and the V1 ValidateCredentials ping —
            // proves http-loopback is accepted end to end, not just by the synchronous guard.
            using var server = WireMockServer.Start();
            server
                .Given(Request.Create().WithPath("/").UsingPost())
                .RespondWith(Response.Create()
                    .WithStatusCode(200)
                    .WithHeader("Content-Type", "application/json")
                    .WithBody("{\"access_token\":\"test-token\",\"expires_in\":3600}"));
            server
                .Given(Request.Create().WithPath("/ValidateCredentials").UsingPost())
                .RespondWith(Response.Create()
                    .WithStatusCode(200)
                    .WithHeader("Content-Type", "application/json")
                    .WithBody("{\"meta\":{\"status\":\"1\"}}"));

            var plugin = BuildPlugin(NewMock().Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = server.Urls[0] + "/",
                ["AccountNumber"] = "12345",
                ["AuthMode"] = "OAuth",
                ["OAuthTokenUrl"] = server.Urls[0],
                ["OAuthClientId"] = "my-client",
                ["OAuthClientSecret"] = "my-secret"
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().NotThrowAsync();
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Throws_WhenAuthModeIsInvalid()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "https://ca.example.com",
                ["AuthMode"] = "CertificateBased"
            };

            Func<Task> act = () => plugin.ValidateCAConnectionInfo(info);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*AuthMode*must be one of*");
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_SkipsValidation_WhenDisabled()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var info = new Dictionary<string, object>
            {
                // No ApiUrl, no anything — but Enabled=false should skip all checks
                ["Enabled"] = false
            };

            // Should not throw
            await plugin.ValidateCAConnectionInfo(info);

            mock.VerifyNoOtherCalls();
        }

        // ---------------------------------------------------------------------------
        // ValidateProductInfo
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task ValidateProductInfo_Throws_WhenProfileIdMissing()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            // Empty ProfileId
            var productInfo = new EnrollmentProductInfo
            {
                ProductID = string.Empty,
                ProductParameters = new Dictionary<string, string>()
            };

            var connInfo = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = "https://ca.example.com",
                ["AuthMode"] = "ApiKey",
                ["ApiKey"] = "key"
            };

            Func<Task> act = () => plugin.ValidateProductInfo(productInfo, connInfo);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*ProfileId*required*");
        }

        // ValidateProductInfo builds its own CERTInextClient from connectionInfo (like
        // ValidateCAConnectionInfo) rather than using the Moq-injected client, so these tests
        // need a real WireMock server as ApiUrl.

        [Fact]
        public async Task ValidateProductInfo_V1_Succeeds_WhenProductCodePresent()
        {
            using var server = WireMockServer.Start();
            server
                .Given(Request.Create().WithPath("/GetProductDetails").UsingPost())
                .RespondWith(Response.Create()
                    .WithStatusCode(200)
                    .WithHeader("Content-Type", "application/json")
                    .WithBody(MockCertificateData.GetProductDetailsJson()));

            var plugin = BuildPlugin(NewMock().Object);
            var productInfo = new EnrollmentProductInfo
            {
                ProductID = "ssl",
                ProductParameters = new Dictionary<string, string> { ["ProductCode"] = MockCertificateData.ProfileIdTls }
            };
            var connInfo = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = server.Urls[0],
                ["AuthMode"] = "AccessKey",
                ["ApiKey"] = "key",
                ["AccountNumber"] = "12345"
            };

            Func<Task> act = () => plugin.ValidateProductInfo(productInfo, connInfo);

            await act.Should().NotThrowAsync();
        }

        [Fact]
        public async Task ValidateProductInfo_V1_Throws_WhenProductCodeAbsent()
        {
            using var server = WireMockServer.Start();
            server
                .Given(Request.Create().WithPath("/GetProductDetails").UsingPost())
                .RespondWith(Response.Create()
                    .WithStatusCode(200)
                    .WithHeader("Content-Type", "application/json")
                    .WithBody(MockCertificateData.GetProductDetailsJson()));

            var plugin = BuildPlugin(NewMock().Object);
            var productInfo = new EnrollmentProductInfo
            {
                ProductID = "ssl",
                ProductParameters = new Dictionary<string, string> { ["ProductCode"] = "999999" }
            };
            var connInfo = new Dictionary<string, object>
            {
                ["UseV2Api"] = false,
                ["ApiUrl"] = server.Urls[0],
                ["AuthMode"] = "AccessKey",
                ["ApiKey"] = "key",
                ["AccountNumber"] = "12345"
            };

            Func<Task> act = () => plugin.ValidateProductInfo(productInfo, connInfo);

            await act.Should().ThrowAsync<AnyCAValidationException>()
                .WithMessage("*not found*");
        }

        // ---------------------------------------------------------------------------
        // Enroll — New
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Enroll_New_CallsEnrollAsync_AndReturnsIssuedResult()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.Is<EnrollCertificateRequest>(r => r.ProfileId == MockCertificateData.ProfileIdTls),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse());

            var plugin = BuildPlugin(mock.Object);
            var productInfo = MakeProductInfo(MockCertificateData.ProfileIdTls);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem,
                subject: "CN=test.example.com",
                san: new Dictionary<string, string[]> { ["dns"] = new[] { "test.example.com" } },
                productInfo: productInfo,
                requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            result.Should().NotBeNull();
            result.CARequestID.Should().Be(MockCertificateData.CertId1);
            result.Status.Should().Be((int)EndEntityStatus.GENERATED);
            result.Certificate.Should().Contain("BEGIN CERTIFICATE");

            mock.Verify(c => c.EnrollCertificateAsync(
                It.IsAny<EnrollCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Enroll_New_ReturnsPendingStatus_WhenCaReturnsPendingApproval()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingEnrollResponse());

            var plugin = BuildPlugin(mock.Object);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem,
                subject: "CN=test.example.com",
                san: null,
                productInfo: MakeProductInfo(),
                requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            result.Status.Should().Be((int)EndEntityStatus.EXTERNALVALIDATION);
        }

        [Fact]
        public async Task Enroll_New_ReturnsPendingStatus_WhenCaReportsIssuedButBodyMissing()
        {
            // CERTInext can report an "issued"/auto-approved certificateStatusId before the
            // certificate bytes actually exist — the immediate GetCertificate download fails
            // and the legacy client returns Status="issued" with Certificate=null. Reporting
            // GENERATED with no PEM crashes the gateway framework's PEM parser downstream, so
            // the plugin must demote this to pending rather than trust the raw status string.
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.AutoApprovedNoBodyEnrollResponse());

            var plugin = BuildPluginWithPickup(mock.Object, retries: 0);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem,
                subject: "CN=test.example.com",
                san: null,
                productInfo: MakeProductInfo(),
                requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            result.Status.Should().Be((int)EndEntityStatus.EXTERNALVALIDATION);
            result.Certificate.Should().BeNullOrEmpty();
        }

        // ---------------------------------------------------------------------------
        // Synchronous certificate pickup (Sectigo parity)
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Pickup_Disabled_WhenPickupRetriesZero_ReturnsPendingWithoutPolling()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingEnrollResponse());

            var plugin = BuildPluginWithPickup(mock.Object, retries: 0);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem, subject: "CN=test.example.com", san: null,
                productInfo: MakeProductInfo(), requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            result.Status.Should().Be((int)EndEntityStatus.EXTERNALVALIDATION);
            mock.Verify(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
                Times.Never, "PickupRetries=0 must disable the synchronous pickup poll");
        }

        [Fact]
        public async Task Pickup_ReturnsIssuedCert_WhenOrderIssuesDuringPoll()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingEnrollResponse());
            // The order finishes issuing by the time we poll: GetCertificate reports issued + PEM.
            mock.Setup(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedCertRecord());

            var plugin = BuildPluginWithPickup(mock.Object, retries: 2);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem, subject: "CN=test.example.com", san: null,
                productInfo: MakeProductInfo(), requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            result.Status.Should().Be((int)EndEntityStatus.GENERATED);
            result.Certificate.Should().NotBeNullOrEmpty("a synchronously-picked-up cert must carry its PEM");
            mock.Verify(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
                Times.AtLeastOnce);
        }

        [Fact]
        public async Task Pickup_SurfacesTerminalStatus_WhenOrderRevokedDuringPoll()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingEnrollResponse());
            mock.Setup(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.RevokedCertRecord());

            var plugin = BuildPluginWithPickup(mock.Object, retries: 3);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem, subject: "CN=test.example.com", san: null,
                productInfo: MakeProductInfo(), requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            result.Status.Should().Be((int)EndEntityStatus.REVOKED,
                "a terminal status observed during pickup is surfaced immediately, not polled to exhaustion");
        }

        [Fact]
        public async Task Pickup_ReturnsPending_WhenOrderNeverIssuesWithinBudget()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingEnrollResponse());
            // Every poll still reports pending — the budget is exhausted and Enroll returns the
            // pending result for a later sync to complete.
            mock.Setup(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingCertRecord());

            var plugin = BuildPluginWithPickup(mock.Object, retries: 1);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem, subject: "CN=test.example.com", san: null,
                productInfo: MakeProductInfo(), requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            result.Status.Should().Be((int)EndEntityStatus.EXTERNALVALIDATION);
            mock.Verify(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
                Times.AtLeastOnce, "an enabled pickup must actually poll before giving up");
        }

        // ---------------------------------------------------------------------------
        // Pickup in-call ceiling clamp (issue 0014)
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Regression for issue 0014: the old <c>Constants.Pickup.MaxTotalWaitSeconds</c> of 180s
        /// exceeded Command's observed ~100s enrollment-call timeout, so a pickup that used its
        /// allowed budget outlived the caller entirely. Now 75s. This pins the clamp arithmetic extracted
        /// to <see cref="CERTInextCAPlugin.ComputeMaxPollRetries"/> against the current 75s ceiling
        /// and 5s initial delay, independent of real polling delays.
        /// </summary>
        [Theory]
        [InlineData(1, 70)]   // (75-5)/1  = 70
        [InlineData(10, 7)]   // (75-5)/10 = 7  - the documented default delay
        [InlineData(36, 1)]   // (75-5)/36 = 1 (floors below 2)
        [InlineData(60, 1)]   // (75-5)/60 = 1 (max delay clamp)
        [InlineData(1000, 1)] // Math.Max(1, ...) floor - never returns 0 or negative
        public void ComputeMaxPollRetries_MatchesCeilingArithmetic(int delaySeconds, int expectedMaxRetries)
        {
            CERTInextCAPlugin.ComputeMaxPollRetries(delaySeconds).Should().Be(expectedMaxRetries);
        }

        /// <summary>
        /// The unclamped defaults (5s initial + 5 retries x 10s = 55s) must keep fitting comfortably
        /// under the 75s ceiling without ever being reduced - this is what every non-pathological
        /// deployment actually runs with.
        /// </summary>
        [Fact]
        public void ComputeMaxPollRetries_DefaultConfig_NeverClampsDefaultRetries()
        {
            int maxPollRetries = CERTInextCAPlugin.ComputeMaxPollRetries(Constants.Pickup.DefaultDelaySeconds);

            maxPollRetries.Should().BeGreaterOrEqualTo(Constants.Pickup.DefaultRetries,
                "the documented default pickup budget must never be clamped by the in-call ceiling");
        }

        /// <summary>
        /// The ceiling must leave headroom inside Command's enrollment-call budget for the order
        /// submission and per-poll round trips that the ceiling does not count.
        /// </summary>
        [Fact]
        public void PickupCeiling_FitsInsideCommandEnrollmentBudget()
        {
            Constants.Pickup.MaxTotalWaitSeconds.Should().BeLessThan(Constants.Pickup.CommandEnrollmentBudgetSeconds);
        }

        /// <summary>
        /// Regression for issue 0014: a configured pickup budget that would blow the 75s in-call
        /// ceiling (PickupRetries=30, PickupDelay=60 - both at their individual per-factor clamps,
        /// product ~1805s) must be capped so the plugin only ever polls
        /// <see cref="CERTInextCAPlugin.ComputeMaxPollRetries"/>'s worth of attempts, not the full
        /// configured count, and total in-call occupancy must stay under the ceiling. This is an
        /// end-to-end exercise of the real <c>Task.Delay</c>-based pickup loop (not the pure-math
        /// tests above), so it necessarily runs for real time - bounded well under the 75s ceiling
        /// itself since the clamp is exactly what keeps it there.
        /// </summary>
        [Fact]
        public async Task Pickup_ClampsToInCallCeiling_WhenConfiguredBudgetExceedsBound()
        {
            const int configuredRetries = 30;
            const int configuredDelaySeconds = 60;
            int expectedCappedRetries = CERTInextCAPlugin.ComputeMaxPollRetries(configuredDelaySeconds);
            expectedCappedRetries.Should().Be(1, "sanity check on the scenario this test exercises");

            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingEnrollResponse());
            // Every poll reports pending, so the loop only stops when its (capped) retry count
            // is exhausted - proving the configured 30 retries never actually ran.
            mock.Setup(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.PendingCertRecord());

            var plugin = BuildPluginWithPickup(mock.Object, retries: configuredRetries, delaySeconds: configuredDelaySeconds);

            var stopwatch = Stopwatch.StartNew();
            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem, subject: "CN=test.example.com", san: null,
                productInfo: MakeProductInfo(), requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);
            stopwatch.Stop();

            result.Status.Should().Be((int)EndEntityStatus.EXTERNALVALIDATION);
            mock.Verify(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
                Times.Exactly(expectedCappedRetries),
                "PickupRetries=30 must be capped to the in-call ceiling's worth of attempts, not run in full");
            stopwatch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(Constants.Pickup.MaxTotalWaitSeconds),
                "total in-call pickup occupancy must stay under the ceiling it is clamped to");
        }

        [Fact]
        public async Task Enroll_New_Throws_WhenProfileIdNotSet()
        {
            var mock = NewMock();
            var plugin = BuildPlugin(mock.Object);

            var productInfo = new EnrollmentProductInfo
            {
                ProductID = string.Empty,
                ProductParameters = new Dictionary<string, string>()
            };

            Func<Task> act = () => plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem,
                subject: "CN=test.example.com",
                san: null,
                productInfo: productInfo,
                requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.New);

            await act.Should().ThrowAsync<Exception>()
                .WithMessage("*ProfileId*required*");
        }

        [Fact]
        public async Task Enroll_New_ThreadsTemplateSignerParamsOntoRequest()
        {
            var mock = NewMock();
            EnrollCertificateRequest captured = null;
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .Callback<EnrollCertificateRequest, CancellationToken>((r, _) => captured = r)
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse());

            var plugin = BuildPlugin(mock.Object);
            await plugin.Enroll(
                MockCertificateData.FakeCsrPem, "CN=test.example.com", null,
                MakeProductInfo(extras: new Dictionary<string, string>
                {
                    ["SignerName"] = "Template Signer",
                    ["SignerPlace"] = "Template Place",
                    ["SignerIp"] = "203.0.113.77"
                }),
                RequestFormat.PKCS10, EnrollmentType.New);

            captured.Should().NotBeNull();
            captured!.SignerName.Should().Be("Template Signer");
            captured.SignerPlace.Should().Be("Template Place");
            captured.SignerIp.Should().Be("203.0.113.77");
        }

        [Fact]
        public async Task Enroll_New_BlankTemplateSignerParams_LeaveRequestSignerValuesNull()
        {
            var mock = NewMock();
            EnrollCertificateRequest captured = null;
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .Callback<EnrollCertificateRequest, CancellationToken>((r, _) => captured = r)
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse());

            var plugin = BuildPlugin(mock.Object);
            await plugin.Enroll(
                MockCertificateData.FakeCsrPem, "CN=test.example.com", null,
                MakeProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            captured.Should().NotBeNull();
            captured!.SignerName.Should().BeNull();
            captured.SignerPlace.Should().BeNull();
            captured.SignerIp.Should().BeNull();
        }

        [Fact]
        public async Task Enroll_Reissue_AlsoCallsEnrollAsync()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse());

            var plugin = BuildPlugin(mock.Object);

            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem,
                subject: "CN=test.example.com",
                san: null,
                productInfo: MakeProductInfo(),
                requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.Reissue);

            result.Status.Should().Be((int)EndEntityStatus.GENERATED);
            mock.Verify(c => c.EnrollCertificateAsync(
                It.IsAny<EnrollCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        // ---------------------------------------------------------------------------
        // Enroll — Renew (falls back to new when no PriorCertSN)
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Enroll_Renew_FallsBackToNewEnroll_WhenNoPriorCertSn()
        {
            var mock = NewMock();
            mock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse());

            var plugin = BuildPlugin(mock.Object);

            // RenewOrReissue with no PriorCertSN in parameters → falls back to new
            var result = await plugin.Enroll(
                csr: MockCertificateData.FakeCsrPem,
                subject: "CN=test.example.com",
                san: null,
                productInfo: MakeProductInfo(),
                requestFormat: RequestFormat.PKCS10,
                enrollmentType: EnrollmentType.RenewOrReissue);

            result.CARequestID.Should().Be(MockCertificateData.CertId1);
            mock.Verify(c => c.EnrollCertificateAsync(
                It.IsAny<EnrollCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Once);
            mock.Verify(c => c.RenewCertificateAsync(
                It.IsAny<string>(),
                It.IsAny<RenewCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Never);
        }

        // ---------------------------------------------------------------------------
        // GetSingleRecord
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task GetSingleRecord_ReturnsMappedCertificate_ForIssuedCert()
        {
            var mock = NewMock();
            mock.Setup(c => c.GetCertificateAsync(MockCertificateData.CertId1, It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedCertRecord());

            var plugin = BuildPlugin(mock.Object);
            var record = await plugin.GetSingleRecord(MockCertificateData.CertId1);

            record.Should().NotBeNull();
            record.CARequestID.Should().Be(MockCertificateData.CertId1);
            record.Status.Should().Be((int)EndEntityStatus.GENERATED);
            record.Certificate.Should().Contain("BEGIN CERTIFICATE");
            record.ProductID.Should().Be(MockCertificateData.ProfileIdTls);
        }

        [Fact]
        public async Task GetSingleRecord_ReturnsMappedCertificate_ForRevokedCert()
        {
            var mock = NewMock();
            mock.Setup(c => c.GetCertificateAsync(MockCertificateData.CertId3, It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.RevokedCertRecord());

            var plugin = BuildPlugin(mock.Object);
            var record = await plugin.GetSingleRecord(MockCertificateData.CertId3);

            record.Status.Should().Be((int)EndEntityStatus.REVOKED);
            record.RevocationDate.Should().NotBeNull();
            record.RevocationReason.Should().Be(1); // keyCompromise = 1
        }

        [Fact]
        public async Task GetSingleRecord_Rethrows_WhenCertNotFound()
        {
            var mock = NewMock();
            mock.Setup(c => c.GetCertificateAsync("no-such-id", It.IsAny<CancellationToken>()))
                .ThrowsAsync(new KeyNotFoundException("Certificate 'no-such-id' was not found."));

            var plugin = BuildPlugin(mock.Object);

            Func<Task> act = () => plugin.GetSingleRecord("no-such-id");

            await act.Should().ThrowAsync<KeyNotFoundException>();
        }

        // ---------------------------------------------------------------------------
        // Revoke
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Revoke_CallsRevokeCertificateAsync_AndReturnsRevokedStatus()
        {
            var mock = NewMock();

            // GetCertificateAsync returns an issued cert first
            mock.Setup(c => c.GetCertificateAsync(MockCertificateData.CertId1, It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedCertRecord());

            mock.Setup(c => c.RevokeCertificateAsync(
                    MockCertificateData.CertId1,
                    It.IsAny<RevokeCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            var plugin = BuildPlugin(mock.Object);
            int resultStatus = await plugin.Revoke(MockCertificateData.CertId1, "0A1B2C3D", revocationReason: 1);

            resultStatus.Should().Be((int)EndEntityStatus.REVOKED);

            mock.Verify(c => c.RevokeCertificateAsync(
                MockCertificateData.CertId1,
                It.Is<RevokeCertificateRequest>(r => r.Reason == "keyCompromise"),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Revoke_ReturnsAlreadyRevoked_WhenCertAlreadyRevoked()
        {
            var mock = NewMock();
            mock.Setup(c => c.GetCertificateAsync(MockCertificateData.CertId3, It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.RevokedCertRecord());

            var plugin = BuildPlugin(mock.Object);
            int resultStatus = await plugin.Revoke(MockCertificateData.CertId3, "AABBCCDD", revocationReason: 0);

            resultStatus.Should().Be((int)EndEntityStatus.REVOKED);

            // Should NOT call RevokeCertificateAsync — cert is already revoked
            mock.Verify(c => c.RevokeCertificateAsync(
                It.IsAny<string>(),
                It.IsAny<RevokeCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Revoke_MapsAllCrlReasonCodes()
        {
            // Spot-check the CRL reason code → string mapping via a revoke call
            var testCases = new[]
            {
                (reason: 0u, expected: "unspecified"),
                (reason: 1u, expected: "keyCompromise"),
                (reason: 2u, expected: "caCompromise"),
                (reason: 3u, expected: "affiliationChanged"),
                (reason: 4u, expected: "superseded"),
                (reason: 5u, expected: "cessationOfOperation"),
            };

            foreach (var (reason, expected) in testCases)
            {
                var mock = NewMock();
                mock.Setup(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                    .ReturnsAsync(MockCertificateData.IssuedCertRecord());
                mock.Setup(c => c.RevokeCertificateAsync(
                        It.IsAny<string>(),
                        It.Is<RevokeCertificateRequest>(r => r.Reason == expected),
                        It.IsAny<CancellationToken>()))
                    .Returns(Task.CompletedTask);

                var plugin = BuildPlugin(mock.Object);
                await plugin.Revoke(MockCertificateData.CertId1, "serial", reason);

                mock.Verify(c => c.RevokeCertificateAsync(
                    It.IsAny<string>(),
                    It.Is<RevokeCertificateRequest>(r => r.Reason == expected),
                    It.IsAny<CancellationToken>()), Times.Once,
                    $"Expected reason string '{expected}' for CRL code {reason}");
            }
        }

        // ---------------------------------------------------------------------------
        // Synchronize
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Synchronize_FullSync_AddsAllCertsToBuffer()
        {
            var certs = new List<LegacyGetCertificateResponse>
            {
                MockCertificateData.IssuedCertRecord(MockCertificateData.CertId1),
                MockCertificateData.IssuedCertRecord(MockCertificateData.CertId2)
            };

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    null,
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns(AsyncEnum(certs));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);
            var cts = new CancellationTokenSource();

            await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: cts.Token);
            // Synchronize calls CompleteAdding() internally (in the finally block).
            // Do NOT call buffer.CompleteAdding() again here — it would throw InvalidOperationException.

            var results = buffer.ToList();
            results.Should().HaveCount(2);
            results.Select(r => r.CARequestID).Should().Contain(MockCertificateData.CertId1);
            results.Select(r => r.CARequestID).Should().Contain(MockCertificateData.CertId2);
        }

        [Fact]
        public async Task Synchronize_DeltaSync_PassesLastSyncFilter()
        {
            var lastSync = new DateTime(2024, 5, 1, 0, 0, 0, DateTimeKind.Utc);
            var certs = new List<LegacyGetCertificateResponse>
            {
                MockCertificateData.IssuedCertRecord(MockCertificateData.CertId1)
            };

            DateTime? capturedIssuedAfter = null;
            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns((DateTime? ia, int ps, CancellationToken ct) =>
                {
                    capturedIssuedAfter = ia;
                    return AsyncEnum(certs);
                });

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: lastSync, fullSync: false, cancelToken: CancellationToken.None);
            // CompleteAdding() is called by Synchronize internally.

            // Issue 0090: the listing looks back by the hold-back window (120 s + 5 s margin + slack)
            // so an order held at the previous pass is still in this pass's day-granular listing.
            capturedIssuedAfter.Should().Be(CERTInextCAPlugin.GetSyncIssuedAfter(
                lastSync, Constants.Api.DefaultSyncRecentOrderGraceSeconds));
            capturedIssuedAfter.Should().BeOnOrBefore(lastSync);
        }

        [Fact]
        public async Task Synchronize_FullSync_PassesNullIssuedAfter()
        {
            DateTime? capturedIssuedAfter = DateTime.MaxValue; // sentinel

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns((DateTime? ia, int ps, CancellationToken ct) =>
                {
                    capturedIssuedAfter = ia;
                    return AsyncEnum(new List<LegacyGetCertificateResponse>());
                });

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: DateTime.UtcNow, fullSync: true, cancelToken: CancellationToken.None);
            // CompleteAdding() is called by Synchronize internally.

            capturedIssuedAfter.Should().BeNull("full sync should pass null issuedAfter");
        }

        [Fact]
        public async Task Synchronize_SkipsFailedCertificates()
        {
            var certs = new List<LegacyGetCertificateResponse>
            {
                MockCertificateData.IssuedCertRecord(MockCertificateData.CertId1),
                new LegacyGetCertificateResponse
                {
                    Id = "cert-failed",
                    Status = "failed",
                    Certificate = null,
                    ProfileId = MockCertificateData.ProfileIdTls
                }
            };

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns(AsyncEnum(certs));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: CancellationToken.None);
            // CompleteAdding() is called by Synchronize internally.

            var results = buffer.ToList();
            results.Should().HaveCount(1);
            results[0].CARequestID.Should().Be(MockCertificateData.CertId1);
        }

        // Regression for issue 0001 — Synchronize dropped issued certs because the
        // order-report listing (ListCertificatesAsync) carries no PEM body, so the
        // synced record had Certificate == null and Command couldn't store it.
        [Fact]
        public async Task Synchronize_IssuedCertMissingBody_RefetchesFullCertificate()
        {
            const string id = MockCertificateData.CertId1;

            // Listing entry as the order report produces it: GENERATED status, NO body.
            var listingEntry = new LegacyGetCertificateResponse
            {
                Id = id,
                Status = "issued",                       // → EndEntityStatus.GENERATED
                Certificate = null,                      // order report carries no PEM
                ProfileId = MockCertificateData.ProfileIdTls
            };

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(), It.IsAny<int>(), It.IsAny<CancellationToken>()))
                .Returns(AsyncEnum(new List<LegacyGetCertificateResponse> { listingEntry }));
            // Full fetch returns the PEM body (mirrors the real GetCertificateAsync).
            mock.Setup(c => c.GetCertificateAsync(id, It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedCertRecord(id));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: CancellationToken.None);

            var results = buffer.ToList();
            results.Should().HaveCount(1);
            results[0].CARequestID.Should().Be(id);
            results[0].Certificate.Should().Be(MockCertificateData.FakePemCertificate,
                "an issued cert must carry the PEM body fetched via GetCertificateAsync, not a null body");
            mock.Verify(c => c.GetCertificateAsync(id, It.IsAny<CancellationToken>()), Times.Once);
        }

        // Guard the N+1 boundary: when the listing already includes a body, Synchronize
        // must NOT refetch. The strict mock has no GetCertificateAsync setup, so any call
        // would throw and fail this test.
        [Fact]
        public async Task Synchronize_IssuedCertWithBody_DoesNotRefetch()
        {
            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(), It.IsAny<int>(), It.IsAny<CancellationToken>()))
                .Returns(AsyncEnum(new List<LegacyGetCertificateResponse>
                {
                    MockCertificateData.IssuedCertRecord(MockCertificateData.CertId1) // already has a body
                }));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: CancellationToken.None);

            var results = buffer.ToList();
            results.Should().HaveCount(1);
            results[0].Certificate.Should().Be(MockCertificateData.FakePemCertificate);
            mock.Verify(c => c.GetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        // Regression for issue 0001 (revoked variant) — a cert reported "revoked" during
        // sync also arrives from the order report with no body and no revocation detail.
        // The refetch must populate the body AND the revocation date, not just the REVOKED
        // status. (Complements Synchronize_MapsRevokedCertificates_Correctly, which feeds an
        // already-populated entry that doesn't exercise the refetch.)
        [Fact]
        public async Task Synchronize_RevokedCertMissingBody_RefetchesWithRevocationMetadata()
        {
            const string id = MockCertificateData.CertId3;

            var listingEntry = new LegacyGetCertificateResponse
            {
                Id = id,
                Status = "revoked",        // → EndEntityStatus.REVOKED
                Certificate = null,        // order report carries neither body nor revocation detail
                RevokedAt = null,
                ProfileId = MockCertificateData.ProfileIdTls
            };

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(), It.IsAny<int>(), It.IsAny<CancellationToken>()))
                .Returns(AsyncEnum(new List<LegacyGetCertificateResponse> { listingEntry }));
            mock.Setup(c => c.GetCertificateAsync(id, It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.RevokedCertRecord(id)); // body + RevokedAt + reason

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: CancellationToken.None);

            var results = buffer.ToList();
            results.Should().HaveCount(1);
            results[0].CARequestID.Should().Be(id);
            results[0].Status.Should().Be((int)EndEntityStatus.REVOKED);
            results[0].Certificate.Should().Be(MockCertificateData.FakePemCertificate);
            results[0].RevocationDate.Should().NotBeNull(
                "a revoked cert must carry its revocation date after the sync refetch, not just REVOKED status");
            mock.Verify(c => c.GetCertificateAsync(id, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Synchronize_HonoursCancellation()
        {
            var cts = new CancellationTokenSource();

            // Make the enumerable check the token mid-iteration
            async IAsyncEnumerable<LegacyGetCertificateResponse> SlowEnum(
                [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
            {
                yield return MockCertificateData.IssuedCertRecord(MockCertificateData.CertId1);
                cts.Cancel();
                ct.ThrowIfCancellationRequested();
                yield return MockCertificateData.IssuedCertRecord(MockCertificateData.CertId2);
            }

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns((DateTime? ia, int ps, CancellationToken ct) => SlowEnum(ct));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            Func<Task> act = () =>
                plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: cts.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
        }

        [Fact]
        public async Task Synchronize_MapsRevokedCertificates_Correctly()
        {
            var certs = new List<LegacyGetCertificateResponse>
            {
                MockCertificateData.RevokedCertRecord(MockCertificateData.CertId3)
            };

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns(AsyncEnum(certs));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: CancellationToken.None);
            // CompleteAdding() is called by Synchronize internally.

            var results = buffer.ToList();
            results.Should().HaveCount(1);
            results[0].Status.Should().Be((int)EndEntityStatus.REVOKED);
            results[0].RevocationDate.Should().NotBeNull();
        }

        // ---------------------------------------------------------------------------
        // P1-B: Synchronize calls CompleteAdding on normal exit
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Synchronize_CallsCompleteAdding_OnNormalExit()
        {
            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns(AsyncEnum(new List<LegacyGetCertificateResponse>()));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: CancellationToken.None);

            // If CompleteAdding() was called, IsAddingCompleted is true.
            buffer.IsAddingCompleted.Should().BeTrue(
                "Synchronize must call CompleteAdding() so the gateway consumer unblocks.");
        }

        [Fact]
        public async Task Synchronize_CallsCompleteAdding_OnCancellation()
        {
            var cts = new CancellationTokenSource();

            async IAsyncEnumerable<LegacyGetCertificateResponse> CancellingEnum(
                [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
            {
                yield return MockCertificateData.IssuedCertRecord(MockCertificateData.CertId1);
                cts.Cancel();
                ct.ThrowIfCancellationRequested();
                yield return MockCertificateData.IssuedCertRecord(MockCertificateData.CertId2);
            }

            var mock = NewMock();
            mock.Setup(c => c.ListCertificatesAsync(
                    It.IsAny<DateTime?>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns((DateTime? ia, int ps, CancellationToken ct) => CancellingEnum(ct));

            var plugin = BuildPlugin(mock.Object);
            var buffer = new BlockingCollection<AnyCAPluginCertificate>(10);

            try
            {
                await plugin.Synchronize(buffer, lastSync: null, fullSync: true, cancelToken: cts.Token);
            }
            catch (OperationCanceledException)
            {
                // Expected — cancellation re-throws
            }

            // Even after cancellation, CompleteAdding() must have been called.
            buffer.IsAddingCompleted.Should().BeTrue(
                "Synchronize must call CompleteAdding() in its finally block even on cancellation.");
        }

        // ---------------------------------------------------------------------------
        // P2-A: Ping skips when connector is disabled
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task Ping_SkipsConnectivityTest_WhenConnectorIsDisabled()
        {
            var mock = NewMock();
            // MockBehavior.Strict: PingAsync must NOT be called when disabled
            var plugin = new CERTInextCAPlugin(mock.Object, new CERTInextConfig { UseV2Api = false, Enabled = false });

            // Should not throw, should not call PingAsync
            await plugin.Ping();

            mock.VerifyNoOtherCalls();
        }

        // ---------------------------------------------------------------------------
        // P2-C: RenewalWindowDays — three semantic cases
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task RenewOrReissue_UsesRenewApi_WhenCertExpiresWithinWindow()
        {
            // Case 1: cert expires in 30 days, window = 90 → within window → renewal API
            var clientMock = new Mock<ICERTInextClient>(MockBehavior.Strict);
            var readerMock = new Mock<ICertificateDataReader>(MockBehavior.Strict);

            readerMock.Setup(r => r.GetRequestIDBySerialNumber(It.IsAny<string>()))
                .ReturnsAsync(MockCertificateData.CertId1);
            readerMock.Setup(r => r.GetExpirationDateByRequestId(MockCertificateData.CertId1))
                .Returns(DateTime.UtcNow.AddDays(30));

            clientMock.Setup(c => c.RenewCertificateAsync(
                    MockCertificateData.CertId1,
                    It.IsAny<RenewCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse("renewed-01"));

            var plugin = new CERTInextCAPlugin(clientMock.Object, readerMock.Object);
            var productInfo = MakeProductInfo(extras: new Dictionary<string, string>
            {
                ["PriorCertSN"] = "AABB",
                ["RenewalWindowDays"] = "90"
            });

            var result = await plugin.Enroll(
                MockCertificateData.FakeCsrPem, "CN=test.example.com", null,
                productInfo, RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

            result.Status.Should().Be((int)EndEntityStatus.GENERATED);
            clientMock.Verify(c => c.RenewCertificateAsync(
                MockCertificateData.CertId1, It.IsAny<RenewCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Once,
                "cert expiring in 30 days should use the renewal API (within 90-day window)");
        }

        [Fact]
        public async Task RenewOrReissue_Renewal_ThreadsTemplateSignerParamsOntoRequest()
        {
            var clientMock = new Mock<ICERTInextClient>(MockBehavior.Strict);
            var readerMock = new Mock<ICertificateDataReader>(MockBehavior.Strict);

            readerMock.Setup(r => r.GetRequestIDBySerialNumber(It.IsAny<string>()))
                .ReturnsAsync(MockCertificateData.CertId1);
            readerMock.Setup(r => r.GetExpirationDateByRequestId(MockCertificateData.CertId1))
                .Returns(DateTime.UtcNow.AddDays(30));

            RenewCertificateRequest captured = null;
            clientMock.Setup(c => c.RenewCertificateAsync(
                    MockCertificateData.CertId1,
                    It.IsAny<RenewCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .Callback<string, RenewCertificateRequest, CancellationToken>((_, r, _) => captured = r)
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse("renewed-01"));

            var plugin = new CERTInextCAPlugin(clientMock.Object, readerMock.Object);
            await plugin.Enroll(
                MockCertificateData.FakeCsrPem, "CN=test.example.com", null,
                MakeProductInfo(extras: new Dictionary<string, string>
                {
                    ["PriorCertSN"] = "AABB",
                    ["RenewalWindowDays"] = "90",
                    ["SignerName"] = "Template Signer",
                    ["SignerPlace"] = "Template Place",
                    ["SignerIp"] = "203.0.113.77"
                }),
                RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

            captured.Should().NotBeNull();
            captured!.SignerName.Should().Be("Template Signer");
            captured.SignerPlace.Should().Be("Template Place");
            captured.SignerIp.Should().Be("203.0.113.77");
        }

        [Fact]
        public async Task RenewOrReissue_UsesNewEnroll_WhenCertExpiresOutsideWindow()
        {
            // Case 2: cert expires in 120 days, window = 90 → outside window → new order
            var clientMock = new Mock<ICERTInextClient>(MockBehavior.Strict);
            var readerMock = new Mock<ICertificateDataReader>(MockBehavior.Strict);

            readerMock.Setup(r => r.GetRequestIDBySerialNumber(It.IsAny<string>()))
                .ReturnsAsync(MockCertificateData.CertId1);
            readerMock.Setup(r => r.GetExpirationDateByRequestId(MockCertificateData.CertId1))
                .Returns(DateTime.UtcNow.AddDays(120));

            clientMock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse("reissued-01"));

            var plugin = new CERTInextCAPlugin(clientMock.Object, readerMock.Object);
            var productInfo = MakeProductInfo(extras: new Dictionary<string, string>
            {
                ["PriorCertSN"] = "AABB",
                ["RenewalWindowDays"] = "90"
            });

            var result = await plugin.Enroll(
                MockCertificateData.FakeCsrPem, "CN=test.example.com", null,
                productInfo, RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

            result.Status.Should().Be((int)EndEntityStatus.GENERATED);
            clientMock.Verify(c => c.EnrollCertificateAsync(
                It.IsAny<EnrollCertificateRequest>(), It.IsAny<CancellationToken>()), Times.Once,
                "cert expiring in 120 days (beyond 90-day window) should reissue, not renew");
            clientMock.Verify(c => c.RenewCertificateAsync(
                It.IsAny<string>(), It.IsAny<RenewCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task RenewOrReissue_UsesNewEnroll_WhenCertAlreadyExpired()
        {
            // Case 3: cert already expired → graceful degradation → new order
            var clientMock = new Mock<ICERTInextClient>(MockBehavior.Strict);
            var readerMock = new Mock<ICertificateDataReader>(MockBehavior.Strict);

            readerMock.Setup(r => r.GetRequestIDBySerialNumber(It.IsAny<string>()))
                .ReturnsAsync(MockCertificateData.CertId1);
            readerMock.Setup(r => r.GetExpirationDateByRequestId(MockCertificateData.CertId1))
                .Returns(DateTime.UtcNow.AddDays(-5)); // expired 5 days ago

            clientMock.Setup(c => c.EnrollCertificateAsync(
                    It.IsAny<EnrollCertificateRequest>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(MockCertificateData.IssuedEnrollResponse("new-after-expired-01"));

            var plugin = new CERTInextCAPlugin(clientMock.Object, readerMock.Object);
            var productInfo = MakeProductInfo(extras: new Dictionary<string, string>
            {
                ["PriorCertSN"] = "AABB",
                ["RenewalWindowDays"] = "90"
            });

            var result = await plugin.Enroll(
                MockCertificateData.FakeCsrPem, "CN=test.example.com", null,
                productInfo, RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

            result.Status.Should().Be((int)EndEntityStatus.GENERATED);
            clientMock.Verify(c => c.EnrollCertificateAsync(
                It.IsAny<EnrollCertificateRequest>(), It.IsAny<CancellationToken>()), Times.Once,
                "an already-expired cert should fall back to new enrollment");
            clientMock.Verify(c => c.RenewCertificateAsync(
                It.IsAny<string>(), It.IsAny<RenewCertificateRequest>(),
                It.IsAny<CancellationToken>()), Times.Never);
        }
    }
}
