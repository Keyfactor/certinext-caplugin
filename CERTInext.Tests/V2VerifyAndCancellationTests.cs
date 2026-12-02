// Copyright 2026 Keyfactor
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using System;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Keyfactor.Extensions.CAPlugin.CERTInext.Client;
using WireMock.RequestBuilders;
using WireMock.ResponseBuilders;
using WireMock.Server;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Tests
{
    /// <summary>
    /// Regression tests for two V2 client failure paths:
    /// <list type="bullet">
    /// <item><c>VerifyDcvV2Async</c> must not report VERIFIED when the call did not succeed
    /// (status 0, or an empty-body 4xx/5xx). Only a 2xx with an empty body or 204 is VERIFIED.</item>
    /// <item>A cancelled caller token on a V2 call surfaces as <see cref="OperationCanceledException"/>,
    /// not as a generic "HTTP 0" exception.</item>
    /// </list>
    /// </summary>
    public class V2VerifyAndCancellationTests : IDisposable
    {
        private readonly WireMockServer _server;
        private readonly string _baseUrl;
        private static readonly string VerifyPath =
            $"/api/certinext/v2/ssl-certificates/{MockCertificateData.V2OrderId1}/dcv/verify";

        public V2VerifyAndCancellationTests()
        {
            _server = WireMockServer.Start();
            _baseUrl = _server.Urls[0];
        }

        public void Dispose() => _server.Stop();

        private CERTInextClient BuildV2Client(string apiUrl = null) =>
            new CERTInextClient(new CERTInextConfig
            {
                ApiUrl            = apiUrl ?? _baseUrl,
                AuthMode          = "AccessKey",
                ApiKey            = "test-v1-key",
                AccountNumber     = "12345",
                UseV2Api          = true,
                OAuthClientId     = "my-v2-client",
                OAuthClientSecret = "my-v2-secret",
                RequestorName     = "Test User",
                RequestorEmail    = "test@example.com",
                PageSize          = 100,
                GroupNumber       = string.Empty
            });

        private void StubV2Token()
        {
            _server
                .Given(Request.Create().WithPath("/oauth/token").UsingPost())
                .RespondWith(Response.Create()
                    .WithStatusCode(200)
                    .WithHeader("Content-Type", "application/json")
                    .WithBody(MockCertificateData.V2TokenResponseJson()));
        }

        private void StubVerify(Func<IResponseBuilder, IResponseBuilder> configure)
        {
            _server
                .Given(Request.Create().WithPath(VerifyPath).UsingPost())
                .RespondWith(configure(Response.Create()));
        }

        // ---------------------------------------------------------------------------
        // F1: VerifyDcvV2Async must not fabricate VERIFIED
        // ---------------------------------------------------------------------------

        [Theory]
        [InlineData(401)]
        [InlineData(403)]
        [InlineData(429)]
        [InlineData(500)]
        [InlineData(503)]
        public async Task VerifyDcvV2Async_EmptyBodyNonSuccess_Throws(int status)
        {
            StubV2Token();
            StubVerify(r => r.WithStatusCode(status));

            using var client = BuildV2Client();
            var ex = await Assert.ThrowsAnyAsync<Exception>(
                () => client.VerifyDcvV2Async(MockCertificateData.V2OrderId1, "example.com", Constants.ApiV2.FamilySsl));

            ex.Should().NotBeOfType<InvalidOperationException>("422 is the only InvalidOperationException path");
            ex.Message.Should().Contain($"HTTP {status}");
        }

        [Fact]
        public async Task VerifyDcvV2Async_Status0_Throws()
        {
            StubV2Token();
            StubVerify(r => r.WithStatusCode(204));
            // WireMock's own faults still send a status line, so reset the connection in a TCP proxy:
            // connection 1 is the token client, every later one (the V2 verify call) is dropped before
            // any HTTP response, which RestSharp reports as status 0.
            using var proxy = new FlakyTcpProxy(_baseUrl, n => n >= 2);

            using var client = BuildV2Client(proxy.Url);
            var ex = await Assert.ThrowsAnyAsync<Exception>(
                () => client.VerifyDcvV2Async(MockCertificateData.V2OrderId1, "example.com", Constants.ApiV2.FamilySsl));

            ex.Should().NotBeAssignableTo<OperationCanceledException>();
            ex.Message.Should().Contain("HTTP 0");
        }

        [Fact]
        public async Task VerifyDcvV2Async_200EmptyBody_ReturnsVerified()
        {
            StubV2Token();
            StubVerify(r => r.WithStatusCode(200));

            using var client = BuildV2Client();
            var result = await client.VerifyDcvV2Async(MockCertificateData.V2OrderId1, "example.com", Constants.ApiV2.FamilySsl);

            result.OverallStatus.Should().Be("VERIFIED");
        }

        [Fact]
        public async Task VerifyDcvV2Async_204_ReturnsVerified()
        {
            StubV2Token();
            StubVerify(r => r.WithStatusCode(204));

            using var client = BuildV2Client();
            var result = await client.VerifyDcvV2Async(MockCertificateData.V2OrderId1, "example.com", Constants.ApiV2.FamilySsl);

            result.OverallStatus.Should().Be("VERIFIED");
        }

        [Fact]
        public async Task VerifyDcvV2Async_422_StillThrowsInvalidOperation()
        {
            StubV2Token();
            StubVerify(r => r.WithStatusCode(422)
                .WithHeader("Content-Type", "application/problem+json")
                .WithBody(MockCertificateData.V2ProblemDetailsJson(422, "Unprocessable Entity", "DNS record not found")));

            using var client = BuildV2Client();
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(
                () => client.VerifyDcvV2Async(MockCertificateData.V2OrderId1, "example.com", Constants.ApiV2.FamilySsl));

            ex.Message.Should().Contain("DCV verification failed");
        }

        // ---------------------------------------------------------------------------
        // F2: caller cancellation surfaces as OperationCanceledException
        // ---------------------------------------------------------------------------

        [Fact]
        public async Task V2Call_CancelledDuringRequest_ThrowsOperationCanceled()
        {
            StubV2Token();
            StubVerify(r => r.WithStatusCode(200)
                .WithHeader("Content-Type", "application/json")
                .WithBody(MockCertificateData.V2DcvVerifySuccessJson())
                .WithDelay(TimeSpan.FromSeconds(3)));

            using var client = BuildV2Client();
            // Acquire the token first with an uncancelled token so the cancellation hits the V2 call itself.
            _server
                .Given(Request.Create().WithPath("/api/certinext/v2/auth/me").UsingGet())
                .RespondWith(Response.Create()
                    .WithStatusCode(200)
                    .WithHeader("Content-Type", "application/json")
                    .WithBody(MockCertificateData.V2AuthMeJson()));
            await client.GetAuthMeV2Async();

            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => client.VerifyDcvV2Async(MockCertificateData.V2OrderId1, "example.com", Constants.ApiV2.FamilySsl, cts.Token));
        }

        [Fact]
        public async Task V2Call_UncancelledFailure_StillThrowsExistingException()
        {
            StubV2Token();
            _server
                .Given(Request.Create().WithPath("/api/certinext/v2/auth/me").UsingGet())
                .RespondWith(Response.Create().WithStatusCode(503));

            using var client = BuildV2Client();
            using var cts = new CancellationTokenSource();
            var ex = await Assert.ThrowsAnyAsync<Exception>(() => client.GetAuthMeV2Async(cts.Token));

            ex.Should().NotBeAssignableTo<OperationCanceledException>();
            ex.Message.Should().Contain("CERTInext V2 API error during 'auth/me'. HTTP 503.");
        }
    }
}
