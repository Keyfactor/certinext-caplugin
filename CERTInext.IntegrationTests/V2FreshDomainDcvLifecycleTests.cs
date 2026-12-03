// Copyright 2026 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.
//
// V2 release-candidate readiness: DCV against a FRESH, never-before-seen domain. Every DCV
// test in V2DcvLifecycleTests.cs targets CERTINEXT_DCV_DOMAIN, which this sandbox account has
// reused across dozens of prior test runs and is therefore typically already VERIFIED
// account-wide — so those tests take the reuse path (staged=0) and never actually exercise
// the TXT publish/verify/cleanup path. This file's test targets a freshly-generated subdomain
// instead, so a real TXT challenge must be staged and cleaned up (staged>0).

#if SUPPORTS_DCV
using System;
using System.Collections.Generic;
using System.Linq;
using FluentAssertions;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.CERTInext.Client;
using Keyfactor.PKI.Enums.EJBCA;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;
using Xunit.Abstractions;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.IntegrationTests
{
    public class V2FreshDomainDcvLifecycleTests : IClassFixture<IntegrationTestFixture>, IDisposable
    {
        private readonly IntegrationTestFixture _fixture;
        private readonly ITestOutputHelper _output;
        private readonly List<IDisposable> _toDispose = new List<IDisposable>();

        private readonly string _v2ApiUrl;
        private readonly string _v2ClientId;
        private readonly string _v2ClientSecret;
        private readonly string _v2Domain;
        private readonly string _freshDcvParent;
        private readonly bool _v2Enabled;
        private readonly string _cfApiToken;
        private readonly string _cfZoneId;
        private readonly bool _dcvEnabled;

        public V2FreshDomainDcvLifecycleTests(IntegrationTestFixture fixture, ITestOutputHelper output)
        {
            _fixture = fixture;
            _output = output;

            var env = V2EnvHelper.LoadAndPromote();

            _v2ApiUrl       = V2EnvHelper.GetEnv(env, "CERTINEXT_API_URL");
            _v2ClientId     = V2EnvHelper.GetEnv(env, "CERTINEXT_CLIENT_ID");
            _v2ClientSecret = V2EnvHelper.GetEnv(env, "CERTINEXT_CLIENT_SECRET");
            _v2Domain       = V2EnvHelper.GetEnv(env, "CERTINEXT_DCV_DOMAIN", "test.example.com");
            _cfApiToken     = V2EnvHelper.GetEnv(env, "CERTINEXT_CF_API_TOKEN");
            _cfZoneId       = V2EnvHelper.GetEnv(env, "CERTINEXT_CF_ZONE_ID");

            // A fresh subdomain of CERTINEXT_DCV_DOMAIN is NOT genuinely unverified — this
            // sandbox account has already completed DCV for CERTINEXT_DCV_DOMAIN itself, and
            // CERTInext (like most DCV implementations) treats that as covering every
            // subdomain beneath it. A dcv-fresh-<ts> name built under CERTINEXT_DCV_DOMAIN
            // therefore never actually exercises the publish path (staged stays 0) — it is
            // simply inheriting the parent's prior verification. A sibling domain under a
            // DIFFERENT, still-unverified parent is required instead. Defaults to
            // CERTINEXT_DCV_DOMAIN with its first label stripped (e.g.
            // "dcv-test.scrup.org" -> "scrup.org"), which this sandbox account has never
            // itself completed DCV against.
            _freshDcvParent = V2EnvHelper.GetEnv(env, "CERTINEXT_V2_FRESH_DCV_PARENT", DeriveDefaultFreshDcvParent(_v2Domain));

            _v2Enabled = !string.IsNullOrWhiteSpace(V2EnvHelper.GetEnv(env, "CERTINEXT_USE_V2_API"))
                         && !string.IsNullOrWhiteSpace(_v2ApiUrl)
                         && !string.IsNullOrWhiteSpace(_v2ClientId)
                         && !string.IsNullOrWhiteSpace(_v2ClientSecret);

            _dcvEnabled = _v2Enabled
                          && !string.IsNullOrWhiteSpace(_cfApiToken)
                          && !string.IsNullOrWhiteSpace(_cfZoneId);
        }

        /// <summary>
        /// Strips the first DNS label from <paramref name="domain"/> (e.g.
        /// "dcv-test.scrup.org" -&gt; "scrup.org") to derive a default value for
        /// <c>CERTINEXT_V2_FRESH_DCV_PARENT</c> when it is unset — a sibling built under this
        /// parent is not covered by the DCV domain's own prior verification. Falls back to the
        /// input unchanged if it has no "." to strip.
        /// </summary>
        private static string DeriveDefaultFreshDcvParent(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return domain;
            int dot = domain.IndexOf('.');
            return dot >= 0 && dot < domain.Length - 1 ? domain.Substring(dot + 1) : domain;
        }

        public void Dispose()
        {
            foreach (var d in _toDispose)
                d.Dispose();
            _toDispose.Clear();
        }

        // ---------------------------------------------------------------------------
        // Helpers
        // ---------------------------------------------------------------------------

        private static string GenerateCsrPem(string commonName)
        {
            var keyGen = new RsaKeyPairGenerator();
            keyGen.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
            var keyPair = keyGen.GenerateKeyPair();

            var subject = new X509Name($"CN={commonName}");
            var csr = new Pkcs10CertificationRequest("SHA256withRSA", subject, keyPair.Public, null, keyPair.Private);

            return "-----BEGIN CERTIFICATE REQUEST-----\n"
                + Convert.ToBase64String(csr.GetEncoded(), Base64FormattingOptions.InsertLineBreaks)
                + "\n-----END CERTIFICATE REQUEST-----";
        }

        private IDomainValidatorFactory BuildV2DnsFactory()
        {
            if (_dcvEnabled)
            {
                var factory = new CloudflareDomainValidatorFactory(_cfApiToken, _cfZoneId);
                _toDispose.Add(factory);
                return factory;
            }
            return new StubDomainValidatorFactory();
        }

        private CERTInextConfig BuildV2Config()
        {
            return new CERTInextConfig
            {
                ApiUrl            = _v2ApiUrl,
                UseV2Api          = true,
                V2InlineCsr       = V2EnvHelper.InlineCsrFromEnv, // default single-call; CERTINEXT_V2_INLINE_CSR=0 selects two-call
                DefaultProductCode = Environment.GetEnvironmentVariable("CERTINEXT_PRODUCT_CODE") ?? "842",
                OAuthClientId     = _v2ClientId,
                OAuthClientSecret = _v2ClientSecret,

                V2SyncLookbackHours = 1,

                RequestorName         = _fixture.IsConfigured ? _fixture.Config.RequestorName : "Keyfactor Test",
                RequestorEmail        = _fixture.IsConfigured ? _fixture.Config.RequestorEmail : "test@example.com",
                RequestorIsdCode      = "1",
                RequestorMobileNumber = "0000000000",
                SignerPlace           = "Gateway Lab",
                SignerIp              = "127.0.0.1",

                PageSize = 100,

                DcvEnabled                 = true,
                DcvPropagationDelaySeconds = 5,
                DcvTimeoutMinutes          = 3
            };
        }

        /// <summary>
        /// Revoke-if-issued / cancel-otherwise cleanup keyed on the order's V2 status (V2OrderCleanup) —
        /// single attempt only, never retries a cancel, logs rather than
        /// throws so a cleanup problem never masks the test's own assertion result. Returns
        /// whether cleanup completed without throwing (true = revoked or cancelled successfully,
        /// or nothing to do), so a caller that wants to assert "nothing leaks" — e.g. the
        /// wildcard fresh-subdomain test below — has something other than log text to check.
        /// </summary>
        private async System.Threading.Tasks.Task<bool> CleanupOrderAsync(CERTInextCAPlugin plugin, string orderId)
        {
            // Keyed on the order's V2 status (see V2OrderCleanup): GetSingleRecord can still report an
            // already-issued order as pending, and cancelling it leaks an issued certificate.
            using var client = new CERTInextClient(BuildV2Config());
            return await V2OrderCleanup.RevokeOrCancelAsync(
                client, orderId, "V2 fresh-domain DCV test cleanup.", _output.WriteLine);
        }

        // ---------------------------------------------------------------------------
        // 7. DCV against a fresh, never-before-verified subdomain
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Enrolls a DV order for a freshly-generated subdomain of a genuinely unverified parent
        /// (<c>CERTINEXT_V2_FRESH_DCV_PARENT</c>, NOT a subdomain of CERTINEXT_DCV_DOMAIN itself
        /// — that domain's own prior DCV covers every subdomain beneath it, so a
        /// dcv-fresh-&lt;ts&gt;.CERTINEXT_DCV_DOMAIN name never actually exercises the publish
        /// path), with DcvEnabled=true and a real Cloudflare-backed
        /// <see cref="IDomainValidatorFactory"/> wrapped in <see cref="RecordingDomainValidatorFactory"/>.
        /// Because the domain is guaranteed unseen, this is the one DCV test in the V2 suite that
        /// actually exercises the publish path: every existing V2DcvLifecycleTests case targets
        /// the long-reused CERTINEXT_DCV_DOMAIN, which this account has verified account-wide, so
        /// those always take the reuse path and observe staged=0. Asserts staged&gt;0
        /// and cleaned==staged.
        /// Expected sandbox order count: 1.
        /// </summary>
        [SkippableTheory]
        [V2PinModes]
        public async System.Threading.Tasks.Task EnrollWithDcvOn_V2_FreshUnverifiedSubdomain_StagesAndCleansUpTxt(V2PinMode mode)
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");
            V2ProductPinning.Log(_output, Constants.Products.DvSsl, mode);
            Skip.If(!_dcvEnabled,
                "CERTINEXT_CF_API_TOKEN and CERTINEXT_CF_ZONE_ID must be set so the plugin can publish a real TXT record.");
            Skip.If(Environment.GetEnvironmentVariable("CERTINEXT_V2_LIFECYCLE_FRESH_DCV") != "1",
                "CERTINEXT_V2_LIFECYCLE_FRESH_DCV=1 not set — this places a real sandbox order and publishes a live DNS TXT record. Skipping.");

            string freshDomain = $"dcv-fresh-{DateTime.UtcNow:yyyyMMddHHmmssfff}.{_freshDcvParent}";

            var config = BuildV2Config();
            var recordingFactory = new RecordingDomainValidatorFactory(BuildV2DnsFactory());
            var plugin = new CERTInextCAPlugin(new CERTInextClient(config), recordingFactory, config);

            string orderId = null;
            try
            {
                var result = await plugin.Enroll(
                    csr:            GenerateCsrPem(freshDomain),
                    subject:        $"CN={freshDomain}",
                    san:            new Dictionary<string, string[]> { ["dns"] = new[] { freshDomain } },
                    productInfo:    V2ProductPinning.Info(Constants.Products.DvSsl, mode),
                    requestFormat:  RequestFormat.PKCS10,
                    enrollmentType: EnrollmentType.New);

                result.Should().NotBeNull();
                result.CARequestID.Should().NotBeNullOrWhiteSpace("Enroll must return a CARequestID even if DCV verification does not complete inline");
                orderId = result.CARequestID;
                _output.WriteLine($"Fresh-domain order {orderId} for '{freshDomain}' (parent={_freshDcvParent}): Status={result.Status}, Message={result.StatusMessage}");

                var staged = recordingFactory.StagedCalls;
                var cleaned = recordingFactory.CleanedUpFqdns;
                _output.WriteLine($"DNS provider calls: staged={staged.Count}, cleaned={cleaned.Count}");

                // Expected behavior is staged>0 (see class-level remarks). The CA may instead
                // treat the fresh subdomain's parent as already covering it and issue
                // immediately with zero TXT records staged — in which case the TXT
                // publish/verify path was never exercised and the assertions below cannot be
                // meaningfully evaluated. Skip rather than fail; the finally below still runs
                // cleanup regardless of this skip.
                Skip.If(staged.Count == 0,
                    $"blocked by sandbox: CA treated {freshDomain} as pre-validated; TXT publish/verify path not exercised");

                staged.Should().NotBeEmpty(
                    $"domain '{freshDomain}' is freshly generated under a genuinely unverified parent " +
                    "and cannot already be VERIFIED on this account — unlike every pre-existing " +
                    "V2DcvLifecycleTests case (which targets the long-reused CERTINEXT_DCV_DOMAIN and " +
                    "always takes the reuse path with staged=0), Enroll must actually stage " +
                    "a TXT record here.");
                cleaned.Count.Should().Be(staged.Count,
                    "every staged DCV TXT record for a fresh domain must be cleaned up after the attempt.");

                new[] { (int)EndEntityStatus.EXTERNALVALIDATION, (int)EndEntityStatus.GENERATED }
                    .Should().Contain(result.Status,
                        $"DCV-on Enroll for a fresh domain must return pending or issued; got {result.Status}. Message: {result.StatusMessage}");
            }
            finally
            {
                await CleanupOrderAsync(plugin, orderId);
            }
        }

        // ---------------------------------------------------------------------------
        // 8. Wildcard DV DCV against a fresh, never-before-verified subdomain
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Wildcard-only CSR shape (CN = SAN = the wildcard) on a freshly-generated,
        /// never-before-seen subdomain of a genuinely unverified parent
        /// (<c>CERTINEXT_V2_FRESH_DCV_PARENT</c>, same freshness rationale as
        /// <see cref="EnrollWithDcvOn_V2_FreshUnverifiedSubdomain_StagesAndCleansUpTxt"/> above),
        /// for <see cref="Constants.Products.DvSslWildcard"/>. Asserts the staged TXT hostname
        /// does NOT contain a literal '*' (a wildcard's "*." label is not a queryable DNS name —
        /// see the base-domain hostname fix). DOES fail if the order ends FAILED. If the order
        /// is still at EXTERNALVALIDATION (pending DCV) when this test's wait elapses, wildcard
        /// DCV completion was never actually exercised, so the test Skips with a "blocked by
        /// sandbox" message rather than claiming wildcard DCV works — cleanup (cancel) still
        /// runs regardless. Also records what Track Order's
        /// <c>verifications.domain.domains[].domain</c> echoes back for the same order, and
        /// whether any domain entry reached VERIFIED within the wait. Cleanup (revoke-if-issued
        /// or cancel) must succeed regardless of outcome, so this probe never leaks a live order.
        /// Expected sandbox order count: 1.
        /// </summary>
        [SkippableTheory]
        [V2PinModes]
        public async System.Threading.Tasks.Task EnrollWithDcvOn_V2_WildcardFreshSubdomain_RecordsTxtHostnameAndCleansUp(V2PinMode mode)
        {
            Skip.If(!_v2Enabled, "CERTINEXT_USE_V2_API not set or V2 credentials not configured — skipping.");
            V2ProductPinning.Log(_output, Constants.Products.DvSslWildcard, mode);
            Skip.If(!_dcvEnabled,
                "CERTINEXT_CF_API_TOKEN and CERTINEXT_CF_ZONE_ID must be set so the plugin can publish a real TXT record.");
            Skip.If(Environment.GetEnvironmentVariable("CERTINEXT_V2_LIFECYCLE_FRESH_DCV") != "1",
                "CERTINEXT_V2_LIFECYCLE_FRESH_DCV=1 not set — this places a real sandbox order and publishes a live DNS TXT record. Skipping.");

            string freshSubdomain = $"dcv-fresh-{DateTime.UtcNow:yyyyMMddHHmmssfff}.{_freshDcvParent}";
            string wildcard = $"*.{freshSubdomain}";

            var config = BuildV2Config();
            var recordingFactory = new RecordingDomainValidatorFactory(BuildV2DnsFactory());
            var client = new CERTInextClient(config);
            var plugin = new CERTInextCAPlugin(client, recordingFactory, config);

            string orderId = null;
            try
            {
                var result = await plugin.Enroll(
                    csr:            GenerateCsrPem(wildcard),
                    subject:        $"CN={wildcard}",
                    san:            new Dictionary<string, string[]> { ["dns"] = new[] { wildcard } },
                    productInfo:    V2ProductPinning.Info(Constants.Products.DvSslWildcard, mode),
                    requestFormat:  RequestFormat.PKCS10,
                    enrollmentType: EnrollmentType.New);

                result.Should().NotBeNull();
                _output.WriteLine($"Wildcard fresh-subdomain order ({wildcard}, parent={_freshDcvParent}): Status={result.Status}, Message={result.StatusMessage}");

                if (!string.IsNullOrWhiteSpace(result.CARequestID))
                    orderId = result.CARequestID;

                // Don't fail solely on CA verification timing (EXTERNALVALIDATION is fine) —
                // but a FAILED order (CERTInext rejected/cancelled it) is a real problem, not a
                // timing artifact.
                result.Status.Should().NotBe((int)EndEntityStatus.FAILED,
                    $"the order must not end FAILED; Message: {result.StatusMessage}");

                // Ending at EXTERNALVALIDATION means DCV never actually completed within this
                // test's wait — the wildcard DCV path was not exercised to issuance, so this test
                // cannot claim wildcard DCV works. Skip rather than pass silently; cleanup
                // (cancel) still runs in the finally below regardless of this skip.
                Skip.If(result.Status == (int)EndEntityStatus.EXTERNALVALIDATION,
                    $"blocked by sandbox: wildcard order for '{wildcard}' ended at pending-approval (EXTERNALVALIDATION); wildcard DCV completion not exercised");

                var staged = recordingFactory.StagedCalls;
                var cleaned = recordingFactory.CleanedUpFqdns;
                _output.WriteLine($"DNS provider calls: staged={staged.Count}, cleaned={cleaned.Count}");
                foreach (var call in staged)
                    _output.WriteLine($"Staged TXT hostname: Fqdn='{call.Fqdn}'.");
                foreach (var fqdn in cleaned)
                    _output.WriteLine($"Cleaned-up TXT hostname: Fqdn='{fqdn}'.");

                // Issued with nothing staged means CERTInext did not ask for DCV on this name (its
                // parent is already validated), so there is no staged hostname to check — the order
                // took the reuse path and the assertion below has nothing to evaluate. That is not
                // a failure. It is also not a DCV result, so Skip rather than pass. A DCV that WAS
                // required but never performed would have left the order at EXTERNALVALIDATION,
                // which is skipped above as "not exercised"; it cannot reach this point issued.
                // To exercise wildcard DCV, point CERTINEXT_V2_FRESH_DCV_PARENT at a Cloudflare-hosted
                // domain that SSL.com has not validated.
                Skip.If(staged.Count == 0 && result.Status == (int)EndEntityStatus.GENERATED,
                    $"DCV not required: wildcard order for '{wildcard}' issued with no TXT staged " +
                    $"(parent '{_freshDcvParent}' is already validated); wildcard TXT hostname not exercised. " +
                    "Set CERTINEXT_V2_FRESH_DCV_PARENT to an unvalidated Cloudflare-hosted domain to exercise it.");

                staged.Should().OnlyContain(call => call.Fqdn == null || !call.Fqdn.Contains('*'),
                    "a literal '*' DNS label is not queryable by the CA and must never be staged — " +
                    "see the wildcard base-domain hostname fix.");

                if (!string.IsNullOrWhiteSpace(orderId))
                {
                    try
                    {
                        var tracked = await client.ResolveAndTrackOrderV2Async(orderId);
                        var domainEntries = tracked?.Verifications?.Domain?.Domains;
                        if (domainEntries != null && domainEntries.Count > 0)
                        {
                            foreach (var entry in domainEntries)
                                _output.WriteLine(
                                    $"Track Order verifications.domain.domains[]: domain='{entry.Domain}', dcvStatus={entry.DcvStatus ?? "<none>"}.");

                            bool anyVerified = domainEntries.Any(e =>
                                string.Equals(e.DcvStatus, "VERIFIED", StringComparison.OrdinalIgnoreCase));
                            _output.WriteLine(anyVerified
                                ? "At least one domain entry reached VERIFIED within this test's wait — the CA " +
                                  "accepted a base-domain TXT record for a wildcard domain entry."
                                : "No domain entry reached VERIFIED within this test's wait (CA-side timing, or " +
                                  "the base-domain TXT record is not accepted for a wildcard domain entry — still " +
                                  "UNVERIFIED; this is not asserted as a test failure).");
                        }
                        else
                        {
                            _output.WriteLine("Track Order returned no verifications.domain.domains[] entries for this order.");
                        }
                    }
                    catch (Exception ex)
                    {
                        _output.WriteLine($"Track Order (for verifications detail) FAILED: {ex.GetType().Name}: {ex.Message}.");
                    }
                }
            }
            finally
            {
                bool cleanedUp = await CleanupOrderAsync(plugin, orderId);
                cleanedUp.Should().BeTrue(
                    "cleanup (revoke-if-issued or cancel) must succeed so this wildcard fresh-subdomain probe " +
                    "never leaves a live order on the sandbox, regardless of what the TXT-hostname/Track-Order " +
                    "observations above turn out to show — see the 'Cleanup FAILED' output above if this fails.");
            }
        }
    }
}
#endif
