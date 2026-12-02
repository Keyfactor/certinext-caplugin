// Copyright 2026 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Keyfactor.Extensions.CAPlugin.CERTInext.API;
using Keyfactor.Extensions.CAPlugin.CERTInext.API.V2;
using Keyfactor.Extensions.CAPlugin.CERTInext.Models;
using Keyfactor.Logging;
using Microsoft.Extensions.Logging;
using RestSharp;
using RestSharp.Authenticators;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Client
{
    /// <summary>
    /// RestSharp-based implementation of <see cref="ICERTInextClient"/> that wraps
    /// all CERTInext REST API operations.
    ///
    /// Authentication: the real CERTInext API requires a computed <c>authKey</c> in every
    /// request body meta block: <c>authKey = SHA256(accessKey + ts + txn)</c> (hex, lowercase).
    /// OAuth bearer token authentication is also supported for accounts that have it enabled.
    ///
    /// All endpoints use HTTP POST.  The base URL is configured as-is (e.g.
    /// <c>https://us-api.certinext.io/emSignHub-API/</c>) and endpoint names are
    /// appended directly (e.g. <c>ValidateCredentials</c>).
    /// </summary>
    public class CERTInextClient : ICERTInextClient, IDisposable
    {
        // Not readonly only so unit tests can capture the client's log output through
        // OverrideLoggerForTests. Production code never reassigns it.
        private static ILogger Logger = LogHandler.GetClassLogger<CERTInextClient>();

        /// <summary>
        /// Test seam: swaps the class-wide logger so a unit test can assert exactly what the client
        /// logs (request/response payload dumps, warnings). The logger is static and resolved once
        /// per process, so swapping <c>LogHandler.Factory</c> cannot reach it. Dispose the returned
        /// handle to restore the previous logger.
        /// </summary>
        internal static IDisposable OverrideLoggerForTests(ILogger logger)
        {
            var prior = Logger;
            Logger = logger ?? throw new ArgumentNullException(nameof(logger));
            return new LoggerOverride(prior);
        }

        private sealed class LoggerOverride : IDisposable
        {
            private ILogger _prior;
            public LoggerOverride(ILogger prior) => _prior = prior;
            public void Dispose()
            {
                if (_prior == null) return;
                Logger = _prior;
                _prior = null;
            }
        }

        private readonly CERTInextConfig _config;
        private readonly RestClient _http;

        // OAuth2 token cache — refreshed when expired (V1)
        private string _cachedToken;
        private DateTime _tokenExpiry = DateTime.MinValue;
        private readonly SemaphoreSlim _tokenLock = new SemaphoreSlim(1, 1);

        // V2 API HTTP client and token cache
        private readonly RestClient _httpV2;
        private string _v2Token;
        private DateTime _v2TokenExpiry = DateTime.MinValue;
        private readonly SemaphoreSlim _v2TokenLock = new SemaphoreSlim(1, 1);

        // ---------------------------------------------------------------------------
        // Construction
        // ---------------------------------------------------------------------------

        public CERTInextClient(CERTInextConfig config)
        {
            _config = config ?? throw new ArgumentNullException(nameof(config));

            var isOAuth = config.AuthMode.Equals(Constants.Config.AuthModeOAuth, StringComparison.OrdinalIgnoreCase) ||
                          config.AuthMode.Equals(Constants.Config.AuthModeOAuth2, StringComparison.OrdinalIgnoreCase);

            var options = new RestClientOptions(_config.ApiUrl.TrimEnd('/') + "/")
            {
                ThrowOnAnyError = false,
                Timeout = TimeSpan.FromSeconds(120),
                // OAuth: inject Bearer token per-request via authenticator.
                // AccessKey: no HTTP-level authenticator — auth is in the JSON body meta block.
                Authenticator = isOAuth ? new CERTInextOAuthAuthenticator(GetOrRefreshTokenAsync) : null
            };

            _http = new RestClient(options);

            // V2 client — only constructed when V2 is enabled and ApiUrl is set. A single ApiUrl
            // serves both modes (its meaning follows UseV2Api);
            // in V2 mode it is the V2 base URL (no trailing path suffix).
            // No authenticator: tokens are injected per-request via BuildV2RequestAsync.
            if (config.UseV2Api && !string.IsNullOrWhiteSpace(config.ApiUrl))
            {
                var v2Options = new RestClientOptions(config.ApiUrl.TrimEnd('/'))
                {
                    ThrowOnAnyError = false,
                    Timeout = TimeSpan.FromSeconds(120)
                };
                _httpV2 = new RestClient(v2Options);
            }
        }

        // ---------------------------------------------------------------------------
        // IDisposable
        // ---------------------------------------------------------------------------

        public void Dispose()
        {
            _http?.Dispose();
            _tokenLock?.Dispose();
            _httpV2?.Dispose();
            _v2TokenLock?.Dispose();
        }

        // ---------------------------------------------------------------------------
        // Nested authenticator — injects Authorization: Bearer <token> per-request
        // ---------------------------------------------------------------------------

        /// <summary>
        /// RestSharp authenticator that fetches (or reuses a cached) OAuth2 bearer
        /// token and injects it as an <c>Authorization: Bearer</c> header on every
        /// outgoing request.  The token provider is the client's own
        /// <see cref="GetOrRefreshTokenAsync"/> method, which handles caching and
        /// refresh with a semaphore so concurrent requests don't trigger redundant
        /// token fetches.
        /// </summary>
        private sealed class CERTInextOAuthAuthenticator : AuthenticatorBase
        {
            private readonly Func<CancellationToken, Task<string>> _tokenProvider;

            public CERTInextOAuthAuthenticator(Func<CancellationToken, Task<string>> tokenProvider)
                : base(string.Empty) // base stores the token; we override GetAuthenticationParameter instead
            {
                _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
            }

            protected override async ValueTask<Parameter> GetAuthenticationParameter(string accessToken)
            {
                // Fetch (or return the cached) token from the provider.
                // CancellationToken.None is acceptable here because RestSharp does not
                // pass a token through the authenticator interface.
                string token = await _tokenProvider(CancellationToken.None);
                return new HeaderParameter(KnownHeaders.Authorization, $"Bearer {token}");
            }
        }

        // ---------------------------------------------------------------------------
        // ICERTInextClient — real API methods
        // ---------------------------------------------------------------------------

        /// <inheritdoc/>
        public async Task PingAsync(CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            // POST {baseURL}ValidateCredentials — the real health/connectivity probe
            var body = new ValidateCredentialsRequest
            {
                Meta = await BuildMetaAsync(ct)
            };

            var req = new RestRequest(Constants.Api.ValidateCredentialsPath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteWithRetryAsync(req, ct);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}",
                Constants.Api.ValidateCredentialsPath, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode);

            if (!resp.IsSuccessful)
            {
                if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
                {
                    Logger.LogError(
                        "CERTInext health check authentication failure. HttpStatus={Status}, AuthMode={AuthMode}, LatencyMs={Latency}",
                        (int)resp.StatusCode, _config.AuthMode, sw.ElapsedMilliseconds);
                }
                else
                {
                    Logger.LogError(
                        "CERTInext health check failed. HttpStatus={Status}, LatencyMs={Latency}",
                        (int)resp.StatusCode, sw.ElapsedMilliseconds);
                }

                throw new Exception(
                    $"CERTInext health check failed. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
            }

            // Deserialize and check meta.status = "1"
            var result = DeserializeOrThrow<ValidateCredentialsResponse>(resp, "validate credentials");
            if (result.Meta != null && !result.Meta.IsSuccess)
            {
                // Authentication-failure-shaped event: log at Error so SOX-required
                // SIEM rules on authentication failures fire.  Every other meta-failure
                // call site logs at the LogApiFailure default (Warning).
                LogApiFailure("ValidateCredentials", resp,
                    result.Meta.ErrorCode, result.Meta.ErrorMessage,
                    level: LogLevel.Error);
                throw new Exception(
                    $"CERTInext credential validation failed: {MaskCaText(result.Meta.ErrorMessage) ?? result.Meta.ErrorCode}. " +
                    "See gateway logs for details.");
            }

            Logger.LogInformation("CERTInext health check successful. LatencyMs={Latency}", sw.ElapsedMilliseconds);
            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async Task<GenerateOrderResponse> PlaceOrderAsync(
            GenerateOrderSslRequest request,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            // Inject authentication meta if not already set
            if (request.Meta == null)
                request.Meta = await BuildMetaAsync(ct);

            // The domain set is logged here, at the wire, not just where Command hands it to us.
            // A UCC order that silently lost its SANs upstream of this point is otherwise
            // indistinguishable in the gateway log from one the CA stripped — reconciling the
            // enrollment-start "SANs=" line against this one localizes the loss immediately.
            var certInfo = request.OrderDetails?.CertificateInformation;
            Logger.LogInformation(
                "Submitting order to CERTInext. ProductCode={ProductCode}, DomainName={DomainName}, " +
                "AdditionalDomainCount={AdditionalDomainCount}, AdditionalDomains={AdditionalDomains}",
                request.OrderDetails?.ProductCode,
                LogSanitizer.Strip(certInfo?.DomainName),
                certInfo?.AdditionalDomains?.Count ?? 0,
                // Untyped by now: an email SAN submitted here is masked unless
                // LogSensitiveRequestData is on.
                LogSanitizer.FormatUntypedSans(certInfo?.AdditionalDomains, _config.LogSensitiveRequestData));

            GenerateOrderResponse result = null;
            RestResponse resp = null;
            // Cumulative backoff time across all rate-limit retries this call.  Emitted
            // on the success branch so an operator scraping gateway logs for rate-limit
            // pressure (SOC2 CC7.2 anomaly-detection) can correlate by single log line
            // rather than threading per-attempt warnings by OrderNumber.
            double totalRateLimitBackoffSeconds = 0.0;

            // Issue #8 rate-limit retry: the sandbox returns "Inactive Account User."
            // as a generic error string for several conditions, including burst-rate-limit
            // rejection. Empirically this resolves within seconds; auto-retrying lets a
            // transient burst limit hit transparently. After RateLimitMaxAttempts the
            // original exception is propagated unchanged so a genuinely-inactive account
            // surfaces as the same operator-facing failure today.
            for (int attempt = 1; ; attempt++)
            {
                // Refresh the request body's meta block on every retry — txn must be
                // unique per call (CERTInext rejects duplicate txns), and a fresh ts/txn
                // gives the CA a clean canary for whether the limiter has cleared.
                if (attempt > 1)
                    request.Meta = await BuildMetaAsync(ct);

                var req = new RestRequest(Constants.Api.GenerateOrderSslPath, Method.Post);
                string jsonBody = JsonSerializer.Serialize(request, GetJsonOptions());
                // Guarded: redaction is a regex + JSON-reader pass that must not run when Trace is off.
                if (Logger.IsEnabled(LogLevel.Trace))
                    Logger.LogTrace("PlaceOrderAsync request payload: {Payload}",
                        ApplyLoggingRedaction(jsonBody, _config.LogSensitiveRequestData));
                req.AddJsonBody(jsonBody);

                var sw = System.Diagnostics.Stopwatch.StartNew();
                // idempotent:false — order submission is non-idempotent. A network-level
                // timeout may occur after CERTInext already created the order, so re-sending the
                // same requestTxn would be rejected as EMS-947 and orphan the created order
                // Rate-limit retries are still handled below (with a fresh txn).
                resp = await ExecuteWithRetryAsync(req, ct, idempotent: false);
                sw.Stop();

                Logger.LogInformation(
                    "CERTInext API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}, RateLimitRetryAttempt={Attempt}",
                    Constants.Api.GenerateOrderSslPath, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode, attempt);

                if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
                {
                    Logger.LogError(
                        "PlaceOrder API authentication failure. HttpStatus={Status}, AuthMode={AuthMode}",
                        (int)resp.StatusCode, _config.AuthMode);
                    throw new Exception(
                        $"Authentication failure during certificate order. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
                }

                // Transient/network failure (5xx or no HTTP status) on a non-idempotent submit:
                // CERTInext may have already created the order (the response just didn't reach us).
                // We deliberately did not retry (see idempotent:false above). Fail clearly instead
                // of deserializing an empty body; if the order was created, the next sync imports it.
                bool transientFailure = !resp.IsSuccessful
                    && !((int)resp.StatusCode >= 400 && (int)resp.StatusCode < 500);
                if (transientFailure)
                {
                    Logger.LogWarning(
                        "PlaceOrder received no usable response (DomainName={Domain}, HttpStatus={Status}, LatencyMs={Latency}). " +
                        "Not retrying to avoid a duplicate order (EMS-947). If CERTInext created the order it " +
                        "will be imported by the next synchronization.",
                        LogSanitizer.Strip(request.OrderDetails?.CertificateInformation?.DomainName),
                        (int)resp.StatusCode, sw.ElapsedMilliseconds);
                    throw new Exception(
                        "CERTInext did not return a usable response to the order submission. If the order was " +
                        "created it will be imported by the next synchronization — do not resubmit immediately. " +
                        "See gateway logs for details.");
                }

                result = DeserializeOrThrow<GenerateOrderResponse>(resp, "place order");

                if (result.Meta != null && !result.Meta.IsSuccess)
                {
                    LogApiFailure(Constants.Api.GenerateOrderSslPath, resp,
                        result.Meta.ErrorCode, result.Meta.ErrorMessage);

                    // Auto-retry the documented rate-limit surface up to RateLimitMaxAttempts.
                    if (IsRateLimitSurface(result.Meta.ErrorMessage) && attempt < RateLimitMaxAttempts)
                    {
                        double waitSeconds = ComputeRateLimitBackoffSeconds(attempt);
                        totalRateLimitBackoffSeconds += waitSeconds;
                        Logger.LogWarning(
                            "PlaceOrder hit rate-limit-shaped error \"{ErrorMessage}\" (attempt {Attempt}/{Max}). " +
                            "Backing off {WaitSeconds:F1}s before retrying. See Troubleshooting in README for context.",
                            MaskCaText(result.Meta.ErrorMessage), attempt, RateLimitMaxAttempts, waitSeconds);
                        try
                        {
                            await Task.Delay(TimeSpan.FromSeconds(waitSeconds), ct);
                        }
                        catch (OperationCanceledException)
                        {
                            throw;
                        }
                        continue; // retry
                    }

                    // EMS-947 "Duplicate requestTxn": CERTInext already received an order for this
                    // transaction. The non-idempotent-retry handling above means this should not be
                    // caused by our own retry, but if it still surfaces the order exists on the CA
                    // side and will be imported by the next sync — say so, not a generic failure.
                    bool isDuplicateTxn =
                        string.Equals(result.Meta.ErrorCode, "EMS-947", StringComparison.OrdinalIgnoreCase)
                        || (result.Meta.ErrorMessage?.IndexOf("Duplicate requestTxn", StringComparison.OrdinalIgnoreCase) >= 0);
                    if (isDuplicateTxn)
                    {
                        // Log the classification decision itself (parity with the transient-failure
                        // branch above) so an auditor sees the plugin deliberately treated this as a
                        // benign duplicate rather than a hard failure.
                        Logger.LogWarning(
                            "PlaceOrder classified {ErrorCode} as a duplicate transaction (not a hard failure). " +
                            "DomainName={Domain}, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}. If an order exists " +
                            "for this transaction it will be imported by the next synchronization.",
                            result.Meta.ErrorCode,
                            LogSanitizer.Strip(request.OrderDetails?.CertificateInformation?.DomainName),
                            Constants.Api.GenerateOrderSslPath, (int)resp.StatusCode, sw.ElapsedMilliseconds);
                        throw new Exception(
                            "CERTInext reported a duplicate order transaction (EMS-947). If an order was created " +
                            "for this transaction it will be imported by the next synchronization — do not resubmit " +
                            "immediately. See gateway logs for details.");
                    }

                    throw new Exception(
                        $"CERTInext order failed: {MaskCaText(result.Meta.ErrorMessage) ?? result.Meta.ErrorCode}. " +
                        "See gateway logs for details.");
                }

                // Success — if we retried, emit a single summary line so the rate-limit
                // pressure is correlatable per-call without joining the per-attempt
                // warnings by OrderNumber.  (SOC2 CC7.2 anomaly-detection enablement.)
                if (attempt > 1)
                {
                    Logger.LogInformation(
                        "PlaceOrder succeeded after rate-limit retries. OrderNumber={OrderNumber}, " +
                        "RateLimitRetryCount={RetryCount}, TotalBackoffSeconds={BackoffSeconds:F1}",
                        result.OrderDetails?.OrderNumber, attempt - 1, totalRateLimitBackoffSeconds);
                }
                break; // success
            }

            Logger.LogInformation(
                "CERTInext order placed. OrderNumber={OrderNumber}, RequestNumber={RequestNumber}",
                result.OrderDetails?.OrderNumber, result.OrderDetails?.RequestNumber);
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task SubmitCsrAsync(SubmitCsrRequest request, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            if (request.Meta == null)
                request.Meta = await BuildMetaAsync(ct);

            Logger.LogInformation(
                "Submitting CSR to CERTInext. OrderNumber={OrderNumber}",
                request.OrderDetails?.OrderNumber);

            var req = new RestRequest(Constants.Api.SubmitCsrPath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(request, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            // idempotent:false — submitting a CSR is non-idempotent; do not resend on a network
            // timeout (the first attempt may have been received). See PlaceOrderAsync.
            var resp = await ExecuteWithRetryAsync(req, ct, idempotent: false);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}",
                Constants.Api.SubmitCsrPath, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode);

            if (!resp.IsSuccessful)
            {
                LogApiFailure(Constants.Api.SubmitCsrPath, resp);
                // Parity with PlaceOrderAsync: a transient/network failure on this non-idempotent
                // submit was NOT retried, so record that decision (the CSR may already have been
                // received). 4xx client errors fall through to the generic failure below.
                bool transientFailure = !((int)resp.StatusCode >= 400 && (int)resp.StatusCode < 500);
                if (transientFailure)
                {
                    Logger.LogWarning(
                        "SubmitCSR received no usable response (OrderNumber={OrderNumber}, HttpStatus={Status}, " +
                        "LatencyMs={Latency}); not retrying (non-idempotent). If CERTInext already received the CSR, " +
                        "do not resubmit immediately.",
                        request.OrderDetails?.OrderNumber, (int)resp.StatusCode, sw.ElapsedMilliseconds);
                    // Parity with PlaceOrderAsync: carry the actionable guidance into the surfaced
                    // exception, not only the log line.
                    throw new Exception(
                        "CERTInext did not return a usable response to the CSR submission. If the CSR was received " +
                        "it will take effect — do not resubmit immediately. See gateway logs for details.");
                }
                throw new Exception($"CERTInext SubmitCSR failed. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
            }

            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async Task<TrackOrderResponse> TrackOrderAsync(string orderNumber, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            var body = new TrackOrderRequest
            {
                Meta = await BuildMetaAsync(ct),
                OrderDetails = new TrackOrderDetails { OrderNumber = orderNumber }
            };

            var req = new RestRequest(Constants.Api.TrackOrderPath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteWithRetryAsync(req, ct);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}",
                Constants.Api.TrackOrderPath, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode);

            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                Logger.LogWarning("CERTInext order not found. OrderNumber={OrderNumber}", orderNumber);
                throw new KeyNotFoundException($"Order '{orderNumber}' was not found in CERTInext.");
            }

            if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
            {
                Logger.LogError(
                    "TrackOrder API authentication failure. OrderNumber={OrderNumber}, HttpStatus={Status}, AuthMode={AuthMode}",
                    orderNumber, (int)resp.StatusCode, _config.AuthMode);
                throw new Exception(
                    $"Authentication failure tracking order '{orderNumber}'. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
            }

            var result = DeserializeOrThrow<TrackOrderResponse>(resp, $"track order {orderNumber}");
            // Guarded: full syncs call TrackOrder thousands of times; skip redaction when Trace is off.
            if (Logger.IsEnabled(LogLevel.Trace))
                Logger.LogTrace("TrackOrderAsync response payload (Order={OrderNumber}): {Payload}",
                    orderNumber, ApplyLoggingRedaction(resp.Content, _config.LogSensitiveRequestData));

            // A meta status of "0" with errorCode EMS-913 or similar means the order was not found
            if (result.Meta != null && !result.Meta.IsSuccess)
            {
                LogApiFailure($"{Constants.Api.TrackOrderPath} {orderNumber}", resp,
                    result.Meta.ErrorCode, result.Meta.ErrorMessage);
                if (result.Meta.ErrorCode != null &&
                    (result.Meta.ErrorCode.StartsWith("EMS-9") || result.Meta.ErrorMessage?.Contains("not found", StringComparison.OrdinalIgnoreCase) == true))
                {
                    throw new KeyNotFoundException($"Order '{orderNumber}' was not found in CERTInext. Error: {MaskCaText(result.Meta.ErrorMessage)}");
                }
                throw new Exception(
                    $"CERTInext TrackOrder failed for order '{orderNumber}': {MaskCaText(result.Meta.ErrorMessage) ?? result.Meta.ErrorCode}.");
            }

            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<GetCertificateResponse> DownloadCertificateAsync(string orderNumber, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            var body = new GetCertificateRequest
            {
                Meta = await BuildMetaAsync(ct),
                OrderDetails = new GetCertificateOrderDetails
                {
                    OrderNumber = orderNumber,
                    RequestorEmail = _config.RequestorEmail
                }
            };

            var req = new RestRequest(Constants.Api.GetCertificatePath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteWithRetryAsync(req, ct);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}",
                Constants.Api.GetCertificatePath, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode);

            if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
            {
                Logger.LogError(
                    "DownloadCertificate API authentication failure. OrderNumber={OrderNumber}, HttpStatus={Status}, AuthMode={AuthMode}",
                    orderNumber, (int)resp.StatusCode, _config.AuthMode);
                throw new Exception(
                    $"Authentication failure downloading certificate for order '{orderNumber}'. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
            }

            var result = DeserializeOrThrow<GetCertificateResponse>(resp, $"download certificate {orderNumber}");

            if (result.Meta != null && !result.Meta.IsSuccess)
            {
                LogApiFailure($"{Constants.Api.GetCertificatePath} {orderNumber}", resp,
                    result.Meta.ErrorCode, result.Meta.ErrorMessage);
                throw new Exception(
                    $"CERTInext GetCertificate failed for order '{orderNumber}': {MaskCaText(result.Meta.ErrorMessage) ?? result.Meta.ErrorCode}.");
            }

            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task RevokeOrderAsync(RevokeOrderRequest request, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            if (request.Meta == null)
                request.Meta = await BuildMetaAsync(ct);

            Logger.LogInformation(
                "Submitting revocation request to CERTInext. OrderNumber={OrderNumber}, RevokeReasonId={ReasonId}",
                request.RevocationDetails?.OrderNumber, request.RevocationDetails?.RevokeReasonId);

            var req = new RestRequest(Constants.Api.RevokeOrderPath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(request, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteWithRetryAsync(req, ct);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}",
                Constants.Api.RevokeOrderPath, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode);

            if (!resp.IsSuccessful)
            {
                if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
                {
                    Logger.LogError(
                        "RevokeOrder API authentication failure. OrderNumber={OrderNumber}, HttpStatus={Status}, AuthMode={AuthMode}",
                        request.RevocationDetails?.OrderNumber, (int)resp.StatusCode, _config.AuthMode);
                    throw new Exception(
                        $"Authentication failure revoking order '{request.RevocationDetails?.OrderNumber}'. " +
                        $"HTTP {(int)resp.StatusCode}. See gateway logs for details.");
                }

                string errMsg = ExtractErrorMessage(resp.Content,
                    $"revoke order {request.RevocationDetails?.OrderNumber}",
                    logSensitiveRequestData: _config.LogSensitiveRequestData);
                Logger.LogError(
                    "RevokeOrder API call failed. OrderNumber={OrderNumber}, HttpStatus={Status}, Error={Error}",
                    request.RevocationDetails?.OrderNumber, (int)resp.StatusCode, errMsg);
                throw new Exception(errMsg);
            }

            // Check meta.status even on HTTP 200
            if (!string.IsNullOrWhiteSpace(resp.Content))
            {
                try
                {
                    var revResp = JsonSerializer.Deserialize<ValidateCredentialsResponse>(resp.Content, GetJsonOptions());
                    if (revResp?.Meta != null && !revResp.Meta.IsSuccess)
                    {
                        LogApiFailure(
                            $"{Constants.Api.RevokeOrderPath} {request.RevocationDetails?.OrderNumber}",
                            resp, revResp.Meta.ErrorCode, revResp.Meta.ErrorMessage);
                        throw new Exception(
                            $"CERTInext RevokeOrder returned failure for order " +
                            $"'{request.RevocationDetails?.OrderNumber}': {MaskCaText(revResp.Meta.ErrorMessage) ?? revResp.Meta.ErrorCode}.");
                    }
                }
                catch (JsonException)
                {
                    // Non-JSON body on 200 is tolerable for revoke
                }
            }

            Logger.LogInformation(
                "Certificate order revoked in CERTInext. OrderNumber={OrderNumber}, RevokeReasonId={ReasonId}",
                request.RevocationDetails?.OrderNumber, request.RevocationDetails?.RevokeReasonId);
            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async IAsyncEnumerable<OrderReportEntry> ListOrdersAsync(
            string orderDateFrom = null,
            int pageSize = Constants.Api.DefaultPageSize,
            [EnumeratorCancellation] CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            int page = 1;
            int totalCount = int.MaxValue; // sentinel until we read the first response

            while (true)
            {
                ct.ThrowIfCancellationRequested();

                var body = new GetOrderReportRequest
                {
                    Meta = await BuildMetaAsync(ct),
                    SearchCriteria = new OrderReportSearchCriteria
                    {
                        OrderDateFrom = orderDateFrom,
                        PageNumber = page.ToString(),
                        PageSize = Math.Min(pageSize, Constants.Api.MaxPageSize).ToString()
                    }
                };

                var req = new RestRequest(Constants.Api.GetOrderReportPath, Method.Post);
                req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));

                var sw = System.Diagnostics.Stopwatch.StartNew();
                var resp = await ExecuteWithRetryAsync(req, ct);
                sw.Stop();

                Logger.LogInformation(
                    "CERTInext API call: Method=POST, Path={Path}, Page={Page}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}",
                    Constants.Api.GetOrderReportPath, page, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode);

                if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
                {
                    Logger.LogError(
                        "ListOrders authentication failure. Page={Page}, HttpStatus={Status}, AuthMode={AuthMode}",
                        page, (int)resp.StatusCode, _config.AuthMode);
                    throw new Exception(
                        $"Authentication failure during order listing (page {page}). " +
                        $"HTTP {(int)resp.StatusCode}. See gateway logs for details.");
                }

                var listResp = DeserializeOrThrow<GetOrderReportResponse>(resp, $"list orders page {page}");

                if (listResp.Meta != null && !listResp.Meta.IsSuccess)
                {
                    // Empty result set is indicated by a failure meta on some API versions
                    Logger.LogInformation(
                        "GetOrderReport returned meta failure on page {Page}. ErrorCode={ErrorCode}",
                        page, listResp.Meta.ErrorCode);
                    break;
                }

                var ordersArray = listResp.OrderDetails?.OrdersArray;
                if (ordersArray == null || ordersArray.Count == 0)
                    break;

                // Use noOfPages from the response envelope to know when to stop
                if (page == 1)
                    totalCount = listResp.OrderDetails?.TotalNoOfResults ?? int.MaxValue;

                Logger.LogDebug("Fetched page {Page}/{TotalPages} with {Count} orders (totalResults={Total}).",
                    page, listResp.OrderDetails?.NoOfPages, ordersArray.Count,
                    totalCount == int.MaxValue ? "unknown" : totalCount.ToString());

                foreach (var entry in ordersArray)
                    yield return entry;

                // Stop when we have reached the last page
                int noOfPages = listResp.OrderDetails?.NoOfPages ?? 1;
                if (page >= noOfPages)
                    break;

                page++;
            }

            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async Task<List<ProductDetail>> GetProductDetailsAsync(CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            var body = new GetProductDetailsRequest
            {
                Meta = await BuildMetaAsync(ct),
                // Pass groupNumber when configured — required by some accounts to return
                // products from the nested categories structure (e.g. sandbox accounts).
                ProductDetails = new ProductDetailsFilter
                {
                    GroupNumber = string.IsNullOrWhiteSpace(_config.GroupNumber) ? null : _config.GroupNumber
                }
            };

            var req = new RestRequest(Constants.Api.GetProductDetailsPath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteWithRetryAsync(req, ct);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}, AuthMode={AuthMode}",
                Constants.Api.GetProductDetailsPath, (int)resp.StatusCode, sw.ElapsedMilliseconds, _config.AuthMode);

            if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
            {
                Logger.LogError(
                    "GetProductDetails API authentication failure. HttpStatus={Status}, AuthMode={AuthMode}",
                    (int)resp.StatusCode, _config.AuthMode);
                throw new Exception(
                    $"Authentication failure retrieving product details. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
            }

            var result = DeserializeOrThrow<GetProductDetailsResponse>(resp, "get product details");

            // The API returns a nested structure: productDetails[].products[].productCode
            // FlattenProducts() extracts all products from all category envelopes.
            var products = result.FlattenProducts();
            Logger.LogInformation("Retrieved {Count} product codes from CERTInext.",
                products.Count);
            Logger.MethodExit(LogLevel.Trace);
            return products;
        }

        // ---------------------------------------------------------------------------
        // ICERTInextClient — legacy wrapper methods
        // ---------------------------------------------------------------------------

        /// <inheritdoc/>
        public async Task<EnrollCertificateResponse> EnrollCertificateAsync(
            EnrollCertificateRequest request,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            Logger.LogInformation("Submitting enrollment request to CERTInext (legacy) for profile {ProfileId}", request.ProfileId);

            // Build a GenerateOrderSSL request from the legacy EnrollCertificateRequest
            var orderReq = BuildOrderRequestFromLegacyEnrollRequest(request);
            var orderResp = await PlaceOrderAsync(orderReq, ct);

            string orderNumber = orderResp.OrderDetails?.OrderNumber;
            if (string.IsNullOrWhiteSpace(orderNumber))
                throw new Exception("CERTInext order placement succeeded but returned no orderNumber.");

            // If the CSR was provided in the legacy request, submit it now if not already included in the order
            // (The real API accepts CSR inline in GenerateOrderSSL; the legacy flow may not have set it)

            // Poll TrackOrder to get the current status. The order already exists at CERTInext
            // (and is paid for), so a failure here must not fail the enrollment — see
            // TryTrackOrderAfterPlacementAsync.
            var trackResp = await TryTrackOrderAfterPlacementAsync(orderNumber, "enrollment", ct);
            string certStatusId = trackResp?.OrderDetails?.CertificateStatusId ?? "1";

            // Try to download the certificate if the order is fulfilled
            string pemCert = null;
            string serialNumber = null;
            if (IsCertificateDownloadable(certStatusId))
            {
                try
                {
                    var certResp = await DownloadCertificateAsync(orderNumber, ct);
                    pemCert = certResp.CertificateDetails?.EndEntityCertificate;
                    serialNumber = certResp.CertificateDetails?.CertificateSerialNumber;
                }
                catch (Exception ex)
                {
                    Logger.LogWarning(ex, "Certificate download after order placement failed for order {OrderNumber}. " +
                        "Certificate will be retrieved during next synchronization.", orderNumber);
                }
            }

            int disposition = StatusMapper.CertificateStatusIdToRequestDisposition(certStatusId);

            var legacyResp = new EnrollCertificateResponse
            {
                Id = orderNumber,
                Status = MapCertStatusIdToLegacyString(certStatusId),
                Certificate = pemCert,
                SerialNumber = serialNumber,
                ProfileId = request.ProfileId,
                Message = trackResp?.OrderDetails?.CertificateStatus
            };

            Logger.LogInformation(
                "CERTInext enrollment submitted (legacy). OrderNumber={OrderNumber}, CertificateStatusId={StatusId}",
                orderNumber, certStatusId);
            Logger.MethodExit(LogLevel.Trace);
            return legacyResp;
        }

        /// <inheritdoc/>
        public async Task<EnrollCertificateResponse> RenewCertificateAsync(
            string certificateId,
            RenewCertificateRequest request,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            Logger.LogInformation("Submitting renewal request to CERTInext (legacy). PriorOrderNumber={CertId}", certificateId);

            // The real CERTInext API has no dedicated renew endpoint.
            // Retrieve the prior order's product code and domain from TrackOrder,
            // then place a new GenerateOrderSSL order.
            TrackOrderResponse priorTrack;
            try
            {
                priorTrack = await TrackOrderAsync(certificateId, ct);
            }
            catch (KeyNotFoundException)
            {
                throw new KeyNotFoundException($"Cannot renew: prior order '{certificateId}' was not found in CERTInext.");
            }

            // Primary domain for the renewal order. Prefer the CN of the subject Command gave
            // us; the prior order's requestorName is only a last resort and is not a domain —
            // it is retained solely so an old caller that sets no Subject still gets a domain.
            // Hoisted: the same parse drives both the domain and the "did we get a CN?" warning,
            // mirroring BuildOrderRequestFromLegacyEnrollRequest.
            string subjectCn = ExtractCnFromSubject(request.Subject);

            string renewalDomainName =
                subjectCn
                ?? priorTrack.OrderDetails?.RequestorInformation?.RequestorName
                ?? "unknown";

            if (subjectCn == null)
            {
                Logger.LogWarning(
                    "Renewal of order {PriorId} has no usable CN in its subject; falling back to " +
                    "DomainName='{DomainName}' from the prior order. Verify the renewed certificate's " +
                    "primary domain.",
                    certificateId, LogSanitizer.Strip(renewalDomainName));
            }

            // Prefer the template's own product code (threaded through via request.ProfileId);
            // only fall back to the connector-level default when the caller didn't supply one.
            // EnrollmentParams.ProductCode never returns null (it returns string.Empty when it
            // can't resolve a code), so this must be a blank check, not a null-coalesce — a
            // null-coalesce here would make the DefaultProductCode fallback unreachable, the
            // same dead-fallback bug that made DefaultProductCode a no-op for new enrollments.
            string renewalProductCode = string.IsNullOrWhiteSpace(request.ProfileId)
                ? (_config.DefaultProductCode ?? string.Empty)
                : request.ProfileId;

            // Same order-details builder as new enrollment, so a renewal sends every field a new
            // order does (groupNumber, autoSecureWWW, technicalPointOfContact, organizationDetails,
            // remarks) and follows the connector's validity / autoRenew / emailNotifications /
            // accountingModel settings plus the ValidityYears/Days/Comment the plugin passes.
            var orderReq = new GenerateOrderSslRequest
            {
                Meta = await BuildMetaAsync(ct),
                OrderDetails = BuildSslOrderDetails(
                    productCode: renewalProductCode,
                    domainName: renewalDomainName,
                    sans: request.Sans,
                    csr: request.Csr,
                    validityYears: request.ValidityYears,
                    validityDays: request.ValidityDays,
                    requesterName: request.RequesterName,
                    requesterEmail: request.RequesterEmail,
                    comment: request.Comment,
                    signerName: request.SignerName,
                    signerPlace: request.SignerPlace,
                    signerIp: request.SignerIp)
            };

            var orderResp = await PlaceOrderAsync(orderReq, ct);
            string newOrderNumber = orderResp.OrderDetails?.OrderNumber;

            if (string.IsNullOrWhiteSpace(newOrderNumber))
                throw new Exception("CERTInext renewal order placement succeeded but returned no orderNumber.");

            // Same post-placement rule as enrollment: the renewal order exists, so a TrackOrder
            // failure degrades to a pending result instead of failing the renewal.
            var trackResp = await TryTrackOrderAfterPlacementAsync(newOrderNumber, "renewal", ct);
            string certStatusId = trackResp?.OrderDetails?.CertificateStatusId ?? "1";

            string pemCert = null;
            string serialNumber = null;
            if (IsCertificateDownloadable(certStatusId))
            {
                try
                {
                    var certResp = await DownloadCertificateAsync(newOrderNumber, ct);
                    pemCert = certResp.CertificateDetails?.EndEntityCertificate;
                    serialNumber = certResp.CertificateDetails?.CertificateSerialNumber;
                }
                catch (Exception ex)
                {
                    Logger.LogWarning(ex, "Certificate download failed for renewed order {OrderNumber}.", newOrderNumber);
                }
            }

            var legacyResp = new EnrollCertificateResponse
            {
                Id = newOrderNumber,
                Status = MapCertStatusIdToLegacyString(certStatusId),
                Certificate = pemCert,
                SerialNumber = serialNumber,
                Message = trackResp?.OrderDetails?.CertificateStatus
            };

            Logger.LogInformation(
                "CERTInext renewal submitted (legacy). PriorOrderNumber={PriorId}, NewOrderNumber={NewId}",
                certificateId, newOrderNumber);
            Logger.MethodExit(LogLevel.Trace);
            return legacyResp;
        }

        /// <summary>
        /// Looks up the status of an order that <c>GenerateOrderSSL</c> has just placed. The order
        /// already exists at CERTInext (and is paid for), so a failure here — a transient 5xx, a
        /// timeout, or an EMS-9xx "not found" during propagation lag surfacing as
        /// <see cref="KeyNotFoundException"/> — must not fail the enrollment/renewal: that would hide
        /// the order number from Command and let an operator retry place a duplicate paid order.
        /// On failure this logs a Warning naming the order and returns <c>null</c>; the callers then
        /// treat the status as unknown (pending), so sync and pickup finish the order later.
        /// A genuine cancellation (<paramref name="ct"/> cancelled) still propagates; an
        /// <see cref="OperationCanceledException"/> with a live token (an HTTP-timeout
        /// <see cref="TaskCanceledException"/>) is treated like any other failure.
        /// </summary>
        private async Task<TrackOrderResponse> TryTrackOrderAfterPlacementAsync(
            string orderNumber, string operation, CancellationToken ct)
        {
            try
            {
                return await TrackOrderAsync(orderNumber, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                Logger.LogWarning(
                    "CERTInext {Operation} was cancelled after order {OrderNumber} was placed. The order exists at " +
                    "CERTInext and will be imported by the next synchronization.",
                    operation, orderNumber);
                throw;
            }
            catch (Exception ex)
            {
                Logger.LogWarning(ex,
                    "TrackOrder failed after order {OrderNumber} was placed ({Operation}); the order exists at " +
                    "CERTInext. Returning a pending result carrying the order number; the certificate will be " +
                    "retrieved during next synchronization.",
                    orderNumber, operation);
                return null;
            }
        }

        /// <inheritdoc/>
        public async Task<LegacyGetCertificateResponse> GetCertificateAsync(
            string certificateId,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            // 1. Track order for status and metadata
            TrackOrderResponse trackResp;
            try
            {
                trackResp = await TrackOrderAsync(certificateId, ct);
            }
            catch (KeyNotFoundException)
            {
                Logger.LogWarning("CERTInext order not found. OrderNumber={OrderNumber}", certificateId);
                throw new KeyNotFoundException($"Order '{certificateId}' was not found in CERTInext.");
            }

            string certStatusId = trackResp.OrderDetails?.CertificateStatusId ?? "1";
            string pemCert = null;
            string serialNumber = null;

            // 2. Download certificate if it is available
            if (IsCertificateDownloadable(certStatusId))
            {
                try
                {
                    var certResp = await DownloadCertificateAsync(certificateId, ct);
                    pemCert = certResp.CertificateDetails?.EndEntityCertificate;
                    serialNumber = certResp.CertificateDetails?.CertificateSerialNumber;
                }
                catch (Exception ex)
                {
                    Logger.LogWarning(ex, "Certificate download failed for order {OrderNumber}.", certificateId);
                }
            }

            // 3. Map to legacy type
            var revDetails = trackResp.OrderDetails?.RevocationDetails;
            int? revokeReasonInt = null;
            if (revDetails != null && int.TryParse(revDetails.RevokeReasonId, out int rid))
                revokeReasonInt = rid;

            var result = new LegacyGetCertificateResponse
            {
                Id = certificateId,
                Status = MapCertStatusIdToLegacyString(certStatusId),
                Certificate = pemCert,
                SerialNumber = serialNumber,
                RequesterName = trackResp.OrderDetails?.RequestorInformation?.RequestorName,
                RequesterEmail = trackResp.OrderDetails?.RequestorInformation?.RequestorEmail,
                RevocationReason = revokeReasonInt.HasValue
                    ? StatusMapper.ToRevocationReason((uint)StatusMapper.RevokeReasonIdToCrlCode(revokeReasonInt.Value))
                    : null
            };

            if (!string.IsNullOrWhiteSpace(revDetails?.RevokeProcessedDate) &&
                DateTime.TryParse(revDetails.RevokeProcessedDate, out DateTime revokedAt))
            {
                result.RevokedAt = revokedAt;
            }

            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task RevokeCertificateAsync(
            string certificateId,
            RevokeCertificateRequest request,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            // Map the legacy reason string to a CERTInext revokeReasonId
            uint crlCode = MapLegacyReasonStringToCrlCode(request.Reason);
            string revokeReasonId = StatusMapper.ToRevocationReasonId(crlCode);

            var revokeReq = new RevokeOrderRequest
            {
                Meta = await BuildMetaAsync(ct),
                RevocationDetails = new RevocationDetails
                {
                    OrderNumber = certificateId,
                    RequestorEmail = _config.RequestorEmail,
                    RevokeReasonId = revokeReasonId,
                    RevokeRemarks = request.Comment ?? $"Revoked via Keyfactor Command. Reason: {request.Reason}."
                }
            };

            await RevokeOrderAsync(revokeReq, ct);
            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async IAsyncEnumerable<LegacyGetCertificateResponse> ListCertificatesAsync(
            DateTime? issuedAfter = null,
            int pageSize = Constants.Api.DefaultPageSize,
            [EnumeratorCancellation] CancellationToken ct = default)
        {
            // Map the issuedAfter DateTime to an orderDateFrom string if provided
            string orderDateFrom = issuedAfter.HasValue
                ? issuedAfter.Value.ToUniversalTime().ToString("yyyy-MM-dd")
                : null;

            await foreach (var entry in ListOrdersAsync(orderDateFrom, pageSize, ct))
            {
                yield return MapOrderReportEntryToLegacy(entry);
            }
        }

        /// <inheritdoc/>
        public async Task<List<ProfileInfo>> GetProfilesAsync(CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            var products = await GetProductDetailsAsync(ct);
            var profiles = new List<ProfileInfo>();

            foreach (var p in products)
            {
                profiles.Add(new ProfileInfo
                {
                    Id = p.ProductCode,
                    Name = p.ProductName,
                    Description = p.ProductType,
                    Active = p.Active,
                    DefaultValidityDays = 365
                });
            }

            Logger.LogInformation("Retrieved {Count} profiles from CERTInext.", profiles.Count);
            Logger.MethodExit(LogLevel.Trace);
            return profiles;
        }

        // ---------------------------------------------------------------------------
        // ICERTInextClient — DCV methods
        // ---------------------------------------------------------------------------

        /// <inheritdoc/>
        public async Task<GetDcvResponse> GetDcvAsync(
            string orderNumber,
            string domainName,
            string dcvMethod,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            var body = new GetDcvRequest
            {
                Meta = await BuildMetaAsync(ct),
                DcvDetails = new DcvRequestDetails
                {
                    RequestorEmail = _config.RequestorEmail,
                    OrderNumber = orderNumber,
                    DomainName = domainName,
                    DcvMethod = dcvMethod
                }
            };

            var req = new RestRequest(Constants.Api.GetDcvPath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteWithRetryAsync(req, ct);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, OrderNumber={OrderNumber}, Domain={Domain}, HttpStatus={Status}, LatencyMs={Latency}",
                Constants.Api.GetDcvPath, orderNumber, domainName, (int)resp.StatusCode, sw.ElapsedMilliseconds);

            if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
            {
                Logger.LogError(
                    "GetDcv API authentication failure. OrderNumber={OrderNumber}, Domain={Domain}, HttpStatus={Status}",
                    orderNumber, domainName, (int)resp.StatusCode);
                throw new Exception(
                    $"Authentication failure calling GetDcv for order '{orderNumber}' domain '{domainName}'. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
            }

            var result = DeserializeOrThrow<GetDcvResponse>(resp, $"get DCV token {orderNumber}/{domainName}");

            if (result.Meta != null && !result.Meta.IsSuccess)
            {
                LogApiFailure(
                    $"{Constants.Api.GetDcvPath} {orderNumber}/{domainName}",
                    resp, result.Meta.ErrorCode, result.Meta.ErrorMessage);
                throw new Exception(
                    $"CERTInext GetDcv failed for order '{orderNumber}' domain '{domainName}': {MaskCaText(result.Meta.ErrorMessage) ?? result.Meta.ErrorCode}.");
            }

            // SOX CC7.3: log token presence (never value) so each DCV step is independently
            // auditable — an auditor must be able to confirm the token was obtained before
            // StageValidation was called.
            Logger.LogInformation(
                "GetDcv response received. OrderNumber={OrderNumber}, Domain={Domain}, TokenPresent={TokenPresent}",
                orderNumber, domainName, !string.IsNullOrWhiteSpace(result.DcvDetails?.Token));

            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task VerifyDcvAsync(
            string orderNumber,
            string domainName,
            string dcvMethod,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);

            var body = new VerifyDcvRequest
            {
                Meta = await BuildMetaAsync(ct),
                DcvDetails = new DcvRequestDetails
                {
                    RequestorEmail = _config.RequestorEmail,
                    OrderNumber = orderNumber,
                    DomainName = domainName,
                    DcvMethod = dcvMethod
                }
            };

            var req = new RestRequest(Constants.Api.VerifyDcvPath, Method.Post);
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));

            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteWithRetryAsync(req, ct);
            sw.Stop();

            Logger.LogInformation(
                "CERTInext API call: Method=POST, Path={Path}, OrderNumber={OrderNumber}, Domain={Domain}, HttpStatus={Status}, LatencyMs={Latency}",
                Constants.Api.VerifyDcvPath, orderNumber, domainName, (int)resp.StatusCode, sw.ElapsedMilliseconds);

            if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
            {
                Logger.LogError(
                    "VerifyDcv API authentication failure. OrderNumber={OrderNumber}, Domain={Domain}, HttpStatus={Status}",
                    orderNumber, domainName, (int)resp.StatusCode);
                throw new Exception(
                    $"Authentication failure calling VerifyDcv for order '{orderNumber}' domain '{domainName}'. HTTP {(int)resp.StatusCode}. See gateway logs for details.");
            }

            if (!resp.IsSuccessful)
                throw new Exception(
                    $"CERTInext VerifyDcv failed for order '{orderNumber}' domain '{domainName}'. HTTP {(int)resp.StatusCode}. See gateway logs for details.");

            // Attempt to read meta.status from the response body
            if (!string.IsNullOrWhiteSpace(resp.Content))
            {
                try
                {
                    var verifyResp = JsonSerializer.Deserialize<VerifyDcvResponse>(resp.Content, GetJsonOptions());
                    if (verifyResp?.Meta != null && !verifyResp.Meta.IsSuccess)
                    {
                        // SOX CC7.3 + issue #8: log the failure with the raw body so an
                        // auditor / operator can see exactly what CERTInext returned.
                        LogApiFailure(
                            $"{Constants.Api.VerifyDcvPath} {orderNumber}/{domainName}",
                            resp, verifyResp.Meta.ErrorCode, verifyResp.Meta.ErrorMessage);
                        throw new Exception(
                            $"CERTInext VerifyDcv returned failure for order '{orderNumber}' domain '{domainName}': {MaskCaText(verifyResp.Meta.ErrorMessage) ?? verifyResp.Meta.ErrorCode}.");
                    }
                }
                catch (JsonException) { /* non-JSON 200 body is acceptable */ }
            }

            // SOX CC7.3 / SOC2 CC7.3: log success only after the meta check so the log entry
            // unambiguously reflects that CERTInext acknowledged the verification request.
            Logger.LogInformation(
                "DCV verification succeeded. OrderNumber={OrderNumber}, Domain={Domain}", orderNumber, domainName);
            Logger.MethodExit(LogLevel.Trace);
        }

        // ---------------------------------------------------------------------------
        // Auth helpers
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Builds the meta authentication block for a CERTInext API request.
        /// For AccessKey auth: authKey = SHA256(accessKey + ts + txn) (hex, lowercase).
        /// For OAuth auth: the bearer token is injected as an HTTP header automatically by
        /// <see cref="CERTInextOAuthAuthenticator"/> — authKey is left empty in the meta block
        /// (the server accepts the bearer token in lieu of authKey).  The meta block is still
        /// required for ver/ts/txn/accountNumber in both auth modes.
        /// </summary>
        private Task<RequestMeta> BuildMetaAsync(CancellationToken ct)
        {
            string ts = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:sszzz");
            string txn = GenerateTxnId();

            string authKey;
            if (_config.AuthMode.Equals(Constants.Config.AuthModeOAuth, StringComparison.OrdinalIgnoreCase) ||
                _config.AuthMode.Equals(Constants.Config.AuthModeOAuth2, StringComparison.OrdinalIgnoreCase))
            {
                // OAuth: bearer token is injected by CERTInextOAuthAuthenticator per-request.
                // Leave authKey empty in the meta block — the API accepts the bearer token
                // in the Authorization header instead.
                authKey = string.Empty;
            }
            else
            {
                // AccessKey: compute SHA256(accessKey + ts + txn)
                authKey = ComputeAuthKey(_config.ApiKey, ts, txn);
            }

            // SOC2 CC7.2: log credential use at Debug only — this is called on every outbound
            // request, so Information would flood the log and degrade anomaly detection signal.
            // Per-operation audit entries (LogInformation) are emitted at the call sites above.
            Logger.LogDebug(
                "Outbound API request authenticated. AuthMode={AuthMode}, AccountNumber={AccountNumber}, " +
                "ApiKeyPresent={Present}",
                _config.AuthMode, _config.AccountNumber, !string.IsNullOrEmpty(_config.ApiKey));

            return Task.FromResult(new RequestMeta
            {
                Ver = Constants.Api.MetaVersion,
                Ts = ts,
                Txn = txn,
                AccountNumber = _config.AccountNumber,
                AuthKey = authKey
            });
        }

        /// <summary>
        /// Computes the CERTInext authKey: SHA256(accessKey + ts + txn) as lowercase hex.
        ///
        /// Implemented with BouncyCastle (per the project's crypto policy: all hashing and
        /// key handling goes through BouncyCastle, never BCL System.Security.Cryptography).
        /// </summary>
        private static string ComputeAuthKey(string accessKey, string ts, string txn)
        {
            string input = accessKey + ts + txn;
            byte[] inputBytes = Encoding.UTF8.GetBytes(input);
            var digest = new Org.BouncyCastle.Crypto.Digests.Sha256Digest();
            digest.BlockUpdate(inputBytes, 0, inputBytes.Length);
            byte[] hash = new byte[digest.GetDigestSize()];
            digest.DoFinal(hash, 0);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        /// <summary>
        /// Generates a unique transaction ID (decimal, up to 18 digits).
        ///
        /// `txn` is part of the SHA-256 input for the CERTInext authKey
        /// (<c>SHA256(accessKey + ts + txn)</c>).  A predictable txn shrinks the search
        /// space against a leaked accessKey, so we use a cryptographically-strong source
        /// rather than <see cref="Random.Shared"/> — per the project's BouncyCastle-only
        /// crypto policy, that source is <c>Org.BouncyCastle.Security.SecureRandom</c>.
        /// </summary>
        private static readonly Org.BouncyCastle.Security.SecureRandom _txnRandom =
            new Org.BouncyCastle.Security.SecureRandom();

        private static string GenerateTxnId()
        {
            // Produce a positive long in [1, 1e18). NextLong() returns the full Int64
            // range including negatives — mask off the sign bit and reduce.
            long val = (_txnRandom.NextLong() & long.MaxValue) % 1_000_000_000_000_000_000L + 1L;
            return val.ToString();
        }

        /// <summary>
        /// Returns a valid OAuth2 access token, refreshing it if expired. Thread-safe.
        /// </summary>
        // ---------------------------------------------------------------------------
        // ICERTInextClient — V2 REST API methods
        // ---------------------------------------------------------------------------

        /// <inheritdoc/>
        public async Task<V2AuthMeResponse> GetAuthMeV2Async(CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            var req = await BuildV2RequestAsync(Constants.ApiV2.AuthMePath, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            ThrowOnV2Failure(resp, "auth/me");
            var result = DeserializeV2OrThrow<V2AuthMeResponse>(resp, "auth/me");
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task PingV2Async(CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            var me = await GetAuthMeV2Async(ct);
            Logger.LogInformation(
                "CERTInext V2 ping successful. AccountNumber={AccountNumber}, AuthType={AuthType}",
                me.AccountNumber, me.AuthType);
            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async Task<V2CreateOrderResponse> PlaceOrderV2Async(
            string productFamilySlug,
            string productCode,
            V2CreateSslOrderRequest request,
            CancellationToken ct = default)
        {
            // The SSL-shaped body must only ever go to the SSL endpoint: substituting the slug
            // into the URL unchecked would let a private-pki/signature template silently send
            // this body to the wrong family's create endpoint.
            if (!string.Equals(productFamilySlug, Constants.ApiV2.FamilySsl, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException(
                    $"A V2 SSL/TLS order body can only be sent to the '{Constants.ApiV2.FamilySsl}' family, " +
                    $"not '{productFamilySlug}'. Use the Private PKI or Document Signer PlaceOrderV2Async overload.",
                    nameof(productFamilySlug));

            return await PlaceOrderV2CoreAsync(Constants.ApiV2.SslCertificatesPath, productCode, request, ct);
        }

        /// <inheritdoc/>
        public Task<V2CreateOrderResponse> PlaceOrderV2Async(
            string productCode,
            V2CreatePrivatePkiOrderRequest request,
            CancellationToken ct = default)
            => PlaceOrderV2CoreAsync(Constants.ApiV2.PrivatePkiCertificatesPath, productCode, request, ct);

        /// <inheritdoc/>
        public Task<V2CreateOrderResponse> PlaceOrderV2Async(
            string productCode,
            V2CreateSignatureOrderRequest request,
            CancellationToken ct = default)
            => PlaceOrderV2CoreAsync(Constants.ApiV2.SignatureCertificatesPath, productCode, request, ct);

        /// <summary>
        /// Shared V2 create-order transport for every product family: POSTs the
        /// family-specific body to <paramref name="path"/> with the X-Product-Code and
        /// Idempotency-Key headers. Request and response bodies are only ever logged (Trace)
        /// through <see cref="ApplyLoggingRedaction"/>, so credentials are always scrubbed and
        /// requestor/subject PII is scrubbed unless <c>LogSensitiveRequestData</c> is on.
        /// X-Product-Code is the spec's "Optional override" on SSL, Private PKI and Document Signer
        /// create: when it is absent the CERTInext wrapper resolves the catalog product itself
        /// (from <c>productVariant</c>/<c>variant</c>, the wildcard shape of <c>certificate.domain</c>
        /// and whether <c>additionalDomains</c> is non-empty). A null/blank
        /// <paramref name="productCode"/> therefore omits the header entirely rather than sending it
        /// empty, which is not itself a valid override value.
        /// </summary>
        private async Task<V2CreateOrderResponse> PlaceOrderV2CoreAsync<TRequest>(
            string path,
            string productCode,
            TRequest request,
            CancellationToken ct)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string idempotencyKey = Guid.NewGuid().ToString();
            var req = await BuildV2RequestAsync(path, Method.Post, ct, idempotencyKey);
            if (!string.IsNullOrWhiteSpace(productCode))
                req.AddHeader("X-Product-Code", productCode);
            string json = JsonSerializer.Serialize(request, GetJsonOptions());
            if (Logger.IsEnabled(LogLevel.Trace))
                Logger.LogTrace("PlaceOrderV2Async request payload: {Payload}",
                    ApplyLoggingRedaction(json, _config.LogSensitiveRequestData));
            req.AddJsonBody(json);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteV2Async(req, ct);
            sw.Stop();
            Logger.LogInformation(
                "CERTInext V2 API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}",
                path, (int)resp.StatusCode, sw.ElapsedMilliseconds);
            if (Logger.IsEnabled(LogLevel.Trace))
                Logger.LogTrace("PlaceOrderV2Async response: {Body}",
                    ApplyLoggingRedaction(resp.Content, _config.LogSensitiveRequestData));

            // Transient/network failure (5xx or no HTTP status) on a non-idempotent create: the
            // order may exist at the CA (with V2InlineCsr it carries the CSR and may even issue).
            // Never retried (a replay could duplicate the order). Same wording as V1's
            // PlaceOrderAsync so operators see one message for "created but we never heard back".
            // 401/403 and 4xx keep their dedicated handling in ThrowOnV2Failure below.
            // Only for an inline-CSR SSL create: in the two-call flow an order created behind a lost
            // response has no CSR, never issues, and resubmitting is the right move (af036ae behaviour).
            bool inlineCsrCreate = _config.V2InlineCsr
                && string.Equals(path, Constants.ApiV2.SslCertificatesPath, StringComparison.Ordinal);
            int createStatus = (int)resp.StatusCode;
            if (inlineCsrCreate && !resp.IsSuccessful && (createStatus == 0 || createStatus >= 500))
            {
                LogV2ApiFailure("V2 place order", resp, LogLevel.Warning);
                Logger.LogWarning(
                    "V2 place order received no usable response (Path={Path}, HttpStatus={Status}, LatencyMs={Latency}). " +
                    "Not retrying to avoid a duplicate order. If CERTInext created the order it will be imported by " +
                    "the next synchronization.",
                    path, createStatus, sw.ElapsedMilliseconds);
                throw new Exception(
                    "CERTInext did not return a usable response to the V2 order create " +
                    (createStatus == 0 ? $"(no HTTP response: {DescribeTransportFailure(resp)})" : $"(HTTP {createStatus})") +
                    ". If the order was created it will be imported by the next synchronization — do not " +
                    "resubmit immediately. See gateway logs for details.");
            }
            ThrowOnV2Failure(resp, "V2 place order");
            V2CreateOrderResponse result;
            try
            {
                result = DeserializeV2OrThrow<V2CreateOrderResponse>(resp, "V2 place order");
            }
            catch (Exception deserEx) when (inlineCsrCreate)
            {
                // A 2xx whose body is empty/unparseable: the CA accepted the create but we cannot read
                // the order id, so the order exists and the next sync imports it.
                Logger.LogWarning(deserEx,
                    "V2 place order returned HTTP {Status} but the body could not be read; the order may exist. " +
                    "Not retrying to avoid a duplicate order.", (int)resp.StatusCode);
                throw new Exception(
                    "CERTInext accepted the V2 order create but returned no readable order id. The order was " +
                    "most likely created and will be imported by the next synchronization — do not resubmit " +
                    "immediately. See gateway logs for details.", deserEx);
            }
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task SubmitCsrV2Async(
            string productFamilySlug,
            string orderId,
            string csrPem,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string path = BuildV2OrderPath(productFamilySlug, orderId) + "/csr";
            var req = await BuildV2RequestAsync(path, Method.Put, ct);
            var body = new V2SubmitCsrRequest { Csr = csrPem };
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));
            var resp = await ExecuteV2Async(req, ct);
            ThrowOnV2Failure(resp, "V2 submit CSR");
            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async Task<V2OrderStatusResponse> TrackOrderV2Async(
            string productFamilySlug,
            string orderId,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string path = BuildV2OrderPath(productFamilySlug, orderId);
            var req = await BuildV2RequestAsync(path, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                Logger.MethodExit(LogLevel.Trace);
                throw new KeyNotFoundException($"V2 order '{orderId}' not found in family '{productFamilySlug}'.");
            }
            ThrowOnV2Failure(resp, "V2 track order");
            var result = DeserializeV2OrThrow<V2OrderStatusResponse>(resp, "V2 track order");
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2CertificateDownloadResponse> DownloadCertificateV2Async(
            string productFamilySlug,
            string orderId,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string path = BuildV2OrderPath(productFamilySlug, orderId) + "/certificate";
            var req = await BuildV2RequestAsync(path, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                Logger.MethodExit(LogLevel.Trace);
                throw new KeyNotFoundException($"V2 certificate for order '{orderId}' not found in family '{productFamilySlug}'.");
            }
            if (resp.StatusCode == (HttpStatusCode)422
                && resp.Content != null
                && resp.Content.IndexOf("EMS-1165", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                // 422 EMS-1165 ("Invalid request status") right after Track Order reports `issued` is
                // the "issued at the CA, certificate not generated yet" window (normally ~20 s), and
                // callers poll through it, so it is logged at Debug here (one line per attempt) instead
                // of the Warning every other failure gets. The same code also means "never
                // downloadable" for a revoked order; whether it is transient is the caller's call.
                LogV2ApiFailure("V2 download certificate", resp, LogLevel.Debug);
                string detail = ExtractV2ErrorMessage(resp.Content, "V2 download certificate", _config.LogSensitiveRequestData);
                Logger.MethodExit(LogLevel.Trace);
                throw new V2CertificateNotGeneratedException(
                    $"CERTInext V2 API error during 'V2 download certificate'. HTTP 422. {detail}");
            }
            ThrowOnV2Failure(resp, "V2 download certificate");
            var result = DeserializeV2OrThrow<V2CertificateDownloadResponse>(resp, "V2 download certificate");
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task RevokeOrderV2Async(
            string productFamilySlug,
            string orderId,
            V2RevokeRequest request,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string idempotencyKey = Guid.NewGuid().ToString();
            string path = BuildV2OrderPath(productFamilySlug, orderId) + "/revoke";
            var req = await BuildV2RequestAsync(path, Method.Post, ct, idempotencyKey);
            req.AddJsonBody(JsonSerializer.Serialize(request, GetJsonOptions()));
            var resp = await ExecuteV2Async(req, ct);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                // Compliance finding: a revoke denial must leave an audit trail (SOX/SOC2
                // who/what/when/outcome) even though this branch returns before
                // ThrowOnV2Failure/LogV2ApiFailure would otherwise run it. Log explicitly with
                // the order/family identity plus the usual HTTP-status+redacted-body line.
                Logger.LogWarning(
                    "V2 revoke denied — order not found or not in a revokable state. " +
                    "OrderId={OrderId}, ProductFamily={Family}, HttpStatus={HttpStatus}",
                    orderId, productFamilySlug, (int)resp.StatusCode);
                LogV2ApiFailure("V2 revoke order", resp, LogLevel.Warning);
                Logger.MethodExit(LogLevel.Trace);
                // Per the V2 spec ("Revoke Certificate", 404 response): "Order not found
                // or not in a revokable state." This is deliberately ambiguous on the
                // wire — callers that have already confirmed the order lives in
                // `productFamilySlug` (e.g. via TrackOrderV2Async) should treat a 404
                // here as "not revokable", not as a family miss.
                throw new KeyNotFoundException(
                    $"V2 order '{orderId}' in family '{productFamilySlug}' not found or not in a revokable state.");
            }
            if (resp.StatusCode == (HttpStatusCode)422)
            {
                // Label by whatever EMS code/detail CERTInext actually returned rather
                // than presuming "not in issued state" — 422s here cover multiple
                // distinct conditions (EMS-969 revoke reason ID missing, sandbox-timing
                // "Certificate Request still being processed", etc.).
                string detail = ExtractV2ErrorMessage(resp.Content, "V2 revoke", _config.LogSensitiveRequestData);
                // Compliance finding: same audit-trail requirement as the 404 branch above —
                // this also returns before ThrowOnV2Failure would otherwise log it.
                Logger.LogWarning(
                    "V2 revoke rejected. OrderId={OrderId}, ProductFamily={Family}, HttpStatus={HttpStatus}, " +
                    "Detail={Detail}",
                    orderId, productFamilySlug, (int)resp.StatusCode, detail);
                LogV2ApiFailure("V2 revoke order", resp, LogLevel.Warning);
                throw new InvalidOperationException($"V2 revoke rejected. {detail}");
            }
            ThrowOnV2Failure(resp, "V2 revoke order");
            Logger.MethodExit(LogLevel.Trace);
        }

        /// <inheritdoc/>
        public async Task AcceptAgreementV2Async(
            string productFamilySlug,
            string orderId,
            V2AgreementParams agreement,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            // The accept-agreement endpoint is documented for the SSL/TLS family only (Private PKI has
            // "no Subscriber Agreement"); never send it to another family's path.
            if (!string.Equals(productFamilySlug, Constants.ApiV2.FamilySsl, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException(
                    $"Accepting a Subscriber Agreement is only supported for the '{Constants.ApiV2.FamilySsl}' " +
                    $"family, not '{productFamilySlug}'.", nameof(productFamilySlug));
            if (agreement == null) throw new ArgumentNullException(nameof(agreement));
            EnsureV2Client();
            string path = BuildV2OrderPath(productFamilySlug, orderId) + "/agreement";
            var req = await BuildV2RequestAsync(path, Method.Post, ct);
            req.AddJsonBody(JsonSerializer.Serialize(new V2AcceptAgreementRequest { Agreement = agreement }, GetJsonOptions()));
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteV2Async(req, ct);
            sw.Stop();
            Logger.LogInformation(
                "CERTInext V2 API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}",
                path, (int)resp.StatusCode, sw.ElapsedMilliseconds);
            ThrowOnV2Failure(resp, "V2 accept agreement");
            Logger.MethodExit(LogLevel.Trace);
        }

        // ---------------------------------------------------------------------------
        // SSL.com organization validation (V2)
        // ---------------------------------------------------------------------------

        private static string BuildSslComValidationPath(string organizationNumber)
        {
            if (string.IsNullOrWhiteSpace(organizationNumber))
                throw new ArgumentException("An organization number is required.", nameof(organizationNumber));
            return $"{Constants.ApiV2.OrganizationsPath}/{Uri.EscapeDataString(organizationNumber.Trim())}/" +
                   Constants.ApiV2.SslComValidationSuffix;
        }

        /// <summary>
        /// Executes one SSL.com validation call and parses the body. The body carries the SSL.com
        /// contact (personal data), so it is only ever logged, at Trace, through
        /// <see cref="ApplyLoggingRedaction"/>.
        /// </summary>
        private async Task<V2SslComValidation> ExecuteSslComValidationAsync(
            string path, Method method, object body, string operation, bool bodyOptional, CancellationToken ct)
        {
            EnsureV2Client();
            var req = await BuildV2RequestAsync(path, method, ct);
            if (body != null)
                req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteV2Async(req, ct);
            sw.Stop();
            Logger.LogInformation(
                "CERTInext V2 API call: Method={Method}, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}",
                method, path, (int)resp.StatusCode, sw.ElapsedMilliseconds);
            if (Logger.IsEnabled(LogLevel.Trace))
                Logger.LogTrace("{Operation} response: {Body}", operation,
                    ApplyLoggingRedaction(resp.Content, _config.LogSensitiveRequestData));
            ThrowOnV2Failure(resp, operation);
            if (bodyOptional && string.IsNullOrWhiteSpace(resp.Content))
                return null;
            return DeserializeV2OrThrow<V2SslComValidation>(resp, operation);
        }

        /// <inheritdoc/>
        public async Task<V2SslComValidation> GetSslComValidationAsync(string organizationNumber, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            var result = await ExecuteSslComValidationAsync(
                BuildSslComValidationPath(organizationNumber), Method.Get, null, "V2 SSL.com validation status", false, ct);
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2SslComValidation> SyncSslComValidationAsync(string organizationNumber, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            var result = await ExecuteSslComValidationAsync(
                BuildSslComValidationPath(organizationNumber) + "/sync", Method.Post, null, "V2 SSL.com validation sync", false, ct);
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2SslComValidation> SubmitSslComValidationAsync(
            string organizationNumber, V2SslComSubmitRequest request, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            if (request == null) throw new ArgumentNullException(nameof(request));
            var result = await ExecuteSslComValidationAsync(
                BuildSslComValidationPath(organizationNumber), Method.Post, request, "V2 SSL.com validation submit", true, ct);
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2CancelOrderOutcome> CancelOrderV2Async(
            string productFamilySlug,
            string orderId,
            string reason,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            if (string.IsNullOrWhiteSpace(reason))
                throw new ArgumentException(
                    "A cancel reason is required (CERTInext rejects an empty one with EMS-984).", nameof(reason));
            EnsureV2Client();
            string idempotencyKey = Guid.NewGuid().ToString();
            string path = BuildV2OrderPath(productFamilySlug, orderId) + "/cancel";
            var req = await BuildV2RequestAsync(path, Method.Post, ct, idempotencyKey);
            req.AddJsonBody(JsonSerializer.Serialize(new V2CancelOrderRequest { Reason = reason }, GetJsonOptions()));
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteV2Async(req, ct);
            sw.Stop();
            Logger.LogInformation(
                "CERTInext V2 API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}",
                path, (int)resp.StatusCode, sw.ElapsedMilliseconds);
            if (resp.StatusCode == (HttpStatusCode)422)
            {
                // Spec "Cancel Order" 422: "order already in a terminal state" (e.g. already
                // issued — use /revoke). Not an exception: the caller reports it as "not cancelled".
                LogV2ApiFailure("V2 cancel order", resp, LogLevel.Warning);
                Logger.MethodExit(LogLevel.Trace);
                return V2CancelOrderOutcome.AlreadyTerminal;
            }
            ThrowOnV2Failure(resp, "V2 cancel order");
            Logger.MethodExit(LogLevel.Trace);
            return V2CancelOrderOutcome.Cancelled;
        }

        /// <inheritdoc/>
        public async Task<V2OrderStatusResponse> ResolveAndTrackOrderV2Async(
            string orderId,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            var (_, status) = await ResolveV2OrderFamilyAsync(orderId, ct);
            Logger.MethodExit(LogLevel.Trace);
            return status;
        }

        /// <inheritdoc/>
        public async Task<(string family, V2OrderStatusResponse status)> ResolveAndTrackOrderV2WithFamilyAsync(
            string orderId,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            var result = await ResolveV2OrderFamilyAsync(orderId, ct);
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2CertificateDownloadResponse> ResolveAndDownloadCertificateV2Async(
            string orderId,
            CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            var (family, _) = await ResolveV2OrderFamilyAsync(orderId, ct);
            var cert = await DownloadCertificateV2Async(family, orderId, ct);
            Logger.MethodExit(LogLevel.Trace);
            return cert;
        }

        /// <inheritdoc/>
        public async Task<V2DcvChallengeResponse> GetDcvV2Async(string orderId, string familySlug, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string path = $"/api/certinext/v2/{familySlug}/{orderId}/dcv";
            var req = await BuildV2RequestAsync(path, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 API call: Method=GET, Path={Path}, HttpStatus={Status}",
                path, (int)resp.StatusCode);
            ThrowOnV2Failure(resp, "V2 get DCV challenge");
            var result = DeserializeV2OrThrow<V2DcvChallengeResponse>(resp, "V2 get DCV challenge");
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2DcvChallengeResponse> GetDcvV2Async(
            string orderId, string domain, string familySlug, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            // Per-domain scope: returns a distinct token per SAN on a UCC order.
            string path = $"/api/certinext/v2/{familySlug}/{orderId}/dcv?domain=" + Uri.EscapeDataString(domain);
            var req = await BuildV2RequestAsync(path, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 API call: Method=GET, Path={Path}, HttpStatus={Status}",
                path, (int)resp.StatusCode);
            ThrowOnV2Failure(resp, "V2 get DCV challenge (per-domain)");
            var result = DeserializeV2OrThrow<V2DcvChallengeResponse>(resp, "V2 get DCV challenge (per-domain)");
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2DcvVerifyResponse> VerifyDcvV2Async(string orderId, string domain, string familySlug, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string path = $"/api/certinext/v2/{familySlug}/{orderId}/dcv/verify";
            var req = await BuildV2RequestAsync(path, Method.Post, ct);
            var body = new V2DcvVerifyRequest { Domain = domain, Method = "dns-txt" };
            req.AddJsonBody(JsonSerializer.Serialize(body, GetJsonOptions()));
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 API call: Method=POST, Path={Path}, HttpStatus={Status}",
                path, (int)resp.StatusCode);

            if (resp.StatusCode == (HttpStatusCode)422)
            {
                string detail = ExtractV2ErrorMessage(resp.Content, "V2 verify DCV", _config.LogSensitiveRequestData);
                throw new InvalidOperationException(
                    $"V2 DCV verification failed for order '{orderId}', domain '{domain}'. {detail}");
            }

            // Any other non-success (including status 0: timeout, refusal, cancellation, and an
            // empty-body 401/403/429/5xx) must throw BEFORE the empty-body shortcut below, or it
            // would be reported as VERIFIED with no failure logged.
            ThrowOnV2Failure(resp, "V2 verify DCV");

            // A 2xx with 204 No Content or an empty body is a valid success — return an empty
            // verified response.
            if (resp.StatusCode == System.Net.HttpStatusCode.NoContent || string.IsNullOrWhiteSpace(resp.Content))
            {
                Logger.MethodExit(LogLevel.Trace);
                return new V2DcvVerifyResponse { OverallStatus = "VERIFIED" };
            }

            var result = DeserializeV2OrThrow<V2DcvVerifyResponse>(resp, "V2 verify DCV");
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2DomainRecord> FindDomainV2Async(string domainName, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            if (string.IsNullOrWhiteSpace(domainName))
                throw new ArgumentException("A domain name is required.", nameof(domainName));
            EnsureV2Client();
            string path = Constants.ApiV2.DomainsPath + "?search=" + Uri.EscapeDataString(domainName) + "&exactMatch=true";
            var req = await BuildV2RequestAsync(path, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 API call: Method=GET, Path={Path}, HttpStatus={Status}",
                Constants.ApiV2.DomainsPath, (int)resp.StatusCode);
            ThrowOnV2Failure(resp, "V2 find domain");
            var result = ParseDomainListRow(resp.Content, domainName);
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2DomainDcvDetails> GetDomainDcvV2Async(string domainId, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string path = $"{Constants.ApiV2.DomainsPath}/{Uri.EscapeDataString(domainId)}/dcv";
            var req = await BuildV2RequestAsync(path, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 API call: Method=GET, Path={Path}, HttpStatus={Status}",
                path, (int)resp.StatusCode);
            ThrowOnV2Failure(resp, "V2 get domain DCV");
            var result = DeserializeV2OrThrow<V2DomainDcvDetails>(resp, "V2 get domain DCV");
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async Task<V2DomainDcvVerifyResult> VerifyDomainDcvV2Async(
            string domainId, string optionId, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            string path = $"{Constants.ApiV2.DomainsPath}/{Uri.EscapeDataString(domainId)}/dcv/verify";
            var req = await BuildV2RequestAsync(path, Method.Post, ct);
            req.AddJsonBody(JsonSerializer.Serialize(
                new V2DomainDcvVerifyRequest { OptionId = string.IsNullOrWhiteSpace(optionId) ? null : optionId },
                GetJsonOptions()));
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 API call: Method=POST, Path={Path}, HttpStatus={Status}",
                path, (int)resp.StatusCode);

            if (resp.StatusCode == (HttpStatusCode)422)
            {
                // Spec: "otherwise 422 with diagnostics.caStatus (PENDING, FAILED, UNDER_REVIEW,
                // EXPIRED) and diagnostics.caMessage (SSL.com's reason)". Not an exception: the caller
                // leaves the order pending and the next sync retries.
                LogV2ApiFailure("V2 verify domain DCV", resp, LogLevel.Warning);
                var (caStatus, caMessage) = ReadDomainVerifyDiagnostics(resp.Content);
                Logger.MethodExit(LogLevel.Trace);
                return new V2DomainDcvVerifyResult
                {
                    Verified  = false,
                    CaStatus  = caStatus,
                    CaMessage = caMessage == null
                        ? null
                        : LogSanitizer.SanitizeCaText(caMessage, _config.LogSensitiveRequestData)
                };
            }

            ThrowOnV2Failure(resp, "V2 verify domain DCV");
            string validTill = null;
            if (!string.IsNullOrWhiteSpace(resp.Content))
            {
                try
                {
                    using var doc = JsonDocument.Parse(resp.Content);
                    validTill = TryReadString(doc.RootElement, "validTill");
                }
                catch (JsonException)
                {
                    // A 200 is the success signal; validTill is informational only.
                }
            }
            Logger.MethodExit(LogLevel.Trace);
            return new V2DomainDcvVerifyResult { Verified = true, ValidTill = validTill };
        }

        /// <inheritdoc/>
        public async Task<V2ReissueOutcome> ReissueOrderV2Async(
            string orderId, V2ReissueRequest request, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            if (request == null) throw new ArgumentNullException(nameof(request));
            EnsureV2Client();
            string path = BuildV2OrderPath(Constants.ApiV2.FamilySsl, orderId) + "/reissue";
            var req = await BuildV2RequestAsync(path, Method.Post, ct, Guid.NewGuid().ToString());
            string json = JsonSerializer.Serialize(request, GetJsonOptions());
            if (Logger.IsEnabled(LogLevel.Trace))
                Logger.LogTrace("ReissueOrderV2Async request payload: {Payload}",
                    ApplyLoggingRedaction(json, _config.LogSensitiveRequestData));
            req.AddJsonBody(json);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await ExecuteV2Async(req, ct);
            sw.Stop();
            int status = (int)resp.StatusCode;
            Logger.LogInformation(
                "CERTInext V2 API call: Method=POST, Path={Path}, HttpStatus={Status}, LatencyMs={Latency}",
                path, status, sw.ElapsedMilliseconds);
            if (Logger.IsEnabled(LogLevel.Trace))
                Logger.LogTrace("ReissueOrderV2Async response: {Body}",
                    ApplyLoggingRedaction(resp.Content, _config.LogSensitiveRequestData));

            // Same rule as the inline-CSR create: the reissue carries the CSR and creates an order, so
            // a lost response may hide a derived order that issues. Never retried or replaced.
            if (!resp.IsSuccessful && (status == 0 || status >= 500))
            {
                LogV2ApiFailure("V2 reissue order", resp, LogLevel.Warning);
                throw new Exception(
                    $"CERTInext did not return a usable response to the V2 reissue of order '{orderId}' " +
                    (status == 0 ? $"(no HTTP response: {DescribeTransportFailure(resp)})" : $"(HTTP {status})") +
                    ". If the reissue was created it will be imported by the next synchronization — do not " +
                    "resubmit immediately. See gateway logs for details.");
            }

            if (status == 404 || status == 422)
            {
                LogV2ApiFailure("V2 reissue order", resp, LogLevel.Warning);
                Logger.MethodExit(LogLevel.Trace);
                return new V2ReissueOutcome
                {
                    Created    = false,
                    HttpStatus = status,
                    Detail     = ExtractV2ErrorMessage(resp.Content, "V2 reissue order", _config.LogSensitiveRequestData)
                };
            }

            ThrowOnV2Failure(resp, "V2 reissue order");
            V2CreateOrderResponse order = null;
            try
            {
                order = DeserializeV2OrThrow<V2CreateOrderResponse>(resp, "V2 reissue order");
            }
            catch (Exception deserEx)
            {
                Logger.LogWarning(deserEx,
                    "V2 reissue returned HTTP {Status} but the body could not be read; the derived order may exist.",
                    status);
            }
            if (string.IsNullOrWhiteSpace(order?.OrderId))
                throw new Exception(
                    $"CERTInext accepted the V2 reissue of order '{orderId}' but returned no readable order id. " +
                    "The derived order was most likely created and will be imported by the next synchronization — " +
                    "do not resubmit immediately. See gateway logs for details.");
            Logger.MethodExit(LogLevel.Trace);
            return new V2ReissueOutcome { Created = true, HttpStatus = status, Order = order };
        }

        /// <summary>
        /// Parses a <c>GET /domains</c> body into the row for <paramref name="domainName"/>, or null.
        /// Rows come under <c>content</c> (seen live, same envelope as <c>/reports/orders</c>); a bare
        /// array is accepted too. Rows are matched on <c>domainName</c> case-insensitively, as a guard in
        /// case <c>exactMatch</c> is ignored and the substring search returns sibling hosts.
        /// </summary>
        internal static V2DomainRecord ParseDomainListRow(string content, string domainName)
        {
            if (string.IsNullOrWhiteSpace(content)) return null;
            using var doc = JsonDocument.Parse(content);
            var root = doc.RootElement;
            JsonElement rows;
            if (root.ValueKind == JsonValueKind.Array)
                rows = root;
            else if (root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.Array)
                rows = c;
            else
                throw new InvalidOperationException(
                    "V2 GET /domains returned an unrecognised body (no 'content' array).");

            foreach (var row in rows.EnumerateArray())
            {
                if (row.ValueKind != JsonValueKind.Object) continue;
                string name = TryReadString(row, "domainName") ?? TryReadString(row, "domain");
                if (!string.Equals(name, domainName, StringComparison.OrdinalIgnoreCase)) continue;
                return new V2DomainRecord
                {
                    DomainId    = TryReadString(row, "domainId") ?? TryReadString(row, "id"),
                    DomainName  = name,
                    DcvStatus   = TryReadString(row, "dcvStatus"),
                    ValidatedBy = TryReadString(row, "validatedBy")
                };
            }
            return null;
        }

        private static (string caStatus, string caMessage) ReadDomainVerifyDiagnostics(string content)
        {
            if (string.IsNullOrWhiteSpace(content)) return (null, null);
            try
            {
                using var doc = JsonDocument.Parse(content);
                if (doc.RootElement.ValueKind == JsonValueKind.Object
                    && doc.RootElement.TryGetProperty("diagnostics", out var diag)
                    && diag.ValueKind == JsonValueKind.Object)
                    return (TryReadString(diag, "caStatus"), TryReadString(diag, "caMessage"));
            }
            catch (JsonException)
            {
                // Not JSON — no diagnostics to report.
            }
            return (null, null);
        }

        /// <summary>Reads a string or number property as a string; null when absent or another kind.</summary>
        private static string TryReadString(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var v)) return null;
            return v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number => v.GetRawText(),
                _ => null
            };
        }

        /// <inheritdoc/>
        public async Task<List<ProductDetail>> GetProductDetailsV2Async(CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();

            // Scope the catalog to the connector's configured billing group, mirroring V1's
            // GetProductDetailsAsync (ProductDetailsFilter.GroupNumber). Omitted entirely when
            // unconfigured so the account's default group is used, same as V1.
            string path = Constants.ApiV2.CatalogProductsPath;
            if (!string.IsNullOrWhiteSpace(_config.GroupNumber))
                path += "?groupNumber=" + Uri.EscapeDataString(_config.GroupNumber);

            var req = await BuildV2RequestAsync(path, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 API call: Method=GET, Path={Path}, HttpStatus={Status}",
                Constants.ApiV2.CatalogProductsPath, (int)resp.StatusCode);
            ThrowOnV2Failure(resp, "V2 get product details");
            var result = ParseProductDetailsV2Response(resp.Content);
            Logger.MethodExit(LogLevel.Trace);
            return result;
        }

        /// <inheritdoc/>
        public async IAsyncEnumerable<OrderReportEntryV2> ListOrdersV2Async(
            string from = null,
            string to = null,
            int pageSize = Constants.Api.DefaultPageSize,
            [EnumeratorCancellation] CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();

            // Server clamps size to 100 and treats page=0 as page 1; the client always sends
            // 1-based pages itself so that quirk never surfaces here.
            int size = pageSize <= 0
                ? Constants.Api.DefaultPageSize
                : Math.Min(pageSize, Constants.ApiV2.OrdersReportMaxPageSize);

            int page = 1;
            int totalPages = int.MaxValue; // sentinel until the first response tells us

            while (true)
            {
                ct.ThrowIfCancellationRequested();

                var query = new StringBuilder();
                query.Append(Constants.ApiV2.OrdersReportPath)
                     .Append("?page=").Append(page)
                     .Append("&size=").Append(size);
                if (!string.IsNullOrWhiteSpace(from))
                    query.Append("&from=").Append(Uri.EscapeDataString(from));
                if (!string.IsNullOrWhiteSpace(to))
                    query.Append("&to=").Append(Uri.EscapeDataString(to));
                // Scope the orders report to the connector's configured billing group, mirroring
                // V1's SslOrderDetails.GroupNumber. Omitted entirely when unconfigured so
                // the account's default group is used, same as V1.
                if (!string.IsNullOrWhiteSpace(_config.GroupNumber))
                    query.Append("&groupNumber=").Append(Uri.EscapeDataString(_config.GroupNumber));

                var req = await BuildV2RequestAsync(query.ToString(), Method.Get, ct);

                var sw = System.Diagnostics.Stopwatch.StartNew();
                var resp = await ExecuteV2Async(req, ct);
                sw.Stop();

                Logger.LogInformation(
                    "CERTInext V2 API call: Method=GET, Path={Path}, Page={Page}, HttpStatus={Status}, LatencyMs={Latency}",
                    Constants.ApiV2.OrdersReportPath, page, (int)resp.StatusCode, sw.ElapsedMilliseconds);

                ThrowOnV2Failure(resp, "V2 list orders");
                var listResp = DeserializeV2OrThrow<V2OrdersReportResponse>(resp, $"V2 list orders page {page}");

                var rows = listResp.Content;
                if (rows == null || rows.Count == 0)
                    break;

                if (page == 1)
                    totalPages = listResp.TotalPages > 0 ? listResp.TotalPages : 1;

                Logger.LogDebug(
                    "V2 orders report: fetched page {Page}/{TotalPages} with {Count} rows (totalElements={Total}).",
                    page, totalPages, rows.Count, listResp.TotalElements);

                foreach (var row in rows)
                    yield return row;

                if (page >= totalPages)
                    break;

                page++;
            }

            Logger.MethodExit(LogLevel.Trace);
        }

        /// <summary>
        /// Minimal, read-only escape hatch for probing V2 endpoints that don't yet have a
        /// typed client method (e.g. <c>/reports/orders</c>, <c>/domains</c> during discovery).
        /// Issues a GET against the V2 base URL using the same token/header machinery as the
        /// typed V2 methods, and returns the raw status/content instead of throwing on
        /// non-success so callers can inspect 4xx/5xx bodies directly. Intended for
        /// integration-test spikes — prefer a typed method once the response shape is known.
        /// </summary>
        public async Task<(int StatusCode, string ContentType, string Content)> ProbeV2GetAsync(
            string pathAndQuery, CancellationToken ct = default)
        {
            Logger.MethodEntry(LogLevel.Trace);
            EnsureV2Client();
            var req = await BuildV2RequestAsync(pathAndQuery, Method.Get, ct);
            var resp = await ExecuteV2Async(req, ct);
            Logger.LogInformation(
                "CERTInext V2 probe call: Method=GET, Path={Path}, HttpStatus={Status}",
                pathAndQuery, (int)resp.StatusCode);
            Logger.MethodExit(LogLevel.Trace);
            return ((int)resp.StatusCode, resp.ContentType, resp.Content);
        }

        // ---------------------------------------------------------------------------
        // V2 private helpers
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Parses the GET /api/certinext/v2/catalog/products response into a flat
        /// <see cref="ProductDetail"/> list.  The endpoint may return a bare JSON array
        /// or a JSON object that wraps the list under a known property name
        /// ("products", "data", "items", or "catalog"). The sandbox account returns the SAME
        /// nested category-envelope shape as V1's GetProductDetails — each top-level array element
        /// is a category ("categoryName"/"categoryID"/"currencyType") containing its own
        /// nested "products" array of {productCode, productName, productTypeID, ...}. The
        /// spec's flat "productId" example shape is also handled as a fallback in case a
        /// different account/API version returns it. Per-element, not per-response, so a
        /// mixed response (unlikely but not contractually excluded) is still flattened.
        /// </summary>
        private List<ProductDetail> ParseProductDetailsV2Response(string content)
        {
            if (string.IsNullOrWhiteSpace(content))
                return new List<ProductDetail>();

            using var doc = JsonDocument.Parse(content);
            var root = doc.RootElement;

            JsonElement arr;
            if (root.ValueKind == JsonValueKind.Array)
            {
                arr = root;
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                // Log the top-level property names so the actual schema is visible in test output.
                var keys = string.Join(", ", root.EnumerateObject().Select(p => p.Name));
                Logger.LogInformation(
                    "GetProductDetailsV2Async: response is a JSON object with top-level keys: [{Keys}]", keys);

                JsonElement? found = null;
                foreach (string candidate in new[] { "products", "data", "items", "catalog" })
                {
                    if (root.TryGetProperty(candidate, out JsonElement candidateArr) && candidateArr.ValueKind == JsonValueKind.Array)
                    {
                        found = candidateArr;
                        break;
                    }
                }

                if (found == null)
                {
                    // No recognised array property found — surface the object keys in the exception
                    // so the caller/test can see the actual schema and create a proper DTO.
                    throw new InvalidOperationException(
                        $"V2 catalog/products returned an unexpected JSON object. Top-level keys: [{keys}]. " +
                        "Update ParseProductDetailsV2Response with the correct property name.");
                }

                arr = found.Value;
            }
            else
            {
                throw new InvalidOperationException(
                    $"V2 catalog/products returned unexpected JSON kind: {root.ValueKind}.");
            }

            var result = new List<ProductDetail>();
            foreach (var element in arr.EnumerateArray())
            {
                if (element.ValueKind != JsonValueKind.Object)
                    continue;

                if (element.TryGetProperty("products", out JsonElement nestedProducts)
                    && nestedProducts.ValueKind == JsonValueKind.Array)
                {
                    // Nested category envelope — mirror V1's GetProductDetailsResponse.FlattenProducts().
                    string categoryName = element.TryGetProperty("categoryName", out var cn) && cn.ValueKind == JsonValueKind.String
                        ? cn.GetString()
                        : null;

                    foreach (var product in nestedProducts.EnumerateArray())
                    {
                        if (product.ValueKind != JsonValueKind.Object)
                            continue;

                        result.Add(new ProductDetail
                        {
                            ProductCode = product.TryGetProperty("productCode", out var pc) && pc.ValueKind == JsonValueKind.String ? pc.GetString() : null,
                            ProductName = product.TryGetProperty("productName", out var pn) && pn.ValueKind == JsonValueKind.String ? pn.GetString() : null,
                            ProductType = categoryName,
                            ProductTypeId = product.TryGetProperty("productTypeID", out var pt)
                                ? (pt.ValueKind == JsonValueKind.String ? pt.GetString() : pt.ToString())
                                : null,
                            Active = true // the API only returns products available on the account
                        });
                    }
                }
                else if (element.TryGetProperty("productCode", out var fpc))
                {
                    // Flat row shaped like ProductDetail. Read field by field like the branches around it, because
                    // deserializing throws on a numeric productTypeID. A row with no (or a null) "active" is
                    // available, as in the other branches; JSON true/false is used as given; any other value
                    // ("false", 0) isn't trusted as active.
                    result.Add(new ProductDetail
                    {
                        ProductCode = fpc.ValueKind == JsonValueKind.String ? fpc.GetString() : fpc.ToString(),
                        ProductName = element.TryGetProperty("productName", out var fpn) && fpn.ValueKind == JsonValueKind.String ? fpn.GetString() : null,
                        ProductType = element.TryGetProperty("productType", out var fptype) && fptype.ValueKind == JsonValueKind.String ? fptype.GetString() : null,
                        ProductTypeId = element.TryGetProperty("productTypeID", out var fpt)
                            ? (fpt.ValueKind == JsonValueKind.String ? fpt.GetString() : fpt.ToString())
                            : null,
                        Active = !element.TryGetProperty("active", out var fa)
                                 || fa.ValueKind == JsonValueKind.Null
                                 || fa.ValueKind == JsonValueKind.True
                    });
                }
                else if (element.TryGetProperty("productId", out var pid))
                {
                    // Flat row using the spec example's "productId" key instead of "productCode".
                    result.Add(new ProductDetail
                    {
                        ProductCode = pid.ValueKind == JsonValueKind.String ? pid.GetString() : pid.ToString(),
                        ProductName = element.TryGetProperty("productName", out var pn2) && pn2.ValueKind == JsonValueKind.String ? pn2.GetString() : null,
                        ProductType = element.TryGetProperty("masterProductName", out var mpn) && mpn.ValueKind == JsonValueKind.String ? mpn.GetString() : null,
                        ProductTypeId = element.TryGetProperty("productTypeID", out var pt2)
                            ? (pt2.ValueKind == JsonValueKind.String ? pt2.GetString() : pt2.ToString())
                            : null,
                        Active = true
                    });
                }
                else
                {
                    Logger.LogWarning(
                        "GetProductDetailsV2Async: skipping catalog element with unrecognised shape. Keys: [{Keys}]",
                        string.Join(", ", element.EnumerateObject().Select(p => p.Name)));
                }
            }

            return result;
        }

        private void EnsureV2Client()
        {
            if (_httpV2 == null)
                throw new InvalidOperationException(
                    "V2 API client is not initialised. Ensure UseV2Api=true and ApiUrl is set in the connector configuration.");
        }

        private static string BuildV2OrderPath(string productFamilySlug, string orderId)
            => $"/api/certinext/v2/{productFamilySlug}/{orderId}";

        /// <summary>
        /// Probes all three V2 product families (SSL → Private PKI → Signature) to find
        /// which one owns the given order ID.  Returns the matching family slug and the
        /// TrackOrder response.  Throws <see cref="KeyNotFoundException"/> if not found.
        /// </summary>
        private async Task<(string family, V2OrderStatusResponse status)> ResolveV2OrderFamilyAsync(
            string orderId,
            CancellationToken ct)
        {
            foreach (var family in new[]
            {
                Constants.ApiV2.FamilySsl,
                Constants.ApiV2.FamilyPrivatePki,
                Constants.ApiV2.FamilySignature
            })
            {
                try
                {
                    var status = await TrackOrderV2Async(family, orderId, ct);
                    return (family, status);
                }
                catch (KeyNotFoundException)
                {
                    // Not in this family — try the next one
                }
            }
            throw new KeyNotFoundException($"V2 order '{orderId}' not found in any product family.");
        }

        /// <summary>
        /// Fetches or returns the cached V2 OAuth2 bearer token.
        /// Uses standard client_credentials grant with form-encoded body.
        /// Token is cached until 60 seconds before its expiry.
        /// </summary>
        private async Task<string> GetOrRefreshV2TokenAsync(CancellationToken ct)
        {
            if (!string.IsNullOrEmpty(_v2Token) && DateTime.UtcNow < _v2TokenExpiry)
                return _v2Token;

            await _v2TokenLock.WaitAsync(ct);
            try
            {
                if (!string.IsNullOrEmpty(_v2Token) && DateTime.UtcNow < _v2TokenExpiry)
                    return _v2Token;

                Logger.LogInformation(
                    "V2 OAuth2 token acquisition started. ApiUrl={ApiUrl}, ClientId={ClientId}",
                    _config.ApiUrl, _config.OAuthClientId);

                string tokenUrl = _config.ApiUrl.TrimEnd('/') + Constants.ApiV2.TokenPath;

                // The token request creates nothing and is idempotent, so a transport failure (no HTTP
                // response at all) is retried with a short backoff; one network blip otherwise fails a
                // whole enrollment, sync or config save (issue 0095). Any HTTP answer, including
                // 400/401/403, is final. Order creates are unaffected: they are never retried.
                RestResponse tokenResp;
                int maxAttempts = V2TokenRetryDelays.Length + 1;
                int attempt = 1;
                while (true)
                {
                    using var tokenClient = new RestClient(tokenUrl);
                    var tokenReq = new RestRequest(string.Empty, Method.Post);
                    tokenReq.AddHeader("Content-Type", "application/x-www-form-urlencoded");
                    tokenReq.AddParameter("grant_type", "client_credentials");
                    tokenReq.AddParameter("client_id", _config.OAuthClientId);
                    tokenReq.AddParameter("client_secret", _config.OAuthClientSecret);

                    tokenResp = await tokenClient.ExecuteAsync(tokenReq, ct);
                    bool transportFailure = (int)tokenResp.StatusCode == 0;
                    if (!transportFailure || attempt >= maxAttempts)
                        break;
                    ct.ThrowIfCancellationRequested();

                    TimeSpan delay = V2TokenRetryDelays[attempt - 1];
                    Logger.LogWarning(
                        "V2 OAuth2 token request got no HTTP response (attempt {Attempt}/{Max}). ApiUrl={ApiUrl}, " +
                        "ClientId={ClientId}, TransportDetail={TransportDetail}. Retrying in {DelaySeconds}s.",
                        attempt, maxAttempts, _config.ApiUrl, _config.OAuthClientId,
                        DescribeTransportFailure(tokenResp), delay.TotalSeconds);
                    await Task.Delay(delay, ct);
                    attempt++;
                }

                if (!tokenResp.IsSuccessful || string.IsNullOrWhiteSpace(tokenResp.Content))
                {
                    // SOX CC6.1: never log tokenResp.Content — may contain client_secret.
                    // Per the V2 spec's OAuth2 error table: 401 invalid_client = wrong client_id /
                    // client_secret (or a revoked key); 403 unauthorized_client = the key exists but
                    // was never generated in OAuth mode in the portal. These are distinct failure
                    // modes with distinct fixes, so each gets its own hint rather than sharing one.
                    if ((int)tokenResp.StatusCode == 401)
                    {
                        Logger.LogError(
                            "V2 OAuth2 token acquisition failed with 401 Unauthorized (invalid_client). " +
                            "ApiUrl={ApiUrl}, ClientId={ClientId}. " +
                            "Hint: the OAuthClientId or OAuthClientSecret is wrong, or the key was revoked in the portal.",
                            _config.ApiUrl, _config.OAuthClientId);
                        throw new Exception(
                            "V2 OAuth2 token request denied (401 Unauthorized, invalid_client). " +
                            "The OAuthClientId or OAuthClientSecret is incorrect, or the key was revoked. " +
                            "Regenerate the client secret in the CERTInext portal (Integration → REST APIs → OAuth2) " +
                            "and update the connector config. See gateway logs for details.");
                    }
                    if ((int)tokenResp.StatusCode == 403)
                    {
                        Logger.LogError(
                            "V2 OAuth2 token acquisition failed with 403 Forbidden (unauthorized_client). " +
                            "ApiUrl={ApiUrl}, ClientId={ClientId}. " +
                            "Hint: the access key exists but was not generated in OAuth mode in the portal.",
                            _config.ApiUrl, _config.OAuthClientId);
                        throw new Exception(
                            "V2 OAuth2 token request denied (403 Forbidden, unauthorized_client). " +
                            "The access key was not generated in OAuth mode. Recreate the key in the CERTInext " +
                            "portal (Integration → REST APIs → OAuth2) with the OAuth radio button selected. " +
                            "See gateway logs for details.");
                    }
                    if ((int)tokenResp.StatusCode == 0)
                    {
                        string transportDetail = DescribeTransportFailure(tokenResp);
                        Logger.LogError(
                            "V2 OAuth2 token acquisition failed: no HTTP response after {Attempts} attempt(s). " +
                            "ApiUrl={ApiUrl}, ClientId={ClientId}, HttpStatus=0, TransportDetail={TransportDetail}",
                            attempt, _config.ApiUrl, _config.OAuthClientId, transportDetail);
                        throw new Exception(
                            $"Failed to obtain V2 OAuth2 token: no HTTP response after {attempt} attempt(s) " +
                            $"({transportDetail}). See gateway logs for details.");
                    }
                    Logger.LogError(
                        "V2 OAuth2 token acquisition failed. ApiUrl={ApiUrl}, ClientId={ClientId}, HttpStatus={Status}",
                        _config.ApiUrl, _config.OAuthClientId, (int)tokenResp.StatusCode);
                    throw new Exception(
                        $"Failed to obtain V2 OAuth2 token. HTTP {(int)tokenResp.StatusCode}. See gateway logs for details.");
                }

                var tokenPayload = JsonSerializer.Deserialize<V2TokenResponse>(tokenResp.Content, GetJsonOptions());
                if (tokenPayload == null || string.IsNullOrEmpty(tokenPayload.AccessToken))
                {
                    Logger.LogError(
                        "V2 OAuth2 token response did not contain access_token. ApiUrl={ApiUrl}",
                        _config.ApiUrl);
                    throw new Exception("V2 OAuth2 token response did not contain an access_token.");
                }

                _v2Token = tokenPayload.AccessToken;
                _v2TokenExpiry = DateTime.UtcNow.AddSeconds(Math.Max(tokenPayload.ExpiresIn - 60, 30));

                Logger.LogInformation(
                    "V2 OAuth2 token acquired. ApiUrl={ApiUrl}, ClientId={ClientId}, ExpiresAt={Expiry:u}",
                    _config.ApiUrl, _config.OAuthClientId, _v2TokenExpiry);
                return _v2Token;
            }
            finally
            {
                _v2TokenLock.Release();
            }
        }

        /// <summary>
        /// Backoff between V2 token attempts after a transport failure; one more attempt than entries.
        /// Settable so tests don't wait.
        /// </summary>
        internal TimeSpan[] V2TokenRetryDelays { get; set; } = { TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3) };

        /// <summary>
        /// Short, secret-free description of a request that got no HTTP response: RestSharp's
        /// <c>ResponseStatus</c> and the exception chain's types and messages (for example
        /// <c>HttpRequestException: Connection reset by peer</c>). RestSharp's error text can echo the
        /// request, so it is passed through <see cref="RedactCredentials"/>, the configured secret values
        /// are replaced outright, and the result is capped.
        /// </summary>
        internal string DescribeTransportFailure(RestResponse resp)
        {
            var parts = new List<string> { $"ResponseStatus={resp?.ResponseStatus.ToString() ?? "(none)"}" };
            Exception ex = resp?.ErrorException;
            for (int depth = 0; ex != null && depth < 4; depth++, ex = ex.InnerException)
                parts.Add($"{ex.GetType().Name}: {ex.Message}");
            if (resp?.ErrorException == null && !string.IsNullOrWhiteSpace(resp?.ErrorMessage))
                parts.Add(resp.ErrorMessage);

            string text = RedactCredentials(string.Join("; ", parts));
            foreach (string secret in new[] { _config.OAuthClientSecret, _config.ApiKey })
            {
                if (!string.IsNullOrEmpty(secret) && secret.Length >= 4)
                    text = text.Replace(secret, "***REDACTED***");
            }
            return Truncate(LogSanitizer.Strip(text), 400);
        }

        /// <summary>
        /// Builds a V2 REST request with the Authorization: Bearer header populated from
        /// the cached/refreshed V2 token. Optionally adds an Idempotency-Key header.
        /// </summary>
        private async Task<RestRequest> BuildV2RequestAsync(
            string path,
            Method method,
            CancellationToken ct,
            string idempotencyKey = null)
        {
            string token = await GetOrRefreshV2TokenAsync(ct);
            var req = new RestRequest(path, method);
            req.AddHeader("Authorization", $"Bearer {token}");
            req.AddHeader("Accept", "application/json");
            if (!string.IsNullOrEmpty(idempotencyKey))
                req.AddHeader("Idempotency-Key", idempotencyKey);
            return req;
        }

        /// <summary>
        /// Executes a V2 API request and surfaces a caller cancellation as
        /// <see cref="OperationCanceledException"/>. The V2 RestClient is built with
        /// <c>ThrowOnAnyError=false</c>, so RestSharp turns a cancelled <paramref name="ct"/> into a
        /// non-throwing status-0 response; left unchecked that becomes a generic "HTTP 0" failure.
        /// Mirrors the V1 <see cref="ExecuteWithRetryAsync"/> check: a successful response is
        /// returned even if <paramref name="ct"/> flipped after the call completed.
        /// </summary>
        private async Task<RestResponse> ExecuteV2Async(RestRequest req, CancellationToken ct)
        {
            var resp = await _httpV2.ExecuteAsync(req, ct);
            if (!resp.IsSuccessful)
                ct.ThrowIfCancellationRequested();
            return resp;
        }

        /// <summary>
        /// Throws an appropriate exception for V2 API non-success responses.
        /// Handles RFC 7807 problem+json and plain HTTP errors.
        /// </summary>
        // Instance (not static) — calls LogV2ApiFailure, which needs _config.LogSensitiveRequestData.
        private void ThrowOnV2Failure(RestResponse resp, string operation)
        {
            if (resp.IsSuccessful) return;

            if (resp.StatusCode == HttpStatusCode.Unauthorized)
            {
                LogV2ApiFailure(operation, resp, LogLevel.Error);
                throw new Exception($"V2 authentication failure during '{operation}'. HTTP 401. See gateway logs for details.");
            }

            if (resp.StatusCode == HttpStatusCode.Forbidden)
            {
                LogV2ApiFailure(operation, resp, LogLevel.Error);
                string hint = ExtractV2ErrorMessage(resp.Content, operation, _config.LogSensitiveRequestData);
                throw new Exception(
                    $"V2 access denied during '{operation}'. HTTP 403. {hint} " +
                    "If error code is EMS-2022, ensure OAuth2 is enabled in the CERTInext portal.");
            }

            LogV2ApiFailure(operation, resp, LogLevel.Warning);
            if ((int)resp.StatusCode == 0)
                // "HTTP 0." stays first: IsTransportLevelCsrFailure reads the first "HTTP n." in the message.
                throw new Exception(
                    $"CERTInext V2 API error during '{operation}'. HTTP 0. No HTTP response ({DescribeTransportFailure(resp)}). " +
                    "See gateway logs for details.");
            string msg = ExtractV2ErrorMessage(resp.Content, operation, _config.LogSensitiveRequestData);
            throw new Exception($"CERTInext V2 API error during '{operation}'. HTTP {(int)resp.StatusCode}. {msg}");
        }

        /// <summary>
        /// Writes a structured log for a V2 API non-success response — matching the V1
        /// <see cref="LogApiFailure"/> pattern but adapted for V2's RFC 7807 error shape.
        /// Call immediately before throwing so the exception's "See gateway logs for details"
        /// message has a corresponding structured entry in the gateway log.
        /// </summary>
        // Instance (not static) so it can read _config.LogSensitiveRequestData.
        private void LogV2ApiFailure(string operation, RestResponse resp, LogLevel level = LogLevel.Warning)
        {
            // Skip the redaction passes entirely when this level is disabled.
            if (!Logger.IsEnabled(level)) return;
            if (resp != null && (int)resp.StatusCode == 0)
            {
                // No HTTP response: there is no body; the transport error is what explains it.
                Logger.Log(
                    level,
                    "CERTInext V2 API non-success. Operation={Operation}, Method={Method}, Path={Path}, " +
                    "HttpStatus=0, TransportDetail={TransportDetail}",
                    operation,
                    resp.Request?.Method.ToString() ?? "(unknown)",
                    resp.Request?.Resource ?? "(unknown)",
                    DescribeTransportFailure(resp));
                return;
            }
            string sanitizedBody = Truncate(
                ApplyLoggingRedaction(resp?.Content, _config.LogSensitiveRequestData) ?? "(empty)",
                LoggedResponseBodyCapBytes);
            Logger.Log(
                level,
                "CERTInext V2 API non-success. Operation={Operation}, Method={Method}, Path={Path}, " +
                "HttpStatus={HttpStatus}, ResponseBody={ResponseBody}",
                operation,
                resp?.Request?.Method.ToString() ?? "(unknown)",
                resp?.Request?.Resource ?? "(unknown)",
                (int?)resp?.StatusCode ?? 0,
                sanitizedBody);
        }

        /// <summary>
        /// Parses an RFC 7807 problem+json body and returns a human-readable message.
        /// Falls back to a generic message on parse failure. The CA-supplied text (<c>title</c>,
        /// <c>detail</c>, per-field <c>errors[]</c>) goes through <see cref="LogSanitizer.SanitizeCaText"/>
        /// because it can echo a submitted value such as an email address;
        /// <paramref name="logSensitiveRequestData"/> defaults to <c>false</c> so a caller that omits
        /// it fails closed.
        /// </summary>
        private static string ExtractV2ErrorMessage(string content, string operation, bool logSensitiveRequestData = false)
        {
            if (string.IsNullOrWhiteSpace(content))
                return $"CERTInext V2 returned no body for '{operation}'.";

            string capped = content.Length > MaxErrorBodyBytes
                ? content.Substring(0, MaxErrorBodyBytes)
                : content;

            try
            {
                var problem = JsonSerializer.Deserialize<V2ProblemDetails>(capped, GetJsonOptions());
                if (problem != null && (!string.IsNullOrWhiteSpace(problem.Detail) || !string.IsNullOrWhiteSpace(problem.Title)
                    || (problem.Errors != null && problem.Errors.Count > 0)))
                {
                    string msg = $"{problem.Title}: {problem.Detail}".Trim(':').Trim();

                    // RFC 7807 per-field validation errors (spec's "errors[]", e.g. a 400 on
                    // order create naming exactly which field failed) — fold them into the
                    // message so the operator doesn't have to go dig the raw response out of
                    // the gateway log to find out which field CERTInext rejected.
                    if (problem.Errors != null && problem.Errors.Count > 0)
                    {
                        string fieldErrors = string.Join("; ", problem.Errors
                            .Where(e => !string.IsNullOrWhiteSpace(e?.Field) || !string.IsNullOrWhiteSpace(e?.Message))
                            .Select(e => $"{e.Field}: {e.Message}".Trim(':').Trim()));
                        if (!string.IsNullOrWhiteSpace(fieldErrors))
                            msg = string.IsNullOrWhiteSpace(msg) ? fieldErrors : $"{msg} [{fieldErrors}]";
                    }

                    if (!string.IsNullOrWhiteSpace(msg))
                        return LogSanitizer.SanitizeCaText(msg, logSensitiveRequestData);
                }
            }
            catch
            {
                // Not a problem+json body — fall through
            }

            return $"See gateway logs for raw response. Operation='{operation}'.";
        }

        private static T DeserializeV2OrThrow<T>(RestResponse resp, string operation) where T : class
        {
            if (string.IsNullOrWhiteSpace(resp.Content))
                throw new Exception($"CERTInext V2 returned an empty body for '{operation}'.");
            var result = JsonSerializer.Deserialize<T>(resp.Content, GetJsonOptions());
            if (result == null)
                throw new Exception($"CERTInext V2 returned a null/unrecognised body for '{operation}'.");
            return result;
        }

        // ---------------------------------------------------------------------------
        // V1 token helper (unchanged)
        // ---------------------------------------------------------------------------

        private async Task<string> GetOrRefreshTokenAsync(CancellationToken ct)
        {
            if (!string.IsNullOrEmpty(_cachedToken) && DateTime.UtcNow < _tokenExpiry)
                return _cachedToken;

            await _tokenLock.WaitAsync(ct);
            try
            {
                if (!string.IsNullOrEmpty(_cachedToken) && DateTime.UtcNow < _tokenExpiry)
                    return _cachedToken;

                Logger.LogInformation(
                    "OAuth2 token acquisition attempt started. TokenUrl={TokenUrl}, ClientId={ClientId}",
                    _config.OAuthTokenUrl, _config.OAuthClientId);

                using var tokenClient = new RestClient(_config.OAuthTokenUrl);
                var tokenReq = new RestRequest(string.Empty, Method.Post);
                tokenReq.AddHeader("Content-Type", "application/x-www-form-urlencoded");
                tokenReq.AddParameter("grant_type", "client_credentials");
                tokenReq.AddParameter("client_id", _config.OAuthClientId);
                tokenReq.AddParameter("client_secret", _config.OAuthClientSecret);

                var tokenResp = await tokenClient.ExecuteAsync(tokenReq, ct);
                if (!tokenResp.IsSuccessful || string.IsNullOrWhiteSpace(tokenResp.Content))
                {
                    // SOX CC6.1 (credential confidentiality): NEVER log tokenResp.Content,
                    // tokenResp.ErrorMessage, or tokenResp.ErrorException — RestSharp's
                    // failure paths can echo the original request including the
                    // `client_secret` form value.  Only StatusCode + non-secret config
                    // identifiers are safe to log here.
                    Logger.LogError(
                        "OAuth2 token acquisition failed. TokenUrl={TokenUrl}, ClientId={ClientId}, HttpStatus={Status}",
                        _config.OAuthTokenUrl, _config.OAuthClientId, (int)tokenResp.StatusCode);
                    throw new Exception(
                        $"Failed to obtain OAuth2 token from CERTInext. HTTP {(int)tokenResp.StatusCode}. See gateway logs for details.");
                }

                var tokenPayload = JsonSerializer.Deserialize<OAuth2TokenResponse>(tokenResp.Content, GetJsonOptions());

                if (tokenPayload == null || string.IsNullOrEmpty(tokenPayload.AccessToken))
                {
                    Logger.LogError(
                        "OAuth2 token acquisition failed — response did not contain access_token. TokenUrl={TokenUrl}",
                        _config.OAuthTokenUrl);
                    throw new Exception("OAuth2 token response from CERTInext did not contain an access_token.");
                }

                _cachedToken = tokenPayload.AccessToken;
                _tokenExpiry = DateTime.UtcNow.AddSeconds(Math.Max(tokenPayload.ExpiresIn - 60, 30));

                Logger.LogInformation(
                    "OAuth2 token acquired. TokenUrl={TokenUrl}, ClientId={ClientId}, ExpiresAt={Expiry:u}",
                    _config.OAuthTokenUrl, _config.OAuthClientId, _tokenExpiry);
                return _cachedToken;
            }
            finally
            {
                _tokenLock.Release();
            }
        }

        // ---------------------------------------------------------------------------
        // Retry helper
        // ---------------------------------------------------------------------------

        /// <summary>
        /// Executes a <see cref="RestRequest"/> with up to <paramref name="maxAttempts"/>
        /// attempts, retrying on HTTP 5xx and network-level failures (no status code).
        /// 4xx responses are returned immediately — client errors will not be resolved
        /// by retrying.
        ///
        /// When <paramref name="idempotent"/> is <c>false</c> the request is sent exactly
        /// once and transient failures are NOT retried. This is required for non-idempotent
        /// order-submission calls: a network-level timeout can occur *after* CERTInext has
        /// already received and created the order, so re-sending the same body (same
        /// <c>requestTxn</c>) is rejected as "Duplicate requestTxn" (EMS-947) and orphans the
        /// order the first attempt actually created.
        /// </summary>
        private async Task<RestResponse> ExecuteWithRetryAsync(
            RestRequest req,
            CancellationToken ct,
            int maxAttempts = 3,
            bool idempotent = true)
        {
            int attempts = idempotent ? maxAttempts : 1;
            RestResponse resp = null;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            for (int attempt = 1; attempt <= attempts; attempt++)
            {
                resp = await _http.ExecuteAsync(req, ct);

                // Success or 4xx client error — return immediately, checked BEFORE the
                // cancellation check below. `_http.ExecuteAsync` already ran to completion by the
                // time control reaches this line; whether `ct` has *since* flipped to cancelled is
                // a separate, unsynchronized fact (a check-after-await race, not a fabricated one —
                // a CancellationTokenSource(TimeSpan) callback and this awaited Task's completion
                // are not mutually exclusive events). A deadline (the shared DcvTimeoutMinutes
                // budget) firing at essentially the same instant a call genuinely succeeded must not
                // discard that success: for VerifyDcv specifically, discarding it here would abort
                // PerformDcvIfNeededAsync's loop before WaitForDcvVerificationAsync ever ran, and
                // its finally block would delete the just-staged TXT record even though CERTInext
                // had genuinely received the verify trigger — turning a real CA-side success into a
                // self-inflicted DCV failure.
                bool isClientError = (int)resp.StatusCode >= 400 && (int)resp.StatusCode < 500;
                if (resp.IsSuccessful || isClientError)
                    return resp;

                // Only for a call that did NOT succeed: this client is built with
                // ThrowOnAnyError=false (see the constructor), so a cancelled ct does not surface as
                // OperationCanceledException from ExecuteAsync — RestSharp catches
                // HttpClient.SendAsync's cancellation internally and returns a non-throwing,
                // unsuccessful RestResponse instead. Left unchecked, that response reaches
                // DeserializeOrThrow and becomes a plain Exception indistinguishable from a genuine
                // API failure — which is exactly how a caller such as PerformDcvIfNeededAsync's
                // shared DCV-timeout cancellation was still landing in a generic "GetDcv failed"
                // per-domain catch instead of the cancellation-specific one, even after that method
                // was hardened to re-throw a real OperationCanceledException past its per-domain
                // catches. Surface the true cancellation here, at the one place in the client that
                // actually holds `ct`, before any retry or error-wrapping logic sees the response.
                //
                // Throwing here means every caller's own per-call audit line (Method/Path/HttpStatus/
                // LatencyMs, logged after ExecuteWithRetryAsync returns) never executes for the
                // cancelled call — that specific attempt would otherwise vanish from the audit trail
                // entirely, leaving only a coarser, order-level "unexpected failure" log with no
                // domain/endpoint/status/latency. Log that record here instead, at the one place that
                // reliably sees every cancellation regardless of which of ExecuteWithRetryAsync's ~10
                // callers is in flight.
                if (ct.IsCancellationRequested)
                {
                    Logger.LogWarning(
                        "CERTInext API call cancelled: Method={Method}, Path={Path}, HttpStatus={Status}, " +
                        "ResponseStatus={ResponseStatus}, LatencyMs={Latency}, Attempt={Attempt}/{Max}.",
                        req.Method, req.Resource, (int)resp.StatusCode, resp.ResponseStatus,
                        sw.ElapsedMilliseconds, attempt, attempts);
                }
                ct.ThrowIfCancellationRequested();

                if (attempt < attempts)
                {
                    Logger.LogWarning(
                        "CERTInext API returned {Status} on attempt {Attempt}/{Max} — retrying...",
                        (int)resp.StatusCode, attempt, attempts);
                }
            }

            // Return the last response (caller handles the error)
            return resp;
        }

        // ---------------------------------------------------------------------------
        // Legacy helper — maps legacy reason string to CRL code
        // ---------------------------------------------------------------------------

        private static uint MapLegacyReasonStringToCrlCode(string reason)
        {
            switch (reason?.ToLowerInvariant())
            {
                case "keycompromise": return 1;
                case "cacompromise": return 2;
                case "affiliationchanged": return 3;
                case "superseded": return 4;
                case "cessationofoperation": return 5;
                case "certificatehold": return 6;
                case "removefromcrl": return 8;
                case "privilegewithdrawn": return 9;
                case "aacompromise": return 10;
                default: return 0; // unspecified -> maps to KeyCompromise in ToRevocationReasonId
            }
        }

        private static bool IsCertificateDownloadable(string certStatusId)
        {
            if (!int.TryParse(certStatusId, out int id)) return false;
            return id == Constants.CertificateStatusId.CertificateGenerated ||
                   id == Constants.CertificateStatusId.CertificateDownloaded ||
                   id == Constants.CertificateStatusId.OrderAutoApproved ||
                   id == Constants.CertificateStatusId.RekeyApproved ||
                   id == Constants.CertificateStatusId.ApprovedBySecondApprover;
        }

        private static string MapCertStatusIdToLegacyString(string certStatusId)
        {
            if (!int.TryParse(certStatusId, out int id)) return "pending";
            int disposition = StatusMapper.CertificateStatusIdToRequestDisposition(id);
            switch (disposition)
            {
                case (int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED: return "issued";
                case (int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.REVOKED: return "revoked";
                case (int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.EXTERNALVALIDATION: return "pending_approval";
                case (int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED: return "failed";
                default: return "pending";
            }
        }

        private static LegacyGetCertificateResponse MapOrderReportEntryToLegacy(OrderReportEntry entry)
        {
            // Note: GetOrderReport does not return requestor name/email in the ordersArray.
            // Those fields are only available via TrackOrder on individual orders.
            System.DateTime? orderDate = null;
            if (!string.IsNullOrWhiteSpace(entry.OrderDate)
                && System.DateTime.TryParse(entry.OrderDate,
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var parsed))
            {
                orderDate = parsed;
            }

            return new LegacyGetCertificateResponse
            {
                Id = string.IsNullOrWhiteSpace(entry.OrderNumber) ? entry.RequestNumber : entry.OrderNumber,
                Status = MapCertStatusIdToLegacyString(entry.CertificateStatusId),
                Subject = entry.DomainName,
                ProfileId = entry.ProductCode,
                OrderDate = orderDate
            };
        }

        private GenerateOrderSslRequest BuildOrderRequestFromLegacyEnrollRequest(EnrollCertificateRequest request)
        {
            // Hoisted: additionalDomains is de-duplicated against the primary domain, so both
            // fields have to be built from the same value.
            string domainName = ExtractCnFromSubject(request.Subject) ?? "unknown";

            return new GenerateOrderSslRequest
            {
                // Meta will be set by PlaceOrderAsync
                OrderDetails = BuildSslOrderDetails(
                    // Blank (not just null) ProfileId must fall back: the template ProductCode
                    // resolves to "" when unset, so a null-coalesce would never fire.
                    productCode: string.IsNullOrWhiteSpace(request.ProfileId)
                        ? (_config.DefaultProductCode ?? string.Empty)
                        : request.ProfileId,
                    domainName: domainName,
                    sans: request.Sans,
                    csr: request.Csr,
                    validityYears: request.ValidityYears,
                    validityDays: request.ValidityDays,
                    requesterName: request.RequesterName,
                    requesterEmail: request.RequesterEmail,
                    comment: request.Comment,
                    signerName: request.SignerName,
                    signerPlace: request.SignerPlace,
                    signerIp: request.SignerIp)
            };
        }

        /// <summary>
        /// Builds the <c>orderDetails</c> block of a V1 <c>GenerateOrderSSL</c> body. Shared by new
        /// enrollment and renewal so both send the same field set, in the locations CERTInext
        /// reads them (<c>orderDetails.groupNumber</c>, <c>orderDetails.autoSecureWWW</c>,
        /// <c>orderDetails.technicalPointOfContact.poc*</c>), and both honor the connector's
        /// validity / autoRenew / emailNotifications / accountingModel settings.
        /// Callers resolve the product code and primary domain themselves (renewal derives them
        /// differently from new enrollment).
        /// </summary>
        private SslOrderDetails BuildSslOrderDetails(
            string productCode,
            string domainName,
            List<SanEntry> sans,
            string csr,
            int? validityYears,
            int? validityDays,
            string requesterName,
            string requesterEmail,
            string comment,
            string signerName,
            string signerPlace,
            string signerIp)
        {
            string requestorName  = requesterName  ?? _config.RequestorName  ?? "Keyfactor Gateway";
            string requestorEmail = requesterEmail ?? _config.RequestorEmail ?? string.Empty;
            string requestorIsd   = string.IsNullOrWhiteSpace(_config.RequestorIsdCode) ? "1" : _config.RequestorIsdCode;
            string requestorMobile = _config.RequestorMobileNumber ?? string.Empty;

            return new SslOrderDetails
            {
                ProductCode = productCode,
                AccountingModel = string.IsNullOrWhiteSpace(_config.AccountingModel) ? "2" : _config.AccountingModel,
                SaveAndHold = "0",
                EmailNotifications = string.IsNullOrWhiteSpace(_config.EmailNotifications) ? "0" : _config.EmailNotifications,

                // orderDetails.groupNumber — routes the order to the configured account group.
                // Omitted (JsonIgnore-WhenNull) when GroupNumber is blank.
                GroupNumber = string.IsNullOrWhiteSpace(_config.GroupNumber) ? null : _config.GroupNumber,

                // orderDetails.autoSecureWWW — always sent so CERTInext's own default ("1", which
                // adds www.<domain> and a second DCV) never applies silently.
                AutoSecureWww = string.IsNullOrWhiteSpace(_config.AutoSecureWww) ? "0" : _config.AutoSecureWww,

                // organizationDetails — declares pre-vetted org when configured. This is the
                // single biggest factor in how quickly CERTInext releases an order from
                // Pending System RA. When OrganizationNumber is blank we omit the whole
                // block (the model is JsonIgnore-WhenNull) so the order falls back to the
                // unvetted path — same behavior as the prior plugin builds.
                OrganizationDetails = !string.IsNullOrWhiteSpace(_config.OrganizationNumber)
                    ? new OrganizationDetails
                    {
                        PreVetting = "1",
                        OrganizationNumber = _config.OrganizationNumber
                    }
                    : null,

                RequestorInformation = new RequestorInformation
                {
                    RequestorName = requestorName,
                    RequestorEmail = requestorEmail,
                    RequestorIsdCode = requestorIsd,
                    RequestorMobileNumber = requestorMobile,
                    RequestorDesignation = string.IsNullOrWhiteSpace(_config.RequestorDesignation) ? null : _config.RequestorDesignation.Trim()
                },
                SubscriptionDetails = new SubscriptionDetails
                {
                    Validity = ResolveValidityYears(validityYears, validityDays),
                    AutoRenew = string.IsNullOrWhiteSpace(_config.SubscriptionAutoRenew) ? "0" : _config.SubscriptionAutoRenew,
                    RenewCriteria = string.IsNullOrWhiteSpace(_config.SubscriptionRenewCriteriaDays) ? "30" : _config.SubscriptionRenewCriteriaDays
                },
                CertificateInformation = new CertificateInformation
                {
                    DomainName = domainName,
                    AdditionalDomains = BuildAdditionalDomains(sans, domainName)
                },

                TechnicalPointOfContact = BuildTechnicalPointOfContact(
                    requestorName, requestorEmail, requestorIsd, requestorMobile),

                Csr = csr,
                AgreementDetails = BuildAgreementDetails(signerName, signerPlace, signerIp),
                AdditionalInformation = new AdditionalInformation
                {
                    Remarks = comment ?? "Issued via Keyfactor Command AnyCA REST Gateway."
                }
            };
        }

        /// <summary>
        /// Resolves <c>subscriptionDetails.validity</c> (whole subscription years). The term is
        /// <c>max(ValidityYears, ceil(ValidityDays / 365))</c>, counting each only when it is set
        /// (&gt; 0). Both template fields default to one year, so a field left at its default can
        /// never override an explicit value in the other; this keeps templates saved with only
        /// ValidityDays (the sole working knob in 1.0.0) on the same term. When neither is set the
        /// connector's <c>SubscriptionValidityYears</c> (default "1") applies.
        /// </summary>
        private string ResolveValidityYears(int? validityYears, int? validityDays)
        {
            int years = Math.Max(validityYears ?? 0, 0);
            int days = Math.Max(validityDays ?? 0, 0);
            int daysAsYears = (int)Math.Ceiling(days / 365.0);
            int term = Math.Max(years, daysAsYears);
            if (term > 0)
                return term.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return string.IsNullOrWhiteSpace(_config.SubscriptionValidityYears) ? "1" : _config.SubscriptionValidityYears;
        }

        /// <summary>
        /// Builds <c>technicalPointOfContact</c>. Each TechnicalContact* field falls back to the
        /// matching resolved requestor value when blank; the name is split into
        /// <c>pocFirstName</c>/<c>pocLastName</c> via <see cref="SplitContactName"/>.
        /// Returns null (block omitted, Warning logged) when no email resolves or when the resolved
        /// name yields a blank first name — CERTInext's spec marks the block optional but requires
        /// the name and email inside it, and it validates them now that they reach it, so an empty
        /// POC email or name must not start rejecting orders that previously went through.
        /// </summary>
        private TechnicalPointOfContact BuildTechnicalPointOfContact(
            string requestorName, string requestorEmail, string requestorIsd, string requestorMobile)
        {
            string email = string.IsNullOrWhiteSpace(_config.TechnicalContactEmail)
                ? requestorEmail
                : _config.TechnicalContactEmail;

            if (string.IsNullOrWhiteSpace(email))
            {
                Logger.LogWarning(
                    "Omitting technicalPointOfContact from the SSL order: neither TechnicalContactEmail " +
                    "nor RequestorEmail resolved to a value. Set TechnicalContactEmail (or RequestorEmail) " +
                    "in the connector configuration to send a technical point of contact.");
                return null;
            }

            string name = string.IsNullOrWhiteSpace(_config.TechnicalContactName)
                ? requestorName
                : _config.TechnicalContactName;
            var (first, last) = SplitContactName(name);

            if (string.IsNullOrWhiteSpace(first))
            {
                Logger.LogWarning(
                    "Omitting technicalPointOfContact from the SSL order: neither TechnicalContactName " +
                    "nor RequestorName resolved to a value. Set TechnicalContactName (or RequestorName) " +
                    "in the connector configuration to send a technical point of contact.");
                return null;
            }

            return new TechnicalPointOfContact
            {
                PocFirstName = first,
                PocLastName = last,
                PocEmail = email,
                PocIsdCode = string.IsNullOrWhiteSpace(_config.TechnicalContactIsdCode) ? requestorIsd : _config.TechnicalContactIsdCode,
                PocMobileNumber = string.IsNullOrWhiteSpace(_config.TechnicalContactMobileNumber) ? requestorMobile : _config.TechnicalContactMobileNumber
            };
        }

        /// <summary>
        /// Splits a single contact-name string into first/last name for
        /// <c>pocFirstName</c>/<c>pocLastName</c>. The name is trimmed and split on the first run
        /// of whitespace: the first token is the first name, the remainder (internal spacing
        /// preserved) is the last name. A single-token name is placed in both fields (pending
        /// CERTInext guidance on single-name contacts). Null/blank input yields two empty strings.
        /// </summary>
        internal static (string First, string Last) SplitContactName(string name)
        {
            string trimmed = name?.Trim();
            if (string.IsNullOrEmpty(trimmed))
                return (string.Empty, string.Empty);

            int ws = -1;
            for (int i = 0; i < trimmed.Length; i++)
            {
                if (char.IsWhiteSpace(trimmed[i])) { ws = i; break; }
            }
            if (ws < 0)
                return (trimmed, trimmed);

            string first = trimmed.Substring(0, ws);
            string last = trimmed.Substring(ws).TrimStart();
            return (first, last);
        }

        /// <summary>
        /// Builds <c>agreementDetails</c>. Each signer value resolves template value, then
        /// connector value, then built-in default, using blank (not just null) checks because
        /// both the template parameters and the connector config default to "".
        /// </summary>
        private AgreementDetails BuildAgreementDetails(
            string templateSignerName, string templateSignerPlace, string templateSignerIp)
        {
            // SOC1 accuracy-of-processing: the subscriber agreement is a legal artefact
            // and the SignerIp it carries is part of the audit record CERTInext stores.
            // Submitting 127.0.0.1 is a misrepresentation. We retain the fallback so we
            // don't break existing deployments (and our enrollment never fails just
            // because SignerIp is blank), but a missing value emits a Warning so an
            // auditor sees the misrepresentation as an actionable signal in the gateway log.
            string signerIp = FirstNonBlank(templateSignerIp, _config.SignerIp);
            WarnIfSignerIpNotAnAddress(signerIp, source: string.IsNullOrWhiteSpace(templateSignerIp) ? "connector" : "template");
            if (signerIp == null)
            {
                Logger.LogWarning(
                    "Neither the template SignerIp parameter nor the connector SignerIp config is set — " +
                    "falling back to 127.0.0.1 for the subscriber agreement. Set SignerIp to the " +
                    "gateway host's actual public-routable IP so the audit record is accurate.");
                signerIp = "127.0.0.1";
            }
            // Same SOC1 rationale as SignerIp: placeholder SignerName/SignerPlace values land in
            // the legal agreement record, so a fallback is surfaced as a Warning (values unchanged).
            string signerName = FirstNonBlank(templateSignerName, _config.RequestorName);
            if (signerName == null)
            {
                Logger.LogWarning(
                    "Neither the template SignerName parameter nor the connector RequestorName config is set — " +
                    "falling back to \"Keyfactor Gateway\" for the subscriber agreement. Set SignerName on the " +
                    "template or RequestorName on the connector to the actual signer so the audit record is accurate.");
                signerName = "Keyfactor Gateway";
            }
            string signerPlace = FirstNonBlank(templateSignerPlace, _config.SignerPlace);
            if (signerPlace == null)
            {
                Logger.LogWarning(
                    "Neither the template SignerPlace parameter nor the connector SignerPlace config is set — " +
                    "falling back to \"Gateway\" for the subscriber agreement. Set SignerPlace on the " +
                    "template or connector to the signer's actual location so the audit record is accurate.");
                signerPlace = "Gateway";
            }
            return new AgreementDetails
            {
                AcceptAgreement = "1",
                SignerName = signerName,
                SignerPlace = signerPlace,
                SignerIp = signerIp
            };
        }

        /// <summary>
        /// Warn-only check: the resolved SignerIp is sent as <c>agreementDetails.signerIP</c> (part of
        /// the subscriber-agreement audit record), so a value that is not an IP literal (for example
        /// a host name) is flagged. The value is still sent unchanged; enrollment never fails here.
        /// </summary>
        private static void WarnIfSignerIpNotAnAddress(string signerIp, string source)
        {
            if (string.IsNullOrWhiteSpace(signerIp) || IPAddress.TryParse(signerIp, out _))
                return;

            string shown = LogSanitizer.Strip(signerIp.Length > 64 ? signerIp.Substring(0, 64) + "..." : signerIp);
            Logger.LogWarning(
                "The SignerIp value from the {Source} ('{SignerIp}') is not a valid IPv4/IPv6 address but is " +
                "being sent unchanged as agreementDetails.signerIP in the subscriber agreement audit record. " +
                "Set SignerIp to the gateway host's actual IP address.",
                source, shown);
        }

        private static string FirstNonBlank(string first, string second)
            => !string.IsNullOrWhiteSpace(first) ? first
             : !string.IsNullOrWhiteSpace(second) ? second
             : null;

        private static string ExtractCnFromSubject(string subject)
        {
            if (string.IsNullOrWhiteSpace(subject)) return null;
            foreach (var part in subject.Split(','))
            {
                string trimmed = part.Trim();
                if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                    return trimmed.Substring(3);
            }
            return null;
        }

        /// <summary>
        /// Projects the resolved SAN list onto <c>certificateInformation.additionalDomains</c>.
        ///
        /// Every requested SAN is submitted regardless of type. Filtering to DNS-only (the
        /// original behaviour) issued certificates quietly missing names the subscriber had
        /// requested, which is the worse failure; the caller warns about the non-DNS entries
        /// before we get here.
        ///
        /// <paramref name="domainName"/> is the value already going out as the order's primary
        /// domain, and Command normally includes the CN in the SAN set as well. On the US
        /// sandbox CERTInext collapses that repetition itself (a CN submitted twice is
        /// registered once), but that is undocumented and not verified against production —
        /// which is exactly why we exclude it
        /// here rather than relying on CA-side de-duplication. It also keeps the submitted body
        /// matching what we log.
        /// </summary>
        private List<string> BuildAdditionalDomains(
            System.Collections.Generic.List<SanEntry> sans,
            string domainName)
        {
            if (sans == null || sans.Count == 0) return null;

            var domains = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            bool haveDomainName = !string.IsNullOrWhiteSpace(domainName);
            if (haveDomainName)
                seen.Add(domainName.Trim());

            int duplicates = 0;
            foreach (var san in sans)
            {
                if (san == null || string.IsNullOrWhiteSpace(san.Value)) continue;

                string value = san.Value.Trim();
                if (!seen.Add(value))
                {
                    duplicates++;
                    continue;
                }
                domains.Add(value);
            }

            if (duplicates > 0)
            {
                Logger.LogDebug(
                    "Collapsed {Count} duplicate SAN value(s) out of additionalDomains " +
                    "(already submitted as domainName '{DomainName}', or repeated in the SAN set).",
                    duplicates, LogSanitizer.Strip(domainName));
            }

            return domains.Count > 0 ? domains : null;
        }

        // ---------------------------------------------------------------------------
        // Deserialization helpers
        // ---------------------------------------------------------------------------

        // Instance (not static) — calls LogApiFailure, which needs _config.LogSensitiveRequestData.
        private T DeserializeOrThrow<T>(RestResponse resp, string operation) where T : class
        {
            if (!resp.IsSuccessful)
            {
                // V1 documents errors only as HTTP-200 meta envelopes, so a non-2xx
                // body here is usually not from the V1 application at all (e.g. ApiUrl missing the
                // /emSignHub-API/ segment). Log the redacted body and put the HTTP status in the
                // message so "See gateway logs for details" has something to point at.
                string errMsg = ExtractErrorMessage(
                    resp.Content, operation, (int)resp.StatusCode, _config.LogSensitiveRequestData);
                LogApiFailure(operation, resp, errorMessage: errMsg, level: LogLevel.Error);
                throw new Exception(errMsg);
            }

            if (string.IsNullOrWhiteSpace(resp.Content))
                throw new Exception($"CERTInext returned an empty body for operation '{operation}'.");

            T result;
            try
            {
                result = JsonSerializer.Deserialize<T>(resp.Content, GetJsonOptions());
            }
            catch (JsonException jex)
            {
                throw new Exception(
                    $"Failed to deserialize CERTInext response for operation '{operation}'. " +
                    $"Content length: {resp.Content?.Length}. Error: {jex.Message}", jex);
            }

            if (result == null)
                throw new Exception($"Deserialized a null result for operation '{operation}'.");

            return result;
        }

        // SOC2 CC7.2 DoS guard: cap the size of any response body we parse here. CERTInext
        // error envelopes are always under a few KB; a multi-MB body is either a misrouted
        // response or a hostile payload aimed at exhausting our JsonDocument buffer.
        private const int MaxErrorBodyBytes = 64 * 1024;

        // ---------------------------------------------------------------------------
        // Rate-limit retry — see GitHub issue #8.
        //
        // The CERTInext sandbox returns the generic string "Inactive Account User." for
        // several distinct conditions including burst-rate-limit rejection. Empirically
        // this resolves within seconds — auto-retrying lets a transient burst limit hit
        // transparently while still surfacing the original exception text for genuinely
        // inactive accounts (after RateLimitMaxAttempts the throw is unchanged).
        // ---------------------------------------------------------------------------

        private const int RateLimitMaxAttempts = 5;
        private const double RateLimitBaseBackoffSeconds = 1.0;

        /// <summary>
        /// True when <paramref name="errorMessage"/> matches the documented rate-limit
        /// surface CERTInext uses on its sandbox. Substring + case-insensitive match;
        /// the trailing punctuation/whitespace varies across observed payloads.
        ///
        /// <para>
        /// <b>Contract:</b> callers MUST only invoke this inside the
        /// <c>!result.Meta.IsSuccess</c> branch of an API response.  CERTInext's
        /// successful responses are not currently observed to include this phrase,
        /// but the predicate is intentionally permissive to handle CA-side wording
        /// drift, and we want the safety net of the surrounding failure context.
        /// </para>
        ///
        /// <para>
        /// <b>Known cost:</b> a genuinely-inactive account (admin disabled, billing
        /// hold) returns the same error string as a rate-limit hit.  Today there is
        /// no distinguishing <c>errorCode</c> field in the observed payloads, so
        /// callers gated by this predicate will exhaust their full retry budget
        /// (5 attempts × ~31 s total wait) before propagating the original failure
        /// to the gateway.  Quota cost: up to 5 enrollment attempts per affected
        /// call.  See GitHub issue #8 for the discussion.
        /// </para>
        /// </summary>
        internal static bool IsRateLimitSurface(string errorMessage)
        {
            if (string.IsNullOrEmpty(errorMessage)) return false;
            return errorMessage.IndexOf("Inactive Account User", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>
        /// Exponential backoff with ±25% jitter for the rate-limit retry inside
        /// <see cref="PlaceOrderAsync"/>.  Attempts 1..5 produce roughly
        /// 1s / 2s / 4s / 8s / 16s of nominal delay.
        ///
        /// <para>
        /// <b>Thundering-herd assumption:</b> jitter is sampled from a process-wide
        /// <see cref="Org.BouncyCastle.Security.SecureRandom"/> (<c>_txnRandom</c>),
        /// so concurrent callers in the same process get independent samples.
        /// Multiple gateway pods hitting the same CERTInext tenant each have their
        /// own seeded instance, so jitter is also independent across pods.  The
        /// ±25% spread on the 16s nominal at attempt 5 produces a 4s window — wide
        /// enough to de-correlate from the documented "~16 orders / 10 s" sandbox
        /// limit if a multi-pod fleet hits the limit simultaneously.
        /// </para>
        ///
        /// Exposed <c>internal</c> so unit tests can verify the schedule.
        /// </summary>
        internal static double ComputeRateLimitBackoffSeconds(int attempt)
        {
            if (attempt < 1) attempt = 1;
            double nominal = RateLimitBaseBackoffSeconds * Math.Pow(2, attempt - 1);
            // ±25% jitter via SecureRandom — non-cryptographic randomness is fine for
            // jitter, but we already have a SecureRandom instance for txn IDs and
            // reusing it is one fewer source of randomness to think about.
            double jitterFactor = 0.75 + _txnRandom.NextDouble() * 0.5;
            return nominal * jitterFactor;
        }

        // Cap on the response body length we include in operator-facing warning logs.
        // 4 KB is comfortably more than every observed CERTInext error envelope (typically
        // <500 B) while still bounding the log line if a misrouted response ever shows up.
        // See GitHub issue #8 — operators need the raw body to disambiguate misleading
        // CA error strings (e.g. the sandbox's "Inactive Account User." rate-limit surface).
        private const int LoggedResponseBodyCapBytes = 4 * 1024;

        /// <summary>
        /// Truncates <paramref name="s"/> to at most <paramref name="max"/> characters,
        /// appending a "(truncated, N more chars)" marker so log readers can tell at a
        /// glance that the value was cut.  Returns the input unchanged when short enough.
        /// </summary>
        private static string Truncate(string s, int max)
        {
            if (string.IsNullOrEmpty(s) || s.Length <= max) return s;
            return s.Substring(0, max) + $"…(truncated, {s.Length - max} more chars)";
        }

        /// <summary>
        /// Scrubs known credential-bearing keys out of a JSON-ish body before it goes
        /// into a log line.  CERTInext error envelopes are not currently observed to
        /// echo request fields, but the response shape isn't contractually fixed and
        /// the <c>authKey</c> digest in the request meta block IS a replayable
        /// privileged credential under SOX (anyone with one valid
        /// <c>(ts, txn, authKey)</c> triple can replay until the timestamp window expires).
        /// Defense-in-depth: redact before logging, not after a leak.
        ///
        /// Conservative substring/regex pass — handles JSON, form-urlencoded, and
        /// header-line shapes.  Exposed <c>internal</c> for unit-testing.
        /// </summary>
        internal static string RedactCredentials(string body)
        {
            if (string.IsNullOrEmpty(body)) return body;

            // JSON: "authKey": "..."  → "authKey":"***REDACTED***"
            // JSON: "client_secret":"..."  → same
            // JSON: "ApiKey":"..."  → same (defensive — not currently sent on the wire,
            //  but the field name is a common one and the cost of redacting it is zero).
            // JSON: "access_token"/"refresh_token":"..."  → same (defensive — the OAuth token
            //  response is never logged today, but a bearer token must never reach a log line).
            body = System.Text.RegularExpressions.Regex.Replace(
                body,
                @"(?i)""(authKey|client_secret|apiKey|accessKey|password|access_token|refresh_token)""\s*:\s*""[^""\\]*(?:\\.[^""\\]*)*""",
                @"""$1"":""***REDACTED***""");

            // The JSON value pattern above is escape-aware: a value such as "ab\"cd" is matched whole.
            // Form-urlencoded: client_secret=... or authKey=... (before any & or end).
            // A backslash-escaped char (e.g. \") is consumed as part of the value so a form value
            // embedded in a JSON-escaped string cannot leak the text after the escape.
            body = System.Text.RegularExpressions.Regex.Replace(
                body,
                @"(?i)\b(authKey|client_secret|apiKey|accessKey|password|access_token|refresh_token)=(?:\\.|[^&\s""])+",
                "$1=***REDACTED***");

            // Authorization header lines if a header dump ever ends up in body shape.
            // Match through end-of-line so multi-token values (e.g. "Bearer <token>")
            // are fully scrubbed, not just the scheme word.
            body = System.Text.RegularExpressions.Regex.Replace(
                body,
                @"(?im)^Authorization:[^\r\n]*",
                "Authorization: ***REDACTED***");

            return body;
        }

        // Exact JSON key names that carry a person's email address across the V1 and V2 wire
        // shapes (see CERTInext/API/CertificateRequest.cs and CERTInext/API/V2/CertificateRequestV2.cs).
        // Every one of these is a full, exact key — never a substring of an unrelated key (e.g.
        // "domainName"/"organizationName" do not end in a bare "email" key) — so matching the key
        // by exact name cannot cross-contaminate unrelated fields. "pocEmail" is the
        // technicalPointOfContact email on the current V1 order shape; the legacy "tpcEmail" is not
        // emitted by any V1 model today and is kept as defence in depth for CA error/response
        // bodies that may echo older field names.
        private static readonly string[] PersonalEmailFieldNames =
        {
            "requestorEmail", "requesterEmail", "pocEmail", "tpcEmail", "requestorEmailId", "dcvEmail", "email",
            // V2 SSL.com organization-validation submit body (optional admin contact).
            "adminEmail"
        };

        // Exact JSON key names carrying other person/contact data (name, phone/ISD/mobile,
        // designation, signer place/IP). The V1 technicalPointOfContact keys are the poc* family
        // (pocFirstName/pocLastName/pocIsdCode/pocMobileNumber); the legacy tpc* names are kept as
        // defence in depth for CA bodies echoing the old names. "name" is bare only inside the V2 requestor /
        // technicalPointOfContact blocks in every currently-logged body — it is never used as an
        // exact top-level key anywhere else on the CERTInext wire shapes this plugin logs raw.
        //
        // The V2 Document Signer (signature) body's `subject` block and its create
        // response add a natural person's name, identity-document and street-address fields
        // (firstName, lastName, identityDocumentType, identificationNumber, streetAddress1/2,
        // locality, postalCode) and a `subjectDisplayName` (full name for natural/legal person).
        // subject.email / subject.phone / subject.designation are already covered by the bare
        // "email"/"phone"/"designation" keys. Deliberately NOT added: organizationName,
        // organizationUnit, organizationIdentificationNumber, businessCategory, state,
        // countryCode — organization or coarse-location data, and "organizationName" is also a
        // V1 order/report key whose value is an OV organization, not a person. The V2
        // private-pki body adds no new personal keys: its requestor /
        // technicalPointOfContact blocks reuse the bare keys above, and hostname /
        // additionalHosts are host names / IP literals, not personal data.
        private static readonly string[] PersonalOtherFieldNames =
        {
            "requestorName", "requesterName", "signerName", "name",
            "requestorIsdCode", "requestorMobileNumber", "requestorDesignation",
            "pocFirstName", "pocLastName", "pocIsdCode", "pocMobileNumber",
            "tpcName", "tpcIsdCode", "tpcMobileNumber", "signerPlace", "signedPlace", "signerip", "phone", "designation",
            "firstName", "lastName", "subjectDisplayName", "identityDocumentType", "identificationNumber",
            "streetAddress1", "streetAddress2", "locality", "postalCode",
            // V2 OV organization representative (create body, Track Order, create response). Its name /
            // email / phone / designation use the bare keys above; employeeId is new. The two block keys
            // only match if CERTInext ever returns them as strings (defence in depth; the documented
            // shape is an object, whose fields the bare keys cover).
            "employeeId", "organizationRepresentative", "pendingOrganizationRepresentative",
            // SSL.com validation readiness echo (readiness.current): the contact's job title. A bare
            // "title" is deliberately NOT listed, because it would redact problem+json titles.
            "contactTitle",
            // The V2 SSL create body carries the PKCS#10 CSR inline ("csr") when V2InlineCsr is on; its
            // subject is requester data.
            "csr"
        };

        /// <summary>
        /// Scrubs known person/contact-bearing keys out of a JSON-ish body before it goes into a
        /// log line, when <c>LogSensitiveRequestData</c> is off. Covers the V1
        /// <c>requestorInformation</c> / <c>technicalPointOfContact</c> / <c>agreementDetails</c>
        /// shapes (<c>requestorName</c>, <c>requestorEmail</c>, <c>requestorIsdCode</c>,
        /// <c>requestorMobileNumber</c>, <c>requestorDesignation</c>, <c>pocFirstName</c>,
        /// <c>pocLastName</c>, <c>pocEmail</c>, <c>pocIsdCode</c>, <c>pocMobileNumber</c>, the
        /// legacy <c>tpcName</c>/<c>tpcEmail</c>/<c>tpcIsdCode</c>/<c>tpcMobileNumber</c> (defence
        /// in depth for CA bodies echoing the old names), <c>signerName</c>,
        /// <c>signerPlace</c>, <c>signerIP</c>/<c>signerIp</c>, the legacy <c>requesterName</c>/
        /// <c>requesterEmail</c> aliases, and the <c>requestorEmailId</c> search filter) and the
        /// V2 nested <c>requestor</c> / <c>technicalPointOfContact</c> shapes (bare <c>name</c>/
        /// <c>email</c>/<c>phone</c>/<c>designation</c>), plus the V2 Document Signer
        /// <c>subject</c> block's person fields and <c>subjectDisplayName</c> (see
        /// <c>PersonalOtherFieldNames</c> for the exact list and what is deliberately excluded).
        ///
        /// Email values are masked via <see cref="LogSanitizer.MaskEmail"/> so the domain stays
        /// visible (e.g. <c>"j***@example.com"</c>) while the local part is hidden. Every other
        /// matched field is replaced outright with <c>"***REDACTED***"</c>. Fields that are
        /// already blank/empty on the wire are left untouched — there is nothing to redact.
        ///
        /// Conservative substring/regex pass, same style as <see cref="RedactCredentials"/> —
        /// tolerant of whitespace around the JSON <c>key : value</c> separator (including
        /// pretty-printed bodies), and anchored on the opening/closing quote of the key so it
        /// cannot match a key name as a substring of a longer one. Email SANs inside SAN arrays
        /// (<c>additionalDomains</c>/<c>additionalHosts</c>) and <c>domainVerification</c> keys are
        /// masked afterwards by <see cref="MaskEmailsInSanContainers"/>. Exposed <c>internal</c>
        /// for unit testing.
        /// </summary>
        internal static string RedactPersonalData(string body)
        {
            if (string.IsNullOrEmpty(body)) return body;

            foreach (var key in PersonalEmailFieldNames)
                body = RedactJsonField(body, key, LogSanitizer.MaskEmail);

            foreach (var key in PersonalOtherFieldNames)
                body = RedactJsonField(body, key, _ => "***REDACTED***");

            // CA error text can echo a submitted value: EMS-1317 names the organization representative's
            // email in problem+json `detail`. Mask emails inside these free-text values, keep the rest.
            foreach (var key in ErrorTextFieldNames)
                body = RedactJsonField(body, key, LogSanitizer.MaskEmailsInText);

            return MaskEmailsInSanContainers(body);
        }

        // Exact JSON keys whose string value is CA-written error text (V2 problem+json title/detail, a
        // nested errors[] entry's message, V1 meta.errorMessage) rather than a single personal field.
        private static readonly string[] ErrorTextFieldNames = { "detail", "title", "message", "errorMessage" };

        // Exact JSON keys whose value is an array of SAN strings. V1 additionalDomains carries every
        // requested SAN regardless of type, emails included.
        // V2 SSL additionalDomains and private-pki additionalHosts are filtered to DNS / IP before
        // submission, so they are covered only as defence in depth: a DNS name or IP literal never
        // contains '@', so masking there can only ever touch a mis-typed email.
        private static readonly string[] SanArrayFieldNames = { "additionalDomains", "additionalHosts" };

        // Exact JSON keys whose value is an object keyed by SAN value. The V1 TrackOrder
        // domainVerification block is { "<Domain Name>": { ... }, "status": "..." }, and an email
        // submitted in additionalDomains comes back as one of those keys.
        private static readonly string[] SanKeyedObjectFieldNames = { "domainVerification" };

        /// <summary>
        /// Masks email addresses in the two SAN-bearing container shapes the
        /// key/value regex in <see cref="RedactJsonField"/> cannot reach: string elements of a
        /// <see cref="SanArrayFieldNames"/> array, and property names directly inside a
        /// <see cref="SanKeyedObjectFieldNames"/> object. Only values containing <c>@</c> are masked,
        /// with <see cref="LogSanitizer.MaskEmail"/>. DNS / IP values, every other key, and anything
        /// nested deeper inside those containers are left alone. Keys match exactly and
        /// case-insensitively, the same as <see cref="RedactJsonField"/>.
        ///
        /// Uses <see cref="Utf8JsonReader"/> to find the exact token spans, then splices masked
        /// tokens into the original bytes. The rest of the body stays byte-for-byte as it was, with
        /// its whitespace and escaping unchanged. A regex cannot follow nesting depth or escaped
        /// quotes reliably, and a DOM re-serialize would reformat the whole logged body. Never
        /// throws: a body that does not start with <c>{</c>/<c>[</c> is returned unchanged, and on
        /// malformed or truncated JSON the masks found before the fault are still applied.
        /// </summary>
        internal static string MaskEmailsInSanContainers(string body)
        {
            if (string.IsNullOrEmpty(body)) return body;
            if (body.IndexOf('@') < 0 && body.IndexOf("\\u0040", StringComparison.OrdinalIgnoreCase) < 0)
                return body;

            int first = 0;
            while (first < body.Length && char.IsWhiteSpace(body[first])) first++;
            if (first == body.Length || (body[first] != '{' && body[first] != '[')) return body;

            byte[] utf8 = Encoding.UTF8.GetBytes(body);
            var edits = new List<(int Start, int Length, string Replacement)>();

            try
            {
                var reader = new Utf8JsonReader(utf8, new JsonReaderOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true
                });

                string pendingProperty = null;
                int containerDepth = -1;   // CurrentDepth of tokens directly inside the targeted container
                bool containerIsArray = false;

                while (reader.Read())
                {
                    if (containerDepth >= 0)
                    {
                        if (reader.CurrentDepth < containerDepth)
                        {
                            containerDepth = -1;   // the container's own End token
                            continue;
                        }

                        bool candidate = reader.CurrentDepth == containerDepth &&
                            (containerIsArray
                                ? reader.TokenType == JsonTokenType.String
                                : reader.TokenType == JsonTokenType.PropertyName);
                        if (candidate)
                        {
                            string value = reader.GetString();
                            if (value != null && value.IndexOf('@') >= 0)
                            {
                                // TokenStartIndex is the opening quote; ValueSpan is the raw content.
                                string masked = reader.ValueIsEscaped
                                    ? JsonSerializer.Serialize(LogSanitizer.MaskEmail(value))
                                    : "\"" + LogSanitizer.MaskEmail(Encoding.UTF8.GetString(reader.ValueSpan)) + "\"";
                                edits.Add(((int)reader.TokenStartIndex, reader.ValueSpan.Length + 2, masked));
                            }
                        }
                        continue;
                    }

                    if (reader.TokenType == JsonTokenType.PropertyName)
                    {
                        pendingProperty = reader.GetString();
                        continue;
                    }

                    if (pendingProperty != null)
                    {
                        if (reader.TokenType == JsonTokenType.StartArray && MatchesAny(SanArrayFieldNames, pendingProperty))
                        {
                            containerDepth = reader.CurrentDepth + 1;
                            containerIsArray = true;
                        }
                        else if (reader.TokenType == JsonTokenType.StartObject && MatchesAny(SanKeyedObjectFieldNames, pendingProperty))
                        {
                            containerDepth = reader.CurrentDepth + 1;
                            containerIsArray = false;
                        }
                    }
                    pendingProperty = null;
                }
            }
            catch (JsonException)
            {
                // Malformed or truncated body: keep the masks collected before the fault. Everything
                // up to that point was well-formed, so those spans are correct.
            }

            if (edits.Count == 0) return body;

            var output = new System.IO.MemoryStream(utf8.Length);
            int cursor = 0;
            foreach (var (start, length, replacement) in edits)
            {
                output.Write(utf8, cursor, start - cursor);
                byte[] replacementBytes = Encoding.UTF8.GetBytes(replacement);
                output.Write(replacementBytes, 0, replacementBytes.Length);
                cursor = start + length;
            }
            output.Write(utf8, cursor, utf8.Length - cursor);
            return Encoding.UTF8.GetString(output.GetBuffer(), 0, (int)output.Length);

            static bool MatchesAny(string[] keys, string name)
            {
                foreach (var key in keys)
                    if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase)) return true;
                return false;
            }
        }

        /// <summary>
        /// Replaces the value of every occurrence of a JSON string field named <paramref name="keyName"/>
        /// (case-insensitive, exact key match) with <paramref name="transform"/> applied to the
        /// original value. Leaves already-empty values untouched. Whitespace around the colon and
        /// around the key's own quotes is tolerated. The value match is escape-aware (<c>\"</c> and
        /// <c>\\</c> do not end the string), so nothing after an escaped quote is left unredacted.
        /// </summary>
        private static string RedactJsonField(string body, string keyName, Func<string, string> transform)
        {
            return System.Text.RegularExpressions.Regex.Replace(
                body,
                $@"(?i)(""{System.Text.RegularExpressions.Regex.Escape(keyName)}""\s*:\s*"")([^""\\]*(?:\\.[^""\\]*)*)("")",
                m => string.IsNullOrEmpty(m.Groups[2].Value)
                    ? m.Value
                    : m.Groups[1].Value + transform(m.Groups[2].Value) + m.Groups[3].Value);
        }

        /// <summary>
        /// Applies the standard logging redaction pipeline to a request/response body before it
        /// is written to a log line: credentials are always scrubbed via
        /// <see cref="RedactCredentials"/>, and personal-data fields are additionally scrubbed via
        /// <see cref="RedactPersonalData"/> unless <paramref name="logSensitiveRequestData"/> is
        /// true. Centralizing this here keeps all six raw-body log sites in this
        /// class (and <c>LogApiFailure</c>/<c>LogV2ApiFailure</c>) consistent and gives the on/off
        /// behavior one place to unit-test.
        /// </summary>
        internal static string ApplyLoggingRedaction(string body, bool logSensitiveRequestData)
        {
            string redacted = RedactCredentials(body);
            return logSensitiveRequestData ? redacted : RedactPersonalData(redacted);
        }

        /// <summary>
        /// Writes a structured log capturing every diagnostic field available for a
        /// non-success CERTInext API response — HTTP status, the CERTInext-side error
        /// code and message, and the (truncated, credential-scrubbed) raw response body.
        /// Call this immediately before throwing so the exception's "See gateway logs
        /// for details" instruction actually points somewhere useful.
        ///
        /// Background: issue #8 surfaced that the sandbox returns the generic string
        /// <c>"Inactive Account User."</c> for several conditions including burst
        /// rate-limit rejection.  Without the raw body in the log, an operator has no
        /// way to disambiguate "the account is genuinely inactive" from "you submitted
        /// 16 orders in 10 seconds and the CA's burst quota kicked in."
        ///
        /// <para>
        /// <b>Do NOT call this helper from the OAuth token-exchange path</b> — that
        /// request body contains the plaintext <c>client_secret</c>, and while
        /// <see cref="RedactCredentials"/> scrubs known credential keys defensively,
        /// the token-exchange path has its own explicit log-suppression comment at
        /// the existing throw site and we want to keep that path's blast radius tight.
        /// </para>
        ///
        /// Default <paramref name="level"/> is <see cref="LogLevel.Warning"/> — meta-failure-on-HTTP-200
        /// is the CA saying "no" to a request, a business outcome rather than a plugin
        /// fault.  Callers handling authentication failures should pass
        /// <see cref="LogLevel.Error"/> so SOX-loggable authentication events match
        /// the SIEM-alert level convention.
        /// </summary>
        // Instance (not static) so it can read _config.LogSensitiveRequestData.
        // The errorMessage argument is CA-supplied text and is masked here (idempotently), so callers
        // may pass it raw or already masked.
        private void LogApiFailure(
            string operationContext,
            RestResponse resp,
            string errorCode = null,
            string errorMessage = null,
            LogLevel level = LogLevel.Warning)
        {
            // Skip the redaction passes entirely when this level is disabled.
            if (!Logger.IsEnabled(level)) return;
            string sanitizedBody = ApplyLoggingRedaction(resp?.Content, _config.LogSensitiveRequestData) ?? "(empty)";
            Logger.Log(
                level,
                "CERTInext API non-success. Operation={Operation}, HttpStatus={HttpStatus}, " +
                "ErrorCode={ErrorCode}, ErrorMessage={ErrorMessage}, ResponseBody={ResponseBody}",
                operationContext,
                (int?)resp?.StatusCode ?? 0,
                errorCode ?? "(none)",
                MaskCaText(errorMessage) ?? "(none)",
                Truncate(sanitizedBody, LoggedResponseBodyCapBytes));
        }

        /// <summary>
        /// Masks email-shaped tokens in, and strips CR/LF from, CA-supplied error text unless
        /// <c>LogSensitiveRequestData</c> is on. Use for every CA message that reaches a log line or
        /// an exception message; feed <see cref="IsRateLimitSurface"/> the raw text instead.
        /// </summary>
        private string MaskCaText(string text) => LogSanitizer.SanitizeCaText(text, _config.LogSensitiveRequestData);

        /// <summary>
        /// Builds the exception/log message for a non-success CERTInext body. CA-supplied text
        /// (<c>meta.errorMessage</c>, <c>meta.errorCode</c>, legacy <c>message</c>) goes through
        /// <see cref="LogSanitizer.SanitizeCaText"/>; <paramref name="logSensitiveRequestData"/>
        /// defaults to <c>false</c> so a caller that omits it fails closed.
        /// </summary>
        internal static string ExtractErrorMessage(
            string content, string operation, int? httpStatus = null, bool logSensitiveRequestData = false)
        {
            string status = httpStatus.HasValue ? $" (HTTP {httpStatus.Value})" : string.Empty;

            if (string.IsNullOrWhiteSpace(content))
                return $"CERTInext returned no body{status} for operation '{operation}'.";

            if (content.Length > MaxErrorBodyBytes)
            {
                Logger.LogWarning(
                    "CERTInext response body for '{Operation}' exceeded the parser size cap " +
                    "({Length} bytes, cap {Cap}). Truncating before JSON parse to avoid memory exhaustion.",
                    operation, content.Length, MaxErrorBodyBytes);
                content = content.Substring(0, MaxErrorBodyBytes);
            }

            try
            {
                // Try to parse as a CERTInext response with a meta block
                using var doc = JsonDocument.Parse(content);
                if (doc.RootElement.TryGetProperty("meta", out var meta))
                {
                    string errMsg = null;
                    string errCode = null;
                    if (meta.TryGetProperty("errorMessage", out var em))
                        errMsg = LogSanitizer.SanitizeCaText(em.GetString(), logSensitiveRequestData);
                    if (meta.TryGetProperty("errorCode", out var ec))
                        errCode = LogSanitizer.SanitizeCaText(ec.GetString(), logSensitiveRequestData);
                    if (!string.IsNullOrWhiteSpace(errMsg) || !string.IsNullOrWhiteSpace(errCode))
                        return $"CERTInext error during '{operation}'{status}: {errMsg ?? errCode} [{errCode}]";
                }

                // Fall back to legacy ApiErrorResponse shape
                if (doc.RootElement.TryGetProperty("message", out var legacyMsg))
                    return $"CERTInext error during '{operation}'{status}: {LogSanitizer.SanitizeCaText(legacyMsg.GetString(), logSensitiveRequestData)}";
            }
            catch
            {
                // Fall through to safe generic message
            }

            return $"CERTInext returned an unrecognised error body{status} for operation '{operation}'. " +
                   "See gateway logs for details.";
        }

        private static JsonSerializerOptions GetJsonOptions() => new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };
    }
}
