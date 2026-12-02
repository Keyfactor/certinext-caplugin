// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// At http://www.apache.org/licenses/LICENSE-2.0

namespace Keyfactor.Extensions.CAPlugin.CERTInext.IntegrationTests
{
    /// <summary>
    /// Helper that skips an xUnit test when integration credentials are absent.
    ///
    /// Usage at the top of every integration test method (which must be decorated
    /// with <c>[SkippableFact]</c> rather than plain <c>[Fact]</c>):
    /// <code>
    ///   IntegrationSkip.IfNotConfigured(_fixture);
    /// </code>
    ///
    /// This calls <see cref="Xunit.Skip.If"/> which throws the internal xUnit exception
    /// recognised by the <c>Xunit.SkippableFact</c> runner extension as a skip rather
    /// than a failure.
    ///
    /// Every caller of <see cref="IfNotConfigured"/> is a V1 live test (AccessKey auth against the
    /// <c>/emSignHub-API</c> host). The V1 API no longer works on the sandbox (ordering and the
    /// product catalog are gone), so those tests are skipped unless
    /// <c>CERTINEXT_RUN_V1_TESTS=1</c> is exported in the real shell.
    /// </summary>
    public static class IntegrationSkip
    {
        /// <summary>
        /// Opt-in flag that re-arms the V1 live tests. Read from the real process environment only:
        /// it is listed in <see cref="IntegrationTestFixture._optInOnlyFlags"/> so an env file can't
        /// arm it.
        /// </summary>
        internal const string RunV1TestsFlag = "CERTINEXT_RUN_V1_TESTS";

        private const string V1DisabledMessage =
            "V1 live tests are off: the V1 API is no longer functional on the sandbox. " +
            "Export CERTINEXT_RUN_V1_TESTS=1 to run them against a legacy V1 deployment.";

        private const string SkipMessage =
            "Integration credentials not configured in ~/.env_certinext " +
            "(CERTINEXT_API_URL and CERTINEXT_ACCESS_KEY are required).";

        /// <summary>True only for the exact opt-in value <c>1</c>.</summary>
        internal static bool IsV1Enabled(string flagValue) => flagValue == "1";

        /// <summary>
        /// Skips the calling V1 test unless V1 tests were explicitly armed, and also when
        /// <paramref name="fixture"/> is not configured with live API credentials.
        /// </summary>
        public static void IfNotConfigured(IntegrationTestFixture fixture)
        {
            Xunit.Skip.If(
                !IsV1Enabled(System.Environment.GetEnvironmentVariable(RunV1TestsFlag)),
                V1DisabledMessage);
            Xunit.Skip.If(!fixture.IsConfigured, SkipMessage);
        }
    }
}
