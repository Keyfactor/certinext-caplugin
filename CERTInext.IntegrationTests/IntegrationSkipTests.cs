// Copyright 2026 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// At http://www.apache.org/licenses/LICENSE-2.0

using FluentAssertions;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.IntegrationTests
{
    /// <summary>
    /// Offline checks for the V1 live-test gate (no credentials, no network, no orders).
    /// </summary>
    public class IntegrationSkipTests
    {
        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("0")]
        [InlineData("true")]
        [InlineData(" 1")]
        [InlineData("yes")]
        public void V1Tests_AreOff_UnlessFlagIsExactlyOne(string flagValue)
        {
            IntegrationSkip.IsV1Enabled(flagValue).Should().BeFalse(
                "V1 live tests must only run when CERTINEXT_RUN_V1_TESTS is exactly \"1\"");
        }

        [Fact]
        public void V1Tests_AreOn_WhenFlagIsOne()
        {
            IntegrationSkip.IsV1Enabled("1").Should().BeTrue();
        }

        [Fact]
        public void V1Flag_IsOptInOnly_SoAnEnvFileCannotArmIt()
        {
            IntegrationTestFixture._optInOnlyFlags.Should().Contain(IntegrationSkip.RunV1TestsFlag,
                "a flag left in ~/.env_certinext must not silently re-enable the V1 tests on every run");
        }
    }
}
