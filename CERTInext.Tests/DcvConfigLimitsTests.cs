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
using System.Collections.Generic;
using System.Linq;
using FluentAssertions;
using Keyfactor.Extensions.CAPlugin.CERTInext.Client;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Tests
{
    /// <summary>
    /// DCV / sync configuration limits and audit helpers: upper clamps on the DCV timeout and the V2
    /// sync lookback, the propagation-delay-versus-timeout check, and the Warning for every set
    /// <c>CERTINEXT_DCV_*</c> environment variable. Environment variables are process-global, so this
    /// class runs in the non-parallel collection and restores every variable it touches.
    /// </summary>
    [Collection(LoggingStateCollection.Name)]
    public class DcvConfigLimitsTests : IDisposable
    {
        private static readonly string[] EnvVars =
        {
            Constants.Config.DcvTimeoutMinutesEnvVar,
            Constants.Config.DcvWaitForChallengeSecondsEnvVar,
            Constants.Config.DcvWaitForIssuanceSecondsEnvVar
        };

        private readonly Dictionary<string, string> _saved = new();

        public DcvConfigLimitsTests()
        {
            foreach (var v in EnvVars)
            {
                _saved[v] = Environment.GetEnvironmentVariable(v);
                Environment.SetEnvironmentVariable(v, null);
            }
        }

        public void Dispose()
        {
            foreach (var kv in _saved)
                Environment.SetEnvironmentVariable(kv.Key, kv.Value);
        }

        private sealed class ListLogger : ILogger
        {
            public List<(LogLevel Level, string Message)> Entries { get; } = new();
            public IDisposable BeginScope<TState>(TState state) => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception,
                Func<TState, Exception, string> formatter)
                => Entries.Add((logLevel, formatter(state, exception)));
        }

        // ---------------------------------------------------------------------------
        // F8: clamps
        // ---------------------------------------------------------------------------

        [Theory]
        [InlineData(10, 10)]
        [InlineData(1439, 1439)]
        [InlineData(1440, 1440)]
        [InlineData(1441, 1440)]
        [InlineData(99999, 1440)]
        [InlineData(int.MaxValue, 1440)]
        [InlineData(0, 10)]
        [InlineData(-5, 10)]
        public void DcvTimeout_ConfigValue_IsClampedToMax(int configured, int expected)
        {
            new CERTInextConfig { DcvTimeoutMinutes = configured }.GetEffectiveDcvTimeoutMinutes()
                .Should().Be(expected);
        }

        [Theory]
        [InlineData("30", 30)]
        [InlineData("1440", 1440)]
        [InlineData("99999", 1440)]
        public void DcvTimeout_EnvValue_IsClampedToMax(string env, int expected)
        {
            Environment.SetEnvironmentVariable(Constants.Config.DcvTimeoutMinutesEnvVar, env);
            new CERTInextConfig { DcvTimeoutMinutes = 10 }.GetEffectiveDcvTimeoutMinutes()
                .Should().Be(expected);
        }

        [Fact]
        public void DcvTimeout_AtMax_IsAcceptedByCancellationTokenSource()
        {
            int minutes = new CERTInextConfig { DcvTimeoutMinutes = 99999 }.GetEffectiveDcvTimeoutMinutes();
            Action act = () =>
            {
                using var cts = new System.Threading.CancellationTokenSource(TimeSpan.FromMinutes(minutes));
            };
            act.Should().NotThrow();
        }

        [Theory]
        [InlineData(72, 72)]
        [InlineData(1, 1)]
        [InlineData(87600, 87600)]
        [InlineData(87601, 87600)]
        [InlineData(int.MaxValue, 87600)]
        [InlineData(0, 72)]
        [InlineData(-1, 72)]
        public void V2SyncLookback_IsClampedToMax(int configured, int expected)
        {
            new CERTInextConfig { V2SyncLookbackHours = configured }.GetEffectiveV2SyncLookbackHours()
                .Should().Be(expected);
        }

        [Fact]
        public void V2SyncLookback_AtMax_DoesNotOverflowAddHours()
        {
            int hours = new CERTInextConfig { V2SyncLookbackHours = int.MaxValue }.GetEffectiveV2SyncLookbackHours();
            Action act = () => DateTime.UtcNow.AddHours(-hours);
            act.Should().NotThrow();
        }

        // ---------------------------------------------------------------------------
        // F9: propagation delay vs timeout
        // ---------------------------------------------------------------------------

        [Theory]
        [InlineData(30, 10, false)]
        [InlineData(599, 10, false)]
        [InlineData(600, 10, true)]
        [InlineData(3600, 10, true)]
        [InlineData(int.MaxValue, 1440, true)]
        public void PropagationDelayAtOrAboveTimeout_Condition(int delaySeconds, int timeoutMinutes, bool expected)
        {
            CERTInextConfig.IsPropagationDelayAtOrAboveTimeout(delaySeconds, timeoutMinutes).Should().Be(expected);
        }

        [Theory]
        [InlineData(45, 45)]
        [InlineData(0, 30)]
        [InlineData(-1, 30)]
        public void EffectivePropagationDelay_ZeroOrNegativeUses30(int configured, int expected)
        {
            new CERTInextConfig { DcvPropagationDelaySeconds = configured }.GetEffectiveDcvPropagationDelaySeconds()
                .Should().Be(expected);
        }

        // ---------------------------------------------------------------------------
        // F6: environment override audit
        // ---------------------------------------------------------------------------

        [Fact]
        public void EnvOverrides_NoneSet_LogsNothing()
        {
            var logger = new ListLogger();
            new CERTInextConfig().LogDcvEnvironmentOverrides(logger);
            logger.Entries.Should().BeEmpty();
        }

        [Fact]
        public void EnvOverrides_ValidOverride_LogsOneWarningWithNameEffectiveAndConfigValue()
        {
            Environment.SetEnvironmentVariable(Constants.Config.DcvTimeoutMinutesEnvVar, "25");
            var logger = new ListLogger();

            new CERTInextConfig { DcvTimeoutMinutes = 10 }.LogDcvEnvironmentOverrides(logger);

            logger.Entries.Should().ContainSingle();
            var (level, message) = logger.Entries.Single();
            level.Should().Be(LogLevel.Warning);
            message.Should().Contain(Constants.Config.DcvTimeoutMinutesEnvVar)
                .And.Contain("effective value to 25")
                .And.Contain("config value 10");
        }

        [Theory]
        [InlineData("abc")]
        [InlineData("0")]
        [InlineData("-3")]
        public void EnvOverrides_InvalidTimeout_LogsIgnoredWarning_WithoutRawText(string raw)
        {
            Environment.SetEnvironmentVariable(Constants.Config.DcvTimeoutMinutesEnvVar, raw);
            var logger = new ListLogger();

            new CERTInextConfig { DcvTimeoutMinutes = 12 }.LogDcvEnvironmentOverrides(logger);

            logger.Entries.Should().ContainSingle();
            var (level, message) = logger.Entries.Single();
            level.Should().Be(LogLevel.Warning);
            message.Should().Contain("ignored").And.Contain("Effective value 12").And.Contain("config value 12");
            if (raw == "abc") message.Should().NotContain("abc");
        }

        [Fact]
        public void EnvOverrides_AllThreeSet_LogsOneWarningEach()
        {
            Environment.SetEnvironmentVariable(Constants.Config.DcvTimeoutMinutesEnvVar, "15");
            Environment.SetEnvironmentVariable(Constants.Config.DcvWaitForChallengeSecondsEnvVar, "0");
            Environment.SetEnvironmentVariable(Constants.Config.DcvWaitForIssuanceSecondsEnvVar, "-1");
            var logger = new ListLogger();

            new CERTInextConfig().LogDcvEnvironmentOverrides(logger);

            logger.Entries.Should().HaveCount(3).And.OnlyContain(e => e.Level == LogLevel.Warning);
            logger.Entries[0].Message.Should().Contain(Constants.Config.DcvTimeoutMinutesEnvVar).And.Contain("effective value to 15");
            logger.Entries[1].Message.Should().Contain(Constants.Config.DcvWaitForChallengeSecondsEnvVar).And.Contain("effective value to 0");
            logger.Entries[2].Message.Should().Contain(Constants.Config.DcvWaitForIssuanceSecondsEnvVar).And.Contain("ignored");
        }

        [Fact]
        public void EnvOverride_TimeoutAboveMax_ReportsClampedEffectiveValue()
        {
            Environment.SetEnvironmentVariable(Constants.Config.DcvTimeoutMinutesEnvVar, "99999");
            var logger = new ListLogger();

            new CERTInextConfig().LogDcvEnvironmentOverrides(logger);

            logger.Entries.Single().Message.Should().Contain("effective value to 1440");
        }
    }
}
