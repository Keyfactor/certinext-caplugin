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

using FluentAssertions;
using Keyfactor.Extensions.CAPlugin.CERTInext.Models;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Tests
{
    /// <summary>
    /// <see cref="LogSanitizer.Strip"/> escapes every control character plus U+2028/U+2029, and
    /// <see cref="LogSanitizer.FormatSubject"/> masks email-shaped values in a subject DN unless
    /// sensitive logging is on. All data is synthetic.
    /// </summary>
    public class LogSanitizerControlCharAndSubjectTests
    {
        // ---------------------------------------------------------------------------
        // Strip
        // ---------------------------------------------------------------------------

        [Theory]
        [InlineData("a\rb", "a\\rb")]
        [InlineData("a\nb", "a\\nb")]
        [InlineData("a\tb", "a\\tb")]
        [InlineData("a\u001Bb", "a\\u001Bb")]   // ESC
        [InlineData("a\u000Bb", "a\\u000Bb")]   // VT
        [InlineData("a\u000Cb", "a\\u000Cb")]   // FF
        [InlineData("a\u0085b", "a\\u0085b")]   // NEL
        [InlineData("a\u2028b", "a\\u2028b")]   // LINE SEPARATOR
        [InlineData("a\u2029b", "a\\u2029b")]   // PARAGRAPH SEPARATOR
        [InlineData("a\u0000b", "a\\u0000b")]   // NUL
        [InlineData("a\u007Fb", "a\\u007Fb")]   // DEL
        [InlineData("\r\n\u001B[31mFAKE", "\\r\\n\\u001B[31mFAKE")]
        public void Strip_EscapesControlAndLineSeparatorCharacters(string input, string expected)
        {
            LogSanitizer.Strip(input).Should().Be(expected);
        }

        [Fact]
        public void Strip_PlainText_ReturnsSameInstance()
        {
            string plain = "CN=example.com, O=Acme \u00E9 Inc. \\ back";
            LogSanitizer.Strip(plain).Should().BeSameAs(plain);
        }

        [Fact]
        public void Strip_IsIdempotent()
        {
            string once = LogSanitizer.Strip("x\r\ny\u001Bz\u2028w\t");
            LogSanitizer.Strip(once).Should().Be(once);
        }

        [Fact]
        public void Strip_NullAndEmpty_PassThrough()
        {
            LogSanitizer.Strip(null).Should().BeNull();
            LogSanitizer.Strip(string.Empty).Should().BeEmpty();
        }

        [Fact]
        public void SanitizeCaText_FlagOn_StripsEscAndNel()
        {
            LogSanitizer.SanitizeCaText("bad\u001B[2Jline\u0085two", true)
                .Should().Be("bad\\u001B[2Jline\\u0085two");
        }

        // ---------------------------------------------------------------------------
        // FormatSubject
        // ---------------------------------------------------------------------------

        [Theory]
        [InlineData("CN=foo.example, O=Acme, E=jane@corp.example", "CN=foo.example, O=Acme, E=j***@corp.example")]
        [InlineData("emailAddress=jane@corp.example, CN=foo.example, O=Acme", "emailAddress=j***@corp.example, CN=foo.example, O=Acme")]
        [InlineData("CN=foo.example, O=Acme Inc, C=US", "CN=foo.example, O=Acme Inc, C=US")]
        public void FormatSubject_FlagOff_MasksEmailsKeepsCnAndO(string subject, string expected)
        {
            LogSanitizer.FormatSubject(subject, false).Should().Be(expected);
        }

        [Fact]
        public void FormatSubject_FlagOn_KeepsEmails()
        {
            LogSanitizer.FormatSubject("CN=foo.example, E=jane@corp.example", true)
                .Should().Be("CN=foo.example, E=jane@corp.example");
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void FormatSubject_StripsControlCharacters(bool flag)
        {
            LogSanitizer.FormatSubject("CN=foo.example\r\nFORGED", flag)
                .Should().Be("CN=foo.example\\r\\nFORGED");
        }

        [Fact]
        public void FormatSubject_NullAndEmpty_PassThrough()
        {
            LogSanitizer.FormatSubject(null, false).Should().BeNull();
            LogSanitizer.FormatSubject(null, true).Should().BeNull();
            LogSanitizer.FormatSubject(string.Empty, false).Should().BeEmpty();
        }
    }
}
