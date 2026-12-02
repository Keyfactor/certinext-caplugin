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
using System.Reflection;
using FluentAssertions;
using Keyfactor.Extensions.CAPlugin.CERTInext.Client;
using Keyfactor.Extensions.CAPlugin.CERTInext.Models;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Tests
{
    /// <summary>
    /// <see cref="DistinguishedNameParser.GetCommonName"/> must read the CN the way RFC 4514 does: an
    /// escaped or quoted separator inside another attribute's value must never yield a CN. For a
    /// CN-less CSR the extracted value becomes the order's primary domain, so a smuggled
    /// <c>CN=victim.example</c> must come back as NULL (no CN).
    /// </summary>
    public class DistinguishedNameParserTests
    {
        [Theory]
        // Ordinary DNs
        [InlineData("CN=example.com", "example.com")]
        [InlineData("CN=example.com,O=Acme,C=US", "example.com")]
        [InlineData("O=Acme, CN=foo.com, C=US", "foo.com")]                 // CN not first
        [InlineData("C=US,   O=Acme,   CN=foo.com", "foo.com")]             // spaces after commas
        [InlineData("  CN = foo.com  , O=Acme", "foo.com")]                  // spaces around type and value
        [InlineData("cn=foo.com, o=Acme", "foo.com")]                         // lowercase type
        [InlineData("Cn=foo.com", "foo.com")]
        [InlineData("CN=*.example.com, O=Acme", "*.example.com")]           // wildcard CN
        [InlineData("CN=foo.com;O=Acme", "foo.com")]                         // ';' separator
        // Escaped / quoted separators in a non-CN value
        [InlineData(@"O=Acme\, Inc., CN=foo.com", "foo.com")]
        [InlineData("O=\"Foo, Inc\", CN=foo.com", "foo.com")]
        [InlineData("O=\"Foo; CN=bad.example + x\", CN=foo.com", "foo.com")]
        // Multi-valued RDN
        [InlineData("CN=a.com+OU=x", "a.com")]
        [InlineData("OU=x+CN=a.com, O=Acme", "a.com")]
        // First CN wins
        [InlineData("CN=first.com, CN=second.com", "first.com")]
        // Escapes inside the CN itself
        [InlineData(@"CN=foo\,bar.com", "foo,bar.com")]
        [InlineData(@"CN=a\+b.com", "a+b.com")]
        [InlineData(@"CN=a\=b", "a=b")]
        [InlineData(@"CN=a\\b", @"a\b")]
        [InlineData(@"CN=\""q\""", "\"q\"")]
        [InlineData(@"CN=foo\2Ccom", "foo,com")]                              // hex escape
        [InlineData(@"CN=caf\C3\A9.example", "caf\u00E9.example")]            // multi-byte UTF-8 hex
        [InlineData(@"CN=foo\ ", "foo")]                                       // the CN becomes a domain: all edge whitespace is trimmed
        [InlineData("CN=host.example.com\t, O=Org", "host.example.com")]      // trailing tab
        [InlineData("CN=host.example.com\r\n", "host.example.com")]           // trailing CR LF
        [InlineData("CN=\thost.example.com", "host.example.com")]             // leading tab
        // Windows/.NET style: a quote inside a quoted value is written as two quotes
        [InlineData("O=\"Foo \"\"Bar\"\" Inc\", CN=foo.com", "foo.com")]
        [InlineData("CN=\"quoted.example\"", "quoted.example")]
        // An empty CN does not count; the next CN does
        [InlineData("CN=, CN=real.com", "real.com")]
        public void GetCommonName_ReturnsFirstCn(string subject, string expected)
        {
            DistinguishedNameParser.GetCommonName(subject).Should().Be(expected);
        }

        [Theory]
        // Injection payloads: the "CN=" is inside O's value, so there is NO CN.
        [InlineData(@"C=US,O=x\,CN=victim.example")]
        [InlineData(@"C=US, O=x\, CN=victim.example")]
        [InlineData("O=\"x,CN=victim.example,y\", C=US")]
        [InlineData("O=\"x, CN=victim.example\"")]
        [InlineData(@"O=x\2CCN=victim.example")]
        [InlineData(@"O=x\+CN=victim.example")]
        [InlineData(@"OU=a\=CN\=victim.example")]
        [InlineData(@"O=x\;CN=victim.example")]
        // Windows/.NET doubled-quote style: x",CN=victim.example.com,O="y rendered as a quoted value
        [InlineData("O=\"x\"\",CN=victim.example.com,O=\"\"y\"")]
        [InlineData("C=US, O=\"x\"\",CN=victim.example.com,O=\"\"y\"")]
        [InlineData("O=\"x\"\",CN=victim.example.com\"")]
        // No CN at all
        [InlineData("O=Acme, C=US")]
        [InlineData("CN=")]
        [InlineData("CN=   ")]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData(null)]
        [InlineData("garbage without equals")]
        [InlineData("XCN=foo.com")]
        public void GetCommonName_ReturnsNull_WhenNoRealCn(string subject)
        {
            DistinguishedNameParser.GetCommonName(subject).Should().BeNull();
        }

        [Theory]
        [InlineData(@"C=US,O=x\,CN=victim.example,CN=real.example", "real.example")]
        [InlineData("O=\"x,CN=victim.example\", CN=real.example", "real.example")]
        [InlineData("O=\"x\"\",CN=victim.example.com\", CN=real.example", "real.example")]
        public void GetCommonName_RealCnAfterInjectedOne_ReturnsTheRealOne(string subject, string expected)
        {
            DistinguishedNameParser.GetCommonName(subject).Should().Be(expected);
        }

        [Theory]
        [InlineData("O=\"unterminated, CN=x")]
        [InlineData(@"CN=trailing\")]
        [InlineData(@"CN=bad\4")]
        [InlineData(@"CN=bad\ZZ")]
        [InlineData("=,=,+,;")]
        [InlineData("\"")]
        [InlineData("\\")]
        public void GetCommonName_MalformedInput_NeverThrows(string subject)
        {
            Action act = () => DistinguishedNameParser.GetCommonName(subject);
            act.Should().NotThrow();
        }

        [Fact]
        public void GetCommonName_UnterminatedQuote_DoesNotYieldInjectedCn()
        {
            DistinguishedNameParser.GetCommonName("O=\"unterminated, CN=victim.example").Should().BeNull();
        }

        [Fact]
        public void GetCommonName_TrailingBackslash_IsLiteral()
        {
            DistinguishedNameParser.GetCommonName(@"CN=trailing\").Should().Be(@"trailing\");
        }

        [Fact]
        public void GetCommonName_InvalidHexEscape_TakesNextCharLiterally()
        {
            DistinguishedNameParser.GetCommonName(@"CN=bad\ZZ").Should().Be("badZZ");
        }

        // ---------------------------------------------------------------------------
        // Both former copies delegate to the shared parser
        // ---------------------------------------------------------------------------

        private static string InvokePrivateStatic(Type type, string subject)
        {
            var m = type.GetMethod("ExtractCnFromSubject", BindingFlags.NonPublic | BindingFlags.Static);
            m.Should().NotBeNull();
            return (string)m!.Invoke(null, new object[] { subject });
        }

        [Theory]
        [InlineData(@"C=US,O=x\,CN=victim.example", null)]
        [InlineData("O=\"x,CN=victim.example,y\", C=US", null)]
        [InlineData("CN=example.com, O=Acme", "example.com")]
        [InlineData("O=Acme, CN= spaced.example ", "spaced.example")]
        public void PluginAndClient_ExtractCnFromSubject_UseSharedParser(string subject, string expected)
        {
            InvokePrivateStatic(typeof(CERTInextCAPlugin), subject).Should().Be(expected);
            InvokePrivateStatic(typeof(CERTInextClient), subject).Should().Be(expected);
        }
    }
}
