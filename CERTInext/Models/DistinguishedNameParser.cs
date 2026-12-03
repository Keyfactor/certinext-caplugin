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
using System.Text;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Models
{
    /// <summary>
    /// Deterministic RFC 4514 / RFC 2253-style reader for the raw subject DN string Command passes to
    /// the plugin. It exists so that a value such as <c>O=x\,CN=victim.example</c> or
    /// <c>O="x,CN=victim.example"</c> is read as part of the <c>O</c> value, not as a CN: for a CSR
    /// with no CN the extracted name becomes the order's primary domain, and the CA cannot catch a
    /// mismatch against a CN that does not exist.
    ///
    /// Rules: RDNs are separated by an unescaped, unquoted <c>,</c> or <c>;</c>; a multi-valued RDN
    /// is split on an unescaped, unquoted <c>+</c>; a backslash escapes the next character
    /// (<c>\,</c> <c>\=</c> <c>\+</c> <c>\\</c> <c>\"</c> ...) or, followed by two hex digits, one
    /// UTF-8 byte; a value may be double-quoted; unescaped spaces around types and values are
    /// trimmed. Deliberately not BouncyCastle <c>X509Name</c>, whose strictness varies by version and
    /// which throws on unknown attribute names. Never throws.
    /// </summary>
    internal static class DistinguishedNameParser
    {
        /// <summary>
        /// Returns the value of the first <c>CN</c> attribute (case-insensitive) with a non-blank value,
        /// with all leading and trailing whitespace removed (the old extractors trimmed every kind of
        /// whitespace, and the value becomes a domain name), or <c>null</c> when there is none or
        /// <paramref name="subject"/> is null or blank.
        /// </summary>
        internal static string GetCommonName(string subject)
        {
            if (string.IsNullOrWhiteSpace(subject)) return null;
            try
            {
                foreach (var (type, value) in Parse(subject))
                {
                    if (!string.Equals(type, "CN", StringComparison.OrdinalIgnoreCase)) continue;
                    var trimmed = value?.Trim();
                    if (!string.IsNullOrEmpty(trimmed)) return trimmed;
                }
            }
            catch (Exception)
            {
                // Defensive only: the reader below is written not to throw.
            }
            return null;
        }

        /// <summary>
        /// Reads every attribute type/value pair in document order (multi-valued RDN members in their
        /// written order). A component with no unescaped <c>=</c> is ignored.
        /// </summary>
        internal static List<(string Type, string Value)> Parse(string dn)
        {
            var result = new List<(string, string)>();
            if (string.IsNullOrEmpty(dn)) return result;

            int i = 0;
            int n = dn.Length;
            while (i < n)
            {
                // --- attribute type: up to an unescaped '=' or a separator ---
                var type = new StringBuilder();
                bool sawEquals = false;
                while (i < n)
                {
                    char c = dn[i];
                    if (c == '\\' && i + 1 < n) { type.Append(dn[i + 1]); i += 2; continue; }
                    if (c == '=') { sawEquals = true; i++; break; }
                    if (c == ',' || c == ';' || c == '+') break;
                    type.Append(c);
                    i++;
                }

                if (!sawEquals)
                {
                    // Malformed component with no '='; skip its separator and move on.
                    if (i < n) i++;
                    continue;
                }

                string value = ReadValue(dn, ref i);
                result.Add((type.ToString().Trim(), value));

                // i is at a separator (or the end); step over it.
                if (i < n) i++;
            }
            return result;
        }

        private static string ReadValue(string dn, ref int i)
        {
            int n = dn.Length;
            while (i < n && dn[i] == ' ') i++;

            var bytes = new List<byte>();
            var sb = new StringBuilder();

            void FlushBytes()
            {
                if (bytes.Count == 0) return;
                sb.Append(Encoding.UTF8.GetString(bytes.ToArray()));
                bytes.Clear();
            }

            if (i < n && dn[i] == '"')
            {
                // Quoted value: everything up to the closing unescaped quote is literal.
                i++;
                while (i < n)
                {
                    char c = dn[i];
                    if (c == '\\' && i + 1 < n)
                    {
                        if (TryHexByte(dn, i + 1, out byte b)) { bytes.Add(b); i += 3; continue; }
                        FlushBytes();
                        sb.Append(dn[i + 1]);
                        i += 2;
                        continue;
                    }
                    if (c == '"')
                    {
                        // The Windows/.NET X500DistinguishedName style writes a quote inside a quoted
                        // value as two quotes. Treating "" as one literal quote keeps a crafted value
                        // such as x",CN=victim.example.com,O="y inside the O value; ending the value at
                        // the first quote would let the CN= that follows it be read as a real attribute.
                        if (i + 1 < n && dn[i + 1] == '"')
                        {
                            FlushBytes();
                            sb.Append('"');
                            i += 2;
                            continue;
                        }
                        i++;
                        break;
                    }
                    FlushBytes();
                    sb.Append(c);
                    i++;
                }
                FlushBytes();
                // Anything between the closing quote and the next separator is ignored.
                while (i < n && dn[i] != ',' && dn[i] != ';' && dn[i] != '+') i++;
                return sb.ToString();
            }

            // Unquoted value. Count the trailing UNESCAPED spaces so they can be trimmed while an
            // escaped trailing space ("\ ") is kept. Consecutive hex escapes are decoded together so
            // a multi-byte UTF-8 sequence (\C3\A9) becomes one character.
            int trailingSpaces = 0;
            while (i < n)
            {
                char c = dn[i];
                if (c == '\\' && i + 1 < n)
                {
                    if (TryHexByte(dn, i + 1, out byte b)) { bytes.Add(b); i += 3; }
                    else { FlushBytes(); sb.Append(dn[i + 1]); i += 2; }
                    trailingSpaces = 0;
                    continue;
                }
                if (c == ',' || c == ';' || c == '+') break;
                FlushBytes();
                sb.Append(c);
                trailingSpaces = c == ' ' ? trailingSpaces + 1 : 0;
                i++;
            }
            FlushBytes();
            if (trailingSpaces > 0) sb.Length -= trailingSpaces;
            return sb.ToString();
        }

        private static bool TryHexByte(string s, int index, out byte value)
        {
            value = 0;
            if (index + 1 >= s.Length) return false;
            int hi = HexValue(s[index]);
            int lo = HexValue(s[index + 1]);
            if (hi < 0 || lo < 0) return false;
            value = (byte)((hi << 4) | lo);
            return true;
        }

        private static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }
    }
}
