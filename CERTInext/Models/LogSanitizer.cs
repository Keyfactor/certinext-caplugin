// Copyright 2026 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace Keyfactor.Extensions.CAPlugin.CERTInext.Models
{
    /// <summary>
    /// Neutralizes control characters before a requester-controlled value is interpolated into a
    /// log message.
    ///
    /// SAN values reach the log from the CSR and from Command's SAN dictionary, i.e. from the
    /// requester. Structured message templates stop format-string abuse but not embedded newlines,
    /// and NLog's text layout does not escape them — so an unsanitized value can forge additional,
    /// well-formed-looking records in the gateway log (CWE-117). That matters here specifically
    /// because these log lines exist to make the submitted SAN set auditable; a forged line could
    /// assert a different SAN set than the one actually sent.
    ///
    /// Shared between <c>CERTInextCAPlugin</c> and <c>Client.CERTInextClient</c> — both sanitize the
    /// same kind of value at their respective log sinks, so a single shared definition keeps
    /// them identical.
    /// </summary>
    internal static class LogSanitizer
    {
        /// <summary>
        /// Escapes every control character (<see cref="char.IsControl(char)"/>: C0, DEL and C1,
        /// including NEL) plus the Unicode line and paragraph separators U+2028 and U+2029, so the
        /// value cannot start a new log line. <c>\r</c>, <c>\n</c> and <c>\t</c> keep their short
        /// spellings; every other escaped character is rendered as <c>\uXXXX</c>. The output holds only
        /// printable characters, so <c>Strip</c> is idempotent. Returns the same instance when nothing
        /// needs escaping.
        /// </summary>
        internal static string Strip(string value)
        {
            if (string.IsNullOrEmpty(value)) return value;

            int first = -1;
            for (int i = 0; i < value.Length; i++)
            {
                if (NeedsEscape(value[i])) { first = i; break; }
            }
            if (first < 0) return value;

            var sb = new System.Text.StringBuilder(value.Length + 16);
            sb.Append(value, 0, first);
            for (int i = first; i < value.Length; i++)
            {
                char c = value[i];
                if (!NeedsEscape(c)) { sb.Append(c); continue; }
                switch (c)
                {
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        sb.Append("\\u").Append(((int)c).ToString("X4", System.Globalization.CultureInfo.InvariantCulture));
                        break;
                }
            }
            return sb.ToString();
        }

        private static bool NeedsEscape(char c) => char.IsControl(c) || c == '\u2028' || c == '\u2029';

        /// <summary>
        /// Returns a CSR subject DN as it should appear in a log line. With
        /// <paramref name="logSensitiveRequestData"/> on, the subject is only <see cref="Strip"/>ped.
        /// Off, email-shaped values (<c>E=</c>, <c>emailAddress=</c>, or any other email-shaped token)
        /// are masked via <see cref="MaskEmailsInText"/> first; CN, O and the other attributes are kept
        /// as-is because they are audit fields. Null passes through.
        /// </summary>
        internal static string FormatSubject(string subject, bool logSensitiveRequestData)
        {
            if (string.IsNullOrEmpty(subject)) return subject;
            return logSensitiveRequestData ? Strip(subject) : Strip(MaskEmailsInText(subject));
        }

        /// <summary>
        /// Masks the local part of an email address for logging while preserving the domain
        /// (e.g. <c>"j***@example.com"</c>), so an operator can still tell which organization
        /// an order came from without seeing exactly who submitted it. Used by both
        /// <c>CERTInextCAPlugin</c> and <c>Client.CERTInextClient</c> when
        /// <c>LogSensitiveRequestData</c> is off. Values with no <c>@</c> (blank,
        /// malformed, or not actually an email) fall back to a full <c>"***REDACTED***"</c>.
        /// </summary>
        internal static string MaskEmail(string value)
        {
            if (string.IsNullOrEmpty(value)) return value;
            int at = value.IndexOf('@');
            if (at <= 0) return "***REDACTED***";
            string domain = value.Substring(at + 1);
            return value.Substring(0, 1) + "***@" + domain;
        }

        // Email-shaped token inside free text. The lookbehind restricts match starts to token
        // boundaries so scanning stays linear on long runs of local-part characters (error bodies
        // can be up to 64 KB). Already-masked output ("j***@example.com") does not re-match, so
        // masking is idempotent. A trailing '.' is left out of the domain ("a@b.com." -> "a@b.com").
        private static readonly Regex EmailInText = new Regex(
            @"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+",
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(1));

        /// <summary>
        /// Prepares CA-supplied error text (V1 <c>meta.errorMessage</c> / legacy <c>message</c>, V2
        /// problem+json <c>title</c>/<c>detail</c>/<c>errors[]</c>) for a log line or an exception
        /// message. Control characters are always neutralized via <see cref="Strip"/>, whatever the
        /// flag. With <paramref name="logSensitiveRequestData"/> on, nothing else changes. Off,
        /// email-shaped tokens are also masked via <see cref="MaskEmail"/> (CERTInext may echo a
        /// submitted request value in its error text); everything else (codes, field names, reasons)
        /// is kept word for word.
        /// Names and phone numbers in free text are not detected. Null passes through.
        /// Rate-limit detection must be given the raw text, not this output.
        /// </summary>
        internal static string SanitizeCaText(string text, bool logSensitiveRequestData)
        {
            if (string.IsNullOrEmpty(text)) return text;
            if (logSensitiveRequestData) return Strip(text);
            string masked = MaskEmailsInText(text);
            return masked == WithheldCaText ? masked : Strip(masked);
        }

        private const string WithheldCaText = "(CA error text withheld: could not be safely masked)";

        /// <summary>
        /// Masks every email-shaped token in free text via <see cref="MaskEmail"/> and leaves the rest
        /// byte for byte (no <see cref="Strip"/>), so it can run on a JSON string value in place. On a
        /// regex timeout the whole text is withheld. Null and empty pass through.
        /// </summary>
        internal static string MaskEmailsInText(string text)
        {
            if (string.IsNullOrEmpty(text)) return text;
            try
            {
                return EmailInText.Replace(text, m => MaskEmail(m.Value));
            }
            catch (RegexMatchTimeoutException)
            {
                return WithheldCaText;
            }
        }

        // SAN type spellings (case-insensitive) whose values are email addresses: the gateway's
        // "rfc822name" plus the variants CERTInextCAPlugin.MapSanType normalizes to "email".
        private static readonly HashSet<string> EmailSanTypes =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "email", "rfc822", "rfc822name" };

        // SAN types logged verbatim even with LogSensitiveRequestData off: host names and IP
        // literals are audit fields, not personal data.
        private static readonly HashSet<string> VerbatimSanTypes =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "dns", "dnsname", "dnsnames",
                "ip", "ipaddress", "ipaddresses"
            };

        // URI SAN type spellings. Logged verbatim unless the value carries an '@' (see MaskUri).
        private static readonly HashSet<string> UriSanTypes =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "uri", "uniformresourceidentifier" };

        /// <summary>
        /// Masks the personal part of a URI SAN for logging. A URI without <c>@</c> is returned
        /// unchanged. For a hierarchical URI (<c>scheme://</c>) the userinfo before the last
        /// <c>@</c> of the authority is replaced with <c>***</c> (<c>https://user:pw@host/</c> becomes
        /// <c>https://***@host/</c>); an <c>@</c> after the authority (path, query, fragment) is left
        /// alone. For an opaque URI (<c>mailto:</c>, <c>sip:</c>, ...) the part after the scheme is
        /// masked with <see cref="MaskEmail"/> (<c>mailto:jane@example.com</c> becomes
        /// <c>mailto:j***@example.com</c>). Anything unparseable falls back to <see cref="MaskEmail"/>.
        /// </summary>
        internal static string MaskUri(string value)
        {
            if (string.IsNullOrEmpty(value) || value.IndexOf('@') < 0) return value;

            int schemeEnd = value.IndexOf(':');
            if (schemeEnd <= 0) return MaskEmail(value);

            int authStart = schemeEnd + 1;
            if (string.CompareOrdinal(value, authStart, "//", 0, 2) == 0)
            {
                authStart += 2;
                int authEnd = value.IndexOfAny(new[] { '/', '?', '#' }, authStart);
                if (authEnd < 0) authEnd = value.Length;
                string authority = value.Substring(authStart, authEnd - authStart);
                int at = authority.LastIndexOf('@');
                return at < 0 ? value : value.Substring(0, authStart) + "***" + value.Substring(authStart + at);
            }

            return value.Substring(0, authStart) + MaskEmail(value.Substring(authStart));
        }

        /// <summary>
        /// Returns a single SAN value as it should appear in a log line.
        /// With <paramref name="logSensitiveRequestData"/> on, the value is returned as-is. Off,
        /// an email-type SAN (<c>rfc822name</c> and its spelling variants) is masked with
        /// <see cref="MaskEmail"/>, and so is any value containing <c>@</c> whose type is unknown
        /// or <c>null</c> (untyped host lists). URI values go through <see cref="MaskUri"/>, so userinfo
        /// and <c>mailto:</c> addresses are masked. DNS and IP values are always returned as-is.
        /// Does not <see cref="Strip"/>; callers strip the formatted line.
        /// </summary>
        internal static string FormatSanValue(string sanType, string value, bool logSensitiveRequestData)
        {
            if (logSensitiveRequestData || string.IsNullOrEmpty(value)) return value;
            if (sanType != null && EmailSanTypes.Contains(sanType)) return MaskEmail(value);
            if (sanType != null && VerbatimSanTypes.Contains(sanType)) return value;
            if (sanType != null && UriSanTypes.Contains(sanType)) return MaskUri(value);
            return value.IndexOf('@') >= 0 ? MaskEmail(value) : value;
        }

        /// <summary>
        /// Formats typed SAN entries as <c>"type:value; type:value"</c> for a log line, applying
        /// <see cref="FormatSanValue"/> to each value and <see cref="Strip"/> to the result.
        /// Returns <c>"(none)"</c> for a null or empty collection.
        /// </summary>
        internal static string FormatSans(
            IEnumerable<KeyValuePair<string, string>> sans, bool logSensitiveRequestData)
        {
            var parts = sans?
                .Select(s => $"{s.Key}:{FormatSanValue(s.Key, s.Value, logSensitiveRequestData)}")
                .ToList();
            return parts == null || parts.Count == 0 ? "(none)" : Strip(string.Join("; ", parts));
        }

        /// <summary>Gateway SAN dictionary overload of <see cref="FormatSans(IEnumerable{KeyValuePair{string, string}}, bool)"/>.</summary>
        internal static string FormatSans(Dictionary<string, string[]> san, bool logSensitiveRequestData)
            => FormatSans(
                san?.SelectMany(kvp => (kvp.Value ?? Array.Empty<string>())
                    .Select(v => new KeyValuePair<string, string>(kvp.Key, v))),
                logSensitiveRequestData);

        /// <summary>Resolved <see cref="API.SanEntry"/> overload of <see cref="FormatSans(IEnumerable{KeyValuePair{string, string}}, bool)"/>.</summary>
        internal static string FormatSans(IEnumerable<API.SanEntry> sans, bool logSensitiveRequestData)
            => FormatSans(
                sans?.Where(s => s != null).Select(s => new KeyValuePair<string, string>(s.Type, s.Value)),
                logSensitiveRequestData);

        /// <summary>
        /// Formats an untyped list of SAN-derived names (e.g. V1 <c>additionalDomains</c>, or order
        /// domains echoed back by the CA) joined by <paramref name="separator"/>. With no type to go
        /// on, any value containing <c>@</c> is masked when <paramref name="logSensitiveRequestData"/>
        /// is off. The result is <see cref="Strip"/>ped; <c>"(none)"</c> for a null or empty list.
        /// </summary>
        internal static string FormatUntypedSans(
            IEnumerable<string> values, bool logSensitiveRequestData, string separator = "; ")
        {
            var parts = values?.Select(v => FormatSanValue(null, v, logSensitiveRequestData)).ToList();
            return parts == null || parts.Count == 0 ? "(none)" : Strip(string.Join(separator, parts));
        }
    }
}
