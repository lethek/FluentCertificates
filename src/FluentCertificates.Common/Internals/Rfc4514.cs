using System.Buffers;
using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace FluentCertificates.Internals;

/// <summary>
/// Reads and writes the string form of a distinguished name. It writes RFC 4514, and reads that and what .NET prints.
/// </summary>
/// <remarks>
/// Beyond RFC 4514, parsing allows spaces after a separator and around a `+`, values in quotes, and the
/// keywords and `OID.` prefix that .NET writes. Any other departure is refused.
/// The string lists the relative names most specific first, the reverse of how they are encoded, and so does
/// the list this class reads and writes.
/// </remarks>
internal static class Rfc4514
{
    public static ImmutableList<X500AttributeSet> Parse(string name)
    {
        ArgumentNullException.ThrowIfNull(name);

        var relativeNames = ImmutableList.CreateBuilder<X500AttributeSet>();
        var pos = 0;
        if (name.Length > 0) {
            while (true) {
                var attributes = ImmutableList.CreateBuilder<X500Attribute>();
                while (true) {
                    attributes.Add(ParseAttribute(name, ref pos));
                    SkipSpacesBeforePlus(name, ref pos);
                    if (pos < name.Length && name[pos] == '+') {
                        pos++;
                        SkipSpaces(name, ref pos);
                        continue;
                    }
                    break;
                }
                relativeNames.Add(new X500AttributeSet(attributes.ToImmutable()));

                if (pos == name.Length) {
                    break;
                }
                //ParseAttribute only stops at a separator or the end, so this is a comma
                pos++;
                SkipSpaces(name, ref pos);
            }
        }
        return relativeNames.ToImmutable();
    }


    public static string Format(IEnumerable<X500AttributeSet> relativeNames)
        => String.Join(
            ',',
            relativeNames.Select(x => String.Join('+', x.Select(FormatAttribute)))
        );


    //RFC 4514 allows none, but X509Certificate2.Subject writes one after each comma
    private static void SkipSpaces(string name, ref int pos)
    {
        while (pos < name.Length && name[pos] == ' ') {
            pos++;
        }
    }


    //.NET joins the attributes of one relative name with " + ". String and hex values have already consumed the
    //space before the plus, so only a quoted value leaves one here
    private static void SkipSpacesBeforePlus(string name, ref int pos)
    {
        if (IsPlusNext(name, pos)) {
            SkipSpaces(name, ref pos);
        }
    }


    private static bool IsPlusNext(string name, int pos)
    {
        SkipSpaces(name, ref pos);
        return pos < name.Length && name[pos] == '+';
    }


    private static X500Attribute ParseAttribute(string name, ref int pos)
    {
        var oid = ParseAttributeType(name, ref pos);

        if (pos >= name.Length || name[pos] != '=') {
            throw CreateError(name, pos, "expected '=' after the attribute type");
        }
        pos++;

        if (pos < name.Length && name[pos] == '#') {
            pos++;
            return ParseHexValue(name, ref pos, oid);
        }

        var start = pos;
        var value = pos < name.Length && name[pos] == '"'
            ? ParseQuotedValue(name, ref pos)
            : ParseStringValue(name, ref pos);
        try {
            return new X500Attribute(oid, AttributeEncodings.GetValueEncoding(oid.Value), value);
        } catch (ArgumentException ex) {
            throw CreateError(name, start, ex.Message, ex);
        }
    }


    private static Oid ParseAttributeType(string name, ref int pos)
    {
        var start = pos;
        while (pos < name.Length && (Char.IsAsciiLetterOrDigit(name[pos]) || name[pos] is '-' or '.')) {
            pos++;
        }
        if (pos == start) {
            throw CreateError(name, pos, "expected an attribute type");
        }

        var type = name.AsSpan(start, pos - start);
        if (Char.IsAsciiDigit(type[0])) {
            return ParseNumericOid(name, start, type);
        }
        if (type.StartsWith("OID.", StringComparison.OrdinalIgnoreCase)) {
            return ParseNumericOid(name, start, type[4..]);
        }

        if (!Keywords.TryGetValue(type.ToString(), out var oid) && !DotNetKeywords.TryGetValue(type.ToString(), out oid)) {
            throw CreateError(name, start, $"'{type}' is not a known attribute keyword, so write the attribute type as an OID");
        }
        return new Oid(oid);
    }


    private static Oid ParseNumericOid(string name, int start, ReadOnlySpan<char> type)
    {
        //numericoid = number 1*( DOT number ), where a number has no leading zero
        var arcs = type.ToString().Split('.');
        if (arcs.Length < 2 || arcs.Any(x => x.Length == 0 || !x.All(Char.IsAsciiDigit) || (x.Length > 1 && x[0] == '0'))) {
            throw CreateError(name, start, $"'{type}' is not a numeric OID");
        }

        //The first arc is 0, 1 or 2, and under 0 and 1 the second is at most 39. Older versions of the writer
        //do not check this, so it is not left to them.
        if (arcs[0].Length > 1 || arcs[0][0] > '2' || (arcs[0][0] < '2' && (arcs[1].Length > 2 || (arcs[1].Length == 2 && arcs[1][0] > '3')))) {
            throw CreateError(name, start, $"'{type}' is not a valid OID");
        }

        //The writer is the authority on the rest, such as an arc too large to encode
        try {
            new AsnWriter(AsnEncodingRules.DER).WriteObjectIdentifier(type);
        } catch (ArgumentException) {
            throw CreateError(name, start, $"'{type}' is not a valid OID");
        }
        return new Oid(type.ToString());
    }


    private static X500Attribute ParseHexValue(string name, ref int pos, Oid oid)
    {
        var start = pos;
        while (pos < name.Length && name[pos] is not (',' or '+')) {
            pos++;
        }
        var hex = name.AsSpan(start, pos - start);
        if (pos < name.Length && name[pos] == '+') {
            hex = hex.TrimEnd(' ');
        }
        if (hex.IsEmpty || hex.Length % 2 != 0 || hex.IndexOfAnyExcept("0123456789abcdefABCDEF") >= 0) {
            throw CreateError(name, start, "expected one or more pairs of hex digits after '#'");
        }

        //RFC 4514 defines the hex as a BER encoding, so it is rewritten as the DER a Name needs
        try {
            return X500Attribute.CreateFromDer(oid, BerToDer.Normalize(Convert.FromHexString(hex)));
        } catch (Exception ex) when (ex is ArgumentException or AsnContentException) {
            throw CreateError(name, start, "the hex digits are not one complete BER value", ex);
        }
    }


    //As .NET quotes a value: a quote mark is doubled, and every other character, a backslash included, is itself
    private static string ParseQuotedValue(string name, ref int pos)
    {
        var start = pos++;
        var value = new StringBuilder();
        while (pos < name.Length) {
            var c = name[pos++];
            if (c != '"') {
                value.Append(c);
            } else if (pos < name.Length && name[pos] == '"') {
                value.Append('"');
                pos++;
            } else {
                if (pos == name.Length || name[pos] == ',' || IsPlusNext(name, pos)) {
                    return value.ToString();
                }
                throw CreateError(name, pos, "a separator must follow the closing quote");
            }
        }
        throw CreateError(name, start, "the quoted value has no closing quote");
    }


    private static string ParseStringValue(string name, ref int pos)
    {
        var start = pos;
        //Unescaped spaces at the end of the value so far, which belong to a '+' separator if one follows
        var spaces = 0;

        //A character takes at most 3 bytes of UTF-8, and an escape takes more characters than the byte it stands for
        var buffer = ArrayPool<byte>.Shared.Rent((name.Length - pos) * 3);
        var count = 0;
        try {
            while (pos < name.Length && name[pos] is not (',' or '+')) {
                var c = name[pos];
                spaces = c == ' ' ? spaces + 1 : 0;

                if (c == '\\') {
                    if (pos + 1 >= name.Length) {
                        throw CreateError(name, pos, "a backslash needs a character to escape");
                    }
                    var next = name[pos + 1];
                    //.NET does not escape a backslash, so each of these is also how it prints a value ending in one,
                    //just before a separator. Reading either could name someone else
                    var rest = name.AsSpan(pos + 2);
                    if ((next == ',' && rest.StartsWith(" ")) || (next == ' ' && rest.StartsWith("+ "))) {
                        throw CreateError(name, pos, "the backslash could be an escape or part of the value");
                    }
                    if (next is '"' or '+' or ',' or ';' or '<' or '>' or '\\' or ' ' or '#' or '=') {
                        buffer[count++] = (byte)next;
                        pos += 2;
                    } else if (pos + 2 < name.Length && Char.IsAsciiHexDigit(next) && Char.IsAsciiHexDigit(name[pos + 2])) {
                        buffer[count++] = Byte.Parse(name.AsSpan(pos + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                        pos += 3;
                    } else {
                        throw CreateError(name, pos, "a backslash must be followed by a special character or two hex digits");
                    }
                    continue;
                }

                if (c is '"' or ';' or '<' or '>' or '\0') {
                    throw CreateError(name, pos, $"'{c}' must be escaped");
                }
                if (pos == start && c == ' ') {
                    throw CreateError(name, pos, "a leading space must be escaped");
                }

                var length = Char.IsHighSurrogate(c) && pos + 1 < name.Length && Char.IsLowSurrogate(name[pos + 1]) ? 2 : 1;
                try {
                    count += StrictUtf8.GetBytes(name.AsSpan(pos, length), buffer.AsSpan(count));
                } catch (EncoderFallbackException) {
                    throw CreateError(name, pos, "the text is not valid Unicode");
                }
                pos += length;
            }

            if (spaces > 0) {
                if (pos == name.Length || name[pos] != '+') {
                    throw CreateError(name, pos - 1, "a trailing space must be escaped");
                }
                count -= spaces;
            }

            try {
                return StrictUtf8.GetString(buffer, 0, count);
            } catch (DecoderFallbackException ex) {
                throw CreateError(name, start, "the escaped bytes are not valid UTF-8", ex);
            }
        } finally {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }


    private static string FormatAttribute(X500Attribute attribute)
    {
        var type = attribute.OID.Value!;
        var keyword = KeywordsByOid.GetValueOrDefault(type);
        var builder = new StringBuilder(keyword ?? type).Append('=');

        if (attribute.Value is null) {
            return builder.Append('#').Append(Convert.ToHexString(attribute.DerValue.Span)).ToString();
        }

        //RFC 4514 section 2.4 requires the hex form for a type written as an OID
        if (keyword is null) {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.WriteCharacterString(attribute.ValueEncoding, attribute.Value);
            return builder.Append('#').Append(Convert.ToHexString(writer.Encode())).ToString();
        }

        var value = attribute.Value;
        for (var i = 0; i < value.Length; i++) {
            var c = value[i];
            if (c == '\0') {
                builder.Append("\\00");
            } else if (c == ' ' && i > 0 && value[i - 1] == ',' && i < value.Length - 1) {
                //The parser refuses an escaped comma followed by a bare space
                builder.Append("\\20");
            } else if (c is '"' or '+' or ',' or ';' or '<' or '>' or '\\'
                      || (c is ' ' or '#' && i == 0)
                      || (c == ' ' && i == value.Length - 1)) {
                builder.Append('\\').Append(c);
            } else {
                builder.Append(c);
            }
        }
        return builder.ToString();
    }


    private static FormatException CreateError(string name, int pos, string reason, Exception? inner = null)
        => new($"'{name}' is not a readable distinguished name: {reason} (at position {pos}).", inner);


    private static readonly UTF8Encoding StrictUtf8 = new(false, true);


    private static readonly FrozenDictionary<string, string> Keywords = new Dictionary<string, string> {
        ["CN"] = Oids.CommonName,
        ["L"] = Oids.LocalityName,
        ["ST"] = Oids.StateOrProvinceName,
        ["O"] = Oids.Organization,
        ["OU"] = Oids.OrganizationalUnit,
        ["C"] = Oids.CountryOrRegionName,
        ["STREET"] = Oids.StreetAddress,
        ["DC"] = Oids.DomainComponent,
        ["UID"] = Oids.UserId,
    }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);


    //What .NET writes in X509Certificate2.Subject where RFC 4514 has no keyword or a different one. Read only
    private static readonly FrozenDictionary<string, string> DotNetKeywords = new Dictionary<string, string> {
        ["S"] = Oids.StateOrProvinceName,
        ["userId"] = Oids.UserId,
        ["SN"] = Oids.Surname,
        ["SERIALNUMBER"] = Oids.SerialNumber,
        ["T"] = Oids.Title,
        ["Description"] = Oids.Description,
        ["searchGuide"] = "2.5.4.14",
        ["businessCategory"] = Oids.BusinessCategory,
        ["postalAddress"] = "2.5.4.16",
        ["PostalCode"] = Oids.PostalCode,
        ["POBox"] = Oids.PostOfficeBox,
        ["physicalDeliveryOfficeName"] = Oids.PhysicalDeliveryOfficeName,
        ["Phone"] = Oids.TelephoneNumber,
        ["telexNumber"] = "2.5.4.21",
        ["facsimileTelephoneNumber"] = "2.5.4.23",
        ["X21Address"] = Oids.X121Address,
        ["internationaliSDNNumber"] = Oids.InternationalISDNNumber,
        ["destinationIndicator"] = Oids.DestinationIndicator,
        ["name"] = Oids.Name,
        ["G"] = Oids.GivenName,
        ["I"] = Oids.Initials,
        ["generationQualifier"] = Oids.GenerationQualifier,
        ["x500UniqueIdentifier"] = "2.5.4.45",
        ["dnQualifier"] = Oids.DnQualifier,
        ["houseIdentifier"] = Oids.HouseIdentifier,
        ["pseudonym"] = Oids.Pseudonym,
        ["role"] = "2.5.4.72",
        ["organizationIdentifier"] = Oids.OrganizationIdentifier,
        ["rfc822Mailbox"] = "0.9.2342.19200300.100.1.3",
        ["E"] = Oids.EmailAddress,
        ["unstructuredName"] = "1.2.840.113549.1.9.2",
        ["unstructuredAddress"] = "1.2.840.113549.1.9.8",
        ["jurisdictionLocalityName"] = "1.3.6.1.4.1.311.60.2.1.1",
        ["jurisdictionStateOrProvinceName"] = "1.3.6.1.4.1.311.60.2.1.2",
        ["jurisdictionCountryName"] = "1.3.6.1.4.1.311.60.2.1.3",
    }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);


    private static readonly FrozenDictionary<string, string> KeywordsByOid
        = Keywords.ToFrozenDictionary(x => x.Value, x => x.Key, StringComparer.Ordinal);
}
