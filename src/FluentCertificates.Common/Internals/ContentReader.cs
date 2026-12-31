using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;


namespace FluentCertificates.Internals;

/// <summary>
/// Splits files, PEM text and bytes into the structures they hold, and recognises each from its shape.
/// </summary>
/// <remarks>
/// A file extension or PEM label is never consulted, since both are routinely wrong. Recognising a structure says
/// only what it is meant to be, so reading it can still fail.
/// </remarks>
internal static class ContentReader
{
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0, true);


    /// <summary>Reads binary data as the one structure it is, and anything else as PEM text.</summary>
    /// <returns>What was found, which is nothing if the data is neither.</returns>
    internal static List<Content> Read(ReadOnlySpan<byte> data)
    {
        if (IsDer(data)) {
            var der = data.ToArray();
            return [new(Recognise(der), der, null)];
        }

        var text = DecodeText(data);
        try {
            return ReadPem(text);
        } finally {
            Array.Clear(text);
        }
    }


    /// <summary>Reads every block PEM text holds.</summary>
    internal static List<Content> ReadPem(ReadOnlySpan<char> text)
    {
        var found = new List<Content>();
        var remaining = text;
        while (PemEncoding.TryFind(remaining, out var fields)) {
            AddDamagedBlocks(remaining[..fields.Location.Start], found);
            var der = PemTools.DecodeBlock(remaining, fields);
            found.Add(new(Recognise(der), der, remaining[fields.Label].ToString()));
            remaining = remaining[fields.Location.End..];
        }
        AddDamagedBlocks(remaining, found);
        //The header makes a block's body something other than base64, so the search above passes over it
        if (text.IndexOf("Proc-Type: 4,ENCRYPTED") >= 0) {
            found.Add(new(ContentKind.LegacyEncryptedPrivateKey, [], null));
        }
        return found;
    }


    /// <summary>Adds each block opened in text that is known to hold no valid one.</summary>
    private static void AddDamagedBlocks(ReadOnlySpan<char> text, List<Content> found)
    {
        const string opening = "-----BEGIN ";
        const string closing = "-----";
        for (var start = text.IndexOf(opening); start >= 0; start = text.IndexOf(opening)) {
            text = text[(start + opening.Length)..];
            var length = text.IndexOf(closing);
            if (length < 0 || text[..length].ContainsAny('\r', '\n')) {
                continue;
            }
            var label = text[..length].ToString();
            text = text[(length + closing.Length)..];
            //A block with this header is encrypted and not damaged, and ReadPem reports it
            if (!text.TrimStart().StartsWith("Proc-Type:")) {
                found.Add(new(ContentKind.DamagedBlock, [], label));
            }
        }
    }


    /// <summary>
    /// Whether bytes are binary rather than text: one complete DER value and nothing after it.
    /// </summary>
    /// <remarks>
    /// The opening tag alone will not do. A SEQUENCE opens with <c>0x30</c>, which is also the digit <c>0</c>, so
    /// PEM text starting with one would be taken for DER.
    /// </remarks>
    private static bool IsDer(ReadOnlySpan<byte> data)
    {
        try {
            return new AsnValueReader(data, AsnEncodingRules.BER).PeekEncodedValue().Length == data.Length;
        } catch (AsnContentException) {
            return false;
        }
    }


    private static ContentKind Recognise(byte[] der)
    {
        try {
            var body = new AsnReader(der, AsnEncodingRules.BER).ReadSequence();
            var first = body.PeekTag();
            if (first == Asn1Tag.ObjectIdentifier) {
                return body.ReadObjectIdentifier() == Oids.Pkcs7Signed ? ContentKind.CertificateBundle : ContentKind.Unknown;
            }
            if (first == Asn1Tag.Integer) {
                return RecogniseVersioned(body);
            }

            var inner = body.ReadSequence();
            var second = body.PeekTag();
            if (second.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString)) {
                return ContentKind.EncryptedPrivateKey;
            }
            if (second.HasSameClassAndValue(Asn1Tag.PrimitiveBitString)) {
                return ContentKind.PublicKey;
            }
            return RecogniseSigned(inner);

        } catch (AsnContentException) {
            return ContentKind.Unknown;
        }
    }


    /// <summary>Tells apart the structures that open with an integer, which is a version for all but RSA public keys.</summary>
    private static ContentKind RecogniseVersioned(AsnReader body)
    {
        var version = body.ReadInteger();
        var next = body.PeekTag();
        if (next.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString)) {
            return ContentKind.EcPrivateKey;
        }
        if (next == Asn1Tag.Integer) {
            var integers = 1;
            while (body.HasData && body.PeekTag() == Asn1Tag.Integer) {
                //Unlike ReadInteger, this makes no copy of what may be a private key
                body.ReadIntegerBytes();
                integers++;
            }
            //OpenSSL's old DSA private key has six
            return integers switch {
                2 => ContentKind.RsaPublicKey,
                9 => ContentKind.RsaPrivateKey,
                _ => ContentKind.Unknown
            };
        }
        body.ReadSequence();
        return version == 3 ? ContentKind.Pkcs12 : ContentKind.PrivateKey;
    }


    /// <summary>Tells certificates, signing requests and revocation lists apart by the part of them that is signed.</summary>
    private static ContentKind RecogniseSigned(AsnReader signed)
    {
        if (signed.PeekTag() == Context0) {
            return ContentKind.Certificate;
        }
        if (signed.PeekTag() == Asn1Tag.Integer) {
            signed.ReadInteger();
        }
        signed.ReadSequence();
        signed.ReadSequence();
        //A request holding no attributes may leave them out altogether
        if (!signed.HasData || signed.PeekTag() == Context0) {
            return ContentKind.CertificateSigningRequest;
        }
        var third = signed.PeekTag();
        return third == Asn1Tag.UtcTime || third == Asn1Tag.GeneralizedTime
            ? ContentKind.CertificateRevocationList
            : ContentKind.Certificate;
    }


    /// <summary>
    /// Decodes text as <c>File.ReadAllText</c> would: a byte order mark names the encoding, UTF-8 is
    /// assumed without one.
    /// </summary>
    /// <returns>An array, so that the caller can clear it.</returns>
    private static char[] DecodeText(ReadOnlySpan<byte> data)
    {
        var encoding = Encoding.UTF8;
        foreach (var marked in MarkedEncodings) {
            if (data.StartsWith(marked.Preamble)) {
                encoding = marked;
                data = data[marked.Preamble.Length..];
                break;
            }
        }
        var text = new char[encoding.GetCharCount(data)];
        encoding.GetChars(data, text);
        return text;
    }


    /// <summary>
    /// The encodings a byte order mark can name. Longest mark first: UTF-32 LE opens with the same two
    /// bytes as UTF-16 LE, so testing it second would never match.
    /// </summary>
    private static readonly Encoding[] MarkedEncodings = [
        Encoding.UTF32,
        new UTF32Encoding(bigEndian: true, byteOrderMark: true),
        Encoding.Unicode,
        Encoding.BigEndianUnicode,
        Encoding.UTF8
    ];
}
