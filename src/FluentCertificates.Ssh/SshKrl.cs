using System.Numerics;
using System.Security.Cryptography;
using System.Text;


namespace FluentCertificates;

/// <summary>
/// An OpenSSH key revocation list (KRL), as specified in OpenSSH's <c>PROTOCOL.krl</c> and read by
/// <c>sshd</c>'s <c>RevokedKeys</c>, <c>ssh</c>'s <c>RevokedHostKeys</c> and <c>ssh-keygen -Q</c>.
/// </summary>
/// <remarks>
/// <see cref="Load"/> accepts what OpenSSH accepts and refuses what it refuses, so a KRL that loads here
/// revokes what it revokes for OpenSSH. A signature section is skipped unverified, as OpenSSH skips it.
/// </remarks>
public sealed class SshKrl
{
    private SshKrl(byte[] rawData)
    {
        _rawData = rawData;

        var reader = new SshReader(rawData);
        if (!reader.ReadBytes(Magic.Length).SequenceEqual(Magic)) {
            throw new FormatException("The data is not an OpenSSH KRL: its magic number is wrong");
        }
        if (reader.ReadUInt32() != FormatVersion) {
            throw new FormatException($"The KRL format version is not {FormatVersion}");
        }

        Version = reader.ReadUInt64();
        GeneratedDate = SshReader.ConvertFromUnixSeconds(reader.ReadUInt64());
        reader.ReadUInt64(); //flags, none defined
        reader.ReadString(); //reserved
        Comment = ReadCString(ref reader);

        while (!reader.IsEmpty) {
            var type = reader.ReadByte();
            var section = new SshReader(reader.ReadString());
            switch (type) {
                case SectionCertificates:
                    ReadCertificateSection(ref section);
                    break;
                case SectionExplicitKeys:
                    ReadBlobs(ref section, _keys, null);
                    break;
                case SectionSha1:
                    ReadBlobs(ref section, _sha1, SHA1.HashSizeInBytes);
                    break;
                case SectionSha256:
                    ReadBlobs(ref section, _sha256, SHA256.HashSizeInBytes);
                    break;
                case SectionSignature:
                    //The section holds the signing key and is followed by the signature; OpenSSH skips both unverified
                    reader.ReadString();
                    continue;
                case SectionExtension:
                    ReadExtension(ref section, "KRL extension");
                    break;
                default:
                    throw new FormatException($"The KRL has a section of unknown type {type}");
            }

            if (!section.IsEmpty) {
                throw new FormatException($"The KRL's type {type} section has trailing data");
            }
        }

        foreach (var ca in _serials.Keys.ToList()) {
            _serials[ca] = GetMergedRanges(_serials[ca]);
        }
    }


    /// <summary>Gets the KRL version, a number its publisher increases with each KRL.</summary>
    public ulong Version { get; }

    /// <summary>Gets the time the KRL was generated, to the second.</summary>
    public DateTimeOffset GeneratedDate { get; }

    /// <summary>Gets the comment, empty if there is none.</summary>
    public string Comment { get; }

    /// <summary>Gets the KRL in its binary form, as written to a <c>RevokedKeys</c> file.</summary>
    public ReadOnlyMemory<byte> RawData => _rawData;


    /// <summary>Parses a KRL in its binary form, as <c>ssh-keygen -k</c> writes it.</summary>
    /// <param name="data">The KRL.</param>
    /// <returns>The parsed KRL.</returns>
    /// <exception cref="FormatException">
    /// Thrown when the data is not a well-formed KRL, or is one OpenSSH refuses, such as one revoking serial 0.
    /// </exception>
    /// <exception cref="NotSupportedException">Thrown when the KRL carries a critical extension, which OpenSSH also refuses.</exception>
    public static SshKrl Load(ReadOnlySpan<byte> data)
        => new(data.ToArray());


    /// <summary>
    /// Determines whether the KRL revokes a public key: whether it lists the key itself, its SHA-1 hash or its
    /// SHA-256 hash.
    /// </summary>
    /// <param name="key">The key to check.</param>
    /// <returns><see langword="true"/> if the key is revoked.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    public bool IsRevoked(SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return IsKeyRevoked(key.Blob.Span);
    }


    /// <summary>
    /// Determines whether the KRL revokes a certificate, as OpenSSH decides it: by the certificate's serial
    /// number or key ID under its CA or under any CA, by the key it certifies, or by its CA's key. A serial of
    /// 0 never matches.
    /// </summary>
    /// <param name="certificate">The certificate to check. Its signature is not verified.</param>
    /// <returns><see langword="true"/> if the certificate is revoked.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="certificate"/> is <see langword="null"/>.</exception>
    public bool IsRevoked(SshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        var caBlob = certificate.CertificateAuthority.Blob.Span;
        return IsKeyRevoked(certificate.PublicKey.Blob.Span)
            || IsKeyRevoked(caBlob)
            || IsRevokedUnder(GetLookupKey(caBlob), certificate)
            || IsRevokedUnder(AnyCa, certificate);
    }


    internal static SshKrl LoadWithoutCopy(byte[] data)
        => new(data);


    private bool IsKeyRevoked(ReadOnlySpan<byte> blob)
        => _keys.Contains(GetLookupKey(blob))
            || _sha1.Contains(GetLookupKey(SHA1.HashData(blob)))
            || _sha256.Contains(GetLookupKey(SHA256.HashData(blob)));


    private bool IsRevokedUnder(string ca, SshCertificate certificate)
    {
        if (_keyIds.TryGetValue(ca, out var keyIds) && keyIds.Contains(GetLookupKey(Encoding.UTF8.GetBytes(certificate.KeyId)))) {
            return true;
        }

        var serial = certificate.Serial;
        if (serial == 0 || !_serials.TryGetValue(ca, out var ranges)) {
            return false;
        }

        //Ranges are sorted and disjoint, so the candidate is the last one starting at or before the serial
        var index = ranges.BinarySearch((serial, UInt64.MaxValue));
        var candidate = index >= 0 ? index : ~index - 1;
        return candidate >= 0 && ranges[candidate].Last >= serial;
    }


    private void ReadCertificateSection(ref SshReader section)
    {
        var ca = GetLookupKey(section.ReadString());
        section.ReadString(); //reserved

        while (!section.IsEmpty) {
            var subtype = section.ReadByte();
            var data = new SshReader(section.ReadString());
            switch (subtype) {
                case SerialList:
                    while (!data.IsEmpty) {
                        var serial = data.ReadUInt64();
                        AddSerials(ca, serial, serial);
                    }
                    break;
                case SerialRange:
                    AddSerials(ca, data.ReadUInt64(), data.ReadUInt64());
                    break;
                case SerialBitmap:
                    ReadBitmap(ref data, ca);
                    break;
                case KeyIds:
                    if (!_keyIds.TryGetValue(ca, out var keyIds)) {
                        _keyIds[ca] = keyIds = [];
                    }
                    while (!data.IsEmpty) {
                        var keyId = data.ReadString();
                        if (keyId.Contains((byte)0)) {
                            throw new FormatException("A KRL key ID contains a NUL character");
                        }
                        keyIds.Add(GetLookupKey(keyId));
                    }
                    break;
                case CertificateExtension:
                    ReadExtension(ref data, "KRL certificate extension");
                    break;
                default:
                    throw new FormatException($"The KRL has a certificate subsection of unknown type 0x{subtype:x2}");
            }

            if (!data.IsEmpty) {
                throw new FormatException($"The KRL's certificate subsection of type 0x{subtype:x2} has trailing data");
            }
        }
    }


    /// <summary>Reads a bitmap whose bit N, counting from the least significant bit, revokes the offset plus N.</summary>
    private void ReadBitmap(ref SshReader data, string ca)
    {
        var offset = data.ReadUInt64();
        var mpint = data.ReadString();
        //OpenSSH refuses an mpint over MaxBitmapBytes, allowing one more for the zero byte a set top bit needs
        if (mpint.Length > MaxBitmapBytes + 1 || (mpint.Length == MaxBitmapBytes + 1 && mpint[0] != 0)) {
            throw new FormatException($"A KRL serial bitmap is over {MaxBitmapBytes} bytes, which OpenSSH refuses");
        }

        var bitmap = new BigInteger(mpint, isUnsigned: false, isBigEndian: true);
        if (bitmap.Sign < 0) {
            throw new FormatException("A KRL serial bitmap is negative");
        }
        if (bitmap.IsZero) {
            return;
        }
        if ((ulong)bitmap.GetBitLength() - 1 > UInt64.MaxValue - offset) {
            throw new FormatException("A KRL serial bitmap runs past the largest serial number");
        }

        var bytes = bitmap.ToByteArray(isUnsigned: true, isBigEndian: false);
        ulong? runStart = null;
        for (var bit = 0UL; bit < (ulong)bytes.Length * 8; bit++) {
            var isSet = (bytes[bit / 8] & (1 << (int)(bit % 8))) != 0;
            if (isSet && runStart == null) {
                runStart = bit;
            } else if (!isSet && runStart != null) {
                AddSerials(ca, offset + runStart.Value, offset + bit - 1);
                runStart = null;
            }
        }
        if (runStart != null) {
            AddSerials(ca, offset + runStart.Value, offset + (ulong)bytes.Length * 8 - 1);
        }
    }


    private void AddSerials(string ca, ulong first, ulong last)
    {
        if (first == 0) {
            throw new FormatException("The KRL revokes serial 0, which OpenSSH refuses");
        }
        if (last < first) {
            throw new FormatException($"A KRL serial range ends at {last}, before it starts at {first}");
        }

        if (!_serials.TryGetValue(ca, out var ranges)) {
            _serials[ca] = ranges = [];
        }
        ranges.Add((first, last));
    }


    private static void ReadBlobs(ref SshReader section, HashSet<string> blobs, int? size)
    {
        while (!section.IsEmpty) {
            var blob = section.ReadString();
            if (size != null && blob.Length != size) {
                throw new FormatException($"A KRL hash is {blob.Length} bytes, not {size}");
            }
            blobs.Add(GetLookupKey(blob));
        }
    }


    /// <summary>Reads an extension, refusing a critical one as OpenSSH does and ignoring any other.</summary>
    private static void ReadExtension(ref SshReader data, string kind)
    {
        var name = data.ReadUtf8String();
        if (data.ReadBoolean()) {
            throw new NotSupportedException($"The {kind} '{name}' is critical and not supported");
        }
        data.ReadString();
    }


    /// <summary>Reads a string as OpenSSH reads text, refusing an embedded NUL.</summary>
    private static string ReadCString(ref SshReader reader)
    {
        var text = reader.ReadUtf8String();
        return text.Contains('\0')
            ? throw new FormatException("A KRL string contains a NUL character")
            : text;
    }


    /// <summary>
    /// Sorts ranges and merges those that overlap or touch, so a lookup can binary search them and a writer
    /// encodes each serial once.
    /// </summary>
    internal static List<(ulong First, ulong Last)> GetMergedRanges(IEnumerable<(ulong First, ulong Last)> ranges)
    {
        var merged = new List<(ulong First, ulong Last)>();
        foreach (var range in ranges.OrderBy(range => range.First)) {
            if (merged.Count > 0 && (merged[^1].Last == UInt64.MaxValue || range.First <= merged[^1].Last + 1)) {
                merged[^1] = (merged[^1].First, Math.Max(merged[^1].Last, range.Last));
            } else {
                merged.Add(range);
            }
        }
        return merged;
    }


    private static string GetLookupKey(ReadOnlySpan<byte> bytes)
        => Convert.ToBase64String(bytes);


    internal static ReadOnlySpan<byte> Magic => "SSHKRL\n\0"u8;
    internal const uint FormatVersion = 1;

    internal const byte SectionCertificates = 1;
    internal const byte SectionExplicitKeys = 2;
    internal const byte SectionSha1 = 3;
    internal const byte SectionSignature = 4;
    internal const byte SectionSha256 = 5;
    internal const byte SectionExtension = 255;

    internal const byte SerialList = 0x20;
    internal const byte SerialRange = 0x21;
    internal const byte SerialBitmap = 0x22;
    internal const byte KeyIds = 0x23;
    internal const byte CertificateExtension = 0x39;

    /// <summary>The largest serial bitmap OpenSSH reads, <c>SSHBUF_MAX_BIGNUM</c>, not counting a leading zero byte.</summary>
    internal const int MaxBitmapBytes = 2048;

    //The empty CA blob stands for any CA
    private static readonly string AnyCa = GetLookupKey([]);

    private readonly byte[] _rawData;
    private readonly Dictionary<string, List<(ulong First, ulong Last)>> _serials = [];
    private readonly Dictionary<string, HashSet<string>> _keyIds = [];
    private readonly HashSet<string> _keys = [];
    private readonly HashSet<string> _sha1 = [];
    private readonly HashSet<string> _sha256 = [];
}
