using System.Collections.Immutable;
using System.Security.Cryptography;


namespace FluentCertificates;

/// <summary>
/// Builds OpenSSH key revocation lists (KRLs), as specified in OpenSSH's <c>PROTOCOL.krl</c>, for
/// <c>sshd</c>'s <c>RevokedKeys</c> and <c>ssh</c>'s <c>RevokedHostKeys</c>.
/// </summary>
/// <remarks>
/// <para>
/// Certificates are revoked by serial number or key ID, scoped either to one CA or to any CA. Keys are revoked
/// outright, by SHA-1 hash or by SHA-256 hash. Revoking a key also revokes every certificate for it and, when
/// the key is a CA's, every certificate the CA signed. The caller describes serials; the builder chooses
/// between lists, ranges and bitmaps to keep the KRL small.
/// </para>
/// <para>
/// The KRL is not signed. OpenSSH 9.4 removed KRL signatures, and current versions skip a signature section
/// without verifying it, so protect the file by other means.
/// </para>
/// </remarks>
public record SshKrlBuilder
{
    /// <summary>
    /// Gets the KRL version, a number the caller increases with each KRL it publishes. Defaults to 0.
    /// </summary>
    public ulong Version { get; init; }

    /// <summary>
    /// Gets the time the KRL was generated, or <see langword="null"/> for the time <see cref="Create"/> is
    /// called. Encoded to whole seconds.
    /// </summary>
    public DateTimeOffset? GeneratedDate { get; init; }

    /// <summary>Gets the comment. Defaults to empty.</summary>
    public string Comment { get; init; } = "";


    /// <summary>Sets the KRL version, a number the caller increases with each KRL it publishes.</summary>
    /// <param name="version">The version.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the specified version.</returns>
    public SshKrlBuilder SetVersion(ulong version)
        => this with { Version = version };


    /// <summary>Sets the time the KRL was generated, in place of the time <see cref="Create"/> is called.</summary>
    /// <param name="generatedDate">The time, truncated to whole seconds.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the specified time.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="generatedDate"/> is before the Unix epoch.</exception>
    public SshKrlBuilder SetGeneratedDate(DateTimeOffset generatedDate)
        => generatedDate >= DateTimeOffset.UnixEpoch
            ? this with { GeneratedDate = generatedDate }
            : throw new ArgumentOutOfRangeException(nameof(generatedDate), generatedDate, "A KRL's generation time cannot be before the Unix epoch");


    /// <summary>Sets the comment.</summary>
    /// <param name="comment">The comment.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the specified comment.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="comment"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="comment"/> contains a NUL character, which makes OpenSSH refuse the KRL.</exception>
    public SshKrlBuilder SetComment(string comment)
        => this with { Comment = EnsureNoNul(comment, nameof(comment)) };


    /// <summary>Revokes the certificate with a serial number.</summary>
    /// <param name="certificateAuthority">
    /// The CA that issued the certificate, or <see langword="null"/> to revoke the serial for certificates from
    /// any CA.
    /// </param>
    /// <param name="serial">The serial number.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the serial revoked.</returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="serial"/> is 0. OpenSSH refuses a whole KRL that revokes serial 0, and never
    /// matches a certificate with serial 0 by serial; revoke such a certificate by key ID or by key.
    /// </exception>
    public SshKrlBuilder AddRevokedSerial(SshPublicKey? certificateAuthority, ulong serial)
        => AddRevokedSerials(certificateAuthority, serial, serial);


    /// <summary>Revokes the certificates with serial numbers from <paramref name="first"/> to <paramref name="last"/> inclusive.</summary>
    /// <param name="certificateAuthority">
    /// The CA that issued the certificates, or <see langword="null"/> to revoke the serials for certificates
    /// from any CA.
    /// </param>
    /// <param name="first">The first serial number revoked.</param>
    /// <param name="last">The last serial number revoked.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the serials revoked.</returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="first"/> is 0, for the reason <see cref="AddRevokedSerial"/> gives, or
    /// <paramref name="last"/> is less than <paramref name="first"/>.
    /// </exception>
    public SshKrlBuilder AddRevokedSerials(SshPublicKey? certificateAuthority, ulong first, ulong last)
    {
        if (first == 0) {
            throw new ArgumentOutOfRangeException(nameof(first), first, "OpenSSH refuses a KRL that revokes serial 0; revoke a certificate with serial 0 by key ID or by key");
        }
        if (last < first) {
            throw new ArgumentOutOfRangeException(nameof(last), last, $"The last serial must not be less than the first, {first}");
        }

        return this with { _serials = _serials.Add((GetCaBlob(certificateAuthority), first, last)) };
    }


    /// <summary>Revokes the certificates with a key ID.</summary>
    /// <param name="certificateAuthority">
    /// The CA that issued the certificates, or <see langword="null"/> to revoke the key ID for certificates
    /// from any CA.
    /// </param>
    /// <param name="keyId">The key ID, matched exactly.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the key ID revoked.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="keyId"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="keyId"/> contains a NUL character, which makes OpenSSH refuse the KRL.</exception>
    public SshKrlBuilder AddRevokedKeyId(SshPublicKey? certificateAuthority, string keyId)
        => this with { _keyIds = _keyIds.Add((GetCaBlob(certificateAuthority), EnsureNoNul(keyId, nameof(keyId)))) };


    /// <summary>
    /// Revokes a public key, every certificate for it and, if it is a CA's key, every certificate the CA
    /// signed. The KRL carries the whole key.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the key revoked.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    public SshKrlBuilder AddRevokedKey(SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return this with { _keys = _keys.Add(key.Blob.ToArray()) };
    }


    /// <summary>
    /// Revokes a public key as <see cref="AddRevokedKey"/> does, but the KRL carries only the key's hash.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <param name="hashAlgorithm"><see cref="HashAlgorithmName.SHA256"/> or <see cref="HashAlgorithmName.SHA1"/>.</param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the key revoked.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="hashAlgorithm"/> is neither SHA-256 nor SHA-1.</exception>
    public SshKrlBuilder AddRevokedFingerprint(SshPublicKey key, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (hashAlgorithm == HashAlgorithmName.SHA256) {
            return this with { _sha256 = _sha256.Add(SHA256.HashData(key.Blob.Span)) };
        }
        if (hashAlgorithm == HashAlgorithmName.SHA1) {
            return this with { _sha1 = _sha1.Add(SHA1.HashData(key.Blob.Span)) };
        }

        throw new ArgumentException($"A KRL revokes keys by SHA-256 or SHA-1 hash, not {hashAlgorithm.Name}", nameof(hashAlgorithm));
    }


    /// <summary>
    /// Revokes the public key with a fingerprint, as <see cref="AddRevokedKey"/> does, for when the key itself
    /// is not to hand.
    /// </summary>
    /// <param name="fingerprint">
    /// The fingerprint as OpenSSH displays it: <c>SHA256:</c> or <c>SHA1:</c> followed by the base64 hash,
    /// with or without padding. <see cref="SshPublicKey.GetFingerprint"/> gives this form.
    /// </param>
    /// <returns>A new instance of <see cref="SshKrlBuilder"/> with the key revoked.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="fingerprint"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="fingerprint"/> is not in that form.</exception>
    public SshKrlBuilder AddRevokedFingerprint(string fingerprint)
    {
        ArgumentNullException.ThrowIfNull(fingerprint);

        if (TryDecodeFingerprint(fingerprint, "SHA256:", SHA256.HashSizeInBytes, out var sha256)) {
            return this with { _sha256 = _sha256.Add(sha256) };
        }
        if (TryDecodeFingerprint(fingerprint, "SHA1:", SHA1.HashSizeInBytes, out var sha1)) {
            return this with { _sha1 = _sha1.Add(sha1) };
        }

        throw new ArgumentException($"'{fingerprint}' is not an OpenSSH SHA256: or SHA1: fingerprint", nameof(fingerprint));
    }


    /// <summary>Creates the KRL.</summary>
    /// <returns>The KRL.</returns>
    /// <exception cref="InvalidOperationException">Thrown when <see cref="GeneratedDate"/> is before the Unix epoch.</exception>
    public SshKrl Create()
    {
        var generated = (GeneratedDate ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        if (generated < 0) {
            throw new InvalidOperationException($"A KRL's generation time cannot be before the Unix epoch: {GeneratedDate:O}");
        }

        var writer = new SshWriter();
        writer.WriteRaw(SshKrl.Magic);
        writer.WriteUInt32(SshKrl.FormatVersion);
        writer.WriteUInt64(Version);
        writer.WriteUInt64((ulong)generated);
        writer.WriteUInt64(0);
        writer.WriteString(ReadOnlySpan<byte>.Empty);
        writer.WriteString(Comment);

        var certificateAuthorities = _serials.Select(entry => entry.Ca)
            .Concat(_keyIds.Select(entry => entry.Ca))
            .DistinctBy(Convert.ToBase64String);
        foreach (var ca in certificateAuthorities) {
            writer.WriteByte(SshKrl.SectionCertificates);
            writer.WriteString(GetCertificateSection(ca));
        }

        WriteBlobSection(writer, SshKrl.SectionExplicitKeys, _keys);
        WriteBlobSection(writer, SshKrl.SectionSha1, _sha1);
        WriteBlobSection(writer, SshKrl.SectionSha256, _sha256);

        return SshKrl.LoadWithoutCopy(writer.GetBytes());
    }


    private byte[] GetCertificateSection(byte[] ca)
    {
        var section = new SshWriter();
        section.WriteString(ca);
        section.WriteString(ReadOnlySpan<byte>.Empty);

        var ranges = GetMergedRanges(_serials.Where(entry => entry.Ca.AsSpan().SequenceEqual(ca)).Select(entry => (entry.First, entry.Last)));
        WriteSerials(section, ranges);

        var keyIds = _keyIds.Where(entry => entry.Ca.AsSpan().SequenceEqual(ca)).Select(entry => entry.KeyId).Distinct().Order(StringComparer.Ordinal).ToList();
        if (keyIds.Count > 0) {
            var data = new SshWriter();
            keyIds.ForEach(data.WriteString);
            section.WriteByte(SshKrl.KeyIds);
            section.WriteString(data.GetBytes());
        }

        return section.GetBytes();
    }


    /// <summary>
    /// Writes serial ranges in whichever of the three encodings is smallest for each stretch: a range record
    /// for a long run, a bitmap for a cluster of short runs close together, and a list for the rest.
    /// </summary>
    private static void WriteSerials(SshWriter section, List<(ulong First, ulong Last)> ranges)
    {
        var listed = new List<ulong>();
        var i = 0;
        while (i < ranges.Count) {
            var start = ranges[i];
            if (GetLength(start) > LongRunLength) {
                WriteRange(section, start);
                i++;
                continue;
            }

            //Extend the cluster while the next run is short, close by, and keeps the bitmap within OpenSSH's limit
            var end = i;
            while (end + 1 < ranges.Count
                && GetLength(ranges[end + 1]) <= LongRunLength
                && ranges[end + 1].First - ranges[end].Last <= MaxBitmapGap
                && ranges[end + 1].Last - start.First < MaxBitmapBits) {
                end++;
            }

            var cluster = ranges.GetRange(i, end - i + 1);
            var bitmapCost = BitmapOverhead + (int)((cluster[^1].Last - start.First) / 8 + 1);
            var separateCost = cluster.Sum(range => GetLength(range) < 3 ? (int)GetLength(range) * 8 : RangeCost);
            if (bitmapCost < separateCost) {
                WriteBitmap(section, cluster);
            } else {
                foreach (var range in cluster) {
                    if (GetLength(range) < 3) {
                        //Counting rather than comparing to Last cannot wrap when Last is UInt64.MaxValue
                        for (ulong n = 0; n < GetLength(range); n++) {
                            listed.Add(range.First + n);
                        }
                    } else {
                        WriteRange(section, range);
                    }
                }
            }

            i = end + 1;
        }

        if (listed.Count > 0) {
            var data = new SshWriter();
            listed.ForEach(data.WriteUInt64);
            section.WriteByte(SshKrl.SerialList);
            section.WriteString(data.GetBytes());
        }
    }


    private static void WriteRange(SshWriter section, (ulong First, ulong Last) range)
    {
        var data = new SshWriter();
        data.WriteUInt64(range.First);
        data.WriteUInt64(range.Last);
        section.WriteByte(SshKrl.SerialRange);
        section.WriteString(data.GetBytes());
    }


    /// <summary>
    /// Writes a bitmap whose bit N, counting from the least significant bit of the last byte, revokes the
    /// first serial plus N.
    /// </summary>
    private static void WriteBitmap(SshWriter section, List<(ulong First, ulong Last)> cluster)
    {
        var offset = cluster[0].First;
        var bitmap = new byte[(cluster[^1].Last - offset) / 8 + 1];
        foreach (var (first, last) in cluster) {
            for (var bit = first - offset; bit <= last - offset; bit++) {
                bitmap[bitmap.Length - 1 - (int)(bit / 8)] |= (byte)(1 << (int)(bit % 8));
            }
        }

        var data = new SshWriter();
        data.WriteUInt64(offset);
        data.WriteMPInt(bitmap);
        section.WriteByte(SshKrl.SerialBitmap);
        section.WriteString(data.GetBytes());
    }


    /// <summary>Writes a section of keys or hashes, sorted and without duplicates, unless there are none.</summary>
    private static void WriteBlobSection(SshWriter writer, byte type, ImmutableList<byte[]> blobs)
    {
        if (blobs.IsEmpty) {
            return;
        }

        var data = new SshWriter();
        foreach (var blob in blobs.DistinctBy(Convert.ToBase64String).Order(BlobOrder)) {
            data.WriteString(blob);
        }
        writer.WriteByte(type);
        writer.WriteString(data.GetBytes());
    }


    /// <summary>Sorts ranges and merges those that overlap or touch.</summary>
    private static List<(ulong First, ulong Last)> GetMergedRanges(IEnumerable<(ulong First, ulong Last)> ranges)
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


    private static ulong GetLength((ulong First, ulong Last) range)
        => range.Last - range.First + 1;


    /// <summary>Gets the blob OpenSSH uses for a CA: its public key, or an empty string for any CA.</summary>
    private static byte[] GetCaBlob(SshPublicKey? certificateAuthority)
        => certificateAuthority?.Blob.ToArray() ?? [];


    private static bool TryDecodeFingerprint(string fingerprint, string prefix, int size, out byte[] hash)
    {
        hash = [];
        if (!fingerprint.StartsWith(prefix, StringComparison.Ordinal)) {
            return false;
        }

        var base64 = fingerprint[prefix.Length..].TrimEnd('=');
        var padded = base64.PadRight((base64.Length + 3) / 4 * 4, '=');
        var buffer = new byte[size + 3];
        if (!Convert.TryFromBase64String(padded, buffer, out var written) || written != size) {
            return false;
        }

        hash = buffer[..size];
        return true;
    }


    private static string EnsureNoNul(string value, string paramName)
    {
        ArgumentNullException.ThrowIfNull(value, paramName);
        return value.Contains('\0')
            ? throw new ArgumentException("OpenSSH refuses a KRL whose text contains a NUL character", paramName)
            : value;
    }


    private ImmutableList<(byte[] Ca, ulong First, ulong Last)> _serials { get; init; } = [];

    private ImmutableList<(byte[] Ca, string KeyId)> _keyIds { get; init; } = [];

    private ImmutableList<byte[]> _keys { get; init; } = [];

    private ImmutableList<byte[]> _sha1 { get; init; } = [];

    private ImmutableList<byte[]> _sha256 { get; init; } = [];


    /// <summary>Orders blobs by length, then bytewise, which for hashes is the numeric order <c>PROTOCOL.krl</c> asks for.</summary>
    private static readonly Comparer<byte[]> BlobOrder = Comparer<byte[]>.Create((x, y) => x.Length != y.Length ? x.Length.CompareTo(y.Length) : x.AsSpan().SequenceCompareTo(y));

    //A range record costs 21 bytes: its subtype, length and two serials. A run longer than 168 serials costs more than that as bitmap bits.
    private const int RangeCost = 21;
    private const ulong LongRunLength = RangeCost * 8;

    //A bitmap costs its subtype, length, offset and mpint length, plus a possible leading zero byte
    private const int BitmapOverhead = 1 + 4 + 8 + 4 + 1;

    //A gap of 64 serials costs a bitmap 8 bytes, the price of one list entry
    private const ulong MaxBitmapGap = 64;

    //OpenSSH refuses a bitmap mpint over 2048 bytes; staying a byte under leaves room for the leading zero
    private const ulong MaxBitmapBits = 2047 * 8;
}
