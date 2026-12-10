using System.Collections.Immutable;
using System.Text;


namespace FluentCertificates;

/// <summary>
/// An OpenSSH certificate, as specified in OpenSSH's <c>PROTOCOL.certkeys</c>, together with the key pair it
/// certifies when <see cref="SshCertificateBuilder"/> generated one.
/// </summary>
/// <remarks>
/// <para>
/// Disposing the certificate disposes <see cref="Key"/>. A certificate issued for a public key the caller
/// supplied, or one that was parsed, has no <see cref="Key"/>, and disposing it does nothing.
/// </para>
/// <para>
/// A parsed certificate is only decoded. Whether it should be trusted, which takes checking its
/// <see cref="CertificateAuthority"/>, <see cref="Principals"/>, validity and options against a policy, is
/// for the caller to decide. <see cref="VerifySignature"/> checks only that a given CA signed it.
/// </para>
/// </remarks>
public sealed class SshCertificate : IDisposable
{
    /// <exception cref="NotSupportedException">Thrown when the key type is not a supported certificate type.</exception>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    internal SshCertificate(byte[] rawData, string? comment, SshKey? key)
    {
        var reader = new SshReader(rawData);
        KeyType = reader.ReadUtf8String();
        if (!KeyType.EndsWith(CertificateKeyTypeSuffix, StringComparison.Ordinal)) {
            throw new NotSupportedException($"'{KeyType}' is not an OpenSSH certificate key type");
        }

        var publicKeyType = KeyType[..^CertificateKeyTypeSuffix.Length];
        SshKeyTypes.ThrowIfUnsupported(publicKeyType);

        reader.ReadString(); //The nonce
        //The subject key's fields follow the nonce as they follow the key type in a plain public key blob
        var publicKey = new SshWriter();
        publicKey.WriteString(publicKeyType);
        for (var i = publicKeyType == SshKeyTypes.Ed25519 ? 1 : 2; i > 0; i--) {
            publicKey.WriteString(reader.ReadString());
        }
        PublicKey = SshPublicKey.FromBlob(publicKey.GetBytes(), null);

        Serial = reader.ReadUInt64();
        var type = reader.ReadUInt32();
        CertificateType = type is (uint)SshCertificateType.User or (uint)SshCertificateType.Host
            ? (SshCertificateType)type
            : throw new FormatException($"The certificate type {type} is neither user (1) nor host (2)");
        KeyId = reader.ReadUtf8String();
        Principals = ReadPackedStrings(reader.ReadString());
        NotBefore = GetTime(reader.ReadUInt64(), 0);
        NotAfter = GetTime(reader.ReadUInt64(), UInt64.MaxValue);
        CriticalOptions = ReadOptions(reader.ReadString(), "critical option");
        Extensions = ReadOptions(reader.ReadString(), "extension");
        reader.ReadString(); //Reserved: PROTOCOL.certkeys has readers ignore its contents
        CertificateAuthority = SshPublicKey.FromBlob(reader.ReadString().ToArray(), null);

        _signedLength = rawData.Length - reader.RemainingLength;
        var signature = new SshReader(reader.ReadString());
        SignatureAlgorithm = signature.ReadUtf8String();
        if (!reader.IsEmpty) {
            throw new FormatException("The certificate has trailing data after its signature");
        }

        _rawData = rawData;
        Comment = comment;
        Key = key;
    }


    /// <summary>Gets the certificate key type, such as <c>ssh-ed25519-cert-v01@openssh.com</c>.</summary>
    public string KeyType { get; }


    /// <summary>Gets the certificate in SSH wire format: the bytes a <c>-cert.pub</c> line carries in base64.</summary>
    public ReadOnlyMemory<byte> RawData => _rawData;


    /// <summary>
    /// Gets the comment that followed the certificate on its <c>-cert.pub</c> line, or <see langword="null"/>
    /// if there was none or the certificate was not parsed from a line.
    /// </summary>
    public string? Comment { get; }


    /// <summary>Gets whether the certificate is for a user or a host.</summary>
    public SshCertificateType CertificateType { get; }


    /// <summary>Gets the key ID, a free-form label OpenSSH writes to its logs.</summary>
    public string KeyId { get; }


    /// <summary>Gets the serial number. Zero conventionally means the certificate is unnumbered.</summary>
    public ulong Serial { get; }


    /// <summary>
    /// Gets the principals, in the order the certificate lists them. An empty list means the certificate is
    /// valid for any principal of its type.
    /// </summary>
    public ImmutableList<string> Principals { get; }


    /// <summary>
    /// Gets the start of the validity period, or <see langword="null"/> for a certificate valid from the
    /// beginning of time. A start later than <see cref="DateTimeOffset.MaxValue"/> reads as that value.
    /// </summary>
    public DateTimeOffset? NotBefore { get; }


    /// <summary>
    /// Gets the end of the validity period, or <see langword="null"/> for a certificate that never expires. An
    /// end later than <see cref="DateTimeOffset.MaxValue"/> reads as that value.
    /// </summary>
    public DateTimeOffset? NotAfter { get; }


    /// <summary>
    /// Gets the critical options by name. A <see langword="null"/> value is a flag, whose data is empty; any
    /// other value is the string the option's data holds.
    /// </summary>
    public IReadOnlyDictionary<string, string?> CriticalOptions { get; }


    /// <summary>Gets the extensions by name, valued as in <see cref="CriticalOptions"/>.</summary>
    public IReadOnlyDictionary<string, string?> Extensions { get; }


    /// <summary>Gets the subject public key the certificate is for.</summary>
    public SshPublicKey PublicKey { get; }


    /// <summary>
    /// Gets the public key of the certificate authority the certificate names as its signer. Compare it with
    /// a trusted key, or pass a trusted key to <see cref="VerifySignature"/>; a certificate can name any key.
    /// </summary>
    public SshPublicKey CertificateAuthority { get; }


    /// <summary>
    /// Gets the algorithm the certificate authority signed with, such as <c>rsa-sha2-512</c> or
    /// <c>ssh-ed25519</c>.
    /// </summary>
    public string SignatureAlgorithm { get; }


    /// <summary>
    /// Gets the key pair <see cref="SshCertificateBuilder"/> generated for this certificate, or
    /// <see langword="null"/> if the certificate was issued for a public key the caller supplied or was parsed.
    /// This certificate owns the key and disposes it.
    /// </summary>
    public SshKey? Key { get; }


    /// <summary>
    /// Parses a certificate line of the form <c>&lt;type&gt; &lt;base64&gt; [comment]</c>, as written to a
    /// <c>-cert.pub</c> file.
    /// </summary>
    /// <param name="line">The line to parse, without its line ending.</param>
    /// <returns>The parsed certificate. <see cref="ToString"/> reproduces <paramref name="line"/> exactly.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="line"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">
    /// Thrown when the key type is not a certificate, or is a certificate for an unsupported key type.
    /// </exception>
    /// <exception cref="FormatException">
    /// Thrown when the line or its certificate is malformed, or the certificate's key type differs from the
    /// line's. See <see cref="Load"/>.
    /// </exception>
    public static SshCertificate Parse(string line)
    {
        ArgumentNullException.ThrowIfNull(line);

        var parts = line.Split(' ', 3);
        if (parts.Length < 2 || parts[0].Length == 0 || parts[1].Length == 0) {
            throw new FormatException("An OpenSSH certificate line must be '<type> <base64> [comment]'");
        }

        byte[] rawData;
        try {
            rawData = Convert.FromBase64String(parts[1]);
        } catch (FormatException ex) {
            throw new FormatException("The OpenSSH certificate is not valid base64", ex);
        }

        var certificate = new SshCertificate(rawData, parts.Length == 3 ? parts[2] : null, null);
        if (certificate.KeyType != parts[0]) {
            throw new FormatException($"The line names key type '{parts[0]}' but its certificate is '{certificate.KeyType}'");
        }

        return certificate;
    }


    /// <summary>Loads a certificate from its SSH wire format, the bytes a <c>-cert.pub</c> line carries in base64.</summary>
    /// <param name="rawData">The certificate. It is copied.</param>
    /// <returns>The parsed certificate. Its <see cref="RawData"/> equals <paramref name="rawData"/>.</returns>
    /// <exception cref="NotSupportedException">
    /// Thrown when the key type is not a certificate, or the subject or CA key is of an unsupported type.
    /// </exception>
    /// <exception cref="FormatException">
    /// Thrown when the certificate is truncated or has trailing data, its type is neither user nor host, a
    /// key is malformed, or its critical options or extensions are not sorted by name, repeat a name, or hold
    /// data other than nothing or a single string.
    /// </exception>
    public static SshCertificate Load(ReadOnlySpan<byte> rawData)
        => new(rawData.ToArray(), null, null);


    /// <summary>
    /// Verifies that <paramref name="certificateAuthority"/> signed this certificate: that the certificate names
    /// it as its <see cref="CertificateAuthority"/> and its signature is valid for that key.
    /// </summary>
    /// <param name="certificateAuthority">The trusted certificate authority key.</param>
    /// <returns>
    /// <see langword="true"/> if the certificate is signed by <paramref name="certificateAuthority"/>.
    /// <see langword="false"/> if it names another CA, or the signature is invalid, malformed or in a format
    /// <see cref="SshPublicKey.Verify"/> does not accept, such as SHA-1 <c>ssh-rsa</c>.
    /// </returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="certificateAuthority"/> is <see langword="null"/>.</exception>
    public bool VerifySignature(SshPublicKey certificateAuthority)
    {
        ArgumentNullException.ThrowIfNull(certificateAuthority);

        //The signature is the final field, so it is everything after the signed data and its length prefix
        return certificateAuthority.Blob.Span.SequenceEqual(CertificateAuthority.Blob.Span)
            && certificateAuthority.Verify(_rawData.AsSpan(0, _signedLength), _rawData.AsSpan(_signedLength + 4));
    }


    /// <summary>
    /// Formats the certificate as a <c>-cert.pub</c> line: <c>&lt;type&gt; &lt;base64&gt; [comment]</c>.
    /// </summary>
    public override string ToString()
    {
        var builder = new StringBuilder(KeyType).Append(' ').Append(Convert.ToBase64String(_rawData));
        if (Comment != null) {
            builder.Append(' ').Append(Comment);
        }

        return builder.ToString();
    }


    /// <summary>Releases <see cref="Key"/>, if there is one.</summary>
    public void Dispose()
        => Key?.Dispose();


    private static ImmutableList<string> ReadPackedStrings(ReadOnlySpan<byte> packed)
    {
        var reader = new SshReader(packed);
        var values = ImmutableList.CreateBuilder<string>();
        while (!reader.IsEmpty) {
            values.Add(reader.ReadUtf8String());
        }

        return values.ToImmutable();
    }


    /// <summary>
    /// Reads options as <c>PROTOCOL.certkeys</c> lays them out, requiring them sorted by the name's UTF-8 bytes
    /// with no name repeated, and each one's data empty or a single string, as golang.org/x/crypto/ssh does.
    /// </summary>
    private static ImmutableDictionary<string, string?> ReadOptions(ReadOnlySpan<byte> packed, string kind)
    {
        var reader = new SshReader(packed);
        var options = ImmutableDictionary.CreateBuilder<string, string?>(StringComparer.Ordinal);
        byte[]? previous = null;
        while (!reader.IsEmpty) {
            var name = reader.ReadUtf8String();
            var nameBytes = Encoding.UTF8.GetBytes(name);
            if (previous != null && nameBytes.AsSpan().SequenceCompareTo(previous) <= 0) {
                throw new FormatException($"The certificate's {kind}s must be sorted by name with no name repeated, but '{name}' follows '{Encoding.UTF8.GetString(previous)}'");
            }
            previous = nameBytes;

            var data = new SshReader(reader.ReadString());
            string? value = null;
            if (!data.IsEmpty) {
                value = data.ReadUtf8String();
                if (!data.IsEmpty) {
                    throw new FormatException($"The {kind} '{name}' holds data other than a single string");
                }
            }

            options.Add(name, value);
        }

        return options.ToImmutable();
    }


    private static DateTimeOffset? GetTime(ulong unixSeconds, ulong unbounded)
        => unixSeconds == unbounded ? null
            : unixSeconds > MaxUnixSeconds ? DateTimeOffset.MaxValue
            : DateTimeOffset.FromUnixTimeSeconds((long)unixSeconds);


    private static readonly ulong MaxUnixSeconds = (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    private const string CertificateKeyTypeSuffix = "-cert-v01@openssh.com";

    private readonly byte[] _rawData;
    private readonly int _signedLength;
}
