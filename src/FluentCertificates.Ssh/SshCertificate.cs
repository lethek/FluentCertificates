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
        var publicKeyType = SshKeyTypes.GetCertifiedKeyType(KeyType);
        if (publicKeyType == null) {
            if (KeyType.EndsWith(SshKeyTypes.CertificateSuffix, StringComparison.Ordinal)) {
                SshKeyTypes.ThrowIfUnsupported(KeyType[..^SshKeyTypes.CertificateSuffix.Length]);
            }
            throw new NotSupportedException($"'{KeyType}' is not a supported OpenSSH certificate key type");
        }

        reader.ReadString(); //The nonce
        //The subject key's fields follow the nonce as they follow the key type in a plain public key blob
        var publicKey = new SshWriter();
        publicKey.WriteString(publicKeyType);
        for (var i = SshKeyTypes.GetPublicKeyFieldCount(publicKeyType); i > 0; i--) {
            publicKey.WriteString(reader.ReadString());
        }
        PublicKey = SshPublicKey.FromBlob(publicKey.GetBytes(), null);

        Serial = reader.ReadUInt64();
        var type = reader.ReadUInt32();
        CertificateType = type is (uint)SshCertificateType.User or (uint)SshCertificateType.Host
            ? (SshCertificateType)type
            : throw new FormatException($"The certificate type {type} is neither user (1) nor host (2)");
        //OpenSSH reads the key ID and principals as bytes, so text that is not UTF-8 is kept rather than refused
        _rawKeyId = reader.ReadString().ToArray();
        KeyId = Encoding.UTF8.GetString(_rawKeyId);
        RawPrincipals = ReadPackedStrings(reader.ReadString());
        Principals = RawPrincipals.ConvertAll(principal => Encoding.UTF8.GetString(principal.Span));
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


    /// <summary>
    /// Gets the certificate key type, such as <c>ssh-ed25519-cert-v01@openssh.com</c>, or
    /// <c>ssh-mldsa44-ed25519-cert</c> for a hybrid key.
    /// </summary>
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


    /// <summary>
    /// Gets the key ID, a free-form label OpenSSH writes to its logs. Bytes that are not valid UTF-8 read as
    /// U+FFFD; <see cref="RawKeyId"/> holds them exactly.
    /// </summary>
    public string KeyId { get; }


    /// <summary>Gets the key ID's bytes exactly as the certificate carries them, which a KRL matches.</summary>
    public ReadOnlyMemory<byte> RawKeyId => _rawKeyId;


    /// <summary>Gets the serial number. Zero conventionally means the certificate is unnumbered.</summary>
    public ulong Serial { get; }


    /// <summary>
    /// Gets the principals, in the order the certificate lists them. An empty list means the certificate is
    /// valid for any principal of its type. Bytes that are not valid UTF-8 read as U+FFFD;
    /// <see cref="RawPrincipals"/> holds them exactly.
    /// </summary>
    public ImmutableList<string> Principals { get; }


    /// <summary>Gets the principals' bytes exactly as the certificate carries them, in the same order as <see cref="Principals"/>.</summary>
    public ImmutableList<ReadOnlyMemory<byte>> RawPrincipals { get; }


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


    /// <summary>Gets the critical options, in the order the certificate lists them, which is sorted by name.</summary>
    public ImmutableList<SshCertificateOption> CriticalOptions { get; }


    /// <summary>Gets the extensions, in the order the certificate lists them, which is sorted by name.</summary>
    public ImmutableList<SshCertificateOption> Extensions { get; }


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

        var (keyType, rawData, comment) = SshLine.ParseLine(line, "OpenSSH certificate");
        var certificate = new SshCertificate(rawData, comment, null);
        if (certificate.KeyType != keyType) {
            throw new FormatException($"The line names key type '{keyType}' but its certificate is '{certificate.KeyType}'");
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
    /// key is malformed, or its critical options or extensions are not sorted by name or repeat a name.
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
    /// <exception cref="PlatformNotSupportedException">
    /// Thrown when the CA is an <c>ssh-mldsa44-ed25519</c> key and ML-DSA-44 is not available. See
    /// <see cref="SshPublicKey.Verify"/>.
    /// </exception>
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
        => SshLine.FormatLine(KeyType, _rawData, Comment);


    /// <summary>Releases <see cref="Key"/>, if there is one.</summary>
    public void Dispose()
        => Key?.Dispose();


    private static ImmutableList<ReadOnlyMemory<byte>> ReadPackedStrings(ReadOnlySpan<byte> packed)
    {
        var reader = new SshReader(packed);
        var values = ImmutableList.CreateBuilder<ReadOnlyMemory<byte>>();
        while (!reader.IsEmpty) {
            values.Add(reader.ReadString().ToArray());
        }

        return values.ToImmutable();
    }


    /// <summary>
    /// Reads options as <c>PROTOCOL.certkeys</c> lays them out, requiring them sorted by name bytes with no name
    /// repeated, as golang.org/x/crypto/ssh does. Their data is kept whatever its shape, as OpenSSH keeps it.
    /// </summary>
    private static ImmutableList<SshCertificateOption> ReadOptions(ReadOnlySpan<byte> packed, string kind)
    {
        var reader = new SshReader(packed);
        var options = ImmutableList.CreateBuilder<SshCertificateOption>();
        while (!reader.IsEmpty) {
            var option = new SshCertificateOption(reader.ReadString().ToArray(), reader.ReadString().ToArray());
            if (options.Count > 0 && option.RawName.Span.SequenceCompareTo(options[^1].RawName.Span) <= 0) {
                throw new FormatException($"The certificate's {kind}s must be sorted by name with no name repeated, but '{option.Name}' follows '{options[^1].Name}'");
            }

            options.Add(option);
        }

        return options.ToImmutable();
    }


    private static DateTimeOffset? GetTime(ulong unixSeconds, ulong unbounded)
        => unixSeconds == unbounded ? null : SshReader.ConvertFromUnixSeconds(unixSeconds);


    private readonly byte[] _rawData;
    private readonly byte[] _rawKeyId;
    private readonly int _signedLength;
}
