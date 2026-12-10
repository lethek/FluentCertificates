namespace FluentCertificates;

/// <summary>
/// The fields of an OpenSSH certificate that decide whether a KRL revokes it: the plain public key it
/// certifies, its serial, its key ID and the public key of the CA that signed it.
/// </summary>
internal sealed record CertificateRevocationFields(byte[] PublicKeyBlob, ulong Serial, byte[] KeyId, byte[] CaBlob)
{
    /// <summary>Reads the fields from a certificate in SSH wire format, as <c>PROTOCOL.certkeys</c> lays it out.</summary>
    /// <exception cref="NotSupportedException">Thrown when the certificate's key type is unsupported.</exception>
    /// <exception cref="FormatException">Thrown when the certificate is malformed.</exception>
    public static CertificateRevocationFields Read(ReadOnlySpan<byte> certificate)
    {
        var reader = new SshReader(certificate);
        var certificateType = reader.ReadUtf8String();
        if (!certificateType.EndsWith(CertificateSuffix, StringComparison.Ordinal)) {
            throw new FormatException($"'{certificateType}' is not an OpenSSH certificate key type");
        }

        var keyType = certificateType[..^CertificateSuffix.Length];
        SshKeyTypes.ThrowIfUnsupported(keyType);
        reader.ReadString();

        //The plain key blob is the key type followed by the same fields the certificate carries after its nonce
        var publicKey = new SshWriter();
        publicKey.WriteString(keyType);
        var fieldCount = keyType == SshKeyTypes.Ed25519 ? 1 : 2;
        for (var i = 0; i < fieldCount; i++) {
            publicKey.WriteString(reader.ReadString());
        }

        var serial = reader.ReadUInt64();
        reader.ReadUInt32();
        var keyId = reader.ReadString().ToArray();
        reader.ReadString(); //principals
        reader.ReadUInt64(); //valid after
        reader.ReadUInt64(); //valid before
        reader.ReadString(); //critical options
        reader.ReadString(); //extensions
        reader.ReadString(); //reserved
        var caBlob = reader.ReadString().ToArray();

        return new CertificateRevocationFields(publicKey.GetBytes(), serial, keyId, caBlob);
    }


    private const string CertificateSuffix = "-cert-v01@openssh.com";
}
