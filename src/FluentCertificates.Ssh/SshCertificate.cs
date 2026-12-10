namespace FluentCertificates;

/// <summary>
/// An OpenSSH certificate, as specified in OpenSSH's <c>PROTOCOL.certkeys</c>, together with the key pair it
/// certifies when <see cref="SshCertificateBuilder"/> generated one.
/// </summary>
/// <remarks>
/// Disposing the certificate disposes <see cref="Key"/>. A certificate issued for a public key the caller
/// supplied has no <see cref="Key"/>, and disposing it does nothing.
/// </remarks>
public sealed class SshCertificate : IDisposable
{
    internal SshCertificate(string keyType, byte[] rawData, SshKey? key)
    {
        KeyType = keyType;
        _rawData = rawData;
        Key = key;
    }


    /// <summary>Gets the certificate key type, such as <c>ssh-ed25519-cert-v01@openssh.com</c>.</summary>
    public string KeyType { get; }


    /// <summary>Gets the certificate in SSH wire format: the bytes a <c>-cert.pub</c> line carries in base64.</summary>
    public ReadOnlyMemory<byte> RawData => _rawData;


    /// <summary>
    /// Gets the key pair <see cref="SshCertificateBuilder"/> generated for this certificate, or
    /// <see langword="null"/> if the certificate was issued for a public key the caller supplied. This
    /// certificate owns the key and disposes it.
    /// </summary>
    public SshKey? Key { get; }


    /// <summary>Formats the certificate as a <c>-cert.pub</c> line: <c>&lt;type&gt; &lt;base64&gt;</c>.</summary>
    public override string ToString()
        => KeyType + " " + Convert.ToBase64String(_rawData);


    /// <summary>Releases <see cref="Key"/>, if there is one.</summary>
    public void Dispose()
        => Key?.Dispose();


    private readonly byte[] _rawData;
}
