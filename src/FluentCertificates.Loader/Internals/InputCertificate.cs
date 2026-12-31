using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>A certificate found in the inputs, and the private key found for it.</summary>
/// <param name="certificate">The certificate, which already carries its private key if a PFX supplied both.</param>
internal sealed class InputCertificate(X509Certificate2 certificate)
{
    internal X509Certificate2 Certificate { get; set; } = certificate;

    /// <summary>The key to attach, or <see langword="null"/> if no private key in the inputs belongs to the certificate.</summary>
    internal InputKey? Key { get; set; }

    internal bool HasPrivateKey => Key != null || Certificate.HasPrivateKey;
}
