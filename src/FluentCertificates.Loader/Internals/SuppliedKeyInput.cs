using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>
/// An input that is one key already made out, so there is nothing to recognise or decrypt. Its content says only which
/// half of the key it is.
/// </summary>
internal abstract class SuppliedKeyInput(string name) : LoaderInput(name, password: null)
{
    /// <returns>The key, whose buffer the caller clears.</returns>
    internal abstract InputKey CreateKey();


    internal override List<Content> ReadContents()
    {
        var key = CreateKey();
        key.Clear();
        return [new Content(key.IsPrivate ? ContentKind.PrivateKey : ContentKind.PublicKey, [])];
    }


    /// <summary>A key described by its family, which its encoding may not say.</summary>
    protected InputKey CreateKey(KeyEncoding encoding, byte[] der, KeyAlgorithmFamily family, CertificateKey? held = null)
        => new(this, new KeyCandidate(encoding, der, family), held);
}


/// <summary>A key the caller holds, which is never disposed here.</summary>
internal sealed class HeldKeyInput(string name, CertificateKey key) : SuppliedKeyInput(name)
{
    /// <remarks>One that cannot be exported is kept as it is, with its public half.</remarks>
    internal override InputKey CreateKey()
        => RunAndNameFailure("key", () => {
            byte[]? pkcs8 = null;
            try {
                pkcs8 = key.ExportPkcs8PrivateKey();
            } catch (CryptographicException) {
                //A public key, or a private one that may not leave where it is
            } catch (NotSupportedException) { }

            if (pkcs8 != null) {
                return CreateKey(KeyEncoding.Pkcs8, pkcs8, key.Family);
            }
            return CreateKey(KeyEncoding.SubjectPublicKeyInfo, key.ExportSubjectPublicKeyInfo(), key.Family,
                key.HasPrivateKey ? key : null);
        });
}


/// <summary>A public key held as raw bytes.</summary>
internal sealed class RawPublicKeyInput(string name, byte[] data, KeyAlgorithm algorithm) : SuppliedKeyInput(name)
{
    internal override InputKey CreateKey()
        => RunAndNameFailure("public key", () => {
            using var key = RawKeys.ImportPublicKey(algorithm, data);
            return CreateKey(KeyEncoding.SubjectPublicKeyInfo, key.ExportSubjectPublicKeyInfo(), algorithm.Family);
        });
}
