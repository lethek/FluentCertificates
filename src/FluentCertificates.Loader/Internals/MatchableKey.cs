using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>A key and its public half, which is what a certificate it belongs to is found by.</summary>
internal readonly record struct MatchableKey(InputKey Key, byte[] PublicKey)
{
    /// <summary>Imports a key to find its public half.</summary>
    internal static MatchableKey Import(InputKey key)
    {
        using var imported = key.Import(null);
        //The key alone and not its algorithm identifier, which can be written in more than one way
        var publicKey = System.Security.Cryptography.X509Certificates.PublicKey
            .CreateFromSubjectPublicKeyInfo(imported.ExportSubjectPublicKeyInfo(), out _);
        return new(key, publicKey.EncodedKeyValue.RawData);
    }


    /// <summary>
    /// Reads the keys of one input, all or none, importing each one wanted, so that a file holding a key this platform
    /// cannot import is refused whole.
    /// </summary>
    /// <param name="item">The input.</param>
    /// <param name="withPublicKeys">Whether public keys are wanted as well as private ones.</param>
    /// <returns>The keys wanted, which the caller clears.</returns>
    internal static List<MatchableKey> ReadAll(InputContents item, bool withPublicKeys = false)
    {
        var found = new List<InputKey>();
        try {
            KeyReader.ReadKeys(item, found);
            var wanted = found.FindAll(x => withPublicKeys || x.Candidate.IsPrivate);
            var keys = wanted.ConvertAll(Import);
            found.RemoveAll(wanted.Contains);
            return keys;

        } finally {
            found.ForEach(x => x.Clear());
        }
    }


    internal bool BelongsTo(X509Certificate2 cert)
        => BelongsTo(cert.GetPublicKey());


    /// <param name="publicKey">A certificate's public key, as <see cref="X509Certificate.GetPublicKey"/> gives it.</param>
    internal bool BelongsTo(byte[] publicKey)
        => publicKey.AsSpan().SequenceEqual(PublicKey);
}
