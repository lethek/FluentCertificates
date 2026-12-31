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


/// <summary>Private keys, and which of them is used for a certificate. Disposing this clears them.</summary>
internal sealed class KeyRing : IDisposable
{
    private readonly List<MatchableKey> _keys = [];


    internal bool IsEmpty => _keys.Count == 0;


    internal void AddRange(IEnumerable<MatchableKey> keys)
        => _keys.AddRange(keys);


    /// <summary>The key for a certificate: a named one over a directory's, and then the last added.</summary>
    /// <param name="publicKey">The certificate's public key, as <see cref="X509Certificate.GetPublicKey"/> gives it.</param>
    internal MatchableKey? Find(byte[] publicKey)
    {
        var index = _keys.FindLastIndex(x => !x.Key.Input.SkipsFailures && x.BelongsTo(publicKey));
        if (index < 0) {
            index = _keys.FindLastIndex(x => x.BelongsTo(publicKey));
        }
        return index < 0 ? null : _keys[index];
    }


    /// <summary>Clears and drops the keys of one input.</summary>
    internal void Forget(LoaderInput input)
    {
        foreach (var key in _keys.Where(x => x.Key.Input == input)) {
            key.Key.Clear();
        }
        _keys.RemoveAll(x => x.Key.Input == input);
    }


    public void Dispose()
    {
        _keys.ForEach(x => x.Key.Clear());
        _keys.Clear();
    }
}
