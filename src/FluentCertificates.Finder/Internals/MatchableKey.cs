using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>A key and its public half, which is what a certificate it belongs to is found by.</summary>
internal readonly record struct MatchableKey(InputKey Key, byte[] PublicKey)
{
    /// <summary>Imports a key to find its public half.</summary>
    internal static MatchableKey Import(InputKey key)
    {
        //A key that cannot be copied comes with its public half already encoded
        var publicKeyInfo = key.Candidate.Der;
        if (key.Held is null) {
            using var imported = key.Import(null);
            publicKeyInfo = imported.ExportSubjectPublicKeyInfo();
        }
        //The key alone and not its algorithm identifier, which can be written in more than one way
        var publicKey = System.Security.Cryptography.X509Certificates.PublicKey
            .CreateFromSubjectPublicKeyInfo(publicKeyInfo, out _);
        return new(key, publicKey.EncodedKeyValue.RawData);
    }


    /// <summary>
    /// Reads the keys of one input, all or none, importing each one wanted, so that a file holding a key this platform
    /// cannot import is refused whole.
    /// </summary>
    /// <param name="item">The input.</param>
    /// <param name="publicKeys">What to do about public keys, which are not wanted unless said otherwise.</param>
    /// <returns>The keys wanted, which the caller clears.</returns>
    internal static List<MatchableKey> ReadAll(InputContents item, PublicKeys publicKeys = PublicKeys.Skip)
    {
        var found = new List<InputKey>();
        try {
            KeyReader.ReadKeys(item, found, publicKeys);
            var keys = found.ConvertAll(Import);
            found.Clear();
            return keys;

        } finally {
            found.ForEach(x => x.Clear());
        }
    }


    internal bool BelongsTo(X509Certificate2 cert)
        => BelongsTo(cert.GetPublicKey());


    /// <param name="publicKey">A certificate's public key, as <see cref="X509Certificate.GetPublicKey"/> gives it.</param>
    internal bool BelongsTo(byte[] publicKey)
        => publicKey.AsSpan().SequenceEqual(PublicKey) || IsCompressedFormOfKey(publicKey);


    /// <summary>
    /// Whether a certificate's public key is this elliptic-curve point compressed: its x coordinate alone, after a
    /// byte that says whether y is even (2) or odd (3). An imported key always gives both, after a 4.
    /// </summary>
    private bool IsCompressedFormOfKey(byte[] publicKey)
        => Key.Candidate.Family is KeyAlgorithmFamily.ECDsa or KeyAlgorithmFamily.ECDiffieHellman
            && publicKey.Length == PublicKey.Length / 2 + 1
            && PublicKey[0] == 4
            && publicKey[0] == (2 | (PublicKey[^1] & 1))
            && publicKey.AsSpan(1).SequenceEqual(PublicKey.AsSpan(1, publicKey.Length - 1));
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
    internal void Forget(FinderInput input)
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
