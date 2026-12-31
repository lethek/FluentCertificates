namespace FluentCertificates.Internals;

/// <summary>An encoded key on offer to <see cref="KeyImporter"/>, classified but not yet loaded.</summary>
/// <param name="Encoding">The structure <paramref name="Der"/> is written in.</param>
/// <param name="Der">The encoded key.</param>
/// <param name="Family">The family its identifier names, or <see langword="null"/> if the library does not handle it.</param>
/// <param name="Oid">The algorithm identifier, where the structure carries one.</param>
internal readonly record struct KeyCandidate(KeyEncoding Encoding, byte[] Der, KeyAlgorithmFamily? Family, string? Oid = null)
{
    internal bool IsPrivate
        => Encoding is KeyEncoding.Pkcs8 or KeyEncoding.RsaPrivateKey or KeyEncoding.EcPrivateKey;
}
