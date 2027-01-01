using System.Security.Cryptography;

using FluentCertificates.Internals;

namespace FluentCertificates;

public sealed partial record CertificateFinder
{
    /// <summary>Loads the key the inputs hold, whichever half of it is there.</summary>
    /// <remarks>
    /// <para>
    /// The private key is returned when both halves of one key are present, and
    /// <see cref="CertificateKey.HasPrivateKey"/> tells which was found. Certificates and anything else that is not a
    /// key are passed over, but a private key that cannot be read is not.
    /// </para>
    /// <para>
    /// Stores, held certificates and custom sources hold certificates only, so they are passed over.
    /// </para>
    /// <para>
    /// A PFX supplies its private keys only. They never enter a key store, so they can always be exported.
    /// </para>
    /// <para>
    /// A key added with <c>AddKeys</c> is returned as a new instance, which throws <see cref="NotSupportedException"/>
    /// if it cannot be exported.
    /// </para>
    /// </remarks>
    /// <param name="family">
    /// The family of key to load, or <see langword="null"/> to take it from the key. Keys of other families are passed
    /// over. Elliptic-curve keys are read as <see cref="KeyAlgorithmFamily.ECDsa"/> unless
    /// <see cref="KeyAlgorithmFamily.ECDiffieHellman"/> is given. With no family, the key is
    /// <see cref="KeyAlgorithmFamily.ECDiffieHellman"/> if any matching source says it is, as a held key or a raw
    /// public key can.
    /// </param>
    /// <returns>A new key, owned by the caller.</returns>
    /// <exception cref="InvalidOperationException">No source was added.</exception>
    /// <exception cref="CryptographicException">
    /// There is no such key, there are several that do not belong together, a named input cannot be read, or its
    /// password is missing or wrong.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// Thrown, possibly as a <see cref="PlatformNotSupportedException"/>, when this platform, target framework or
    /// library cannot handle the key.
    /// </exception>
    /// <exception cref="IOException">A named file cannot be read.</exception>
    public CertificateKey LoadKey(KeyAlgorithmFamily? family = null)
    {
        using var contents = FinderContents.Read(GetInputs());
        return SelectKey(contents, family, mustBePrivate: false);
    }


    /// <summary>Loads the private key the inputs hold, and throws if they hold none.</summary>
    /// <remarks>
    /// Everything else is as for <see cref="LoadKey(KeyAlgorithmFamily?)"/>, so a public key of a different pair is
    /// still refused.
    /// </remarks>
    /// <inheritdoc cref="LoadKey(KeyAlgorithmFamily?)"/>
    public CertificateKey LoadPrivateKey(KeyAlgorithmFamily? family = null)
    {
        using var contents = FinderContents.Read(GetInputs());
        return SelectKey(contents, family, mustBePrivate: true);
    }


    /// <summary>
    /// Loads the key the inputs hold, whichever half of it is there. Asynchronous
    /// <see cref="LoadKey(KeyAlgorithmFamily?)"/>.
    /// </summary>
    /// <param name="family"><inheritdoc cref="LoadKey(KeyAlgorithmFamily?)" path="/param[@name='family']/node()"/></param>
    /// <param name="cancellationToken">Cancels the load.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <inheritdoc cref="LoadKey(KeyAlgorithmFamily?)"/>
    public async ValueTask<CertificateKey> LoadKeyAsync(KeyAlgorithmFamily? family = null, CancellationToken cancellationToken = default)
    {
        using var contents = await FinderContents.ReadAsync(GetInputs(cancellationToken), cancellationToken).ConfigureAwait(false);
        return SelectKey(contents, family, mustBePrivate: false);
    }


    /// <summary>
    /// Loads the private key the inputs hold, and throws if they hold none. Asynchronous
    /// <see cref="LoadPrivateKey(KeyAlgorithmFamily?)"/>.
    /// </summary>
    /// <param name="family"><inheritdoc cref="LoadKey(KeyAlgorithmFamily?)" path="/param[@name='family']/node()"/></param>
    /// <param name="cancellationToken">Cancels the load.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <inheritdoc cref="LoadKey(KeyAlgorithmFamily?)"/>
    public async ValueTask<CertificateKey> LoadPrivateKeyAsync(KeyAlgorithmFamily? family = null, CancellationToken cancellationToken = default)
    {
        using var contents = await FinderContents.ReadAsync(GetInputs(cancellationToken), cancellationToken).ConfigureAwait(false);
        return SelectKey(contents, family, mustBePrivate: true);
    }


    private static CertificateKey SelectKey(FinderContents contents, KeyAlgorithmFamily? family, bool mustBePrivate)
    {
        var keys = new List<InputKey>();
        //A private key is still checked against whatever public keys can be decoded
        var publicKeys = mustBePrivate ? PublicKeys.Try : PublicKeys.Require;
        try {
            contents.ReadEach(item => {
                if (item.Input.SkipsFailures) {
                    return ReadDiscoveredKeys(item, mustBePrivate, publicKeys, keys);
                }
                KeyReader.ReadKeys(item, keys, publicKeys);
                return null;
            });

            var matches = keys.Where(x => family is null || KeyImporter.IsOfFamily(x.Candidate, family.Value)).ToList();
            var found = matches.Exists(x => x.IsPrivate || !mustBePrivate);
            var wanted = mustBePrivate ? "a private key" : "a key";
            if (!found && (family is null || keys.Count == 0)) {
                throw contents.CreateNotFoundException(wanted);
            }
            contents.ThrowIfAnyUnrecognised();
            if (!found) {
                throw new CryptographicException($"Expected {wanted} of the {family} family, but found only: {JoinKeys(keys)}.");
            }
            return ImportOne(matches, family);

        } finally {
            keys.ForEach(x => x.Clear());
        }
    }


    /// <summary>Reads the keys of one directory file, keeping none of them unless all of them can be read.</summary>
    /// <returns>What to report of the file, or null.</returns>
    private static Exception? ReadDiscoveredKeys(InputContents item, bool mustBePrivate, PublicKeys publicKeys, List<InputKey> keys)
    {
        var found = MatchableKey.ReadAll(item, publicKeys).ConvertAll(x => x.Key);
        keys.AddRange(found);
        return item.Input.GetFailureUnlessWanted(item.Contents, found.Exists(x => x.IsPrivate || !mustBePrivate));
    }


    /// <summary>Imports the one key that every match is a copy or half of.</summary>
    private static CertificateKey ImportOne(List<InputKey> matches, KeyAlgorithmFamily? family)
    {
        //Settled before importing, as a key this platform cannot import would otherwise hide the real mistake
        //An elliptic-curve key does not say what it is for, so a source that does decides for the rest
        var families = matches.Select(x => x.Candidate.Family)
            .Select(x => x == KeyAlgorithmFamily.ECDiffieHellman ? KeyAlgorithmFamily.ECDsa : x);
        if (families.Distinct().Count() > 1) {
            throw CreateUnrelatedException(matches);
        }
        if (matches.Exists(x => x.Candidate.Family == KeyAlgorithmFamily.ECDiffieHellman)) {
            family ??= KeyAlgorithmFamily.ECDiffieHellman;
        }

        var imported = new List<CertificateKey>();
        CertificateKey? chosen = null;
        try {
            foreach (var match in matches) {
                imported.Add(match.Import(family));
            }
            if (imported.Count > 1) {
                var publicKey = imported[0].ExportSubjectPublicKeyInfo();
                if (!imported.TrueForAll(x => x.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey))) {
                    throw CreateUnrelatedException(matches);
                }
            }
            return chosen = imported.Find(x => x.HasPrivateKey) ?? imported[0];

        } finally {
            foreach (var key in imported.Where(x => !ReferenceEquals(x, chosen))) {
                key.Dispose();
            }
        }
    }


    private static CryptographicException CreateUnrelatedException(List<InputKey> keys)
        => new($"Expected one key, but found several that do not belong together: {JoinKeys(keys)}.");


    private static string JoinKeys(List<InputKey> keys)
        => string.Join(", ", keys.Select(x => x.Describe()));
}
