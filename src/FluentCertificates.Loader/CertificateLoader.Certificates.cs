using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using FluentCertificates.Internals;

namespace FluentCertificates;

public sealed partial record CertificateLoader
{
    /// <summary>Sets how the private keys of loaded and found certificates are stored.</summary>
    /// <remarks>
    /// <para>
    /// The flags apply to every key the loader attaches to a certificate, whether it came from a PFX or not, except a held
    /// key that cannot be exported. A directory's <see cref="CertificateDirectorySource.KeyStorageFlags"/>, where set, apply in place of
    /// these to the keys it supplies. A store or held copy of a certificate that already has its private key is the one
    /// used, so neither these flags nor a key from another source apply to it. They do not affect
    /// <see cref="LoadKey(KeyAlgorithmFamily?)"/> and <see cref="LoadPrivateKey(KeyAlgorithmFamily?)"/>, whose keys
    /// never enter a key store.
    /// </para>
    /// <para>
    /// When none are set, Windows stores each key as <see cref="X509KeyStorageFlags.DefaultKeySet"/> does, because
    /// Windows TLS refuses a key held only in memory. This writes the key to disk until the certificate is disposed,
    /// and the key cannot be exported unless <see cref="X509KeyStorageFlags.Exportable"/> is set. On other platforms
    /// the key stays in memory.
    /// </para>
    /// <para>
    /// On Windows under .NET 8, where a PFX holds several private keys, TLS refuses all but the first of them unless
    /// <see cref="X509KeyStorageFlags.PersistKeySet"/> is set.
    /// </para>
    /// <para>
    /// <see cref="X509KeyStorageFlags.EphemeralKeySet"/> keeps the key in memory, and
    /// <see cref="X509KeyStorageFlags.PersistKeySet"/> leaves it in the key store after the certificate is disposed.
    /// <see cref="X509KeyStorageFlags.PersistKeySet"/> applies to every key in a PFX, including those of certificates
    /// that are not returned.
    /// </para>
    /// </remarks>
    /// <param name="flags">The key storage flags.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the flags set.</returns>
    public CertificateLoader SetKeyStorageFlags(X509KeyStorageFlags flags)
        => this with { KeyStorageFlags = flags };


    /// <summary>Loads one certificate, with its private key attached if one was supplied.</summary>
    /// <remarks>
    /// <para>
    /// A private key selects the certificate it belongs to, even when that certificate is not the leaf. A CA with its
    /// private key is therefore returned ahead of a leaf without one. With no private key, the leaf is chosen, meaning
    /// the certificate that issued none of the others. Issuers are recognised by name, and signatures are not checked.
    /// A certificate supplied twice counts once.
    /// </para>
    /// <para>
    /// Every source is read, and a private key from any of them is attached to its certificate from any of them. A
    /// certificate that already has a private key keeps it. A held certificate, or one from a custom source, is returned
    /// as a copy, and neither it nor a store is changed.
    /// The original is passed to the source's <see cref="AbstractCertificateSource.Release"/>, as is every certificate
    /// that is read and not returned, so certificates added with <c>AddCertificates</c> are never disposed.
    /// </para>
    /// <para>
    /// Certificates and private keys may be in the same input or separate ones, in any order. Public keys and anything
    /// else that is neither are passed over, but a certificate or private key that cannot be read is not. A private key
    /// in a directory that belongs to no certificate is passed over, but a named one is not.
    /// </para>
    /// <para>
    /// A store or a large directory usually holds several certificates that qualify, so use
    /// <see cref="FindCertificates"/> to pick one of them.
    /// </para>
    /// <para>
    /// On Windows the private key cannot be exported unless <see cref="X509KeyStorageFlags.Exportable"/> is set, and it
    /// is removed from the key store when the certificate is disposed. See <see cref="SetKeyStorageFlags"/>.
    /// </para>
    /// </remarks>
    /// <returns>A new certificate, owned by the caller.</returns>
    /// <exception cref="InvalidOperationException">No source was added.</exception>
    /// <exception cref="CryptographicException">
    /// There is no certificate, more than one could be meant, a named private key belongs to none of them, a named
    /// input cannot be read, or its password is missing or wrong.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// Thrown, possibly as a <see cref="PlatformNotSupportedException"/>, when this platform, target framework or
    /// library cannot handle a private key.
    /// </exception>
    /// <exception cref="ArgumentException">.NET does not accept the key storage flags.</exception>
    /// <exception cref="IOException">A named file cannot be read.</exception>
    public X509Certificate2 LoadCertificate()
    {
        using var contents = LoaderContents.Read(GetInputs(), filter: SourceFilter);
        return SelectCertificate(contents, mustHavePrivateKey: false);
    }


    /// <summary>Loads one certificate with its private key attached, and throws if no private key was supplied.</summary>
    /// <remarks>Everything else is as for <see cref="LoadCertificate"/>.</remarks>
    /// <inheritdoc cref="LoadCertificate"/>
    public X509Certificate2 LoadCertificateWithPrivateKey()
    {
        using var contents = LoaderContents.Read(GetInputs(), filter: SourceFilter);
        return SelectCertificate(contents, mustHavePrivateKey: true);
    }


    /// <summary>
    /// Loads every certificate, leaf first and then its issuers, with private keys attached to the certificates they
    /// match.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Where there are several leaves, each is followed by its own issuers, and those with a private key come first.
    /// A certificate supplied twice is returned once. Issuers are recognised by name, and signatures are not checked.
    /// </para>
    /// <para>
    /// Inputs and key storage are handled as for <see cref="LoadCertificate"/>.
    /// </para>
    /// </remarks>
    /// <returns>New certificates, owned by the caller.</returns>
    /// <exception cref="CryptographicException">
    /// There is no certificate, a named private key belongs to none of them, a named input cannot be read, or its
    /// password is missing or wrong.
    /// </exception>
    /// <inheritdoc cref="LoadCertificate"/>
    public X509Certificate2Collection LoadCertificates()
    {
        using var contents = LoaderContents.Read(GetInputs(), filter: SourceFilter);
        return SelectCertificates(contents);
    }


    /// <summary>
    /// Loads one certificate, with its private key attached if one was supplied. Asynchronous
    /// <see cref="LoadCertificate"/>.
    /// </summary>
    /// <param name="cancellationToken">Cancels the load.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <inheritdoc cref="LoadCertificate"/>
    public async ValueTask<X509Certificate2> LoadCertificateAsync(CancellationToken cancellationToken = default)
    {
        using var contents = await LoaderContents.ReadAsync(GetInputs(cancellationToken), cancellationToken, filter: SourceFilter).ConfigureAwait(false);
        return SelectCertificate(contents, mustHavePrivateKey: false);
    }


    /// <summary>
    /// Loads one certificate with its private key attached, and throws if no private key was supplied. Asynchronous
    /// <see cref="LoadCertificateWithPrivateKey"/>.
    /// </summary>
    /// <param name="cancellationToken">Cancels the load.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <inheritdoc cref="LoadCertificateWithPrivateKey"/>
    public async ValueTask<X509Certificate2> LoadCertificateWithPrivateKeyAsync(CancellationToken cancellationToken = default)
    {
        using var contents = await LoaderContents.ReadAsync(GetInputs(cancellationToken), cancellationToken, filter: SourceFilter).ConfigureAwait(false);
        return SelectCertificate(contents, mustHavePrivateKey: true);
    }


    /// <summary>
    /// Loads every certificate, leaf first and then its issuers, with private keys attached to the certificates they
    /// match. Asynchronous <see cref="LoadCertificates"/>.
    /// </summary>
    /// <param name="cancellationToken">Cancels the load.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <inheritdoc cref="LoadCertificates"/>
    public async ValueTask<X509Certificate2Collection> LoadCertificatesAsync(CancellationToken cancellationToken = default)
    {
        using var contents = await LoaderContents.ReadAsync(GetInputs(cancellationToken), cancellationToken, filter: SourceFilter).ConfigureAwait(false);
        return SelectCertificates(contents);
    }


    private X509KeyStorageFlags? KeyStorageFlags { get; init; }


    //No keys of a search, so that a source forwarding to a file or directory gathers its own as it does in a search
    private CertificateFilter SourceFilter => CertificateFilter.Empty.SetKeyStorageFlags(KeyStorageFlags);


    private X509Certificate2 SelectCertificate(LoaderContents contents, bool mustHavePrivateKey)
    {
        using var certs = CertificateSet.Read(contents, KeyStorageFlags, mustHavePrivateKey);
        return certs.TakeOne(mustHavePrivateKey);
    }


    private X509Certificate2Collection SelectCertificates(LoaderContents contents)
    {
        using var certs = CertificateSet.Read(contents, KeyStorageFlags);
        return certs.TakeAll();
    }
}
