using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using FluentCertificates.Internals;

namespace FluentCertificates;

public sealed partial record CertificateFinder
{
    /// <summary>Loads the one PKCS#10 certificate signing request the inputs hold.</summary>
    /// <remarks>
    /// <para>
    /// The signature is verified unless <see cref="CertificateRequestLoadOptions.SkipSignatureValidation"/>
    /// is passed, and requested extensions are discarded unless
    /// <see cref="CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions"/> is. Treat any that are
    /// loaded as untrusted input.
    /// </para>
    /// <para>
    /// Certificates, keys and anything else that is not a signing request are passed over, but a signing request that
    /// cannot be read is not. Stores, held certificates and custom sources are passed over too.
    /// </para>
    /// </remarks>
    /// <param name="options">Options controlling what is loaded and what is verified.</param>
    /// <returns>A CSR with a <see langword="null"/> <see cref="CertificateSigningRequest.SignatureGenerator"/>.</returns>
    /// <exception cref="InvalidOperationException">No source was added.</exception>
    /// <exception cref="CryptographicException">
    /// There is no signing request, there are several, a named input cannot be read, or its signature does not verify.
    /// </exception>
    /// <exception cref="NotSupportedException">This platform or target framework cannot handle the request.</exception>
    /// <exception cref="IOException">A named file cannot be read.</exception>
    public CertificateSigningRequest LoadCertificateSigningRequest(CertificateRequestLoadOptions options = CertificateRequestLoadOptions.Default)
    {
        using var contents = FinderContents.Read(GetInputs());
        return ReadCertificateSigningRequest(contents, options);
    }


    /// <summary>Loads the one certificate revocation list the inputs hold.</summary>
    /// <remarks>
    /// The signature is not checked. Call <see cref="CertificateRevocationList.VerifySignature"/> with the issuer's
    /// certificate to do that. Certificates, keys and anything else that is not a CRL are passed over, but a CRL that
    /// cannot be read is not. Stores, held certificates and custom sources are passed over too.
    /// </remarks>
    /// <returns>The CRL.</returns>
    /// <exception cref="InvalidOperationException">No source was added.</exception>
    /// <exception cref="CryptographicException">There is no CRL, there are several, or a named input cannot be read.</exception>
    /// <exception cref="IOException">A named file cannot be read.</exception>
    public CertificateRevocationList LoadCertificateRevocationList()
    {
        using var contents = FinderContents.Read(GetInputs());
        return ReadCertificateRevocationList(contents);
    }


    /// <summary>
    /// Loads the one PKCS#10 certificate signing request the inputs hold. Asynchronous
    /// <see cref="LoadCertificateSigningRequest"/>.
    /// </summary>
    /// <param name="options"><inheritdoc cref="LoadCertificateSigningRequest" path="/param[@name='options']/node()"/></param>
    /// <param name="cancellationToken">Cancels the load.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <inheritdoc cref="LoadCertificateSigningRequest"/>
    public async ValueTask<CertificateSigningRequest> LoadCertificateSigningRequestAsync(
        CertificateRequestLoadOptions options = CertificateRequestLoadOptions.Default,
        CancellationToken cancellationToken = default)
    {
        using var contents = await FinderContents.ReadAsync(GetInputs(cancellationToken), cancellationToken).ConfigureAwait(false);
        return ReadCertificateSigningRequest(contents, options);
    }


    /// <summary>
    /// Loads the one certificate revocation list the inputs hold. Asynchronous
    /// <see cref="LoadCertificateRevocationList"/>.
    /// </summary>
    /// <param name="cancellationToken">Cancels the load.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <inheritdoc cref="LoadCertificateRevocationList"/>
    public async ValueTask<CertificateRevocationList> LoadCertificateRevocationListAsync(CancellationToken cancellationToken = default)
    {
        using var contents = await FinderContents.ReadAsync(GetInputs(cancellationToken), cancellationToken).ConfigureAwait(false);
        return ReadCertificateRevocationList(contents);
    }


    private static CertificateSigningRequest ReadCertificateSigningRequest(FinderContents contents, CertificateRequestLoadOptions options)
        => ReadOne(contents, ContentKind.CertificateSigningRequest, "certificate signing request", ["CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"],
            der => CertificateSigningRequest.Load(der, options));


    private static CertificateRevocationList ReadCertificateRevocationList(FinderContents contents)
        => ReadOne(contents, ContentKind.CertificateRevocationList, "certificate revocation list", ["X509 CRL"],
            der => CertificateRevocationList.LoadWithoutCopy(der.AsSpan().ToArray()));


    /// <summary>
    /// Reads the only structure of a kind, and throws if there is not exactly one. Copies with the same bytes are one.
    /// </summary>
    /// <param name="contents">What the inputs hold.</param>
    /// <param name="kind">The kind to read.</param>
    /// <param name="what">What errors call that kind, with no article.</param>
    /// <param name="labels">The PEM labels that kind goes by. A block using one that is damaged or not recognised is an error, not something to pass over.</param>
    /// <param name="read">Reads the structure. Its argument is cleared afterwards, so the result must hold a copy.</param>
    private static T ReadOne<T>(FinderContents contents, ContentKind kind, string what, string[] labels, Func<byte[], T> read)
    {
        var found = new List<(FinderInput Input, byte[] Der, Func<T> Read)>();
        contents.ReadEach(item => {
            var own = new List<(FinderInput, byte[], Func<T>)>();
            foreach (var content in item.Contents) {
                if (content.Kind == kind) {
                    Func<T> load = () => item.Input.RunAndNameFailure(what, () => read(content.Der));
                    //A directory's is read now, so that the file is skipped if it cannot be
                    if (item.Input.SkipsFailures) {
                        var value = load();
                        load = () => value;
                    }
                    own.Add((item.Input, content.Der, load));
                } else if (content.Kind is ContentKind.Unknown or ContentKind.DamagedBlock && labels.Contains(content.Label)) {
                    throw item.Input.CreateUnreadableBlockException(content);
                }
            }
            found.AddRange(own);
            return item.Input.GetFailureUnlessWanted(item.Contents, own.Count > 0);
        });

        if (found.Count == 0) {
            throw contents.CreateNotFoundException($"a {what}");
        }
        contents.ThrowIfAnyUnrecognised();

        found = found.DistinctBy(x => Convert.ToHexString(x.Der)).ToList();
        switch (found) {
            case [var (_, _, load)]:
                return load();
            default:
                var counts = found.GroupBy(x => x.Input).Select(x => $"{x.Count()} in {x.Key.Name}");
                throw new CryptographicException($"Expected one {what}, but found several: {string.Join(", ", counts)}.");
        }
    }
}
