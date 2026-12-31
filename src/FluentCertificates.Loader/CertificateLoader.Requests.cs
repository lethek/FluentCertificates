using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using FluentCertificates.Internals;

namespace FluentCertificates;

public sealed partial record CertificateLoader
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
    /// cannot be read is not.
    /// </para>
    /// </remarks>
    /// <param name="options">Options controlling what is loaded and what is verified.</param>
    /// <returns>A CSR with a <see langword="null"/> <see cref="CertificateSigningRequest.SignatureGenerator"/>.</returns>
    /// <exception cref="InvalidOperationException">No input was added.</exception>
    /// <exception cref="CryptographicException">
    /// There is no signing request, there are several, something cannot be read, or the signature does not verify.
    /// </exception>
    /// <exception cref="NotSupportedException">This platform or target framework cannot handle the request.</exception>
    /// <exception cref="IOException">A file cannot be read.</exception>
    public CertificateSigningRequest LoadCertificateSigningRequest(CertificateRequestLoadOptions options = CertificateRequestLoadOptions.Default)
    {
        using var contents = LoaderContents.Read(Inputs);
        return ReadCertificateSigningRequest(contents, options);
    }


    /// <summary>Loads the one certificate revocation list the inputs hold.</summary>
    /// <remarks>
    /// The signature is not checked. Call <see cref="CertificateRevocationList.VerifySignature"/> with the issuer's
    /// certificate to do that. Certificates, keys and anything else that is not a CRL are passed over, but a CRL that
    /// cannot be read is not.
    /// </remarks>
    /// <returns>The CRL.</returns>
    /// <exception cref="InvalidOperationException">No input was added.</exception>
    /// <exception cref="CryptographicException">There is no CRL, there are several, or something cannot be read.</exception>
    /// <exception cref="IOException">A file cannot be read.</exception>
    public CertificateRevocationList LoadCertificateRevocationList()
    {
        using var contents = LoaderContents.Read(Inputs);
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
        using var contents = await LoaderContents.ReadAsync(Inputs, cancellationToken).ConfigureAwait(false);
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
        using var contents = await LoaderContents.ReadAsync(Inputs, cancellationToken).ConfigureAwait(false);
        return ReadCertificateRevocationList(contents);
    }


    private static CertificateSigningRequest ReadCertificateSigningRequest(LoaderContents contents, CertificateRequestLoadOptions options)
        => ReadOne(contents, ContentKind.CertificateSigningRequest, "certificate signing request", ["CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"],
            der => CertificateSigningRequest.Load(der, options));


    private static CertificateRevocationList ReadCertificateRevocationList(LoaderContents contents)
        => ReadOne(contents, ContentKind.CertificateRevocationList, "certificate revocation list", ["X509 CRL"],
            der => CertificateRevocationList.LoadWithoutCopy(der.AsSpan().ToArray()));


    /// <summary>Reads the only structure of a kind, and throws if there is not exactly one.</summary>
    /// <param name="contents">What the inputs hold.</param>
    /// <param name="kind">The kind to read.</param>
    /// <param name="what">What errors call that kind, with no article.</param>
    /// <param name="labels">The PEM labels that kind goes by. A block using one that is damaged or not recognised is an error, not something to pass over.</param>
    /// <param name="read">Reads the structure. Its argument is cleared afterwards, so the result must hold a copy.</param>
    private static T ReadOne<T>(LoaderContents contents, ContentKind kind, string what, string[] labels, Func<byte[], T> read)
    {
        var found = new List<(LoaderInput Input, byte[] Der)>();
        foreach (var item in contents.Items) {
            foreach (var content in item.Contents) {
                if (content.Kind == kind) {
                    found.Add((item.Input, content.Der));
                } else if (content.Kind is ContentKind.Unknown or ContentKind.DamagedBlock && labels.Contains(content.Label)) {
                    throw item.Input.CreateUnreadableBlockException(content);
                }
            }
        }

        if (found.Count == 0) {
            throw contents.CreateNotFoundException($"a {what}");
        }
        contents.ThrowIfAnyUnrecognised();

        switch (found) {
            case [var (input, der)]:
                return input.RunAndNameFailure(what, () => read(der));
            default:
                var counts = found.GroupBy(x => x.Input).Select(x => $"{x.Count()} in {x.Key.Name}");
                throw new CryptographicException($"Expected one {what}, but found several: {string.Join(", ", counts)}.");
        }
    }
}
