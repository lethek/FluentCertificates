using System.IO.Abstractions;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>
/// An immutable fluent API for loading certificates, keys, certificate signing requests and certificate
/// revocation lists from files, PEM text, bytes and directories, and for searching those, stores, certificates you
/// already hold and custom sources. Keys you hold and raw public keys can be added too.
/// </summary>
/// <remarks>
/// <para>
/// Add the inputs, then call a load method. Nothing is read until then, and each call reads the inputs again.
/// The format of an input is worked out from its content, so a wrong file extension or PEM label does not matter.
/// Each input is a source listed in <see cref="Sources"/>, and one equal to another is read once.
/// </para>
/// <para>
/// <see cref="FindCertificates"/> searches every source, and the certificate load methods read every source. The
/// key, signing request and revocation list load methods read only files, PEM text, data and directories, as stores,
/// held certificates and custom sources hold certificates only.
/// </para>
/// <para>
/// An input added with <c>AddFile</c>, <c>AddPem</c> or <c>AddData</c> is named, and must be readable. Every load
/// method throws if there is a named input in which nothing is recognised, even when the others hold what was asked
/// for. An input that holds something recognised but not wanted is passed over.
/// </para>
/// <para>
/// A file in a directory is skipped instead, and reported to the directory's
/// <see cref="CertificateDirectorySource.OnLoadFailure"/>, when it cannot be read, holds nothing recognised, needs
/// another password or holds a damaged block of the kind being loaded. A missing directory is reported too.
/// </para>
/// <para>
/// A password belongs to the input or directory it is given with, and is never printed.
/// </para>
/// </remarks>
public sealed partial record CertificateLoader
{
    /// <summary>Initializes a new instance of the <see cref="CertificateLoader"/> class.</summary>
    /// <param name="fileSystem">An <see cref="IFileSystem"/> to read files through, or null for the default.</param>
    public CertificateLoader(IFileSystem? fileSystem = null)
        => _fileSystem = fileSystem ?? new FileSystem();


    /// <summary>Adds a file in any supported format, whether binary or PEM text.</summary>
    /// <param name="path">The path of the file.</param>
    /// <param name="password">The password that protects what the file holds, or null if nothing does.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the file added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="path"/> is null.</exception>
    public CertificateLoader AddFile(string path, string? password = null)
    {
        ArgumentNullException.ThrowIfNull(path);
        return AddSource(new CertificateFileSource(path, password, _fileSystem));
    }


    /// <summary>Adds PEM text, holding any number of blocks.</summary>
    /// <param name="pem">The PEM text.</param>
    /// <param name="password">The password that protects what the text holds, or null if nothing does.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the text added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> is null.</exception>
    public CertificateLoader AddPem(string pem, string? password = null)
    {
        ArgumentNullException.ThrowIfNull(pem);
        return AddSource(new CertificatePemSource(pem, password, GetNextNumber<CertificatePemSource>(x => x.Number)));
    }


    /// <summary>Adds bytes in any supported format, whether binary or PEM text.</summary>
    /// <remarks>
    /// The array is not copied, so that no copy of a private key is left behind. Keep it unchanged until the last
    /// load method or search has run. The loader never changes it.
    /// </remarks>
    /// <param name="data">The bytes.</param>
    /// <param name="password">The password that protects what the bytes hold, or null if nothing does.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the bytes added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is null.</exception>
    public CertificateLoader AddData(byte[] data, string? password = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        return AddSource(new CertificateDataSource(data, password, GetNextNumber<CertificateDataSource>(x => x.Number)));
    }


    /// <summary>
    /// Adds keys the caller holds, public or private, each as a named source. The loader never disposes them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A private key is attached to its certificate like one from a file. <see cref="LoadKey(KeyAlgorithmFamily?)"/> and
    /// <see cref="LoadPrivateKey(KeyAlgorithmFamily?)"/> return a new instance, and throw
    /// <see cref="NotSupportedException"/> for a key that cannot be exported.
    /// </para>
    /// <para>
    /// A key that cannot be exported is attached as it is, where the platform allows that, and otherwise the certificate
    /// load throws <see cref="NotSupportedException"/>. The key storage flags do not apply to it.
    /// </para>
    /// </remarks>
    /// <param name="keys">The keys.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the keys added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="keys"/> or one of them is null.</exception>
    public CertificateLoader AddKeys(params IEnumerable<CertificateKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var loader = this;
        foreach (var key in keys) {
            ArgumentNullException.ThrowIfNull(key, nameof(keys));
            loader = loader.AddSource(new CertificateKeySource(key, loader.GetNextNumber<CertificateKeySource>(x => x.Number)));
        }
        return loader;
    }


    /// <summary>
    /// Adds a public key held as raw bytes, read as <see cref="KeyAlgorithm.ImportRawPublicKey"/> reads it.
    /// </summary>
    /// <remarks>
    /// The array is not copied, so keep it unchanged until the last load method or search has run. Certificate methods
    /// pass over the key.
    /// </remarks>
    /// <param name="data">The uncompressed point of an elliptic-curve key, or an ML-DSA public key.</param>
    /// <param name="algorithm">The algorithm the bytes are read as.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the key added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> or <paramref name="algorithm"/> is null.</exception>
    /// <exception cref="NotSupportedException">The family has no raw form.</exception>
    public CertificateLoader AddRawPublicKey(byte[] data, KeyAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(algorithm);
        RawKeys.ThrowIfNoRawForm(algorithm);
        return AddSource(new CertificateRawPublicKeySource(data, algorithm, GetNextNumber<CertificateRawPublicKeySource>(x => x.Number)));
    }


    /// <summary>
    /// What the load methods read: the named sources, the files of the directories and the sources that hold
    /// certificates only, in the order the sources were added, each source once however often it was added.
    /// Directories are listed as this is read.
    /// </summary>
    /// <exception cref="InvalidOperationException">No source was added.</exception>
    private IReadOnlyList<ReadRequest> GetInputs(CancellationToken cancellationToken = default)
    {
        if (Sources.IsEmpty) {
            throw new InvalidOperationException(
                "There is nothing to load. Add a source first, with a method such as AddFile, AddDirectory or AddStore.");
        }
        return Sources.Distinct()
            .SelectMany(x => x switch {
                CertificateDirectorySource directory => directory.CreateInputs(cancellationToken).Select(file => (ReadRequest)file),
                INamedSource named => [named.CreateInput()],
                _ => [new ReadRequest(null, x)]
            })
            .ToList();
    }


    /// <summary>
    /// Numbers a source that has no path, so that errors and results can tell the sources of its kind apart. One
    /// past the highest in use, so that no name is used twice after a source is removed.
    /// </summary>
    private int GetNextNumber<T>(Func<T, int> getNumber) where T : AbstractCertificateSource
        => Sources.OfType<T>().Select(getNumber).DefaultIfEmpty(0).Max() + 1;


    private readonly IFileSystem _fileSystem;
}
