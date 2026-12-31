using System.Collections.Frozen;
using System.Collections.Immutable;
using System.IO.Abstractions;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>A certificate source reading certificate files from a directory.</summary>
/// <remarks>
/// A file that will not parse, a subdirectory that cannot be opened, and a directory that is not there
/// are all skipped rather than throwing, by a search and by the load methods of <see cref="CertificateLoader"/>. Set
/// <see cref="OnLoadFailure"/> to learn of files that failed to read or parse, and of a missing directory.
/// Subdirectories that cannot be opened are skipped silently.
/// </remarks>
public sealed record CertificateDirectorySource : AbstractCertificateSource
{
    /// <summary>Initializes a new instance of the <see cref="CertificateDirectorySource"/> class.</summary>
    /// <param name="path">The directory containing certificates.</param>
    /// <param name="recurse">Whether to search subdirectories.</param>
    /// <param name="fileSystem">The file system to read through; <see langword="null"/> uses the real one.</param>
    public CertificateDirectorySource(string path, bool recurse = false, IFileSystem? fileSystem = null)
    {
        Path = path;
        Recurse = recurse;
        FileSystem = fileSystem ?? new FileSystem();
    }


    /// <summary>The file system path to the directory containing certificates.</summary>
    public string Path { get; init; }


    /// <summary>Whether subdirectories are searched.</summary>
    public bool Recurse { get; init; }


    /// <summary>
    /// Which file names to read, matched the way <see cref="System.IO.Directory.EnumerateFiles(string,string)"/>
    /// matches them. Defaults to <c>"*"</c>, every file.
    /// </summary>
    /// <remarks>Narrows the <see cref="Extensions"/> read, never widens them, so by default <c>"*.txt"</c> finds nothing.</remarks>
    public string SearchPattern { get; init; } = "*";


    /// <summary>
    /// The file extensions to read, each with its leading dot, or <see langword="null"/> to read the default ones:
    /// <c>.crt</c>, <c>.cer</c>, <c>.der</c>, <c>.pem</c>, <c>.ca-bundle</c>, <c>.pfx</c>, <c>.p12</c>,
    /// <c>.pkcs12</c>, <c>.p7b</c>, <c>.p7c</c>, <c>.key</c>, <c>.p8</c>, <c>.csr</c> and <c>.crl</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A list replaces the default one, and no file with another extension is opened. Extensions are compared without
    /// regard to case, and two lists holding the same ones are equal in any order.
    /// </para>
    /// <para>
    /// Every file is read by its content. One with an extension that is not a default one may hold no certificate
    /// without being reported. It is still reported when nothing in it is recognised, or something being read for is
    /// damaged. A default extension named in the list is reported as it is without one.
    /// </para>
    /// </remarks>
    public ImmutableHashSet<string>? Extensions {
        get => _extensions?.Values;
        init => _extensions = value is null ? null : new(value);
    }


    //Wrapped, as a record compares its fields and a set compares by reference
    private readonly ExtensionSet? _extensions;


    /// <summary>The file system this directory is read through.</summary>
    public IFileSystem FileSystem { get; init; }


    /// <summary>The one password covering every PKCS#12 file and encrypted private key in this directory.</summary>
    /// <remarks>Redacted from <see cref="ToString"/>.</remarks>
    public string? Password { get; init; }


    /// <summary>
    /// The key storage flags for the private keys this directory supplies, or <see langword="null"/> to use those
    /// set with <see cref="CertificateLoader.SetKeyStorageFlags"/>.
    /// </summary>
    /// <remarks>
    /// Where neither is set, a PKCS#12 file is loaded with <see cref="X509KeyStorageFlags.DefaultKeySet"/>, and a key
    /// from a PEM or DER file is stored as <see cref="CertificateLoader.SetKeyStorageFlags"/> describes. On Windows,
    /// with <see cref="X509KeyStorageFlags.PersistKeySet"/>, each search leaves a stored key behind for every private
    /// key it loads, including those of certificates that don't match and are disposed. Flags the platform rejects
    /// make every PKCS#12 file be skipped and reported to <see cref="OnLoadFailure"/>.
    /// </remarks>
    public X509KeyStorageFlags? KeyStorageFlags { get; init; }


    /// <summary>Called with the path and the exception each time this source skips what it cannot read.</summary>
    /// <remarks>An exception thrown here is not caught and will end the load or search.</remarks>
    public Action<string, Exception>? OnLoadFailure { get; init; }


    /// <inheritdoc/>
    public override string Kind => "Directory";


    /// <summary>
    /// Prints every property, with <see cref="Password"/> redacted. Hand-written, so a property added to
    /// this record has to be added here too.
    /// </summary>
    /// <param name="builder">Receives the printed members.</param>
    /// <returns>Always <see langword="true"/>.</returns>
    protected override bool PrintMembers(StringBuilder builder)
    {
        base.PrintMembers(builder);
        builder.Append(", Path = ").Append(Path);
        builder.Append(", Recurse = ").Append(Recurse);
        builder.Append(", SearchPattern = ").Append(SearchPattern);
        builder.Append(", Extensions = ").Append(_extensions?.ToString() ?? "null");
        builder.Append(", FileSystem = ").Append(FileSystem);
        builder.Append(", Password = ").Append(Password is null ? "null" : "***");
        builder.Append(", KeyStorageFlags = ").Append(KeyStorageFlags?.ToString() ?? "null");
        builder.Append(", OnLoadFailure = ").Append(OnLoadFailure);
        return true;
    }


    /// <inheritdoc/>
    /// <remarks>Nothing is filtered natively: answering a predicate means parsing the file anyway.</remarks>
    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        => Load(filter, descending: false);


    /// <inheritdoc/>
    /// <remarks>The listing runs to completion before the first certificate is yielded.</remarks>
    protected override IEnumerable<CertificateBatch> EnumerateDescending(CertificateFilter filter)
        => Load(filter, descending: true);


    /// <inheritdoc/>
    /// <remarks>The file reads are asynchronous; the directory listing stays synchronous.</remarks>
    protected override IAsyncEnumerable<CertificateBatch> EnumerateAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
        => LoadAsync(filter, descending: false, cancellationToken);


    /// <inheritdoc/>
    protected override IAsyncEnumerable<CertificateBatch> EnumerateDescendingAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
        => LoadAsync(filter, descending: true, cancellationToken);


    /// <summary>One input for each file this source reads.</summary>
    internal IEnumerable<LoaderInput> CreateInputs(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        foreach (var file in GetCertificateFiles()) {
            cancellationToken.ThrowIfCancellationRequested();
            yield return new DiscoveredFileInput(this, file.Path, file.Format);
        }
    }


    /// <summary>The files whose extension is one to read, paired with what it promises.</summary>
    private IEnumerable<(string Path, FileFormat Format)> GetCertificateFiles()
    {
        foreach (var path in ListFiles()) {
            var extension = FileSystem.Path.GetExtension(path);
            if (Extensions?.Contains(extension) ?? FileFormats.ContainsKey(extension)) {
                yield return (path, FileFormats.GetValueOrDefault(extension, FileFormat.Anything));
            }
        }
    }


    /// <summary>Lists the files to read, or nothing at all when the directory cannot be listed.</summary>
    /// <remarks>An unopenable root needs no guard here: IgnoreInaccessible covers the root of the scan
    /// too.</remarks>
    private IEnumerable<string> ListFiles()
    {
        try {
            return FileSystem.Directory.EnumerateFiles(Path, SearchPattern, ListingOptions);
        } catch (DirectoryNotFoundException ex) {
            OnLoadFailure?.Invoke(Path, ex);
            return [];
        }
    }


    /// <summary>The flags a PKCS#12 file is loaded with, this directory's own coming first.</summary>
    internal X509KeyStorageFlags GetPkcs12Flags(X509KeyStorageFlags? loaderFlags)
        => KeyStorageFlags ?? loaderFlags ?? X509KeyStorageFlags.DefaultKeySet;


    private IEnumerable<CertificateBatch> Load(CertificateFilter filter, bool descending)
    {
        using var own = SearchKeys.Join(filter, this, out var keys);
        keys.Gather();
        var files = keys.GetFiles(this);
        foreach (var file in descending ? files.Reverse() : files) {
            yield return new CertificateBatch(
                Load(file, GetPkcs12Flags(filter.KeyStorageFlags)),
                FileSystem.Path.GetFullPath(file.Name)
            ) { KeyAttacher = keys.AttachKey };
        }
    }


    private async IAsyncEnumerable<CertificateBatch> LoadAsync(
        CertificateFilter filter,
        bool descending,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        using var own = SearchKeys.Join(filter, this, out var keys);
        await keys.GatherAsync(cancellationToken).ConfigureAwait(false);
        var files = keys.GetFiles(this);
        foreach (var file in descending ? files.Reverse() : files) {
            yield return new CertificateBatch(
                await LoadAsync(file, GetPkcs12Flags(filter.KeyStorageFlags), cancellationToken).ConfigureAwait(false),
                FileSystem.Path.GetFullPath(file.Name)
            ) { KeyAttacher = keys.AttachKey };
        }
    }


    private IEnumerable<X509Certificate2> Load(DiscoveredFileInput file, X509KeyStorageFlags flags)
    {
        try {
            return Parse(file.Format, FileSystem.File.ReadAllBytes(file.Name), flags);
        } catch (Exception ex) {
            file.Report(ex);
            return [];
        }
    }


    private async ValueTask<IEnumerable<X509Certificate2>> LoadAsync(
        DiscoveredFileInput file,
        X509KeyStorageFlags flags,
        CancellationToken cancellationToken)
    {
        try {
            return Parse(file.Format, await FileSystem.File.ReadAllBytesAsync(file.Name, cancellationToken).ConfigureAwait(false), flags);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            //Cancellation is not an unreadable file: it must propagate rather than be reported and skipped
            file.Report(ex);
            return [];
        }
    }


    /// <summary>
    /// Reads every certificate a file holds, then clears its bytes, since they may hold a private key. Only the
    /// content decides how it is read, since every extension is used for each other's encodings and payloads.
    /// </summary>
    /// <remarks>See <see cref="MayHoldNoCertificate"/> for which empty results are reported as a failure.</remarks>
    private X509Certificate2Collection Parse(FileFormat format, byte[] data, X509KeyStorageFlags flags)
    {
        List<Content> contents = [];
        var certs = new X509Certificate2Collection();
        try {
            contents = ContentReader.Read(data);
            foreach (var content in contents) {
                certs.AddRange(ReadContent(content, flags));
            }

            if (certs.Count == 0 && !MayHoldNoCertificate(contents, format)) {
                throw CreateNoCertificateException();
            }
            return certs;

        } catch {
            //This batch never reaches its caller, so nothing else can release what was read before the bad
            //block. Unobservable from a test, so a mutation run reports the loop below as a survivor.
            foreach (var cert in certs) {
                cert.Dispose();
            }
            throw;

        } finally {
            CryptographicOperations.ZeroMemory(data);
            foreach (var content in contents) {
                CryptographicOperations.ZeroMemory(content.Der);
            }
        }
    }


    /// <summary>
    /// Reads the certificates out of one structure, passing over one of another kind. What counts as an
    /// error has to match what is refused of a named input, so that the two accept the same files.
    /// </summary>
    internal X509Certificate2Collection ReadContent(Content content, X509KeyStorageFlags flags)
    {
        if (content.IsUnreadableCertificate) {
            throw new CryptographicException($"The {content.AddLine($"{content.Label} block")} is damaged or not in a format that can be read.");
        }
        try {
            return content.Kind switch {
                ContentKind.Certificate => [CertTools.LoadCertificate(content.Der)],
                ContentKind.CertificateBundle => CertTools.LoadPkcs7Collection(content.Der),
                ContentKind.Pkcs12 => CertTools.LoadPkcs12Collection(content.Der, Password, flags),
                _ => []
            };
        } catch (CryptographicException ex) when (content.Line != null) {
            throw new CryptographicException($"Could not read the {content.AddLine($"{content.Label} block")}: {ex.Message}", ex);
        }
    }


    /// <summary>
    /// Whether a file holding no certificate is as it should be. PEM text called <c>.pem</c> or <c>.ca-bundle</c>,
    /// a binary PKCS#7 bundle, and anything recognised under an extension that promises no certificate may
    /// legitimately hold none.
    /// </summary>
    internal static bool MayHoldNoCertificate(IReadOnlyList<Content> contents, FileFormat format)
    {
        if (format == FileFormat.Anything) {
            return !contents.All(x => x is { Kind: ContentKind.Unknown, Label: null });
        }
        return contents.Any(IsBinary)
            ? contents.All(x => x.Kind == ContentKind.CertificateBundle)
            : format == FileFormat.Pem;
    }


    internal static CryptographicException CreateNoCertificateException()
        => new("The file holds no certificate in any encoding this source reads.");


    /// <summary>Whether content is a whole binary file. A key encrypted by OpenSSL's own method has no label either.</summary>
    private static bool IsBinary(Content content)
        => content.Label is null && content.Kind != ContentKind.LegacyEncryptedPrivateKey;


    /// <summary>
    /// Matches the <see cref="SearchOption"/> overload of <c>EnumerateFiles</c>, save for
    /// <see cref="EnumerationOptions.IgnoreInaccessible"/>: that overload aborts a recursive scan at the
    /// first subdirectory it cannot open.
    /// </summary>
    private EnumerationOptions ListingOptions => new() {
        RecurseSubdirectories = Recurse,
        IgnoreInaccessible = true,
        //Hidden and system files are certificates like any other, and the default here would skip them
        AttributesToSkip = 0,
        MatchType = MatchType.Win32
    };


    /// <summary>The file extensions read by default, each with what it promises.</summary>
    internal static readonly FrozenDictionary<string, FileFormat> FileFormats =
        new Dictionary<string, FileFormat> {
            [".crt"] = FileFormat.Certificates,
            [".cer"] = FileFormat.Certificates,
            [".der"] = FileFormat.Certificates,
            [".p7b"] = FileFormat.Certificates,
            [".p7c"] = FileFormat.Certificates,
            [".pfx"] = FileFormat.Certificates,
            [".p12"] = FileFormat.Certificates,
            [".pkcs12"] = FileFormat.Certificates,
            [".pem"] = FileFormat.Pem,
            [".ca-bundle"] = FileFormat.Pem,
            [".key"] = FileFormat.Anything,
            [".p8"] = FileFormat.Anything,
            [".csr"] = FileFormat.Anything,
            [".crl"] = FileFormat.Anything
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
}
