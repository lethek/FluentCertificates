using System.Collections.Frozen;
using System.IO.Abstractions;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>A certificate source reading certificate files from a directory.</summary>
/// <remarks>
/// A file that will not parse, a subdirectory that cannot be opened, and a directory that is not there
/// are all skipped rather than throwing. Set <see cref="OnLoadFailure"/> to learn of files that failed to
/// read or parse, and of a missing directory. Subdirectories that cannot be opened are skipped silently.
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
    /// <remarks>Narrows the supported extensions, never widens them, so <c>"*.txt"</c> finds nothing.</remarks>
    public string SearchPattern { get; init; } = "*";


    /// <summary>The file system this directory is read through.</summary>
    public IFileSystem FileSystem { get; init; }


    /// <summary>The one password covering every PKCS#12 file in this directory.</summary>
    /// <remarks>Redacted from <see cref="ToString"/>.</remarks>
    public string? Password { get; init; }


    /// <summary>The key storage flags every PKCS#12 file in this directory is loaded with.</summary>
    /// <remarks>
    /// Defaults to <see cref="X509KeyStorageFlags.DefaultKeySet"/>. On Windows, with
    /// <see cref="X509KeyStorageFlags.PersistKeySet"/>, each search leaves a stored key behind for every
    /// PKCS#12 key it loads, including those of certificates that don't match and are disposed. Flags the
    /// platform rejects make every PKCS#12 file be skipped and reported to <see cref="OnLoadFailure"/>.
    /// </remarks>
    public X509KeyStorageFlags KeyStorageFlags { get; init; } = X509KeyStorageFlags.DefaultKeySet;


    /// <summary>Called with the path and the exception each time this source skips what it cannot read.</summary>
    /// <remarks>An exception thrown here is not caught and will end the search.</remarks>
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
        builder.Append(", FileSystem = ").Append(FileSystem);
        builder.Append(", Password = ").Append(Password is null ? "null" : "***");
        builder.Append(", KeyStorageFlags = ").Append(KeyStorageFlags);
        builder.Append(", OnLoadFailure = ").Append(OnLoadFailure);
        return true;
    }


    /// <inheritdoc/>
    /// <remarks>Nothing is filtered natively: answering a predicate means parsing the file anyway.</remarks>
    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        => Load(GetCertificateFiles());


    /// <inheritdoc/>
    /// <remarks>The listing runs to completion before the first certificate is yielded.</remarks>
    protected override IEnumerable<CertificateBatch> EnumerateDescending(CertificateFilter filter)
        => Load(GetCertificateFiles().Reverse());


    /// <inheritdoc/>
    /// <remarks>The file reads are asynchronous; the directory listing stays synchronous.</remarks>
    protected override IAsyncEnumerable<CertificateBatch> EnumerateAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
        => LoadAsync(GetCertificateFiles(), cancellationToken);


    /// <inheritdoc/>
    protected override IAsyncEnumerable<CertificateBatch> EnumerateDescendingAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
        => LoadAsync(GetCertificateFiles().Reverse(), cancellationToken);


    /// <summary>The files whose extension names a format, paired with that format.</summary>
    private IEnumerable<(string Path, FileFormat Format)> GetCertificateFiles()
    {
        foreach (var path in ListFiles()) {
            if (FileFormats.TryGetValue(FileSystem.Path.GetExtension(path), out var format)) {
                yield return (path, format);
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


    private IEnumerable<CertificateBatch> Load(IEnumerable<(string Path, FileFormat Format)> files)
        => files.Select(x => new CertificateBatch(
            Load(x.Path, x.Format),
            FileSystem.Path.GetFullPath(x.Path)
        ));


    private async IAsyncEnumerable<CertificateBatch> LoadAsync(
        IEnumerable<(string Path, FileFormat Format)> files,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        foreach (var file in files) {
            yield return new CertificateBatch(
                await LoadAsync(file.Path, file.Format, cancellationToken).ConfigureAwait(false),
                FileSystem.Path.GetFullPath(file.Path)
            );
        }
    }


    private IEnumerable<X509Certificate2> Load(string path, FileFormat format)
    {
        try {
            return Parse(format, FileSystem.File.ReadAllBytes(path));
        } catch (Exception ex) {
            OnLoadFailure?.Invoke(path, ex);
            return [];
        }
    }


    private async ValueTask<IEnumerable<X509Certificate2>> LoadAsync(
        string path,
        FileFormat format,
        CancellationToken cancellationToken)
    {
        try {
            return Parse(format, await FileSystem.File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false));
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            //Cancellation is not an unreadable file: it must propagate rather than be reported and skipped
            OnLoadFailure?.Invoke(path, ex);
            return [];
        }
    }


    /// <summary>Turns a file's bytes into certificates, then clears them, since they may hold a private key.</summary>
    private X509Certificate2Collection Parse(FileFormat format, byte[] data)
    {
        try {
            return format switch {
                FileFormat.Pkcs12 => LoadPkcs12(data),
                FileFormat.Certificates or FileFormat.Pem => ReadByContent(data, mayBeEmpty: format == FileFormat.Pem),
                _ => throw new InvalidOperationException($"Unsupported file format: {format}.")
            };
        } finally {
            CryptographicOperations.ZeroMemory(data);
        }
    }


    /// <summary>
    /// Reads every certificate a file holds by what the file holds, not by what its name promised: these
    /// extensions are all used for both encodings and for each other's payloads.
    /// </summary>
    /// <remarks>
    /// Only PEM text called <c>.pem</c> or <c>.ca-bundle</c>, and a binary PKCS#7 bundle, may legitimately
    /// hold no certificates. Any other empty result is reported as a failure.
    /// </remarks>
    private X509Certificate2Collection ReadByContent(byte[] data, bool mayBeEmpty)
    {
        var contents = ContentReader.Read(data);
        var certs = new X509Certificate2Collection();
        try {
            foreach (var content in contents) {
                ReadContent(content, certs);
            }

            if (contents is [var only] && IsBinary(only)) {
                mayBeEmpty = only.Kind == ContentKind.CertificateBundle;
            }
            if (certs.Count == 0 && !mayBeEmpty) {
                throw new CryptographicException(
                    "The file holds no certificate in any encoding this source reads.");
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
            foreach (var content in contents) {
                CryptographicOperations.ZeroMemory(content.Der);
            }
        }
    }


    /// <summary>
    /// Reads the certificates out of one structure, passing over a PEM block that holds none unless it is
    /// labelled <c>CERTIFICATE</c>. That label, like a binary file, promises one, so failing to read it is
    /// an error. A block that is not valid PEM has nothing to read, and is passed over whatever its label.
    /// </summary>
    private void ReadContent(Content content, X509Certificate2Collection certs)
    {
        if (content.Kind == ContentKind.DamagedBlock) {
            return;
        }
        if (content.Kind == ContentKind.CertificateBundle) {
            certs.AddRange(DecodePkcs7(content.Der));
        } else if (content.Kind == ContentKind.Pkcs12) {
            certs.AddRange(LoadPkcs12(content.Der));
        } else if (content.Label == "CERTIFICATE" || IsBinary(content)) {
            certs.Add(CertTools.LoadCertificate(content.Der));
        }
    }


    /// <summary>Whether content is a whole binary file. A key encrypted by OpenSSL's own method has no label either.</summary>
    private static bool IsBinary(Content content)
        => content.Label is null && content.Kind != ContentKind.LegacyEncryptedPrivateKey;


    private X509Certificate2Collection LoadPkcs12(byte[] data)
        => CertTools.LoadPkcs12Collection(data, Password, KeyStorageFlags);


    /// <summary>Reads the certificates out of a DER-encoded PKCS#7 bundle.</summary>
    private static X509Certificate2Collection DecodePkcs7(byte[] der)
    {
        var cms = new SignedCms();
        cms.Decode(der);
        return cms.Certificates;
    }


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


    /// <summary>Every file extension this source reads, each naming how that extension is read.</summary>
    internal static readonly FrozenDictionary<string, FileFormat> FileFormats =
        new Dictionary<string, FileFormat> {
            [".crt"] = FileFormat.Certificates,
            [".cer"] = FileFormat.Certificates,
            [".der"] = FileFormat.Certificates,
            [".p7b"] = FileFormat.Certificates,
            [".p7c"] = FileFormat.Certificates,
            [".pfx"] = FileFormat.Pkcs12,
            [".p12"] = FileFormat.Pkcs12,
            [".pkcs12"] = FileFormat.Pkcs12,
            [".pem"] = FileFormat.Pem,
            [".ca-bundle"] = FileFormat.Pem
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);


    /// <summary>How an extension is read; its encoding and payload are read from the file itself.</summary>
    internal enum FileFormat
    {
        /// <summary>An extension naming certificates outright, so a file holding none is reported.</summary>
        Certificates,

        /// <summary>A PKCS#12 container, which needs <see cref="Password"/> when one protects it.</summary>
        Pkcs12,

        /// <summary>An extension that may name a file holding no certificates at all, such as a key.</summary>
        Pem
    }
}
