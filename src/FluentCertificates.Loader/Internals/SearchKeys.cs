using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>
/// The private keys held by the files and directories of one search, gathered when the first of them is reached.
/// Disposing this clears them.
/// </summary>
internal sealed class SearchKeys(IEnumerable<AbstractCertificateSource> sources, X509KeyStorageFlags? flags) : IDisposable
{
    private readonly List<AbstractCertificateSource> _sources = sources.Where(x => x is INamedSource or CertificateDirectorySource).Distinct().ToList();
    private readonly Dictionary<CertificateDirectorySource, List<DiscoveredFileInput>> _files = [];
    private List<(InputKey Key, byte[] PublicKey)> _keys = [];
    private bool _gathered;


    /// <summary>
    /// Returns null if <paramref name="filter"/> comes from a search that <paramref name="source"/> is part of.
    /// Otherwise the source is being searched alone, and the caller owns what is returned.
    /// </summary>
    internal static SearchKeys? CreateUnlessPartOf(CertificateFilter filter, AbstractCertificateSource source)
        => filter.SearchKeys?._sources.Contains(source) == true ? null : new([source], filter.KeyStorageFlags);


    /// <summary>Reads every file and directory for its private keys, the first time only.</summary>
    internal void Gather()
    {
        if (_gathered) {
            return;
        }
        foreach (var input in ListInputs()) {
            using var contents = LoaderContents.Read([input]);
            Add(input, contents);
        }
        Complete();
    }


    /// <summary>The asynchronous counterpart of <see cref="Gather"/>.</summary>
    internal async ValueTask GatherAsync(CancellationToken cancellationToken)
    {
        if (_gathered) {
            return;
        }
        foreach (var input in ListInputs()) {
            using var contents = await LoaderContents.ReadAsync([input], cancellationToken).ConfigureAwait(false);
            Add(input, contents);
        }
        Complete();
    }


    /// <summary>
    /// The files of a directory, which is listed the first time only. Gathering drops those that cannot be read.
    /// </summary>
    internal IReadOnlyList<DiscoveredFileInput> GetFiles(CertificateDirectorySource directory)
    {
        if (!_files.TryGetValue(directory, out var files)) {
            _files[directory] = files = directory.CreateInputs().Cast<DiscoveredFileInput>().ToList();
        }
        return files;
    }


    /// <summary>
    /// Gives a certificate the private key found for it, if there is one and it has none. Takes ownership of the
    /// certificate and returns the one to use.
    /// </summary>
    internal X509Certificate2 AttachKey(X509Certificate2 cert)
    {
        if (_keys.Count == 0 || cert.HasPrivateKey) {
            return cert;
        }
        var publicKey = cert.GetPublicKey();
        var index = _keys.FindLastIndex(x => x.PublicKey.AsSpan().SequenceEqual(publicKey));
        if (index < 0) {
            return cert;
        }
        var key = _keys[index].Key;
        try {
            var withKey = CertificateSet.CopyWithKey(key, cert, flags);
            cert.Dispose();
            return withKey;
        } catch (Exception ex) when (key.Input is DiscoveredFileInput file) {
            file.Report(ex);
            return cert;
        }
    }


    private List<LoaderInput> ListInputs()
        => _sources.SelectMany(x => x is CertificateDirectorySource directory
                ? GetFiles(directory)
                : (IEnumerable<LoaderInput>)[((INamedSource)x).CreateInput()])
            .ToList();


    /// <summary>A directory's keys first, so that a named one is used where both hold it, as a load does.</summary>
    private void Complete()
    {
        _keys = _keys.OrderBy(x => x.Key.Input is not DiscoveredFileInput).ToList();
        _gathered = true;
    }


    /// <summary>
    /// Keeps the private keys of one input. A named input that cannot be read throws, and a directory file is dropped
    /// and reported.
    /// </summary>
    private void Add(LoaderInput input, LoaderContents contents)
    {
        var file = input as DiscoveredFileInput;
        //A directory file that cannot be opened has been reported already
        if (contents.Items.Count == 0) {
            Drop(file!);
            return;
        }
        var item = contents.Items[0];
        var found = new List<InputKey>();
        try {
            KeyReader.ReadKeys(item, found);
            //Imported now, so that a file holding a key this platform cannot import is refused whole
            var privateKeys = found.Where(x => x.Candidate.IsPrivate)
                .Select(x => (Key: x, PublicKey: CertificateSet.GetPublicKey(x)))
                .ToList();
            //The keys of a file that a load would refuse for its certificates must not be used. A PFX is left unopened,
            //as opening it imports its keys
            if (file == null) {
                CertificateSet.ReadCertificates(item with { Contents = item.Contents.Where(IsNotPfx).ToList() }, flags, x => x.Dispose());
            } else if (privateKeys.Count > 0) {
                CheckCertificates(item.Contents.Where(IsNotPfx), file);
            }
            contents.ThrowIfAnyUnrecognised();
            _keys.AddRange(privateKeys.Select(x => (x.Key.Copy(), x.PublicKey)));

        } catch (Exception ex) when (file != null) {
            Drop(file);
            file.Report(FindCertificateFailure(item, file) ?? ex);

        } finally {
            found.ForEach(x => x.Clear());
        }
    }


    private static bool IsNotPfx(Content content)
        => content.Kind != ContentKind.Pkcs12;


    private void CheckCertificates(IEnumerable<Content> contents, DiscoveredFileInput file)
    {
        foreach (var content in contents) {
            foreach (var cert in file.Directory.ReadContent(content, file.Directory.GetPkcs12Flags(flags))) {
                cert.Dispose();
            }
        }
    }


    /// <summary>A load reads a file's certificates before its keys, so what is wrong with those is what it reports.</summary>
    private Exception? FindCertificateFailure(InputContents item, DiscoveredFileInput file)
    {
        try {
            CheckCertificates(item.Contents, file);
            return null;
        } catch (Exception ex) {
            return ex;
        }
    }


    private void Drop(DiscoveredFileInput file)
        => _files[file.Directory].Remove(file);


    public void Dispose()
    {
        _keys.ForEach(x => x.Key.Clear());
        _keys.Clear();
        //So that a filter kept after its search counts as belonging to none
        _sources.Clear();
    }
}
