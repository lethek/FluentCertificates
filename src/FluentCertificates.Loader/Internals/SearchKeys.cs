using System.Security.Cryptography;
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
    private readonly Dictionary<LoaderInput, List<Content>> _unopened = [];
    private readonly Dictionary<INamedSource, LoaderContents> _named = [];
    private List<MatchableKey> _keys = [];
    private bool _gathered;


    /// <summary>
    /// Finds the keys to search a source with: those of the search that <paramref name="filter"/> comes from, or new
    /// ones if the source is being searched alone.
    /// </summary>
    /// <param name="filter">The filter the source is being searched with.</param>
    /// <param name="source">The source being searched.</param>
    /// <param name="keys">The keys to use.</param>
    /// <returns>The new keys, for the caller to dispose, or null if the search owns them.</returns>
    internal static SearchKeys? Join(CertificateFilter filter, AbstractCertificateSource source, out SearchKeys keys)
    {
        var own = filter.SearchKeys?._sources.Contains(source) == true ? null : new SearchKeys([source], filter.KeyStorageFlags);
        keys = own ?? filter.SearchKeys!;
        return own;
    }


    /// <summary>Reads every file and directory for its private keys, the first time only.</summary>
    internal void Gather()
    {
        if (_gathered) {
            return;
        }
        foreach (var (named, input) in ListInputs()) {
            Keep(named, input, LoaderContents.Read([input]));
        }
        Complete();
    }


    /// <summary>The asynchronous counterpart of <see cref="Gather"/>.</summary>
    internal async ValueTask GatherAsync(CancellationToken cancellationToken)
    {
        if (_gathered) {
            return;
        }
        foreach (var (named, input) in ListInputs(cancellationToken)) {
            Keep(named, input, await LoaderContents.ReadAsync([input], cancellationToken).ConfigureAwait(false));
        }
        Complete();
    }


    /// <summary>What a named source held when the keys were gathered, which is what its certificates are read from.</summary>
    internal LoaderContents GetContents(INamedSource source)
        => _named[source];


    private void Keep(INamedSource? named, LoaderInput input, LoaderContents contents)
    {
        if (named != null) {
            _named[named] = contents;
        }
        try {
            Add(input, contents);
        } finally {
            if (named == null) {
                contents.Dispose();
            }
        }
    }


    /// <summary>
    /// The files of a directory, which is listed the first time only. Gathering drops those that cannot be read.
    /// </summary>
    internal IReadOnlyList<DiscoveredFileInput> GetFiles(
        CertificateDirectorySource directory,
        CancellationToken cancellationToken = default)
    {
        if (!_files.TryGetValue(directory, out var files)) {
            _files[directory] = files = directory.CreateInputs(cancellationToken).Cast<DiscoveredFileInput>().ToList();
        }
        return files;
    }


    /// <summary>
    /// Gives a certificate the private key found for it, if there is one and it has none. Takes ownership of the
    /// certificate and returns the one to use.
    /// </summary>
    internal X509Certificate2 AttachKey(X509Certificate2 cert)
    {
        if (cert.HasPrivateKey) {
            return cert;
        }
        int index;
        while ((index = _keys.FindLastIndex(x => x.BelongsTo(cert))) >= 0) {
            var key = _keys[index].Key;
            if (OpenPfxOf(key.Input)) {
                return CertificateSet.AttachKey(key, cert, flags) ?? cert;
            }
        }
        return cert;
    }


    /// <summary>
    /// Opens the PFX in an input, if it has one, before the first of its keys is used, as a load uses none from a PFX
    /// that cannot be opened. Opening it imports its keys, so this waits until one is needed.
    /// </summary>
    /// <returns>
    /// False if it is a directory's and cannot be opened, which is reported and forgets its keys. A named one throws.
    /// </returns>
    private bool OpenPfxOf(LoaderInput input)
    {
        if (!_unopened.TryGetValue(input, out var pfx)) {
            return true;
        }
        try {
            if (input is DiscoveredFileInput discovered) {
                CheckCertificates(pfx, discovered);
            } else {
                CertificateSet.ReadCertificates(new(input, pfx), flags, x => x.Dispose());
            }
            Clear(pfx);
            _unopened.Remove(input);
            return true;

        } catch (Exception ex) when (input is DiscoveredFileInput file) {
            foreach (var key in _keys.Where(x => x.Key.Input == input)) {
                key.Key.Clear();
            }
            _keys.RemoveAll(x => x.Key.Input == input);
            file.Report(ex);
            return false;
        }
    }


    private List<(INamedSource? Named, LoaderInput Input)> ListInputs(CancellationToken cancellationToken = default)
        => _sources.SelectMany(x => x is CertificateDirectorySource directory
                ? GetFiles(directory, cancellationToken).Select(file => ((INamedSource?)null, (LoaderInput)file))
                : [((INamedSource)x, ((INamedSource)x).CreateInput())])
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
        var keys = new List<MatchableKey>();
        try {
            keys = MatchableKey.ReadAll(item);
            //The keys of a file that a load would refuse for its certificates must not be used. A PFX is left unopened
            //until one of its keys is needed
            if (file == null) {
                CertificateSet.ReadCertificates(item with { Contents = item.Contents.Where(x => !IsPfx(x)).ToList() }, flags, x => x.Dispose());
            } else if (keys.Count > 0) {
                CheckCertificates(item.Contents.Where(x => !IsPfx(x)), file);
            }
            contents.ThrowIfAnyUnrecognised();
            _keys.AddRange(keys.Select(x => x with { Key = x.Key.Copy() }));
            if (keys.Count > 0 && item.Contents.Any(IsPfx)) {
                _unopened[input] = item.Contents.Where(IsPfx).Select(x => x with { Der = x.Der.ToArray() }).ToList();
            }

        } catch (Exception ex) when (file != null) {
            Drop(file);
            file.Report(FindCertificateFailure(item, file) ?? ex);

        } finally {
            keys.ForEach(x => x.Key.Clear());
        }
    }


    private static bool IsPfx(Content content)
        => content.Kind == ContentKind.Pkcs12;


    private void CheckCertificates(IEnumerable<Content> contents, DiscoveredFileInput file)
    {
        foreach (var content in contents) {
            foreach (var cert in file.ReadCertificates(content, flags)) {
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


    private static void Clear(IEnumerable<Content> contents)
    {
        foreach (var content in contents) {
            CryptographicOperations.ZeroMemory(content.Der);
        }
    }


    public void Dispose()
    {
        _keys.ForEach(x => x.Key.Clear());
        _keys.Clear();
        Clear(_unopened.Values.SelectMany(x => x));
        _unopened.Clear();
        foreach (var contents in _named.Values) {
            contents.Dispose();
        }
        _named.Clear();
        //So that a filter kept after its search counts as belonging to none
        _sources.Clear();
    }
}
