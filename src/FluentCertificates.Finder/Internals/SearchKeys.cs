using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>
/// The private keys of one search, gathered from its named sources and directories when the first certificate that
/// may need one is reached. Disposing this clears them.
/// </summary>
internal sealed class SearchKeys(IEnumerable<AbstractCertificateSource> sources, X509KeyStorageFlags? flags) : IDisposable
{
    private readonly List<AbstractCertificateSource> _sources = sources.Where(x => x is INamedSource or CertificateDirectorySource).Distinct().ToList();
    private readonly HashSet<AbstractCertificateSource> _searched = [..sources];
    private readonly Dictionary<CertificateDirectorySource, List<FinderInput>> _files = [];
    private readonly Dictionary<FinderInput, List<Content>> _unopened = [];
    private readonly Dictionary<INamedSource, FinderContents> _named = [];
    private readonly KeyRing _keys = new();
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


    /// <summary>
    /// Whether a source is one of those searched, rather than one inside another, whose certificates the outer one
    /// attaches keys to.
    /// </summary>
    internal bool Searches(AbstractCertificateSource source)
        => _searched.Contains(source);


    /// <summary>Reads every named source and directory for its private keys, the first time only.</summary>
    internal void Gather()
    {
        if (_gathered) {
            return;
        }
        foreach (var (named, input) in ListInputs()) {
            Keep(named, input, FinderContents.Read([input]));
        }
        _gathered = true;
    }


    /// <summary>The asynchronous counterpart of <see cref="Gather"/>.</summary>
    internal async ValueTask GatherAsync(CancellationToken cancellationToken)
    {
        if (_gathered) {
            return;
        }
        foreach (var (named, input) in ListInputs(cancellationToken)) {
            Keep(named, input, await FinderContents.ReadAsync([input], cancellationToken).ConfigureAwait(false));
        }
        _gathered = true;
    }


    /// <summary>What a named source held when the keys were gathered, which is what its certificates are read from.</summary>
    internal FinderContents GetContents(INamedSource source)
        => _named[source];


    private void Keep(INamedSource? named, FinderInput input, FinderContents contents)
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
    internal IReadOnlyList<FinderInput> GetFiles(
        CertificateDirectorySource directory,
        CancellationToken cancellationToken = default)
    {
        if (!_files.TryGetValue(directory, out var files)) {
            _files[directory] = files = directory.CreateInputs(cancellationToken).ToList();
        }
        return files;
    }


    /// <summary>
    /// Gives a certificate the private key found for it, if there is one and it has none. Takes ownership of the
    /// certificate and returns the one to use.
    /// </summary>
    internal X509Certificate2 ReplaceWithKeyedCopy(X509Certificate2 cert)
    {
        if (CopyWithFoundKey(cert) is not { } copy) {
            return cert;
        }
        cert.Dispose();
        return copy;
    }


    /// <summary>
    /// Copies a certificate with the private key found for it, leaving the one given as it was.
    /// </summary>
    /// <returns>The copy, or null if it has a key already or none was found for it.</returns>
    internal X509Certificate2? CopyWithFoundKey(X509Certificate2 cert)
    {
        if (cert.HasPrivateKey || _keys.IsEmpty) {
            return null;
        }
        var publicKey = cert.GetPublicKey();
        while (_keys.Find(publicKey) is { } match) {
            if (OpenPfxOf(match.Key.Input)) {
                return CertificateSet.AttachKey(match.Key, cert, flags);
            }
        }
        return null;
    }


    /// <summary>
    /// Opens the PFX in an input, if it has one, before the first of its keys is used, as a load uses none from a PFX
    /// that cannot be opened. Opening it imports its keys, so this waits until one is needed.
    /// </summary>
    /// <returns>
    /// False if it is a directory's and cannot be opened, which is reported and forgets its keys. A named one throws.
    /// </returns>
    private bool OpenPfxOf(FinderInput input)
    {
        if (!_unopened.TryGetValue(input, out var pfx)) {
            return true;
        }
        try {
            input.CheckCertificates(pfx, flags);
            FinderContents.Clear(pfx);
            _unopened.Remove(input);
            return true;

        } catch (Exception ex) when (input.SkipsFailures) {
            _keys.Forget(input);
            input.Report(ex);
            return false;
        }
    }


    private List<(INamedSource? Named, FinderInput Input)> ListInputs(CancellationToken cancellationToken = default)
        => _sources.SelectMany(x => x is CertificateDirectorySource directory
                ? GetFiles(directory, cancellationToken).Select(file => ((INamedSource?)null, (FinderInput)file))
                : [((INamedSource)x, ((INamedSource)x).CreateInput())])
            .ToList();


    /// <summary>
    /// Keeps the private keys of one input. A named input that cannot be read throws, and a directory file is dropped
    /// and reported.
    /// </summary>
    private void Add(FinderInput input, FinderContents contents)
    {
        //A directory file that cannot be opened has been reported already
        if (contents.Inputs.SingleOrDefault() is not { } item) {
            Drop(input);
            return;
        }
        var keys = new List<MatchableKey>();
        try {
            keys = MatchableKey.ReadAll(item);
            //The keys of a file that a load would refuse for its certificates must not be used. A directory's without
            //keys is left until it is searched. A PFX is left unopened until one of its keys is needed
            if (!input.SkipsFailures || keys.Count > 0) {
                input.CheckCertificates(item.Contents.Where(x => !IsPfx(x)), flags);
            }
            contents.ThrowIfAnyUnrecognised();
            _keys.AddRange(keys.Select(x => x with { Key = x.Key.Copy() }));
            if (keys.Count > 0 && item.Contents.Any(IsPfx)) {
                _unopened[input] = item.Contents.Where(IsPfx).Select(x => x with { Der = x.Der.ToArray() }).ToList();
            }

        } catch (Exception ex) when (input.SkipsFailures) {
            Drop(input);
            input.Report(FindCertificateFailure(item) ?? ex);

        } finally {
            keys.ForEach(x => x.Key.Clear());
        }
    }


    private static bool IsPfx(Content content)
        => content.Kind == ContentKind.Pkcs12;


    /// <summary>A load reads a file's certificates before its keys, so what is wrong with those is what it reports.</summary>
    private Exception? FindCertificateFailure(InputContents item)
    {
        try {
            item.Input.CheckCertificates(item.Contents, flags);
            return null;
        } catch (Exception ex) {
            return ex;
        }
    }


    private void Drop(FinderInput file)
    {
        foreach (var files in _files.Values) {
            files.Remove(file);
        }
    }


    public void Dispose()
    {
        _keys.Dispose();
        FinderContents.Clear(_unopened.Values.SelectMany(x => x));
        _unopened.Clear();
        foreach (var contents in _named.Values) {
            contents.Dispose();
        }
        _named.Clear();
        //So that a filter kept after its search counts as belonging to none
        _sources.Clear();
        _searched.Clear();
    }
}
