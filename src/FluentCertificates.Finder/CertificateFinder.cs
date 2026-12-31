using System.Collections;
using System.Collections.Immutable;
using System.IO.Abstractions;
using System.Linq.Expressions;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>
/// An adapter over <see cref="CertificateLoader"/>, kept so that existing code still compiles.
/// </summary>
/// <remarks>
/// <see cref="Where"/> and the predicate-taking terminals are instance methods shadowing their LINQ
/// counterparts, so the predicate reaches the sources; only an inline lambda converts to the
/// <see cref="Expression{TDelegate}"/> they take, so a predicate held in a <see cref="Func{T,TResult}"/>
/// variable binds to the extension method instead and never reaches a source. A terminal that discards the
/// certificates it matched releases them, which async LINQ over <see cref="AsAsyncEnumerable"/> does not.
/// </remarks>
[Obsolete("CertificateFinder is replaced by CertificateLoader, whose FindCertificates() method searches its sources. "
    + "The FluentCertificates.Finder package is removed in the next release.")]
public record CertificateFinder : IEnumerable<CertificateFinderResult>
{
    /// <summary>Initializes a new instance of the <see cref="CertificateFinder"/> class.</summary>
    /// <param name="fileSystem">An <see cref="IFileSystem"/> for directory sources this finder creates, or null for the default.</param>
    public CertificateFinder(IFileSystem? fileSystem = null)
        => Loader = new CertificateLoader(fileSystem);


    /// <summary>The sources this finder searches, in the order they were added.</summary>
    public ImmutableList<AbstractCertificateSource> Sources {
        get => Loader.Sources;
        init => Loader = Loader.ClearSources().AddSources(value);
    }


    /// <summary>The predicates handed to every source. See <see cref="Where"/>.</summary>
    public CertificateFilter Filter { get; init; } = CertificateFilter.Empty;


    /// <summary>Narrows the search. Calling this more than once combines the predicates with AND.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>A new <see cref="CertificateFinder"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public CertificateFinder Where(Expression<Func<CertificateFinderResult, bool>> predicate)
        => this with { Filter = Query.Where(predicate).Filter };


    /// <summary>Narrows the search to certificates whose subject is the same name as <paramref name="name"/>.
    /// Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's subject must match.</param>
    /// <param name="comparer">How to compare the two names: <see cref="X500NameComparer.Exact"/>,
    /// <see cref="X500NameComparer.Values"/>, <see cref="X500NameComparer.ValuesAnyOrder"/>,
    /// <see cref="X500NameComparer.Folded"/> or <see cref="X500NameComparer.FoldedAnyOrder"/>. Null means
    /// <see cref="X500NameComparer.Values"/>, which disregards how the characters were encoded and answers
    /// the same on every runtime.</param>
    /// <returns>A new <see cref="CertificateFinder"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
    public CertificateFinder WhereSubjectMatches(X500DistinguishedName name, X500NameComparer? comparer = null)
        => this with { Filter = Query.WhereSubjectMatches(name, comparer).Filter };


    /// <summary>Narrows the search to certificates whose subject is the same name as <paramref name="name"/>,
    /// under a comparer of the caller's own. Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's subject must match.</param>
    /// <param name="comparer">How to compare the two names. The ready-made rules are on <see cref="X500NameComparer"/>.</param>
    /// <returns>A new <see cref="CertificateFinder"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> or <paramref name="comparer"/> is null.</exception>
    public CertificateFinder WhereSubjectMatches(X500DistinguishedName name, IEqualityComparer<X500DistinguishedName> comparer)
        => this with { Filter = Query.WhereSubjectMatches(name, comparer).Filter };


    /// <summary>Narrows the search to certificates whose issuer is the same name as <paramref name="name"/>.
    /// Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's issuer must match.</param>
    /// <param name="comparer">How to compare the two names: <see cref="X500NameComparer.Exact"/>,
    /// <see cref="X500NameComparer.Values"/>, <see cref="X500NameComparer.ValuesAnyOrder"/>,
    /// <see cref="X500NameComparer.Folded"/> or <see cref="X500NameComparer.FoldedAnyOrder"/>. Null means
    /// <see cref="X500NameComparer.Values"/>, which disregards how the characters were encoded and answers
    /// the same on every runtime.</param>
    /// <returns>A new <see cref="CertificateFinder"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
    public CertificateFinder WhereIssuerMatches(X500DistinguishedName name, X500NameComparer? comparer = null)
        => this with { Filter = Query.WhereIssuerMatches(name, comparer).Filter };


    /// <summary>Narrows the search to certificates whose issuer is the same name as <paramref name="name"/>,
    /// under a comparer of the caller's own. Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's issuer must match.</param>
    /// <param name="comparer">How to compare the two names. The ready-made rules are on <see cref="X500NameComparer"/>.</param>
    /// <returns>A new <see cref="CertificateFinder"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> or <paramref name="comparer"/> is null.</exception>
    public CertificateFinder WhereIssuerMatches(X500DistinguishedName name, IEqualityComparer<X500DistinguishedName> comparer)
        => this with { Filter = Query.WhereIssuerMatches(name, comparer).Filter };


    /// <summary>Whether any certificate matches <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns><see langword="true"/> if at least one matches.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public bool Any(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.Any(predicate);


    /// <summary>Whether every certificate found matches <paramref name="predicate"/>. True if none were found.</summary>
    /// <param name="predicate">The predicate every result must satisfy.</param>
    /// <returns><see langword="true"/> if they all match, or if there are none.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public bool All(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.All(predicate);


    /// <summary>The first certificate matching <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The first matching result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    public CertificateFinderResult First(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.First(predicate);


    /// <summary>The first certificate matching <paramref name="predicate"/>, or <see langword="null"/> if none does.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The first matching result, or <see langword="null"/>.</returns>
    public CertificateFinderResult? FirstOrDefault(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.FirstOrDefault(predicate);


    /// <summary>The last certificate matching <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The last matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    /// <remarks>
    /// Sources are searched newest-added first, but which result within a source is "last" is unspecified:
    /// neither a directory listing nor a store enumeration promises an order.
    /// </remarks>
    public CertificateFinderResult Last(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.Last(predicate);


    /// <summary>The last certificate matching <paramref name="predicate"/>, or <see langword="null"/> if none does.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The last matching result, or <see langword="null"/>.</returns>
    public CertificateFinderResult? LastOrDefault(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.LastOrDefault(predicate);


    /// <summary>The only certificate matching <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The single matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched, or more than one did.</exception>
    public CertificateFinderResult Single(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.Single(predicate);


    /// <summary>The only certificate matching <paramref name="predicate"/>, or <see langword="null"/> if none does.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The single matching result, or <see langword="null"/>.</returns>
    /// <exception cref="InvalidOperationException">More than one matched.</exception>
    public CertificateFinderResult? SingleOrDefault(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.SingleOrDefault(predicate);


    /// <summary>How many certificates match <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The number of matching results.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public int Count(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Query.Count(predicate);


    /// <summary>Whether any certificate matches <paramref name="predicate"/>. Asynchronous <see cref="Any"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns><see langword="true"/> if at least one matches.</returns>
    public ValueTask<bool> AnyAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.AnyAsync(predicate, cancellationToken);


    /// <summary>Whether every certificate found matches <paramref name="predicate"/>. Asynchronous <see cref="All"/>.</summary>
    /// <param name="predicate">The predicate every result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns><see langword="true"/> if they all match, or if there are none.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public ValueTask<bool> AllAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.AllAsync(predicate, cancellationToken);


    /// <summary>The first certificate matching <paramref name="predicate"/>. Asynchronous <see cref="First"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The first matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    public ValueTask<CertificateFinderResult> FirstAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.FirstAsync(predicate, cancellationToken);


    /// <summary>The first match, or <see langword="null"/> if none does. Asynchronous <see cref="FirstOrDefault"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The first matching result, or <see langword="null"/>.</returns>
    public ValueTask<CertificateFinderResult?> FirstOrDefaultAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.FirstOrDefaultAsync(predicate, cancellationToken);


    /// <summary>The last certificate matching <paramref name="predicate"/>. Asynchronous <see cref="Last"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The last matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    public ValueTask<CertificateFinderResult> LastAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.LastAsync(predicate, cancellationToken);


    /// <summary>The last match, or <see langword="null"/> if none does. Asynchronous <see cref="LastOrDefault"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The last matching result, or <see langword="null"/>.</returns>
    public ValueTask<CertificateFinderResult?> LastOrDefaultAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.LastOrDefaultAsync(predicate, cancellationToken);


    /// <summary>The only certificate matching <paramref name="predicate"/>. Asynchronous <see cref="Single"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The single matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched, or more than one did.</exception>
    public ValueTask<CertificateFinderResult> SingleAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.SingleAsync(predicate, cancellationToken);


    /// <summary>The only match, or <see langword="null"/> if none does. Asynchronous <see cref="SingleOrDefault"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The single matching result, or <see langword="null"/>.</returns>
    /// <exception cref="InvalidOperationException">More than one matched.</exception>
    public ValueTask<CertificateFinderResult?> SingleOrDefaultAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.SingleOrDefaultAsync(predicate, cancellationToken);


    /// <summary>How many certificates match <paramref name="predicate"/>. Asynchronous <see cref="Count"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The number of matching results.</returns>
    public ValueTask<int> CountAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => Query.CountAsync(predicate, cancellationToken);


    /// <summary>Removes all currently configured sources.</summary>
    /// <returns>A new <see cref="CertificateFinder"/> instance with no sources.</returns>
    public CertificateFinder ClearSources()
        => this with { Loader = Loader.ClearSources() };


    /// <summary>Adds a certificate source.</summary>
    /// <param name="source">The source to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional source.</returns>
    public CertificateFinder AddSource(AbstractCertificateSource source)
        => this with { Loader = Loader.AddSource(source) };


    /// <summary>Adds certificate sources.</summary>
    /// <param name="sources">The sources to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional sources.</returns>
    public CertificateFinder AddSources(params IEnumerable<AbstractCertificateSource> sources)
        => this with { Loader = Loader.AddSources(sources) };


    /// <summary>Removes every source equal to <paramref name="source"/>.</summary>
    /// <param name="source">The source to remove.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance without that source.</returns>
    public CertificateFinder RemoveSource(AbstractCertificateSource source)
        => this with { Loader = Loader.RemoveSource(source) };


    /// <summary>Removes several sources. See <see cref="RemoveSource"/>.</summary>
    /// <param name="sources">The sources to remove.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance without those sources.</returns>
    public CertificateFinder RemoveSources(params IEnumerable<AbstractCertificateSource> sources)
        => this with { Loader = Loader.RemoveSources(sources) };


    /// <summary>Removes every source matching <paramref name="match"/>.</summary>
    /// <param name="match">Chooses which sources to remove.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance without those sources.</returns>
    public CertificateFinder RemoveSources(Func<AbstractCertificateSource, bool> match)
        => this with { Loader = Loader.RemoveSources(match) };


    /// <summary>Adds the specified <see cref="X509Store"/> instances to the current sources.</summary>
    /// <param name="stores">The stores to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional stores.</returns>
    public CertificateFinder AddStores(params IEnumerable<X509Store> stores)
        => this with { Loader = Loader.AddStores(stores) };


    /// <summary>Adds stores by name and location to the current sources.</summary>
    /// <param name="stores">The store names and locations to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional stores.</returns>
    public CertificateFinder AddStores(params IEnumerable<(string Name, StoreLocation Location)> stores)
        => this with { Loader = Loader.AddStores(stores) };


    /// <summary>Adds stores by <see cref="StoreName"/> and location to the current sources.</summary>
    /// <param name="stores">The store names and locations to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional stores.</returns>
    public CertificateFinder AddStores(params IEnumerable<(StoreName Name, StoreLocation Location)> stores)
        => this with { Loader = Loader.AddStores(stores) };


    /// <summary>Adds a single <see cref="X509Store"/> to the current sources.</summary>
    /// <param name="store">The store to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional store.</returns>
    public CertificateFinder AddStore(X509Store store)
        => this with { Loader = Loader.AddStore(store) };


    /// <summary>Adds a store by name and location to the current sources.</summary>
    /// <param name="name">The store name.</param>
    /// <param name="location">The store location.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional store.</returns>
    public CertificateFinder AddStore(string name, StoreLocation location)
        => this with { Loader = Loader.AddStore(name, location) };


    /// <summary>Adds a store by <see cref="StoreName"/> and location to the current sources.</summary>
    /// <param name="name">The store name.</param>
    /// <param name="location">The store location.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional store.</returns>
    public CertificateFinder AddStore(StoreName name, StoreLocation location)
        => this with { Loader = Loader.AddStore(name, location) };


    /// <summary>Adds the common stores (My, CA, Root) for CurrentUser and LocalMachine, and WebHosting for
    /// LocalMachine only.</summary>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the common stores added.</returns>
    public CertificateFinder AddCommonStores()
        => this with { Loader = Loader.AddCommonStores() };


    /// <summary>Adds a directory as a certificate source. Subdirectories are not searched by default.</summary>
    /// <param name="dir">The directory path.</param>
    /// <param name="recurse">Whether to search subdirectories.</param>
    /// <param name="searchPattern">Which file names to read. See <see cref="CertificateDirectorySource.SearchPattern"/>.</param>
    /// <param name="password">The password protecting the PKCS#12 files and encrypted private keys. See <see cref="CertificateDirectorySource.Password"/>.</param>
    /// <param name="keyStorageFlags">How the private keys from this directory are stored. See <see cref="CertificateDirectorySource.KeyStorageFlags"/>.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the directory added.</returns>
    public CertificateFinder AddDirectory(string dir, bool recurse = false, string searchPattern = "*", string? password = null, X509KeyStorageFlags keyStorageFlags = X509KeyStorageFlags.DefaultKeySet)
        => this with { Loader = Loader.AddDirectory(dir, recurse, searchPattern, password, keyStorageFlags) };


    /// <summary>Adds multiple directories as certificate sources.</summary>
    /// <param name="dirs">The directory paths.</param>
    /// <param name="recurse">Whether to search subdirectories.</param>
    /// <param name="searchPattern">Which file names to read in every one of these directories.</param>
    /// <param name="password">The password protecting the PKCS#12 files and encrypted private keys in every one of these directories.</param>
    /// <param name="keyStorageFlags">How the private keys from every one of these directories are stored. See <see cref="CertificateDirectorySource.KeyStorageFlags"/>.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the directories added.</returns>
    public CertificateFinder AddDirectories(IEnumerable<string> dirs, bool recurse = false, string searchPattern = "*", string? password = null, X509KeyStorageFlags keyStorageFlags = X509KeyStorageFlags.DefaultKeySet)
        => this with { Loader = Loader.AddDirectories(dirs, recurse, searchPattern, password, keyStorageFlags) };


    /// <summary>
    /// Adds multiple directories as certificate sources. Subdirectories are not searched; use
    /// <see cref="AddDirectories(IEnumerable{string},bool,string,string,X509KeyStorageFlags)"/> for that.
    /// </summary>
    /// <param name="dirs">The directory paths.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the directories added.</returns>
    public CertificateFinder AddDirectories(params string[] dirs)
        => AddDirectories(dirs, false);


    /// <summary>Adds certificates the caller already holds. They are never disposed by the finder.</summary>
    /// <param name="certificates">The certificates to search.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the certificates added.</returns>
    public CertificateFinder AddCertificates(params IEnumerable<X509Certificate2> certificates)
        => this with { Loader = Loader.AddCertificates(certificates) };


    /// <summary>Enumerates every matching certificate, source by source, in the order the sources were added.</summary>
    /// <remarks>
    /// Sources are deduplicated by value, so a store or directory added twice is read once. Results are not:
    /// a certificate two sources both reach is reported by each of them.
    /// </remarks>
    /// <returns>An enumerator for <see cref="CertificateFinderResult"/>.</returns>
    public IEnumerator<CertificateFinderResult> GetEnumerator()
        => Query.GetEnumerator();


    /// <inheritdoc/>
    IEnumerator IEnumerable.GetEnumerator()
        => GetEnumerator();


    /// <summary>The same results as <see cref="GetEnumerator"/>, in the same order, enumerated asynchronously.</summary>
    /// <param name="cancellationToken">Cancels the enumeration.</param>
    /// <returns>The matching results.</returns>
    /// <remarks>
    /// A method rather than <see cref="IAsyncEnumerable{T}"/> on the finder itself, which would make every
    /// LINQ operator ambiguous on .NET 10. Named <c>As</c> rather than <c>To</c> because
    /// <c>ToAsyncEnumerable</c> is an extension on <see cref="IEnumerable{T}"/> that wraps the synchronous
    /// enumeration instead.
    /// </remarks>
    public IAsyncEnumerable<CertificateFinderResult> AsAsyncEnumerable(CancellationToken cancellationToken = default)
        => Query.AsAsyncEnumerable(cancellationToken);


    private CertificateLoader Loader { get; init; }


    private CertificateQuery Query => Loader.FindCertificates() with { Filter = Filter };
}
