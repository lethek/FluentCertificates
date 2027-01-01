using System.Collections.Immutable;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

public sealed partial record CertificateFinder
{
    /// <summary>The sources that the load methods and <see cref="FindCertificates"/> read, in the order they were added.</summary>
    /// <remarks>Only the certificate load methods read stores, held certificates and custom sources.</remarks>
    public ImmutableList<AbstractCertificateSource> Sources { get; private init; } = [];


    /// <summary>Removes all currently configured sources.</summary>
    /// <returns>A new <see cref="CertificateFinder"/> instance with no sources.</returns>
    public CertificateFinder ClearSources()
        => this with { Sources = Sources.Clear() };


    /// <summary>Adds a certificate source.</summary>
    /// <param name="source">The source to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional source.</returns>
    public CertificateFinder AddSource(AbstractCertificateSource source)
        => this with { Sources = Sources.Add(source) };


    /// <summary>Adds certificate sources.</summary>
    /// <param name="sources">The sources to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional sources.</returns>
    public CertificateFinder AddSources(params IEnumerable<AbstractCertificateSource> sources)
        => this with { Sources = Sources.AddRange(sources) };


    /// <summary>Removes every source equal to <paramref name="source"/>.</summary>
    /// <param name="source">The source to remove.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance without that source.</returns>
    public CertificateFinder RemoveSource(AbstractCertificateSource source)
        => this with { Sources = Sources.RemoveAll(x => x == source) };


    /// <summary>Removes several sources. See <see cref="RemoveSource"/>.</summary>
    /// <param name="sources">The sources to remove.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance without those sources.</returns>
    public CertificateFinder RemoveSources(params IEnumerable<AbstractCertificateSource> sources)
    {
        var unwanted = sources.ToHashSet();
        return this with { Sources = Sources.RemoveAll(unwanted.Contains) };
    }


    /// <summary>Removes every source matching <paramref name="match"/>.</summary>
    /// <param name="match">Chooses which sources to remove.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance without those sources.</returns>
    public CertificateFinder RemoveSources(Func<AbstractCertificateSource, bool> match)
        => this with { Sources = Sources.RemoveAll(x => match(x)) };


    /// <summary>Adds the specified <see cref="X509Store"/> instances to the current sources.</summary>
    /// <param name="stores">The stores to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional stores.</returns>
    public CertificateFinder AddStores(params IEnumerable<X509Store> stores)
        => AddSources(stores.Select(x => new CertificateStoreSource(x)));


    /// <summary>Adds stores by name and location to the current sources.</summary>
    /// <param name="stores">The store names and locations to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional stores.</returns>
    public CertificateFinder AddStores(params IEnumerable<(string Name, StoreLocation Location)> stores)
        => AddSources(stores.Select(x => new CertificateStoreSource(x.Name, x.Location)));


    /// <summary>Adds stores by <see cref="StoreName"/> and location to the current sources.</summary>
    /// <param name="stores">The store names and locations to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional stores.</returns>
    public CertificateFinder AddStores(params IEnumerable<(StoreName Name, StoreLocation Location)> stores)
        => AddSources(stores.Select(x => new CertificateStoreSource(x.Name, x.Location)));


    /// <summary>Adds a single <see cref="X509Store"/> to the current sources.</summary>
    /// <param name="store">The store to add.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional store.</returns>
    public CertificateFinder AddStore(X509Store store)
        => AddSource(new CertificateStoreSource(store));


    /// <summary>Adds a store by name and location to the current sources.</summary>
    /// <param name="name">The store name.</param>
    /// <param name="location">The store location.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional store.</returns>
    public CertificateFinder AddStore(string name, StoreLocation location)
        => AddSource(new CertificateStoreSource(name, location));


    /// <summary>Adds a store by <see cref="StoreName"/> and location to the current sources.</summary>
    /// <param name="name">The store name.</param>
    /// <param name="location">The store location.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the additional store.</returns>
    public CertificateFinder AddStore(StoreName name, StoreLocation location)
        => AddSource(new CertificateStoreSource(name, location));


    /// <summary>Adds the common stores (My, CA, Root) for CurrentUser and LocalMachine, and WebHosting for
    /// LocalMachine only.</summary>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the common stores added.</returns>
    public CertificateFinder AddCommonStores()
        => AddSources(CommonStores);


    /// <summary>Adds a directory as a certificate source. Subdirectories are not searched by default.</summary>
    /// <param name="dir">The directory path.</param>
    /// <param name="recurse">Whether to search subdirectories.</param>
    /// <param name="searchPattern">Which file names to read. See <see cref="CertificateDirectorySource.SearchPattern"/>.</param>
    /// <param name="password">The password protecting the PKCS#12 files and encrypted private keys. See <see cref="CertificateDirectorySource.Password"/>.</param>
    /// <param name="keyStorageFlags">How the private keys from this directory are stored, or null to use <see cref="SetKeyStorageFlags"/>'s. See <see cref="CertificateDirectorySource.KeyStorageFlags"/>.</param>
    /// <param name="extensions">The file extensions to read in place of the default ones, or null for those. See <see cref="CertificateDirectorySource.Extensions"/>.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the directory added.</returns>
    public CertificateFinder AddDirectory(string dir, bool recurse = false, string searchPattern = "*", string? password = null, X509KeyStorageFlags? keyStorageFlags = null, IEnumerable<string>? extensions = null)
        => AddDirectories([dir], recurse, searchPattern, password, keyStorageFlags, extensions);


    /// <summary>Adds multiple directories as certificate sources.</summary>
    /// <param name="dirs">The directory paths.</param>
    /// <param name="recurse">Whether to search subdirectories.</param>
    /// <param name="searchPattern">Which file names to read in every one of these directories.</param>
    /// <param name="password">The password protecting the PKCS#12 files and encrypted private keys in every one of these directories.</param>
    /// <param name="keyStorageFlags">How the private keys from every one of these directories are stored, or null to use <see cref="SetKeyStorageFlags"/>'s. See <see cref="CertificateDirectorySource.KeyStorageFlags"/>.</param>
    /// <param name="extensions">The file extensions to read in every one of these directories in place of the default ones, or null for those.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the directories added.</returns>
    public CertificateFinder AddDirectories(IEnumerable<string> dirs, bool recurse = false, string searchPattern = "*", string? password = null, X509KeyStorageFlags? keyStorageFlags = null, IEnumerable<string>? extensions = null)
    {
        //Taken once, as the caller's sequence may not give the same answer twice
        var wanted = extensions?.ToImmutableHashSet();
        return AddSources(dirs.Select(dir => new CertificateDirectorySource(dir, recurse, _fileSystem) {
            SearchPattern = searchPattern,
            Password = password,
            KeyStorageFlags = keyStorageFlags,
            Extensions = wanted
        }));
    }


    /// <summary>
    /// Adds multiple directories as certificate sources. Subdirectories are not searched; use
    /// <see cref="AddDirectories(IEnumerable{string},bool,string,string,X509KeyStorageFlags?,IEnumerable{string})"/> for that.
    /// </summary>
    /// <param name="dirs">The directory paths.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the directories added.</returns>
    public CertificateFinder AddDirectories(params string[] dirs)
        => AddDirectories(dirs, false);


    /// <summary>Adds certificates the caller already holds. They are never disposed by the library.</summary>
    /// <param name="certificates">The certificates to load or search.</param>
    /// <returns>A new <see cref="CertificateFinder"/> instance with the certificates added.</returns>
    public CertificateFinder AddCertificates(params IEnumerable<X509Certificate2> certificates)
        => AddSource(new CertificateCollectionSource(certificates));


    /// <summary>A search over the <see cref="Sources"/>.</summary>
    /// <remarks>
    /// <para>Nothing is read until the query is enumerated or a terminal is called.</para>
    /// <para>
    /// A file, PEM text and data must be readable. The search, like <see cref="LoadCertificates"/>, throws when it
    /// reaches one that cannot be read, holds nothing recognised, needs a password it was not given, or holds a
    /// damaged or unrecognised certificate or private key block. With several such sources, which error comes first
    /// can differ between the two. One holding no certificate, such as a signing request, yields nothing.
    /// </para>
    /// <para>
    /// A private key from any source is attached to its certificate from any source, and one that belongs to no
    /// certificate is passed over. <see cref="SetKeyStorageFlags"/> says how a key is stored.
    /// </para>
    /// <para>
    /// A certificate from held certificates or a custom source that gets a key is a copy, which the caller owns. See
    /// <see cref="CertificateFinderResult.Certificate"/>.
    /// </para>
    /// <para>
    /// The keys are gathered when the search reaches the first certificate that may need one. So every file is read for
    /// keys before that result, and encrypted keys are decrypted again on each search.
    /// </para>
    /// </remarks>
    /// <returns>A query over the sources this finder holds now.</returns>
    public CertificateQuery FindCertificates()
        => new(Sources, KeyStorageFlags);


    private static readonly ImmutableList<CertificateStoreSource> CommonStores = [
        new("My", StoreLocation.CurrentUser),
        new("CA", StoreLocation.CurrentUser),
        new("Root", StoreLocation.CurrentUser),
        new("My", StoreLocation.LocalMachine),
        new("CA", StoreLocation.LocalMachine),
        new("Root", StoreLocation.LocalMachine),
        new("WebHosting", StoreLocation.LocalMachine)
    ];
}
