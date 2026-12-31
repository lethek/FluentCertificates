using System.Collections.Immutable;
using System.Linq.Expressions;
using System.Security.Cryptography.X509Certificates;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>An immutable set of predicates a <see cref="CertificateQuery"/> passes to its sources. A
/// result must satisfy every one of them.</summary>
public sealed class CertificateFilter
{
    /// <summary>A filter with no predicates, matching every certificate.</summary>
    public static CertificateFilter Empty { get; } = new(ImmutableArray<CertificateFinderPredicate>.Empty, null, null);


    /// <summary>The predicates, in the order they were added.</summary>
    public ImmutableArray<CertificateFinderPredicate> Predicates => _predicates;


    /// <summary>Whether this filter has no predicates, and so matches everything.</summary>
    public bool IsEmpty => _predicates.IsEmpty;


    /// <summary>Returns a new filter with <paramref name="predicate"/> added, compiling it once.</summary>
    /// <param name="predicate">The predicate to add.</param>
    /// <returns>A new filter.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public CertificateFilter Add(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Add(new CertificateFinderPredicate(predicate));


    /// <summary>Returns a new filter with <paramref name="predicate"/> added.</summary>
    /// <param name="predicate">The predicate to add.</param>
    /// <returns>A new filter.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public CertificateFilter Add(CertificateFinderPredicate predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        return new CertificateFilter(_predicates.Add(predicate), KeyStorageFlags, SearchKeys);
    }


    /// <summary>Whether <paramref name="result"/> satisfies every predicate.</summary>
    /// <param name="result">The result to test.</param>
    /// <returns><see langword="true"/> if it matches all of them, or if there are none.</returns>
    public bool Matches(CertificateFinderResult result)
    {
        foreach (var predicate in _predicates) {
            if (!predicate.Compiled(result)) {
                return false;
            }
        }
        return true;
    }


    private CertificateFilter(
        ImmutableArray<CertificateFinderPredicate> predicates,
        X509KeyStorageFlags? keyStorageFlags,
        SearchKeys? searchKeys)
    {
        _predicates = predicates;
        KeyStorageFlags = keyStorageFlags;
        SearchKeys = searchKeys;
    }


    /// <summary>
    /// The loader's key storage flags, carried here as the filter is what reaches a source when it is searched.
    /// </summary>
    internal X509KeyStorageFlags? KeyStorageFlags { get; }


    internal CertificateFilter WithKeyStorageFlags(X509KeyStorageFlags? flags)
        => flags == KeyStorageFlags ? this : new(_predicates, flags, SearchKeys);


    /// <summary>The private keys of the search in progress, carried here for the same reason.</summary>
    internal SearchKeys? SearchKeys { get; }


    internal CertificateFilter WithSearchKeys(SearchKeys keys)
        => new(_predicates, KeyStorageFlags, keys);


    private readonly ImmutableArray<CertificateFinderPredicate> _predicates;
}
