using System.Collections;
using System.Collections.Immutable;
using System.Linq.Expressions;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>
/// An immutable search over the sources of a <see cref="CertificateFinder"/>. Get one from
/// <see cref="CertificateFinder.FindCertificates"/>.
/// </summary>
/// <remarks>
/// <see cref="Where"/> and the predicate-taking terminals are instance methods shadowing their LINQ
/// counterparts, so the predicate reaches the sources; only an inline lambda converts to the
/// <see cref="Expression{TDelegate}"/> they take, so a predicate held in a <see cref="Func{T,TResult}"/>
/// variable binds to the extension method instead and never reaches a source. A terminal that discards the
/// certificates it matched releases them, which async LINQ over <see cref="AsAsyncEnumerable"/> does not.
/// </remarks>
public sealed record CertificateQuery : IEnumerable<CertificateFinderResult>
{
    internal CertificateQuery(ImmutableList<AbstractCertificateSource> sources, X509KeyStorageFlags? keyStorageFlags)
    {
        _sources = sources;
        Filter = CertificateFilter.Empty.SetKeyStorageFlags(keyStorageFlags);
    }


    /// <summary>The sources this query searches, in the order they were added.</summary>
    public IReadOnlyList<AbstractCertificateSource> Sources => _sources;


    /// <summary>The predicates handed to every source.</summary>
    public CertificateFilter Filter { get; internal init; }


    /// <summary>Narrows the search. Calling this more than once combines the predicates with AND.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public CertificateQuery Where(Expression<Func<CertificateFinderResult, bool>> predicate)
        => this with { Filter = Filter.Add(predicate) };


    /// <summary>Narrows the search to certificates whose subject is the same name as <paramref name="name"/>.
    /// Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's subject must match.</param>
    /// <param name="comparer">How to compare the two names: <see cref="X500NameComparer.Exact"/>,
    /// <see cref="X500NameComparer.Values"/>, <see cref="X500NameComparer.ValuesAnyOrder"/>,
    /// <see cref="X500NameComparer.Folded"/> or <see cref="X500NameComparer.FoldedAnyOrder"/>. Null means
    /// <see cref="X500NameComparer.Values"/>, which disregards how the characters were encoded and answers
    /// the same on every runtime.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
    public CertificateQuery WhereSubjectMatches(X500DistinguishedName name, X500NameComparer? comparer = null)
        => WhereSubjectMatches(name, comparer ?? (IEqualityComparer<X500DistinguishedName>)X500NameComparer.Values);


    /// <summary>Narrows the search to certificates whose subject is the same name as <paramref name="name"/>,
    /// under a comparer of the caller's own. Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's subject must match.</param>
    /// <param name="comparer">How to compare the two names. The ready-made rules are on <see cref="X500NameComparer"/>.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> or <paramref name="comparer"/> is null.</exception>
    public CertificateQuery WhereSubjectMatches(X500DistinguishedName name, IEqualityComparer<X500DistinguishedName> comparer)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(comparer);
        return Where(r => comparer.Equals(name, r.Certificate.SubjectName));
    }


    /// <summary>Narrows the search to certificates whose subject is the name written in <paramref name="name"/>.
    /// Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name in the form of RFC 4514, such as <c>CN=Example,O=Acme</c>, or as
    /// <c>X509Certificate2.Subject</c> writes it. The order is most specific first.</param>
    /// <param name="comparer">How to compare the two names. Null means <see cref="X500NameComparer.Values"/>.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
    /// <exception cref="FormatException"><paramref name="name"/> is not a distinguished name.</exception>
    public CertificateQuery WhereSubjectMatches(string name, X500NameComparer? comparer = null)
        => WhereSubjectMatches(ParseName(name), comparer);


    /// <summary>Narrows the search to certificates whose subject is the name written in <paramref name="name"/>,
    /// under a comparer of the caller's own. Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name as the other string overload reads it.</param>
    /// <param name="comparer">How to compare the two names. The ready-made rules are on <see cref="X500NameComparer"/>.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> or <paramref name="comparer"/> is null.</exception>
    /// <exception cref="FormatException"><paramref name="name"/> is not a distinguished name.</exception>
    public CertificateQuery WhereSubjectMatches(string name, IEqualityComparer<X500DistinguishedName> comparer)
        => WhereSubjectMatches(ParseName(name), comparer);


    /// <summary>Narrows the search to certificates whose issuer is the same name as <paramref name="name"/>.
    /// Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's issuer must match.</param>
    /// <param name="comparer">How to compare the two names: <see cref="X500NameComparer.Exact"/>,
    /// <see cref="X500NameComparer.Values"/>, <see cref="X500NameComparer.ValuesAnyOrder"/>,
    /// <see cref="X500NameComparer.Folded"/> or <see cref="X500NameComparer.FoldedAnyOrder"/>. Null means
    /// <see cref="X500NameComparer.Values"/>, which disregards how the characters were encoded and answers
    /// the same on every runtime.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
    public CertificateQuery WhereIssuerMatches(X500DistinguishedName name, X500NameComparer? comparer = null)
        => WhereIssuerMatches(name, comparer ?? (IEqualityComparer<X500DistinguishedName>)X500NameComparer.Values);


    /// <summary>Narrows the search to certificates whose issuer is the same name as <paramref name="name"/>,
    /// under a comparer of the caller's own. Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name a result's issuer must match.</param>
    /// <param name="comparer">How to compare the two names. The ready-made rules are on <see cref="X500NameComparer"/>.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> or <paramref name="comparer"/> is null.</exception>
    public CertificateQuery WhereIssuerMatches(X500DistinguishedName name, IEqualityComparer<X500DistinguishedName> comparer)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(comparer);
        return Where(r => comparer.Equals(name, r.Certificate.IssuerName));
    }


    /// <summary>Narrows the search to certificates whose issuer is the name written in <paramref name="name"/>.
    /// Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name in the form of RFC 4514, such as <c>CN=Example,O=Acme</c>, or as
    /// <c>X509Certificate2.Subject</c> writes it. The order is most specific first.</param>
    /// <param name="comparer">How to compare the two names. Null means <see cref="X500NameComparer.Values"/>.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
    /// <exception cref="FormatException"><paramref name="name"/> is not a distinguished name.</exception>
    public CertificateQuery WhereIssuerMatches(string name, X500NameComparer? comparer = null)
        => WhereIssuerMatches(ParseName(name), comparer);


    /// <summary>Narrows the search to certificates whose issuer is the name written in <paramref name="name"/>,
    /// under a comparer of the caller's own. Combines with other predicates by AND, like <see cref="Where"/>.</summary>
    /// <param name="name">The name as the other string overload reads it.</param>
    /// <param name="comparer">How to compare the two names. The ready-made rules are on <see cref="X500NameComparer"/>.</param>
    /// <returns>A new <see cref="CertificateQuery"/> with the predicate added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> or <paramref name="comparer"/> is null.</exception>
    /// <exception cref="FormatException"><paramref name="name"/> is not a distinguished name.</exception>
    public CertificateQuery WhereIssuerMatches(string name, IEqualityComparer<X500DistinguishedName> comparer)
        => WhereIssuerMatches(ParseName(name), comparer);


    private static X500DistinguishedName ParseName(string name)
        => X500NameDer.Write(Rfc4514.Parse(name));


    /// <summary>Whether any certificate matches <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns><see langword="true"/> if at least one matches.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public bool Any(Expression<Func<CertificateFinderResult, bool>> predicate)
    {
        foreach (var result in Where(predicate)) {
            result.Discard();
            return true;
        }
        return false;
    }


    /// <summary>Whether every certificate found matches <paramref name="predicate"/>. True if none were found.</summary>
    /// <param name="predicate">The predicate every result must satisfy.</param>
    /// <returns><see langword="true"/> if they all match, or if there are none.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public bool All(Expression<Func<CertificateFinderResult, bool>> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        return !Any(Negate(predicate));
    }


    /// <summary>The first certificate matching <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The first matching result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    public CertificateFinderResult First(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Where(predicate).First();


    /// <summary>The first certificate matching <paramref name="predicate"/>, or <see langword="null"/> if none does.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The first matching result, or <see langword="null"/>.</returns>
    public CertificateFinderResult? FirstOrDefault(Expression<Func<CertificateFinderResult, bool>> predicate)
        => Where(predicate).FirstOrDefault();


    /// <summary>The last certificate matching <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The last matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    /// <remarks>
    /// Sources are searched newest-added first, but which result within a source is "last" is unspecified:
    /// neither a directory listing nor a store enumeration promises an order.
    /// </remarks>
    public CertificateFinderResult Last(Expression<Func<CertificateFinderResult, bool>> predicate)
        => LastOrDefault(predicate)
            ?? throw new InvalidOperationException("Sequence contains no matching element");


    /// <summary>The last certificate matching <paramref name="predicate"/>, or <see langword="null"/> if none does.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The last matching result, or <see langword="null"/>.</returns>
    public CertificateFinderResult? LastOrDefault(Expression<Func<CertificateFinderResult, bool>> predicate)
    {
        using var keys = CreateSearchKeys();
        var filter = Filter.Add(predicate).SetSearchKeys(keys);

        return _sources.Distinct()
            .Reverse()
            .Select(source => source.FindLast(filter))
            .FirstOrDefault(found => found is not null);
    }


    /// <summary>The only certificate matching <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The single matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched, or more than one did.</exception>
    public CertificateFinderResult Single(Expression<Func<CertificateFinderResult, bool>> predicate)
        => SingleOrDefault(predicate)
            ?? throw new InvalidOperationException("Sequence contains no matching element");


    /// <summary>The only certificate matching <paramref name="predicate"/>, or <see langword="null"/> if none does.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The single matching result, or <see langword="null"/>.</returns>
    /// <exception cref="InvalidOperationException">More than one matched.</exception>
    public CertificateFinderResult? SingleOrDefault(Expression<Func<CertificateFinderResult, bool>> predicate)
    {
        CertificateFinderResult? found = null;
        try {
            foreach (var result in Where(predicate)) {
                if (found is not null) {
                    //Cleared first, so the handler below cannot release it a second time
                    var first = found;
                    found = null;
                    first.Discard();
                    result.Discard();
                    throw new InvalidOperationException("Sequence contains more than one matching element");
                }
                found = result;
            }
        } catch {
            if (found is not null) {
                found.Discard();
            }
            throw;
        }
        return found;
    }


    /// <summary>How many certificates match <paramref name="predicate"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <returns>The number of matching results.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public int Count(Expression<Func<CertificateFinderResult, bool>> predicate)
    {
        var count = 0;
        foreach (var result in Where(predicate)) {
            result.Discard();
            count++;
        }
        return count;
    }


    /// <summary>Whether any certificate matches <paramref name="predicate"/>. Asynchronous <see cref="Any"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns><see langword="true"/> if at least one matches.</returns>
    public async ValueTask<bool> AnyAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
    {
        await foreach (var result in Where(predicate).AsAsyncEnumerable(cancellationToken).ConfigureAwait(false)) {
            result.Discard();
            return true;
        }
        return false;
    }


    /// <summary>Whether every certificate found matches <paramref name="predicate"/>. Asynchronous <see cref="All"/>.</summary>
    /// <param name="predicate">The predicate every result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns><see langword="true"/> if they all match, or if there are none.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is null.</exception>
    public async ValueTask<bool> AllAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        return !await AnyAsync(Negate(predicate), cancellationToken).ConfigureAwait(false);
    }


    /// <summary>The first certificate matching <paramref name="predicate"/>. Asynchronous <see cref="First"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The first matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    public async ValueTask<CertificateFinderResult> FirstAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => await FirstOrDefaultAsync(predicate, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Sequence contains no matching element");


    /// <summary>The first match, or <see langword="null"/> if none does. Asynchronous <see cref="FirstOrDefault"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The first matching result, or <see langword="null"/>.</returns>
    public async ValueTask<CertificateFinderResult?> FirstOrDefaultAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
    {
        await foreach (var result in Where(predicate).AsAsyncEnumerable(cancellationToken).ConfigureAwait(false)) {
            return result;
        }
        return null;
    }


    /// <summary>The last certificate matching <paramref name="predicate"/>. Asynchronous <see cref="Last"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The last matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched.</exception>
    public async ValueTask<CertificateFinderResult> LastAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => await LastOrDefaultAsync(predicate, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Sequence contains no matching element");


    /// <summary>The last match, or <see langword="null"/> if none does. Asynchronous <see cref="LastOrDefault"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The last matching result, or <see langword="null"/>.</returns>
    public async ValueTask<CertificateFinderResult?> LastOrDefaultAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
    {
        using var keys = CreateSearchKeys();
        var filter = Filter.Add(predicate).SetSearchKeys(keys);

        foreach (var source in _sources.Distinct().Reverse()) {
            var found = await source.FindLastAsync(filter, cancellationToken).ConfigureAwait(false);
            if (found is not null) {
                return found;
            }
        }
        return null;
    }


    /// <summary>The only certificate matching <paramref name="predicate"/>. Asynchronous <see cref="Single"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The single matching result.</returns>
    /// <exception cref="InvalidOperationException">Nothing matched, or more than one did.</exception>
    public async ValueTask<CertificateFinderResult> SingleAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
        => await SingleOrDefaultAsync(predicate, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Sequence contains no matching element");


    /// <summary>The only match, or <see langword="null"/> if none does. Asynchronous <see cref="SingleOrDefault"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The single matching result, or <see langword="null"/>.</returns>
    /// <exception cref="InvalidOperationException">More than one matched.</exception>
    public async ValueTask<CertificateFinderResult?> SingleOrDefaultAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
    {
        CertificateFinderResult? found = null;
        try {
            await foreach (var result in Where(predicate).AsAsyncEnumerable(cancellationToken).ConfigureAwait(false)) {
                if (found is not null) {
                    //Cleared first, so the handler below cannot release it a second time
                    var first = found;
                    found = null;
                    first.Discard();
                    result.Discard();
                    throw new InvalidOperationException("Sequence contains more than one matching element");
                }
                found = result;
            }
        } catch {
            if (found is not null) {
                found.Discard();
            }
            throw;
        }
        return found;
    }


    /// <summary>How many certificates match <paramref name="predicate"/>. Asynchronous <see cref="Count"/>.</summary>
    /// <param name="predicate">The predicate a result must satisfy.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>The number of matching results.</returns>
    public async ValueTask<int> CountAsync(
        Expression<Func<CertificateFinderResult, bool>> predicate,
        CancellationToken cancellationToken = default)
    {
        var count = 0;
        await foreach (var result in Where(predicate).AsAsyncEnumerable(cancellationToken).ConfigureAwait(false)) {
            result.Discard();
            count++;
        }
        return count;
    }


    /// <summary>Enumerates every matching certificate, source by source, in the order the sources were added.</summary>
    /// <remarks>
    /// Sources are deduplicated by value, so a store or directory added twice is read once. Results are not:
    /// a certificate two sources both reach is reported by each of them.
    /// </remarks>
    /// <returns>An enumerator for <see cref="CertificateFinderResult"/>.</returns>
    public IEnumerator<CertificateFinderResult> GetEnumerator()
    {
        using var keys = CreateSearchKeys();
        var filter = Filter.SetSearchKeys(keys);
        foreach (var result in _sources.Distinct().SelectMany(source => source.Find(filter))) {
            yield return result;
        }
    }


    /// <inheritdoc/>
    IEnumerator IEnumerable.GetEnumerator()
        => GetEnumerator();


    /// <summary>The same results as <see cref="GetEnumerator"/>, in the same order, enumerated asynchronously.</summary>
    /// <param name="cancellationToken">Cancels the enumeration.</param>
    /// <returns>The matching results.</returns>
    /// <remarks>
    /// A method rather than <see cref="IAsyncEnumerable{T}"/> on the query itself, which would make every
    /// LINQ operator ambiguous on .NET 10. Named <c>As</c> rather than <c>To</c> because
    /// <c>ToAsyncEnumerable</c> is an extension on <see cref="IEnumerable{T}"/> that wraps the synchronous
    /// enumeration instead.
    /// </remarks>
    public async IAsyncEnumerable<CertificateFinderResult> AsAsyncEnumerable(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        using var keys = CreateSearchKeys();
        var filter = Filter.SetSearchKeys(keys);
        foreach (var source in _sources.Distinct()) {
            await foreach (var result in source.FindAsync(filter, cancellationToken).ConfigureAwait(false)) {
                yield return result;
            }
        }
    }


    /// <summary>Rewrites a predicate as its negation, so <see cref="All"/> can ask the sources for a counter-example.</summary>
    private static Expression<Func<CertificateFinderResult, bool>> Negate(
        Expression<Func<CertificateFinderResult, bool>> predicate)
        => Expression.Lambda<Func<CertificateFinderResult, bool>>(
            Expression.Not(predicate.Body),
            predicate.Parameters
        );


    private SearchKeys CreateSearchKeys()
        => new(_sources, Filter.KeyStorageFlags);


    private readonly ImmutableList<AbstractCertificateSource> _sources;
}
