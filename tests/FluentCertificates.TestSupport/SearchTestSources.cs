using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>
/// Overrides nothing but <c>Enumerate</c>, so it exercises what a minimal third-party source inherits.
/// </summary>
public sealed record MinimalSource(X509Certificate2 Certificate) : AbstractCertificateSource
{
    public override string Kind => "Minimal";

    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        => [new CertificateBatch([Certificate], "only")];
}


/// <summary>
/// A source with a fixed kind and location, for exercising collation and predicate hand-off without a
/// real store or directory behind it.
/// </summary>
public sealed record StubSource(string SourceKind, string At, params X509Certificate2[] Certificates)
    : AbstractCertificateSource
{
    public override string Kind => SourceKind;

    /// <summary>Whether this stub can enumerate backwards.</summary>
    public bool Descending { get; init; }

    /// <summary>
    /// Whether this stub overrides the asynchronous members. Left off, it implements the synchronous
    /// ones alone, which is what a third-party source with nothing to await would do.
    /// </summary>
    public bool Async { get; init; }

    /// <summary>Whether this stub treats the certificates as its own to dispose.</summary>
    public bool Owns { get; init; }

    public List<int> ReceivedPredicateCounts { get; } = [];

    /// <summary>Records which direction the source was read in, and whether it was read at all.</summary>
    public List<string> Calls { get; } = [];

    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
    {
        ReceivedPredicateCounts.Add(filter.Predicates.Length);
        Calls.Add("forward");
        return [new CertificateBatch(Certificates, At)];
    }

    protected override IEnumerable<CertificateBatch>? EnumerateDescending(CertificateFilter filter)
    {
        if (!Descending) {
            return null;
        }
        ReceivedPredicateCounts.Add(filter.Predicates.Length);
        Calls.Add("descending");
        //One batch, and a batch is read back to front for us: there is no order of batches to reverse
        return [new CertificateBatch(Certificates, At)];
    }

    protected override IAsyncEnumerable<CertificateBatch> EnumerateAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
    {
        if (!Async) {
            return base.EnumerateAsync(filter, cancellationToken);
        }
        ReceivedPredicateCounts.Add(filter.Predicates.Length);
        Calls.Add("forward-async");
        return ToAsync([new CertificateBatch(Certificates, At)]);
    }

    protected override IAsyncEnumerable<CertificateBatch>? EnumerateDescendingAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
    {
        if (!Async || !Descending) {
            return base.EnumerateDescendingAsync(filter, cancellationToken);
        }
        ReceivedPredicateCounts.Add(filter.Predicates.Length);
        Calls.Add("descending-async");
        return ToAsync([new CertificateBatch(Certificates, At)]);
    }

    //No CancellationToken by design: a source is cancellable without checking one itself, which is
    //half of what AsAsyncEnumerable_WhenCancelled_Throws pins by running against this stub both ways
#pragma warning disable CS1998 //Nothing to await: the stub's certificates are already in memory
    // ReSharper disable once AsyncMethodWithoutAwait
    private static async IAsyncEnumerable<CertificateBatch> ToAsync(IEnumerable<CertificateBatch> batches)
    {
        foreach (var batch in batches) {
            yield return batch;
        }
    }
#pragma warning restore CS1998

    //Defaults to leaving them alone: the certificates belong to the test unless Owns says otherwise
    public override void Release(CertificateFinderResult result)
    {
        if (Owns) {
            base.Release(result);
        }
    }
}


/// <summary>
/// A source that records what it was asked to release rather than disposing it, standing in for one
/// backed by a cache or a pool.
/// </summary>
public sealed record CountingReleaseSource(params X509Certificate2[] Certificates) : AbstractCertificateSource
{
    public override string Kind => "Counting";

    public List<X509Certificate2> Released { get; } = [];

    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        => [new CertificateBatch(Certificates, "at")];

    public override void Release(CertificateFinderResult result)
        => Released.Add(result.Certificate);
}


/// <summary>
/// A source that yields its first certificate and then gives up, standing in for a search cancelled
/// after it has already found something.
/// </summary>
public sealed record ThrowingSource(params X509Certificate2[] Certificates) : AbstractCertificateSource
{
    public override string Kind => "Throwing";

    /// <summary>Whether this stub treats the certificates as its own to dispose.</summary>
    public bool Owns { get; init; }

    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
    {
        //A batch each, so the certificates it never reaches are never materialised into one
        var yielded = 0;
        foreach (var certificate in Certificates) {
            if (yielded++ == 1) {
                throw new OperationCanceledException();
            }
            yield return new CertificateBatch([certificate], "at");
        }
    }

    public override void Release(CertificateFinderResult result)
    {
        if (Owns) {
            base.Release(result);
        }
    }
}
