namespace FluentCertificates.Internals;

/// <summary>What one source of a load was found to hold.</summary>
internal abstract record ReadItem;


/// <summary>What one input was found to hold.</summary>
internal sealed record InputContents(FinderInput Input, IReadOnlyList<Content> Contents) : ReadItem;


/// <summary>The certificates of a store, held certificates or a custom source, which have no content to recognise.</summary>
internal sealed record HeldContents : ReadItem
{
    /// <summary>Whoever dequeues one must release it or hand it over.</summary>
    internal Queue<CertificateFinderResult> Results { get; } = new();
}


/// <summary>
/// One thing a load reads: an input, or else a source that holds certificates only, which only a certificate load
/// reads.
/// </summary>
internal readonly record struct ReadRequest(FinderInput? Input, AbstractCertificateSource? Holder)
{
    public static implicit operator ReadRequest(FinderInput input)
        => new(input, null);
}
