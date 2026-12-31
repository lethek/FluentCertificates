namespace FluentCertificates.Internals;

/// <summary>What one input was found to hold.</summary>
internal sealed record InputContents(LoaderInput Input, IReadOnlyList<Content> Contents)
{
    /// <summary>The certificates of a <see cref="SourceInput"/>. Whoever dequeues one must release it or hand it over.</summary>
    internal Queue<CertificateFinderResult> Results { get; } = new();
}
