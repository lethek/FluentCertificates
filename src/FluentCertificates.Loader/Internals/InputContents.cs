namespace FluentCertificates.Internals;

/// <summary>What one input was found to hold.</summary>
internal sealed record InputContents(LoaderInput Input, IReadOnlyList<Content> Contents);
