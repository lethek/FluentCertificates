namespace FluentCertificates.Internals;

/// <summary>One structure found in a file, PEM text or bytes.</summary>
/// <param name="Kind">What <paramref name="Der"/> is, judged from its shape.</param>
/// <param name="Der">The encoded structure, in an array nothing else refers to. Empty if it could not be decoded.</param>
/// <param name="Label">The label of the PEM block it came from, or <see langword="null"/> if it was binary or encrypted by OpenSSL's own method.</param>
internal sealed record Content(ContentKind Kind, byte[] Der, string? Label);
