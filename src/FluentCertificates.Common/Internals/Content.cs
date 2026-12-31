namespace FluentCertificates.Internals;

/// <summary>One structure found in a file, PEM text or bytes.</summary>
/// <param name="Kind">What <paramref name="Der"/> is, judged from its shape.</param>
/// <param name="Der">The encoded structure, in an array nothing else refers to. Empty if it could not be decoded.</param>
/// <param name="Label">The label of the PEM block it came from, or <see langword="null"/> if it was binary or encrypted by OpenSSL's own method.</param>
/// <param name="Line">The line that PEM block starts on, counting from one, or <see langword="null"/> where there is no label.</param>
internal sealed record Content(ContentKind Kind, byte[] Der, string? Label = null, int? Line = null)
{
    /// <summary>Adds to a name for this, such as "certificate", the line it is on if it has one.</summary>
    internal string AddLine(string name)
        => Line is null ? name : $"{name} on line {Line}";


    /// <summary>Whether this is a PEM block that claims to hold certificates but cannot be made out, which is an error and not something to pass over.</summary>
    internal bool IsUnreadableCertificate
        => Kind is ContentKind.Unknown or ContentKind.DamagedBlock && CertificateLabels.Contains(Label);


    /// <summary>The PEM labels certificates go by.</summary>
    private static readonly string?[] CertificateLabels = ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE", "PKCS7", "CMS", "PKCS12"];
}
