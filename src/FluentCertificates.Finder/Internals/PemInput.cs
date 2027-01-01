namespace FluentCertificates.Internals;

/// <summary>PEM text supplied by the caller.</summary>
internal sealed class PemInput(string name, string pem, string? password) : FinderInput(name, password)
{
    internal override List<Content> ReadContents()
        => ContentReader.ReadPem(pem);
}
