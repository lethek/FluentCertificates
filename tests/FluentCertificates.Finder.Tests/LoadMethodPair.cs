namespace FluentCertificates;

/// <summary>A load method and its asynchronous version.</summary>
public sealed record LoadMethodPair(string Name, Action<CertificateFinder> Run, Func<CertificateFinder, CancellationToken, Task> RunAsync)
{
    public override string ToString() => Name;
}
