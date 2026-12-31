namespace FluentCertificates.Internals;

/// <summary>A source that holds certificates only: a store, held certificates or a custom source.</summary>
/// <remarks>It has no content to recognise, so only a certificate load reads it.</remarks>
internal sealed class SourceInput(AbstractCertificateSource source) : LoaderInput(source.Kind, null)
{
    internal AbstractCertificateSource Source => source;


    internal override List<Content> ReadContents()
        => [];
}
