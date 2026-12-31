namespace FluentCertificates.Internals;

/// <summary>
/// A source over something the caller named, which must be readable. The load methods read it as well as a search.
/// </summary>
internal interface INamedSource
{
    /// <summary>A reader for what this source names.</summary>
    LoaderInput CreateInput();


    /// <summary>The location a search reports for the certificates read from here.</summary>
    string GetLocation();
}
