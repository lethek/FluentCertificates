namespace FluentCertificates.Internals;

/// <summary>Bytes supplied by the caller, whose array is only ever read.</summary>
internal sealed class DataInput(string name, byte[] data, string? password) : FinderInput(name, password)
{
    internal override List<Content> ReadContents()
        => ContentReader.Read(data);
}
