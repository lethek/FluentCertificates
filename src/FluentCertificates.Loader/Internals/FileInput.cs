using System.IO.Abstractions;
using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>A file, which errors call by the path the caller gave.</summary>
internal sealed class FileInput(IFileSystem fileSystem, string path, string? password) : LoaderInput(path, password)
{
    internal override List<Content> ReadContents()
        => Parse(fileSystem.File.ReadAllBytes(Name));


    internal override async ValueTask<List<Content>> ReadContentsAsync(CancellationToken cancellationToken)
        => Parse(await fileSystem.File.ReadAllBytesAsync(Name, cancellationToken).ConfigureAwait(false));


    /// <summary>Recognises what the file's bytes hold, then clears them.</summary>
    private static List<Content> Parse(byte[] data)
    {
        try {
            return ContentReader.Read(data);
        } finally {
            CryptographicOperations.ZeroMemory(data);
        }
    }
}
