using System.IO.Abstractions;
using System.Text;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>A file the caller named, added with <see cref="CertificateFinder.AddFile"/>.</summary>
/// <remarks>
/// The file must be readable: a search, like <see cref="CertificateFinder.LoadCertificates"/>, throws rather than
/// passing over it. With several
/// bad sources, which error comes first can differ between the two. Two sources with the same path, password and file system are equal, so are read once.
/// </remarks>
public sealed record CertificateFileSource : AbstractCertificateSource, INamedSource
{
    internal CertificateFileSource(string path, string? password, IFileSystem fileSystem)
    {
        Path = path;
        _password = password;
        _fileSystem = fileSystem;
    }


    /// <summary>The path of the file, as it was given.</summary>
    public string Path { get; }


    /// <inheritdoc/>
    public override string Kind => "File";


    /// <summary>Prints the path, with the password redacted.</summary>
    /// <param name="builder">Receives the printed members.</param>
    /// <returns>Always <see langword="true"/>.</returns>
    protected override bool PrintMembers(StringBuilder builder)
    {
        base.PrintMembers(builder);
        builder.Append(", Path = ").Append(Path);
        builder.Append(", Password = ").Append(_password is null ? "null" : "***");
        return true;
    }


    /// <inheritdoc/>
    /// <remarks>Nothing is filtered natively: answering a predicate means reading the whole source anyway.</remarks>
    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        => NamedSource.Enumerate(this, filter);


    /// <inheritdoc/>
    /// <remarks>One batch, so there is no order of batches to reverse.</remarks>
    protected override IEnumerable<CertificateBatch> EnumerateDescending(CertificateFilter filter)
        => NamedSource.Enumerate(this, filter);


    /// <inheritdoc/>
    protected override IAsyncEnumerable<CertificateBatch> EnumerateAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
        => NamedSource.EnumerateAsync(this, filter, cancellationToken);


    /// <inheritdoc/>
    protected override IAsyncEnumerable<CertificateBatch> EnumerateDescendingAsync(
        CertificateFilter filter,
        CancellationToken cancellationToken)
        => NamedSource.EnumerateAsync(this, filter, cancellationToken);


    FinderInput INamedSource.CreateInput()
        => new FileInput(_fileSystem, Path, _password);


    string INamedSource.GetLocation()
        => _fileSystem.Path.GetFullPath(Path);


    private readonly string? _password;
    private readonly IFileSystem _fileSystem;
}
