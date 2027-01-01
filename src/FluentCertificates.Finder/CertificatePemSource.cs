using System.Text;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>PEM text the caller supplied, added with <see cref="CertificateFinder.AddPem"/>.</summary>
/// <remarks>
/// The text must be readable: a search, like <see cref="CertificateFinder.LoadCertificates"/>, throws rather than
/// passing over it. With several
/// bad sources, which error comes first can differ between the two. Two sources with the same text and password are equal, so are read once.
/// </remarks>
public sealed record CertificatePemSource : AbstractCertificateSource, INamedSource
{
    internal CertificatePemSource(string pem, string? password, int number)
    {
        _pem = pem;
        _password = password;
        Number = number;
    }


    /// <summary>
    /// What errors and search results call this text, such as <c>the PEM text</c> or <c>the PEM text #2</c>.
    /// </summary>
    /// <remarks>It plays no part in equality.</remarks>
    public string Name => Number == 1 ? "the PEM text" : $"the PEM text #{Number}";


    /// <inheritdoc/>
    public override string Kind => "Pem";


    /// <summary>Which of its kind this is, counting from one.</summary>
    internal int Number { get; }


    /// <inheritdoc/>
    public bool Equals(CertificatePemSource? other)
        => other is not null && _pem == other._pem && _password == other._password;


    /// <inheritdoc/>
    public override int GetHashCode()
        => HashCode.Combine(_pem, _password);


    /// <summary>Prints the name, with the password redacted. The text may hold a private key, so is left out.</summary>
    /// <param name="builder">Receives the printed members.</param>
    /// <returns>Always <see langword="true"/>.</returns>
    protected override bool PrintMembers(StringBuilder builder)
    {
        base.PrintMembers(builder);
        builder.Append(", Name = ").Append(Name);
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
        => new PemInput(Name, _pem, _password);


    string INamedSource.GetLocation()
        => Name;


    private readonly string _pem;
    private readonly string? _password;
}
