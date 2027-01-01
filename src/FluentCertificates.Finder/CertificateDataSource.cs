using System.Text;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>Bytes the caller supplied, added with <see cref="CertificateFinder.AddData"/>.</summary>
/// <remarks>
/// <para>
/// The bytes must be readable: a search, like <see cref="CertificateFinder.LoadCertificates"/>, throws rather than
/// passing over them. With several
/// bad sources, which error comes first can differ between the two.
/// </para>
/// <para>
/// The array is the caller's and is not copied, so what a load or a search finds is what it holds then. Two
/// sources over the same array with the same password are equal, so are read once. An equal copy of the array
/// makes a second source.
/// </para>
/// </remarks>
public sealed record CertificateDataSource : AbstractCertificateSource, INamedSource
{
    internal CertificateDataSource(byte[] data, string? password, int number)
    {
        _data = data;
        _password = password;
        Number = number;
    }


    /// <summary>
    /// What errors and search results call these bytes, such as <c>the data</c> or <c>the data #2</c>.
    /// </summary>
    /// <remarks>It plays no part in equality.</remarks>
    public string Name => Number == 1 ? "the data" : $"the data #{Number}";


    /// <inheritdoc/>
    public override string Kind => "Data";


    /// <summary>Which of its kind this is, counting from one.</summary>
    internal int Number { get; }


    /// <inheritdoc/>
    public bool Equals(CertificateDataSource? other)
        => other is not null && ReferenceEquals(_data, other._data) && _password == other._password;


    /// <inheritdoc/>
    public override int GetHashCode()
        => HashCode.Combine(_data, _password);


    /// <summary>Prints the name, with the password redacted. The bytes may hold a private key, so are left out.</summary>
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
        => new DataInput(Name, _data, _password);


    string INamedSource.GetLocation()
        => Name;


    private readonly byte[] _data;
    private readonly string? _password;
}
