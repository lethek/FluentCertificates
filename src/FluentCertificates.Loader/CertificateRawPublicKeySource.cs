using System.Text;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>A public key held as raw bytes, added with <see cref="CertificateLoader.AddRawPublicKey"/>.</summary>
/// <remarks>
/// The array is the caller's and is not copied. Two sources over the same array and algorithm are equal, so are read
/// once.
/// </remarks>
public sealed record CertificateRawPublicKeySource : AbstractCertificateSource, INamedSource
{
    internal CertificateRawPublicKeySource(byte[] data, KeyAlgorithm algorithm, int number)
    {
        _data = data;
        Algorithm = algorithm;
        Number = number;
    }


    /// <summary>What errors call this key, such as <c>the raw public key</c> or <c>the raw public key #2</c>.</summary>
    /// <remarks>It plays no part in equality.</remarks>
    public string Name => Number == 1 ? "the raw public key" : $"the raw public key #{Number}";


    /// <summary>The algorithm the bytes are read as.</summary>
    public KeyAlgorithm Algorithm { get; }


    /// <inheritdoc/>
    public override string Kind => "RawPublicKey";


    /// <summary>Which of its kind this is, counting from one.</summary>
    internal int Number { get; }


    /// <inheritdoc/>
    public bool Equals(CertificateRawPublicKeySource? other)
        => other is not null && ReferenceEquals(_data, other._data) && Algorithm.Equals(other.Algorithm);


    /// <inheritdoc/>
    public override int GetHashCode()
        => HashCode.Combine(_data, Algorithm);


    /// <summary>Prints the name and the algorithm.</summary>
    /// <param name="builder">Receives the printed members.</param>
    /// <returns>Always <see langword="true"/>.</returns>
    protected override bool PrintMembers(StringBuilder builder)
    {
        base.PrintMembers(builder);
        builder.Append(", Name = ").Append(Name);
        builder.Append(", Algorithm = ").Append(Algorithm);
        return true;
    }


    /// <inheritdoc/>
    /// <remarks>A key holds no certificate, so a search finds nothing here.</remarks>
    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        => NamedSource.Enumerate(this, filter);


    /// <inheritdoc/>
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


    LoaderInput INamedSource.CreateInput()
        => new RawPublicKeyInput(Name, _data, Algorithm);


    string INamedSource.GetLocation()
        => Name;


    private readonly byte[] _data;
}
