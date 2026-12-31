using System.Text;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>A key the caller holds, added with <see cref="CertificateLoader.AddKeys"/>.</summary>
/// <remarks>
/// The key stays the caller's and is never disposed, so keep it usable until the last load method or search has run.
/// Two sources over the same instance are equal, so it is read once.
/// </remarks>
public sealed record CertificateKeySource : AbstractCertificateSource, INamedSource
{
    internal CertificateKeySource(CertificateKey key, int number)
    {
        _key = key;
        Number = number;
    }


    /// <summary>What errors call this key, such as <c>the key</c> or <c>the key #2</c>.</summary>
    /// <remarks>It plays no part in equality.</remarks>
    public string Name => Number == 1 ? "the key" : $"the key #{Number}";


    /// <inheritdoc/>
    public override string Kind => "Key";


    /// <summary>Which of its kind this is, counting from one.</summary>
    internal int Number { get; }


    /// <inheritdoc/>
    public bool Equals(CertificateKeySource? other)
        => other is not null && ReferenceEquals(_key, other._key);


    /// <inheritdoc/>
    public override int GetHashCode()
        => _key.GetHashCode();


    /// <summary>Prints the name, and nothing of the key.</summary>
    /// <param name="builder">Receives the printed members.</param>
    /// <returns>Always <see langword="true"/>.</returns>
    protected override bool PrintMembers(StringBuilder builder)
    {
        base.PrintMembers(builder);
        builder.Append(", Name = ").Append(Name);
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
        => new HeldKeyInput(Name, _key);


    string INamedSource.GetLocation()
        => Name;


    private readonly CertificateKey _key;
}
