using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>An encoded key and the input it was found in.</summary>
/// <param name="Input">The input.</param>
/// <param name="Candidate">The key, or only its public half where <paramref name="Held"/> is set.</param>
/// <param name="Held">
/// The caller's own private key, where it cannot be exported. It can only be attached as it is, and is never disposed.
/// </param>
internal sealed record InputKey(FinderInput Input, KeyCandidate Candidate, CertificateKey? Held = null)
{
    internal bool IsPrivate => Held != null || Candidate.IsPrivate;


    /// <param name="family">The family to read the key as, or <see langword="null"/> to take it from the key.</param>
    /// <returns>A new key, owned by the caller.</returns>
    /// <exception cref="NotSupportedException">The key cannot be copied, or this platform cannot handle it.</exception>
    internal CertificateKey Import(KeyAlgorithmFamily? family)
        => Held is null
            ? Input.RunAndNameFailure(DescribeKind(), () => KeyImporter.Import(Candidate, family))
            : throw new NotSupportedException($"The {Describe()} cannot be exported, so no copy of it can be made.");


    /// <summary>Describes the key for an error, such as "ECDsa private key in server.key".</summary>
    internal string Describe()
        => $"{DescribeKind()} in {Input.Name}";


    private string DescribeKind()
        => $"{Candidate.Family?.ToString() ?? Candidate.Oid} {(IsPrivate ? "private" : "public")} key";


    /// <summary>A copy that outlives the contents the key was read from, which clearing those would clear.</summary>
    internal InputKey Copy()
        => this with { Candidate = Candidate with { Der = Candidate.Der.ToArray() } };


    internal void Clear()
        => CryptographicOperations.ZeroMemory(Candidate.Der);
}
