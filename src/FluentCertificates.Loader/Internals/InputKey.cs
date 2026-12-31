using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>An encoded key and the input it was found in.</summary>
internal sealed record InputKey(LoaderInput Input, KeyCandidate Candidate)
{
    /// <param name="family">The family to read the key as, or <see langword="null"/> to take it from the key.</param>
    /// <returns>A new key, owned by the caller.</returns>
    internal CertificateKey Import(KeyAlgorithmFamily? family)
        => Input.RunAndNameFailure(DescribeKind(), () => KeyImporter.Import(Candidate, family));


    /// <summary>Describes the key for an error, such as "ECDsa private key in server.key".</summary>
    internal string Describe()
        => $"{DescribeKind()} in {Input.Name}";


    private string DescribeKind()
        => $"{Candidate.Family?.ToString() ?? Candidate.Oid} {(Candidate.IsPrivate ? "private" : "public")} key";


    /// <summary>A copy that outlives the contents the key was read from, which clearing those would clear.</summary>
    internal InputKey Copy()
        => this with { Candidate = Candidate with { Der = Candidate.Der.ToArray() } };


    internal void Clear()
        => CryptographicOperations.ZeroMemory(Candidate.Der);
}
