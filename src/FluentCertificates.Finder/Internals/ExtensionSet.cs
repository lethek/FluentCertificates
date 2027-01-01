using System.Collections.Immutable;

namespace FluentCertificates.Internals;

/// <summary>
/// File extensions, equal to another set holding the same ones whatever their case or order. Each is kept with its
/// leading dot, which <c>pem</c> and <c>*.pem</c> are given.
/// </summary>
internal sealed class ExtensionSet(IEnumerable<string> extensions) : IEquatable<ExtensionSet>
{
    internal ImmutableHashSet<string> Values { get; } = ImmutableHashSet.CreateRange(StringComparer.OrdinalIgnoreCase, extensions.Select(AddDot));


    /// <summary>Writes an extension as a file's is read. An empty one stands for a file that has none.</summary>
    private static string AddDot(string extension)
        => extension.StartsWith("*.", StringComparison.Ordinal) ? extension[1..]
            : extension.Length == 0 || extension.StartsWith('.') ? extension
            : "." + extension;


    public bool Equals(ExtensionSet? other)
        => other != null && Values.SetEquals(other.Values);


    public override bool Equals(object? obj)
        => Equals(obj as ExtensionSet);


    public override int GetHashCode()
        => Values.Aggregate(0, (hash, x) => hash ^ StringComparer.OrdinalIgnoreCase.GetHashCode(x));


    public override string ToString()
        => $"[{string.Join(", ", Values.Order(StringComparer.OrdinalIgnoreCase))}]";
}
