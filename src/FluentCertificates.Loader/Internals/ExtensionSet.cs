using System.Collections.Immutable;

namespace FluentCertificates.Internals;

/// <summary>File extensions, equal to another set holding the same ones whatever their case or order.</summary>
internal sealed class ExtensionSet(IEnumerable<string> extensions) : IEquatable<ExtensionSet>
{
    internal ImmutableHashSet<string> Values { get; } = ImmutableHashSet.CreateRange(StringComparer.OrdinalIgnoreCase, extensions);


    public bool Equals(ExtensionSet? other)
        => other != null && Values.SetEquals(other.Values);


    public override bool Equals(object? obj)
        => Equals(obj as ExtensionSet);


    public override int GetHashCode()
        => Values.Aggregate(0, (hash, x) => hash ^ StringComparer.OrdinalIgnoreCase.GetHashCode(x));


    public override string ToString()
        => $"[{string.Join(", ", Values.Order(StringComparer.OrdinalIgnoreCase))}]";
}
