using Assembly = System.Reflection.Assembly;

namespace FluentCertificates;

/// <summary>Reads the <c>ssh-keygen</c> fixtures embedded from <c>TestData</c>; <c>TestData/generate.sh</c> made them.</summary>
internal static class TestData
{
    /// <summary>Reads a fixture's single line, without its line ending.</summary>
    public static string ReadLine(string name)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream($"FluentCertificates.TestData.{name}")
            ?? throw new FileNotFoundException($"No embedded fixture named {name}");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().TrimEnd('\n', '\r');
    }
}
