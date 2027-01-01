using System.IO.Abstractions.TestingHelpers;

namespace FluentCertificates;

internal static class TestPaths
{
    /// <summary>A mock file's path as the loader reports it, which on Windows has a drive.</summary>
    internal static string GetFullPath(string path)
        => new MockFileSystem().Path.GetFullPath(path);
}
