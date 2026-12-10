namespace FluentCertificates;

/// <summary>A temporary directory for files handed to OpenSSH tools, deleted on disposal.</summary>
internal sealed class TemporaryDirectory : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("fluentcert-ssh-").FullName;

    public string Write(string name, string content)
    {
        var path = System.IO.Path.Combine(Path, name);
        File.WriteAllText(path, content);
        return path;
    }

    /// <summary>Writes a file only its owner can read, as OpenSSH requires of a private key.</summary>
    public string WritePrivateKey(string name, string content)
    {
        var path = Write(name, content);
        if (!OperatingSystem.IsWindows()) {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        return path;
    }

    public void Dispose()
        => Directory.Delete(Path, recursive: true);
}
