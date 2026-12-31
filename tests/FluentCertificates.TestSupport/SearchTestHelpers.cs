using System.IO.Abstractions;
using System.IO.Abstractions.TestingHelpers;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace FluentCertificates;

/// <summary>Helpers shared by the search tests of <c>CertificateLoader</c> and of the <c>CertificateFinder</c> adapter.</summary>
public static class SearchTestHelpers
{
    /// <summary>
    /// Captures every candidate the filter sees. Used from inside an expression tree, which cannot hold a
    /// statement body, so the capture has to be a method call.
    /// </summary>
    public static X509Certificate2 Capture(X509Certificate2 certificate)
    {
        lock (Captured) {
            Captured.Add(certificate);
        }
        return certificate;
    }


    public static readonly List<X509Certificate2> Captured = [];


    /// <summary>
    /// The encodings a text file may be written in, each with the byte order mark that names it. UTF-8
    /// is the one that carries no mark, and the one assumed when there is none.
    /// </summary>
    /// <remarks>
    /// Each case is a factory rather than a value: <see cref="Encoding"/> is a mutable reference type,
    /// so handing the same instance to every test would share it across them.
    /// </remarks>
    public static IEnumerable<Func<(string Name, Encoding Encoding)>> TextEncodings()
    {
        yield return () => ("UTF-8", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        yield return () => ("UTF-8 with BOM", new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        yield return () => ("UTF-16 LE", new UnicodeEncoding(bigEndian: false, byteOrderMark: true));
        yield return () => ("UTF-16 BE", new UnicodeEncoding(bigEndian: true, byteOrderMark: true));
        yield return () => ("UTF-32 LE", new UTF32Encoding(bigEndian: false, byteOrderMark: true));
        yield return () => ("UTF-32 BE", new UTF32Encoding(bigEndian: true, byteOrderMark: true));
    }


    /// <summary>Every file extension a directory source claims to support, with the format to write it in.</summary>
    public static IEnumerable<(string FileName, string Format)> SupportedFormats()
    {
        yield return ("cert.pem", "pem");
        yield return ("cert.ca-bundle", "pem");
        yield return ("cert.crt", "der");
        yield return ("cert.cer", "der");
        yield return ("cert.der", "der");
        yield return ("cert.pfx", "pkcs12");
        yield return ("cert.p12", "pkcs12");
        yield return ("cert.pkcs12", "pkcs12");
        yield return ("cert.p7b", "pkcs7");
        yield return ("cert.p7c", "pkcs7");
        yield return ("cert.key", "pem");
        yield return ("cert.p8", "der");
        yield return ("cert.csr", "pem");
        yield return ("cert.crl", "der");
    }


    /// <summary>Every <see cref="StoreName"/>, with the system store name it maps to.</summary>
    public static IEnumerable<(StoreName Name, string Expected)> StoreNames()
    {
        yield return (StoreName.AddressBook, "AddressBook");
        yield return (StoreName.AuthRoot, "AuthRoot");
        yield return (StoreName.CertificateAuthority, "CA");
        yield return (StoreName.Disallowed, "Disallowed");
        yield return (StoreName.My, "My");
        yield return (StoreName.Root, "Root");
        yield return (StoreName.TrustedPeople, "TrustedPeople");
        yield return (StoreName.TrustedPublisher, "TrustedPublisher");
    }


    public static byte[] CertificateFileBytes(X509Certificate2 cert, string format)
        => format switch {
            "pem" => Encoding.ASCII.GetBytes(cert.ExportCertificatePem()),
            "der" => cert.RawData,
            "pkcs12" => cert.Export(X509ContentType.Pkcs12)!,
            "pkcs7" => BuildPkcs7(cert),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, null)
        };


    /// <summary>PEM text holding one <c>CERTIFICATE</c> block per certificate, in the order given.</summary>
    public static string PemBundle(params X509Certificate2[] certificates)
        => String.Join("\n", certificates.Select(x => x.ExportCertificatePem()));


    /// <summary>A PKCS#7 bundle signed by <paramref name="signer"/>, carrying the others alongside it.</summary>
    public static byte[] BuildPkcs7(X509Certificate2 signer, params X509Certificate2[] others)
        => BuildPkcs7WithContent([0], signer, others);


    /// <summary>The same over content the caller chose, for asserting what those bytes do not affect.</summary>
    public static byte[] BuildPkcs7WithContent(byte[] content, X509Certificate2 signer, params X509Certificate2[] others)
    {
        var cms = new SignedCms(new ContentInfo(content), false);
        cms.ComputeSignature(new CmsSigner(signer));
        foreach (var cert in others) {
            cms.AddCertificate(cert);
        }
        return cms.Encode();
    }


    /// <summary>Matches anything but the certificate named "Two", which it throws on.</summary>
    public static bool ThrowsOnTwo(CertificateFinderResult result)
        => result.Certificate.Subject == "CN=Two"
            ? throw new InvalidOperationException("The predicate threw")
            : true;


    /// <summary>
    /// Denies the current user access to <paramref name="path"/> until the returned handle is disposed.
    /// A deny rule beats the allow rules the directory inherits, so this works whether or not the test
    /// process is elevated.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static IDisposable DenyDirectoryAccess(string path)
    {
        var info = new DirectoryInfo(path);
        var rule = new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!,
            FileSystemRights.ListDirectory | FileSystemRights.ReadData,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Deny
        );

        var security = info.GetAccessControl();
        security.AddAccessRule(rule);
        info.SetAccessControl(security);

        return new Restore(() => {
            var reverting = info.GetAccessControl();
            reverting.RemoveAccessRule(rule);
            info.SetAccessControl(reverting);
        });
    }


    public sealed class Restore(Action undo) : IDisposable
    {
        public void Dispose()
            => undo();
    }


    /// <summary>
    /// A <see cref="MockFileSystem"/> that counts asynchronous file reads, so a test can tell which of the
    /// two file-reading APIs a search actually used.
    /// </summary>
    public sealed class CountingFileSystem : MockFileSystem
    {
        public int AsyncReads;

        public CountingFileSystem()
            : base(new MockFileSystemOptions { CreateDefaultTempDir = false })
            => _file = new CountingFile(this, () => AsyncReads++);

        public override IFile File => _file;

        private readonly IFile _file;


        private sealed class CountingFile(MockFileSystem fileSystem, Action onAsyncRead) : MockFile(fileSystem)
        {
            public override Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
            {
                onAsyncRead();
                return base.ReadAllBytesAsync(path, cancellationToken);
            }
        }
    }


    /// <summary>A real directory on disk, removed with everything in it when the test scope ends.</summary>
    public sealed class TempDirectory : IDisposable
    {
        public string Path { get; } =
            System.IO.Path.Combine(System.IO.Path.GetTempPath(), "fluentcerts-" + Guid.NewGuid().ToString("N"));

        public TempDirectory()
            => Directory.CreateDirectory(Path);

        public void Dispose()
            => Directory.Delete(Path, true);
    }


    /// <summary>
    /// Reads a batch's thumbprints and releases each result as it goes, so a test comparing only their
    /// identities holds nothing afterwards. Each source decides what releasing means, so this is safe
    /// whether the certificates were created by the search or supplied to it.
    /// </summary>
    public static List<string> ThumbprintsOf(IEnumerable<CertificateFinderResult> results)
    {
        var thumbprints = new List<string>();
        foreach (var result in results) {
            thumbprints.Add(result.Certificate.Thumbprint);
            result.Source.Release(result);
        }
        return thumbprints;
    }


    public static X509Certificate2 CreateSelfSignedCertificate(string commonName)
    {
        using var key = ECDsa.Create();
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    }


    /// <summary>A certificate whose issuer field names <paramref name="issuerCommonName"/>, without an
    /// actual issuing certificate: signed with its own key, so it proves nothing about signatures - only
    /// useful for testing name comparisons against the asserted issuer name.</summary>
    public static X509Certificate2 CreateIssuedCertificate(string subjectCommonName, string issuerCommonName)
    {
        using var key = ECDsa.Create();
        var request = new CertificateRequest($"CN={subjectCommonName}", key, HashAlgorithmName.SHA256);
        var generator = X509SignatureGenerator.CreateForECDsa(key);
        return request.Create(
            new X500DistinguishedName($"CN={issuerCommonName}"),
            generator,
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddHours(1),
            Guid.NewGuid().ToByteArray());
    }


    public static MockFileSystem CreateEmptyMockFileSystem()
        => new(new MockFileSystemOptions { CreateDefaultTempDir = false });
}
