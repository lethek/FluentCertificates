using System.Collections.Immutable;
using System.IO.Abstractions;

using FluentCertificates.Internals;

namespace FluentCertificates;

/// <summary>
/// An immutable fluent API for loading certificates, keys, certificate signing requests and certificate
/// revocation lists from files, PEM text and bytes, and for searching stores, directories, certificates you
/// already hold and custom sources.
/// </summary>
/// <remarks>
/// <para>
/// Add the inputs, then call a load method. Nothing is read until then, and each call reads the inputs again.
/// The format of an input is worked out from its content, so a wrong file extension or PEM label does not matter.
/// </para>
/// <para>
/// Stores, directories, held certificates and custom sources are searched with <see cref="FindCertificates"/>.
/// The load methods read only the inputs added with <c>AddFile</c>, <c>AddPem</c> and <c>AddData</c>, and a search
/// does not read those.
/// </para>
/// <para>
/// Every load method throws if there is an input in which nothing is recognised, even when the others hold what was
/// asked for. An input that holds something recognised but not wanted is passed over.
/// </para>
/// <para>
/// A password belongs to the input it is given with, and is never printed.
/// </para>
/// </remarks>
public sealed partial record CertificateLoader
{
    /// <summary>Initializes a new instance of the <see cref="CertificateLoader"/> class.</summary>
    /// <param name="fileSystem">An <see cref="IFileSystem"/> to read files through, or null for the default.</param>
    public CertificateLoader(IFileSystem? fileSystem = null)
        => _fileSystem = fileSystem ?? new FileSystem();


    /// <summary>Adds a file in any supported format, whether binary or PEM text.</summary>
    /// <param name="path">The path of the file.</param>
    /// <param name="password">The password that protects what the file holds, or null if nothing does.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the file added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="path"/> is null.</exception>
    public CertificateLoader AddFile(string path, string? password = null)
    {
        ArgumentNullException.ThrowIfNull(path);
        return Add(new FileInput(_fileSystem, path, password));
    }


    /// <summary>Adds PEM text, holding any number of blocks.</summary>
    /// <param name="pem">The PEM text.</param>
    /// <param name="password">The password that protects what the text holds, or null if nothing does.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the text added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> is null.</exception>
    public CertificateLoader AddPem(string pem, string? password = null)
    {
        ArgumentNullException.ThrowIfNull(pem);
        return Add(new PemInput(GetInputName<PemInput>("the PEM text"), pem, password));
    }


    /// <summary>Adds bytes in any supported format, whether binary or PEM text.</summary>
    /// <remarks>
    /// The array is not copied, so that no copy of a private key is left behind. Keep it unchanged until the last
    /// load method has run. The loader never changes it.
    /// </remarks>
    /// <param name="data">The bytes.</param>
    /// <param name="password">The password that protects what the bytes hold, or null if nothing does.</param>
    /// <returns>A new <see cref="CertificateLoader"/> with the bytes added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is null.</exception>
    public CertificateLoader AddData(byte[] data, string? password = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Add(new DataInput(GetInputName<DataInput>("the data"), data, password));
    }


    private ImmutableList<LoaderInput> Inputs { get; init; } = [];


    private CertificateLoader Add(LoaderInput input)
        => this with { Inputs = Inputs.Add(input) };


    /// <summary>Names an input that has no path, numbering the second and later of its kind so that errors can tell them apart.</summary>
    private string GetInputName<T>(string name) where T : LoaderInput
    {
        var count = Inputs.OfType<T>().Count();
        return count == 0 ? name : $"{name} #{count + 1}";
    }


    private readonly IFileSystem _fileSystem;
}
