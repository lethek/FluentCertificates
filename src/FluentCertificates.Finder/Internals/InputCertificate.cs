using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>A certificate found in the inputs, and the private key found for it.</summary>
internal sealed class InputCertificate
{
    private CertificateFinderResult? _result;


    /// <param name="certificate">A certificate read from a file, PEM text or data, which this then owns.</param>
    internal InputCertificate(X509Certificate2 certificate)
    {
        Certificate = certificate;
        IsFromFile = true;
    }


    /// <param name="result">A certificate from a source that holds certificates only, which stays that source's to release.</param>
    internal InputCertificate(CertificateFinderResult result)
    {
        Certificate = result.Certificate;
        _result = result;
    }


    /// <summary>The certificate, which may already carry its private key, as from a PFX or a store.</summary>
    internal X509Certificate2 Certificate { get; private set; }

    /// <summary>The key to attach, or <see langword="null"/> if no input holds it.</summary>
    internal InputKey? Key { get; set; }

    internal bool HasPrivateKey => Key != null || Certificate.HasPrivateKey;

    /// <summary>Whether any copy came from a file, PEM text or data.</summary>
    internal bool IsFromFile { get; set; }

    /// <summary>Whether the instance may be someone else's, so that the caller gets a copy.</summary>
    internal bool IsBorrowed => _result is { Source.LendsCertificates: true };


    /// <summary>Whether to keep this copy of a certificate rather than the other one.</summary>
    /// <remarks>
    /// A copy with a private key comes first, and then a file's, which needs no copying to hand over.
    /// </remarks>
    internal bool IsPreferredTo(InputCertificate other)
        => (Certificate.HasPrivateKey, _result is null).CompareTo((other.Certificate.HasPrivateKey, other._result is null)) > 0;


    /// <summary>Lets go of the certificate and holds a copy of it in its place, which this then owns.</summary>
    internal void Replace(X509Certificate2 copy)
    {
        Release();
        _result = null;
        Certificate = copy;
    }


    /// <summary>Lets go of a certificate that the caller is not getting.</summary>
    internal void Release()
    {
        if (_result is null) {
            Certificate.Dispose();
        } else {
            _result.Source.Release(_result);
        }
    }
}
