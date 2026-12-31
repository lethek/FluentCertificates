using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>Something the caller asked to have read.</summary>
/// <param name="name">What errors call this input.</param>
/// <param name="password">The password given with it.</param>
//Not a record, whose generated ToString would print the password
internal abstract class LoaderInput(string name, string? password)
{
    internal string Name { get; } = name;

    internal string? Password { get; } = password;


    /// <summary>Reads the input and recognises what it holds. Each item is a new copy, for the caller to clear.</summary>
    internal abstract List<Content> ReadContents();


    /// <summary>The asynchronous counterpart of <see cref="ReadContents"/>, which an input that waits for nothing need not override.</summary>
    internal virtual ValueTask<List<Content>> ReadContentsAsync(CancellationToken cancellationToken)
        => new(ReadContents());


    /// <summary>Runs an operation on something this input holds, naming both if it fails.</summary>
    /// <param name="what">What is being read, with no article, such as "certificate".</param>
    /// <param name="read">The operation.</param>
    internal T Explain<T>(string what, Func<T> read)
    {
        try {
            return read();
        } catch (CryptographicException ex) {
            throw new CryptographicException(DescribeFailure(ex), ex);
        } catch (PlatformNotSupportedException ex) {
            throw new PlatformNotSupportedException(DescribeFailure(ex), ex);
        } catch (NotSupportedException ex) {
            throw new NotSupportedException(DescribeFailure(ex), ex);
        }

        string DescribeFailure(Exception ex)
            => $"Could not read the {what} in {Name}: {ex.Message}";
    }


    /// <summary>Creates the error for a PEM block that is needed, going by its label, but cannot be made out.</summary>
    internal CryptographicException CreateUnreadableBlockException(Content content)
        => new($"The {content.Label} block in {Name} is {(content.Kind == ContentKind.DamagedBlock ? "damaged" : "not in a format that can be read")}.");


    /// <summary>Creates the error for something the password did not open, which tells a missing one from a wrong one.</summary>
    internal CryptographicException CreatePasswordException(Exception? cause = null)
        => new(Password is null
            ? $"A password is needed to open {Name}. Give it when adding the input."
            : $"Could not open {Name} with the password given. {cause?.Message}".TrimEnd(), cause);
}
