using System.Text;


namespace FluentCertificates;

/// <summary>
/// Reads and writes the <c>&lt;type&gt; &lt;base64&gt; [comment]</c> lines of <c>.pub</c> and <c>-cert.pub</c>
/// files.
/// </summary>
internal static class SshLine
{
    /// <summary>Splits a line into its type, decoded data and comment, which is <see langword="null"/> if there is none.</summary>
    /// <param name="line">The line, without its line ending.</param>
    /// <param name="noun">What the line holds, such as "SSH public key", for error messages.</param>
    /// <param name="checkType">Checks the type before the data is decoded, so an unsupported type is reported as such.</param>
    /// <exception cref="FormatException">Thrown when the line is not in that form or its data is not valid base64.</exception>
    public static (string Type, byte[] Data, string? Comment) ParseLine(string line, string noun, Action<string>? checkType = null)
    {
        var parts = line.Split(' ', 3);
        if (parts.Length < 2 || parts[0].Length == 0 || parts[1].Length == 0) {
            throw new FormatException($"An {noun} line must be '<type> <base64> [comment]'");
        }
        checkType?.Invoke(parts[0]);

        try {
            return (parts[0], Convert.FromBase64String(parts[1]), parts.Length == 3 ? parts[2] : null);
        } catch (FormatException ex) {
            throw new FormatException($"The {noun} is not valid base64", ex);
        }
    }


    /// <summary>Formats a line, the inverse of <see cref="ParseLine"/>.</summary>
    public static string FormatLine(string type, byte[] data, string? comment)
    {
        var builder = new StringBuilder(type).Append(' ').Append(Convert.ToBase64String(data));
        if (comment != null) {
            builder.Append(' ').Append(comment);
        }

        return builder.ToString();
    }
}
