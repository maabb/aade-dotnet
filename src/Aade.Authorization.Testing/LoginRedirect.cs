using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Http;

namespace Aade.Authorization.Testing;

internal static class LoginRedirect
{
    public static bool ValidPath(string? path) =>
        path is { Length: > 0 and <= 1024 } && path.StartsWith('/')
        && path.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.' or '~')
        && !path.Contains("//", StringComparison.Ordinal)
        && !path.Split('/').Any(segment => segment is "." or "..");

    // Capture before the application can mutate Request.Host or Request.Scheme.
    internal readonly record struct RequestOrigin(string Scheme, string Host, int Port);

    public static RequestOrigin? Origin(HttpRequest request)
    {
        if (!request.Host.HasValue || (!request.IsHttps && !string.Equals(request.Scheme, "http", StringComparison.OrdinalIgnoreCase)))
            return null;
        try
        {
            return ParseAuthority(request.IsHttps ? "https" : "http", request.Host.ToUriComponent());
        }
        catch (ArgumentException) { return null; } // Invalid internationalized host.
    }

    private static RequestOrigin? ParseAuthority(string scheme, ReadOnlySpan<char> authority)
    {
        // Only a colon outside a bracketed IPv6 address can introduce a port.
        var end = authority.StartsWith("[") ? authority.IndexOf(']') + 1 : authority.IndexOf(':');
        if (end < 0) end = authority.Length;
        var host = authority[..end].ToString();
        var kind = Uri.CheckHostName(host);
        if (kind == UriHostNameType.Unknown) return null;
        // Compare expanded and compressed literals by address. Keep any zone ID
        // literal so parsing cannot silently discard a different interface.
        if (kind == UriHostNameType.IPv6 && !host.Contains('%'))
        {
            if (!IPAddress.TryParse(host, out var address)) return null;
            host = address.ToString();
        }
        int port = scheme == "https" ? 443 : 80;
        if (end < authority.Length)
        {
            if (authority[end] != ':' || !ushort.TryParse(authority[(end + 1)..],
                NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return null;
            port = number;
        }
        return new(scheme, host, port);
    }

    // Compare the original path literally. Never follow, log or persist the Location header.
    public static bool Matches(IHeaderDictionary headers, string expected, RequestOrigin? origin)
    {
        var values = headers.Location;
        if (values.Count != 1 || values[0] is not { Length: > 0 } location
            || location.Contains('#') || location.Any(char.IsControl)) return false;
        var query = location.IndexOf('?');
        var target = query < 0 ? location.AsSpan() : location.AsSpan(0, query);
        if (target.StartsWith("/")) return target.SequenceEqual(expected);
        if (origin is not { } request || !target.EndsWith(expected, StringComparison.Ordinal)) return false;
        var prefix = request.Scheme + "://";
        if (target.Length <= prefix.Length + expected.Length ||
            !target.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        var authority = target[prefix.Length..^expected.Length];
        return ParseAuthority(request.Scheme, authority) is { } observed
            && observed.Port == request.Port && string.Equals(observed.Host, request.Host, StringComparison.OrdinalIgnoreCase);
    }
}
