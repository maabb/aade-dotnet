using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Aade.Web.Defense;

public static class ScannedUploads
{
    /// <summary>Map a raw application/octet-stream POST. Only invoke the handler for a clean verdict.</summary>
    public static RouteHandlerBuilder MapScannedUpload(this IEndpointRouteBuilder routes, string pattern,
        Func<HttpContext, ReadOnlyMemory<byte>, Task<IResult>> onClean)
    {
        ArgumentNullException.ThrowIfNull(onClean);
        // A multicast Func returns only its last Task, leaving earlier writes unobserved.
        if (onClean.GetInvocationList().Length != 1)
            throw new ArgumentException("Supply one clean upload handler.", nameof(onClean));
        var state = routes.ServiceProvider.GetRequiredService<DefenseState>();
        Task<IResult> Handle(HttpContext context) => Process(context, state, onClean);
        return routes.MapPost(pattern, (Func<HttpContext, Task<IResult>>)Handle);
    }

    private static async Task<IResult> Process(HttpContext context, DefenseState state,
        Func<HttpContext, ReadOnlyMemory<byte>, Task<IResult>> onClean)
    {
        IResult Deny(string reason, int status)
        {
            DefenseExtensions.Deny(context, reason, status);
            return Results.Empty;
        }

        var request = context.Request;
        var options = state.Options;
        if (!string.Equals(request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase) ||
            request.Headers.ContainsKey("Content-Encoding"))
            return Deny("upload_format", 415);
        if (request.ContentLength == 0) return Deny("upload_empty", 400);
        if (request.ContentLength > options.MaxUploadBytes) return Deny("upload_size", 413);
        if (!state.Uploads.Wait(0))
        {
            DefenseExtensions.Reject(context, "upload_capacity", 1);
            return Results.Empty;
        }

        var abort = context.RequestAborted;
        try
        {
            // Own this buffer through scanning and delivery. A caller can safely return a deferred result.
            var limit = (int)(request.ContentLength ?? options.MaxUploadBytes);
            // Unknown lengths start small. The extra byte lets the server distinguish EOF
            // at exactly the limit from a body exceeding it without trusting Content-Length.
            int capacity = request.ContentLength.HasValue ? limit + 1 : Math.Min(limit + 1, 8192);
            var buffer = new byte[capacity];
            int count = 0;
            using (var body = CancellationTokenSource.CreateLinkedTokenSource(abort))
            {
                body.CancelAfter(options.UploadTimeout);
                try
                {
                    while (count <= limit)
                    {
                        if (count == buffer.Length)
                            Array.Resize(ref buffer, Math.Min(limit + 1, 2 * count));
                        int read = await request.Body.ReadAsync(buffer.AsMemory(count), body.Token);
                        if (read == 0) break;
                        count += read;
                    }
                    body.Token.ThrowIfCancellationRequested();
                }
                catch (OperationCanceledException) when (!abort.IsCancellationRequested)
                {
                    return Deny("upload_timeout", 408);
                }
            }
            if (count > options.MaxUploadBytes) return Deny("upload_size", 413);
            if (count == 0 || (request.ContentLength.HasValue && count != limit))
                return Deny("upload_length", 400);

            var bytes = buffer.AsMemory(0, count);
            using (var scan = CancellationTokenSource.CreateLinkedTokenSource(abort))
            {
                scan.CancelAfter(options.ScanTimeout);
                try
                {
                    var verdict = await Scan(bytes, options.ClamAvPort, scan.Token);
                    scan.Token.ThrowIfCancellationRequested();
                    if (verdict == Verdict.Blocked) return Deny("upload_blocked", 422);
                    if (verdict != Verdict.Clean) return Deny("scanner_unavailable", 503);
                }
                catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
                {
                    abort.ThrowIfCancellationRequested();
                    return Deny("scanner_unavailable", 503);
                }
            }
            abort.ThrowIfCancellationRequested();
            return await onClean(context, bytes);
        }
        finally { state.Uploads.Release(); }
    }

    private enum Verdict { Unknown, Clean, Blocked }

    private static async Task<Verdict> Scan(ReadOnlyMemory<byte> data, int port, CancellationToken token)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, port, token);
        using var stream = client.GetStream();
        await stream.WriteAsync("zINSTREAM\0"u8.ToArray(), token);
        var header = new byte[4];
        while (!data.IsEmpty)
        {
            int size = Math.Min(64 * 1024, data.Length);
            BinaryPrimitives.WriteInt32BigEndian(header, size);
            await stream.WriteAsync(header, token);
            await stream.WriteAsync(data[..size], token);
            data = data[size..];
        }
        BinaryPrimitives.WriteInt32BigEndian(header, 0);
        await stream.WriteAsync(header, token);

        var reply = new byte[1024];
        int used = 0;
        while (used < reply.Length)
        {
            int count = await stream.ReadAsync(reply.AsMemory(used), token);
            if (count == 0) break;
            int terminator = Array.IndexOf(reply, (byte)0, used, count);
            used += count;
            if (terminator < 0) continue;
            if (terminator != used - 1) return Verdict.Unknown;
            string message = Encoding.ASCII.GetString(reply, 0, terminator);
            if (message == "stream: OK") return Verdict.Clean;
            if (message.StartsWith("stream: ", StringComparison.Ordinal) &&
                message.EndsWith(" FOUND", StringComparison.Ordinal)) return Verdict.Blocked;
            return Verdict.Unknown;
        }
        return Verdict.Unknown;
    }
}
