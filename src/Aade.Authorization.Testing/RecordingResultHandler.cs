using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;

namespace Aade.Authorization.Testing;

/// <summary>Opt-in test-host decorator. Pass the application's normal result handler as inner.</summary>
public sealed class RecordingResultHandler(IAuthorizationMiddlewareResultHandler inner) : IAuthorizationMiddlewareResultHandler
{
    internal IReadOnlyDictionary<Type, string>? Names { get; init; }

    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
    {
        var probe = DecisionProbe.For(context);
        if (probe is null)
        {
            await inner.HandleAsync(next, context, policy, result);
            return;
        }

        probe.Observe(context, result, Names);
        try
        {
            int forwards = 0, downstreamStatus = 0;
            await inner.HandleAsync(Forward, context, policy, result);
            // A handler can swallow a fault, detach an unfinished task, or replace a failed status.
            if (result.Succeeded && (Volatile.Read(ref forwards) != 1
                || Volatile.Read(ref downstreamStatus) != context.Response.StatusCode))
                probe.Invalidate();
            probe.Complete(context);

            Task Forward(HttpContext forwardedContext)
            {
                if (!result.Succeeded || !ReferenceEquals(forwardedContext, context)
                    || Interlocked.Increment(ref forwards) != 1 || !probe.StillMatches(context))
                {
                    probe.Invalidate();
                    return next(forwardedContext);
                }

                var task = next(context);
                if (!task.IsCompletedSuccessfully) return RecordCompletion(task);
                RecordDownstream();
                return task;
            }

            async Task RecordCompletion(Task task)
            {
                await task;
                RecordDownstream();
            }

            // The result handler can restore the original route or method after awaiting next.
            void RecordDownstream()
            {
                if (!probe.StillMatches(context)) probe.Invalidate();
                Volatile.Write(ref downstreamStatus, context.Response.StatusCode);
            }
        }
        catch
        {
            probe.Invalidate();
            throw;
        }
    }
}
