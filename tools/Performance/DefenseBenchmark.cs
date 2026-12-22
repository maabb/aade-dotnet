using System.Diagnostics;
using System.Net;
using Aade.Web.Defense;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

internal static class DefenseBenchmark
{
    internal static void Run()
    {
        using var services = new ServiceCollection().AddAadeDefense(new()
        {
            RequestsPerIp = int.MaxValue,
            RequestsPerWindow = int.MaxValue
        }).BuildServiceProvider();
        var app = new ApplicationBuilder(services);
        app.UseAadeDefense();
        RequestDelegate terminal = static context => Task.CompletedTask;
        app.Run(terminal);
        var protectedApp = app.Build();
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        Measure("Terminal", terminal);
        Measure("With traffic check", protectedApp);

        void Measure(string label, RequestDelegate run)
        {
            const int repetitions = 100_000;
            var samples = new double[11];
            var sizes = new double[11];
            for (int batch = -5; batch < samples.Length; batch++)
            {
                long before = GC.GetAllocatedBytesForCurrentThread();
                long start = Stopwatch.GetTimestamp();
                for (int i = 0; i < repetitions; i++)
                    run(context).GetAwaiter().GetResult();
                var time = Stopwatch.GetElapsedTime(start);
                if (batch < 0) continue;
                samples[batch] = time.TotalNanoseconds / repetitions;
                sizes[batch] = (GC.GetAllocatedBytesForCurrentThread() - before) / (double)repetitions;
            }
            Array.Sort(samples);
            Array.Sort(sizes);
            Console.WriteLine($"{label}: {samples[5]:F1} ns, {sizes[5]:F2} B per call, median of 11 warm batches");
        }
    }
}
