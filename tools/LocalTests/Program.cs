using Invoice.Tests;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

// For environments where the VSTest host cannot use a loopback socket.
// Use xUnit's own discovery, data expansion, execution and fixture lifecycle.
var sink = new LocalSink();
using var framework = new XunitTestFramework(sink);
using var executor = framework.GetExecutor(typeof(InvoiceTests).Assembly.GetName());
executor.RunAll(sink, sink, sink);
return sink.Wait();

sealed class LocalSink : LongLivedMarshalByRefObject, IMessageSink, ITestFrameworkDiscoveryOptions, ITestFrameworkExecutionOptions
{
    private readonly ManualResetEventSlim finished = new();
    private int failures;
    private bool passed;

    public T GetValue<T>(string key) => default;
    public void SetValue<T>(string key, T value) { }

    public bool OnMessage(IMessageSinkMessage message)
    {
        if (message is ITestPassed success)
        {
            Console.WriteLine($"PASS {success.Test.DisplayName}");
            if (!string.IsNullOrWhiteSpace(success.Output)) Console.WriteLine(success.Output.Trim());
        }
        if (message is IFailureInformation failure)
        {
            Interlocked.Increment(ref failures);
            Console.Error.WriteLine(string.Join(Environment.NewLine, failure.Messages.Concat(failure.StackTraces)));
        }
        if (message is ITestAssemblyFinished result)
        {
            Console.WriteLine($"xUnit in process | {result.TestsRun} tests | {result.TestsFailed} failed | {result.TestsSkipped} skipped");
            passed = result.TestsRun > 0 && result.TestsFailed == 0 && result.TestsSkipped == 0;
            finished.Set();
        }
        return true;
    }

    public int Wait() => finished.Wait(TimeSpan.FromMinutes(4)) && passed && failures == 0 ? 0 : 1;
}
