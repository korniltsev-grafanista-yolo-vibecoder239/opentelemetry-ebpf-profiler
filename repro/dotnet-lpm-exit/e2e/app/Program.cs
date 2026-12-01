// Spins in JIT-compiled managed code for SPIN_SECONDS (default 15), then exits.
// Prints its PID first so the harness can find it.
using System;
using System.Diagnostics;

static class Program
{
    static double Work(int n)
    {
        double s = 0;
        for (int i = 1; i < n; i++) s += Math.Sqrt(i) * (i % 7);
        return s;
    }

    static int Main()
    {
        int secs = int.TryParse(Environment.GetEnvironmentVariable("SPIN_SECONDS"), out var v) ? v : 15;
        Console.WriteLine($"PID {Environment.ProcessId}");
        Console.Out.Flush();
        var sw = Stopwatch.StartNew();
        double acc = 0;
        while (sw.Elapsed.TotalSeconds < secs) acc += Work(200000);
        Console.WriteLine($"done {acc:F0}");
        return 0;
    }
}
