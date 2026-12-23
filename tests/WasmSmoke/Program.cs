using System;
using System.Threading.Tasks;

Console.WriteLine(Smoke.Run());

// Opened by the test host, the page gets its own address and goes on to real SSH connections.
return args.Length == 0 ? 0 : await BrowserSsh.RunAsync(new Uri(args[0]));
