using FindHash.Cli;

Console.OutputEncoding = System.Text.Encoding.UTF8;
return await Cli.RunAsync(args, CliContext.FromConsole());
