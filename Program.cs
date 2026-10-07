namespace UsbSentinel;

public static class Program
{
    public static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0) return Commands.Usage(null);
            return args[0].ToLowerInvariant() switch
            {
                "list"        => Commands.List(Opts.Parse(args.Skip(1))),
                "snapshot"    => Commands.Snapshot(Opts.Parse(args.Skip(1))),
                "monitor"     => MonitorCommand.Run(Opts.Parse(args.Skip(1))),
                "investigate" => InvestigateCommand.Run(Opts.Parse(args.Skip(1))),
                "quarantine"  => QuarantineEngine.QuarantineCommand(Opts.Parse(args.Skip(1))),
                "restore"     => QuarantineEngine.RestoreCommand(Opts.Parse(args.Skip(1))),
                "log"         => Commands.ShowLog(Opts.Parse(args.Skip(1))),
                "help" or "--help" or "-h" => Commands.Usage(null),
                _ => Commands.Usage($"unknown command '{args[0]}'"),
            };
        }
        catch (Exception ex)
        {
            ConsoleUi.Line(ConsoleColor.Red, $"fatal: {ex.Message}");
            return 1;
        }
    }
}
