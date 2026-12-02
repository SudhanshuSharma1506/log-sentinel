package io.github.sudhanshu.logsentinel;

import io.github.sudhanshu.logsentinel.cli.CliArgs;
import io.github.sudhanshu.logsentinel.engine.LogSentinelEngine;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;
import io.github.sudhanshu.logsentinel.report.ConsoleReportFormatter;
import io.github.sudhanshu.logsentinel.report.CsvReportFormatter;
import io.github.sudhanshu.logsentinel.report.JsonReportFormatter;
import io.github.sudhanshu.logsentinel.report.ReportFormatter;
import io.github.sudhanshu.logsentinel.watch.LogTailer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * CLI entrypoint for LogSentinel.
 */
public final class Main {

    public static final String VERSION = "1.0.0";

    private Main() {
    }

    public static void main(String[] args) {
        int code = run(args);
        if (code != 0) {
            System.exit(code);
        }
    }

    static int run(String[] args) {
        CliArgs cli;
        try {
            cli = CliArgs.parse(args);
        } catch (IllegalArgumentException ex) {
            System.err.println("Error: " + ex.getMessage());
            printUsage();
            return 1;
        }

        if (cli.showVersion()) {
            System.out.println("log-sentinel " + VERSION);
            return 0;
        }
        if (cli.showHelp()) {
            printUsage();
            return 0;
        }

        ReportFormatter formatter = switch (cli.format()) {
            case "json" -> new JsonReportFormatter();
            case "csv" -> new CsvReportFormatter();
            default -> new ConsoleReportFormatter();
        };

        LogSentinelEngine engine = new LogSentinelEngine(cli.config());

        try {
            if ("watch".equals(cli.command())) {
                if (cli.inputs().size() != 1) {
                    System.err.println("Error: 'watch' requires exactly one log file path.");
                    return 1;
                }
                Path target = Path.of(cli.inputs().getFirst());
                LogTailer tailer = new LogTailer(target, engine, cli.minSeverity(), Duration.ofMillis(500), cli.fromBeginning());
                System.err.println("Watching " + target + " (Ctrl+C to stop)...");
                tailer.watchForever(alert -> System.out.println(formatter.formatAlert(alert)));
                return 0;
            }

            if (cli.inputs().isEmpty()) {
                System.err.println("Error: 'analyze' requires at least one file path or '-' for stdin.");
                return 1;
            }

            AnalysisSummary summary;
            if (cli.inputs().size() == 1 && "-".equals(cli.inputs().getFirst())) {
                summary = engine.analyzeStdin(cli.minSeverity());
            } else {
                List<Path> paths = cli.inputs().stream().map(Path::of).toList();
                summary = engine.analyzeFiles(paths, cli.minSeverity());
            }

            String output = formatter.formatSummary(summary);
            if (cli.outputFile() != null) {
                if (cli.outputFile().getParent() != null) {
                    Files.createDirectories(cli.outputFile().getParent());
                }
                Files.writeString(cli.outputFile(), output, StandardCharsets.UTF_8);
                System.err.println("Report written to " + cli.outputFile());
            } else {
                System.out.print(output);
            }

            if (cli.failOnAlert() && !summary.alerts().isEmpty()) {
                return 2;
            }
            return 0;
        } catch (IOException ex) {
            System.err.println("I/O error: " + ex.getMessage());
            return 1;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return 0;
        }
    }

    private static void printUsage() {
        System.out.println("""
                LogSentinel — Lightweight Security Log Analyzer & Threat Detector

                Usage:
                  log-sentinel analyze <file...> [options]   Analyze one or more log files (or '-' for stdin)
                  log-sentinel watch <file> [options]        Tail a live log file and stream alerts

                Options:
                  --format <console|json|csv>   Output format (default: console)
                  --out <path>                  Write report to file instead of stdout
                  --threshold <n>               Failure/probe burst threshold (default: 5)
                  --window <seconds>            Sliding time window in seconds (default: 60)
                  --min-severity <level>        Minimum severity: low, medium, high, critical
                  --from-beginning              With 'watch', read existing lines before tailing
                  --fail-on-alert               Exit with code 2 if any alerts are raised
                  -v, --version                 Show version
                  -h, --help                    Show this help message
                """);
    }
}
