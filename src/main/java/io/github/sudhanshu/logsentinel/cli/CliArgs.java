package io.github.sudhanshu.logsentinel.cli;

import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Parses and validates CLI flags and subcommands for LogSentinel.
 */
public record CliArgs(
        String command,
        List<String> inputs,
        String format,
        Path outputFile,
        DetectorConfig config,
        Severity minSeverity,
        boolean fromBeginning,
        boolean failOnAlert,
        boolean showHelp,
        boolean showVersion
) {
    public static CliArgs parse(String[] args) {
        if (args == null || args.length == 0) {
            return new CliArgs("help", List.of(), "console", null, DetectorConfig.defaults(),
                    Severity.LOW, false, false, true, false);
        }

        String command = null;
        List<String> inputs = new ArrayList<>();
        String format = "console";
        Path outputFile = null;
        int threshold = 5;
        int windowSeconds = 60;
        Severity minSeverity = Severity.LOW;
        boolean fromBeginning = false;
        boolean failOnAlert = false;
        boolean showHelp = false;
        boolean showVersion = false;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "-h", "--help" -> showHelp = true;
                case "-v", "--version" -> showVersion = true;
                case "--from-beginning" -> fromBeginning = true;
                case "--fail-on-alert" -> failOnAlert = true;
                case "--format" -> format = nextValue(args, ++i, "--format").toLowerCase(Locale.ROOT);
                case "--out" -> outputFile = Path.of(nextValue(args, ++i, "--out"));
                case "--threshold" -> threshold = Integer.parseInt(nextValue(args, ++i, "--threshold"));
                case "--window" -> windowSeconds = Integer.parseInt(nextValue(args, ++i, "--window"));
                case "--min-severity" -> minSeverity = Severity.valueOf(
                        nextValue(args, ++i, "--min-severity").toUpperCase(Locale.ROOT)
                );
                default -> {
                    if (arg.startsWith("-") && !"-".equals(arg)) {
                        throw new IllegalArgumentException("Unknown option: " + arg);
                    }
                    if (command == null && ("analyze".equals(arg) || "watch".equals(arg) || "help".equals(arg))) {
                        command = arg;
                    } else {
                        inputs.add(arg);
                    }
                }
            }
        }

        if (command == null) {
            command = inputs.isEmpty() ? "help" : "analyze";
        }
        if ("help".equals(command)) {
            showHelp = true;
        }
        if (!"console".equals(format) && !"json".equals(format) && !"csv".equals(format)) {
            throw new IllegalArgumentException("Unsupported --format '" + format + "'. Expected console, json, or csv.");
        }

        DetectorConfig defaults = DetectorConfig.defaults();
        DetectorConfig config = new DetectorConfig(
                threshold,
                Math.max(2, threshold - 1),
                threshold,
                Math.max(2, threshold - 2),
                Duration.ofSeconds(windowSeconds),
                Duration.ofSeconds(windowSeconds)
        );
        if (threshold == defaults.bruteForceThreshold() && windowSeconds == 60) {
            config = defaults;
        }

        return new CliArgs(command, List.copyOf(inputs), format, outputFile, config,
                minSeverity, fromBeginning, failOnAlert, showHelp, showVersion);
    }

    private static String nextValue(String[] args, int index, String flag) {
        if (index >= args.length) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return args[index];
    }
}
