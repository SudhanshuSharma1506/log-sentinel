package io.github.sudhanshu.logsentinel.watch;

import io.github.sudhanshu.logsentinel.engine.LogSentinelEngine;
import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.function.Consumer;

/**
 * Tails a live log file incrementally and handles log truncation/rotation without losing stream continuity.
 */
public final class LogTailer {

    private final Path file;
    private final LogSentinelEngine engine;
    private final Severity minSeverity;
    private final Duration pollInterval;
    private long filePointer;
    private long lineNumber;

    public LogTailer(Path file, LogSentinelEngine engine, Severity minSeverity, Duration pollInterval, boolean fromBeginning)
            throws IOException {
        this.file = file;
        this.engine = engine;
        this.minSeverity = minSeverity;
        this.pollInterval = pollInterval;
        this.filePointer = (!fromBeginning && Files.exists(file)) ? Files.size(file) : 0L;
        this.lineNumber = 0L;
    }

    /**
     * Reads any newly appended complete lines since the previous poll.
     */
    public int pollOnce(Consumer<Alert> alertConsumer) throws IOException {
        if (!Files.exists(file)) {
            return 0;
        }
        long length = Files.size(file);
        if (length < filePointer) {
            // Log rotated or truncated: rewind safely.
            filePointer = 0L;
            lineNumber = 0L;
        }
        if (length == filePointer) {
            return 0;
        }

        int linesRead = 0;
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            raf.seek(filePointer);
            String rawLine;
            while ((rawLine = raf.readLine()) != null) {
                long nextOffset = raf.getFilePointer();
                // Decode ISO-8859-1 bytes read by RandomAccessFile.readLine() as UTF-8.
                String line = new String(rawLine.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
                filePointer = nextOffset;
                lineNumber++;
                linesRead++;
                if (!line.isBlank()) {
                    engine.processLine(line, file.toString(), lineNumber, alert -> {
                        if (alert.severity().isAtLeast(minSeverity)) {
                            alertConsumer.accept(alert);
                        }
                    });
                }
            }
        }
        return linesRead;
    }

    /**
     * Continuously polls the target file until the thread is interrupted.
     */
    public void watchForever(Consumer<Alert> alertConsumer) throws IOException, InterruptedException {
        while (!Thread.currentThread().isInterrupted()) {
            pollOnce(alertConsumer);
            Thread.sleep(pollInterval);
        }
    }
}
