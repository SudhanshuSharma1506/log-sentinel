package io.github.sudhanshu.logsentinel.report;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.util.Map;

/**
 * Human-readable terminal report formatter with clean severity badges.
 */
public final class ConsoleReportFormatter implements ReportFormatter {

    @Override
    public String formatSummary(AnalysisSummary summary) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== LogSentinel Security Analysis ===\n");
        sb.append(String.format("Lines scanned : %d (parsed: %d, skipped/unrecognized: %d)%n",
                summary.totalLines(), summary.parsedEvents(), summary.unparsedLines()));
        sb.append(String.format("Alerts raised : %d [CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d]%n",
                summary.alerts().size(),
                summary.alertsBySeverity().getOrDefault(Severity.CRITICAL, 0L),
                summary.alertsBySeverity().getOrDefault(Severity.HIGH, 0L),
                summary.alertsBySeverity().getOrDefault(Severity.MEDIUM, 0L),
                summary.alertsBySeverity().getOrDefault(Severity.LOW, 0L)));

        if (!summary.topOffendingIps().isEmpty()) {
            sb.append("\nTop Offending Source IPs:\n");
            for (Map.Entry<String, Long> entry : summary.topOffendingIps().entrySet()) {
                sb.append(String.format("  - %-18s (%d alert%s)%n",
                        entry.getKey(), entry.getValue(), entry.getValue() == 1 ? "" : "s"));
            }
        }

        if (summary.alerts().isEmpty()) {
            sb.append("\nNo security threats detected matching the configured thresholds.\n");
            return sb.toString();
        }

        sb.append("\nDetected Threats:\n");
        for (Alert alert : summary.alerts()) {
            sb.append(formatAlert(alert)).append('\n');
        }
        return sb.toString();
    }

    @Override
    public String formatAlert(Alert alert) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("[%s] %s | %s | ip=%s | at=%s%n",
                alert.severity(), alert.ruleId(), alert.title(), alert.sourceIp(), alert.detectedAt()));
        sb.append("  Summary : ").append(alert.summary()).append('\n');
        if (!alert.evidence().isEmpty()) {
            sb.append("  Evidence:\n");
            for (String item : alert.evidence()) {
                sb.append("    * ").append(item).append('\n');
            }
        }
        return sb.toString().stripTrailing();
    }
}
