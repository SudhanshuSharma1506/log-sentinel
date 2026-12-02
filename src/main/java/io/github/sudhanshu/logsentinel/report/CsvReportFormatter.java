package io.github.sudhanshu.logsentinel.report;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;

/**
 * Formats alerts as RFC 4180 CSV rows.
 */
public final class CsvReportFormatter implements ReportFormatter {

    private static final String HEADER = "rule_id,severity,source_ip,detected_at,event_count,title,summary,evidence\n";

    @Override
    public String formatSummary(AnalysisSummary summary) {
        StringBuilder sb = new StringBuilder(HEADER);
        for (Alert alert : summary.alerts()) {
            sb.append(formatAlert(alert)).append('\n');
        }
        return sb.toString();
    }

    @Override
    public String formatAlert(Alert alert) {
        return String.join(",",
                escape(alert.ruleId()),
                escape(alert.severity().name()),
                escape(alert.sourceIp()),
                escape(alert.detectedAt().toString()),
                Integer.toString(alert.eventCount()),
                escape(alert.title()),
                escape(alert.summary()),
                escape(String.join(" | ", alert.evidence()))
        );
    }

    public static String escape(String value) {
        if (value == null) {
            return "";
        }
        boolean needsQuotes = value.contains(",") || value.contains("\"")
                || value.contains("\n") || value.contains("\r");
        if (!needsQuotes) {
            return value;
        }
        return '"' + value.replace("\"", "\"\"") + '"';
    }
}
