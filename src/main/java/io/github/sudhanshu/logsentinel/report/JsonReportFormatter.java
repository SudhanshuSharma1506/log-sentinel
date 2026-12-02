package io.github.sudhanshu.logsentinel.report;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.util.List;
import java.util.Map;

/**
 * Formats analysis summaries and alerts as valid RFC 8259 JSON for SIEM/CI pipelines.
 */
public final class JsonReportFormatter implements ReportFormatter {

    @Override
    public String formatSummary(AnalysisSummary summary) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"totalLines\": ").append(summary.totalLines()).append(",\n");
        sb.append("  \"parsedEvents\": ").append(summary.parsedEvents()).append(",\n");
        sb.append("  \"unparsedLines\": ").append(summary.unparsedLines()).append(",\n");
        sb.append("  \"alertCount\": ").append(summary.alerts().size()).append(",\n");

        sb.append("  \"alertsBySeverity\": {\n");
        Severity[] severities = Severity.values();
        for (int i = 0; i < severities.length; i++) {
            Severity sev = severities[i];
            sb.append("    \"").append(sev.name()).append("\": ")
                    .append(summary.alertsBySeverity().getOrDefault(sev, 0L));
            sb.append(i + 1 < severities.length ? ",\n" : "\n");
        }
        sb.append("  },\n");

        sb.append("  \"topOffendingIps\": {\n");
        List<Map.Entry<String, Long>> ips = List.copyOf(summary.topOffendingIps().entrySet());
        for (int i = 0; i < ips.size(); i++) {
            var entry = ips.get(i);
            sb.append("    ").append(quote(entry.getKey())).append(": ").append(entry.getValue());
            sb.append(i + 1 < ips.size() ? ",\n" : "\n");
        }
        sb.append("  },\n");

        sb.append("  \"alerts\": [\n");
        for (int i = 0; i < summary.alerts().size(); i++) {
            appendAlert(sb, summary.alerts().get(i), "    ");
            sb.append(i + 1 < summary.alerts().size() ? ",\n" : "\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    @Override
    public String formatAlert(Alert alert) {
        StringBuilder sb = new StringBuilder();
        appendAlert(sb, alert, "");
        return sb.toString();
    }

    private static void appendAlert(StringBuilder sb, Alert alert, String indent) {
        sb.append(indent).append("{\n");
        sb.append(indent).append("  \"ruleId\": ").append(quote(alert.ruleId())).append(",\n");
        sb.append(indent).append("  \"title\": ").append(quote(alert.title())).append(",\n");
        sb.append(indent).append("  \"severity\": ").append(quote(alert.severity().name())).append(",\n");
        sb.append(indent).append("  \"sourceIp\": ").append(quote(alert.sourceIp())).append(",\n");
        sb.append(indent).append("  \"detectedAt\": ").append(quote(alert.detectedAt().toString())).append(",\n");
        sb.append(indent).append("  \"eventCount\": ").append(alert.eventCount()).append(",\n");
        sb.append(indent).append("  \"summary\": ").append(quote(alert.summary())).append(",\n");
        sb.append(indent).append("  \"evidence\": [");
        for (int i = 0; i < alert.evidence().size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(quote(alert.evidence().get(i)));
        }
        sb.append("]\n");
        sb.append(indent).append("}");
    }

    public static String quote(String raw) {
        if (raw == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(raw.length() + 2);
        sb.append('"');
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
