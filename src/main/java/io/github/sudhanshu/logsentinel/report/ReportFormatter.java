package io.github.sudhanshu.logsentinel.report;

import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;

/**
 * Formats batch analysis summaries and real-time streaming alerts.
 */
public interface ReportFormatter {

    String formatSummary(AnalysisSummary summary);

    String formatAlert(Alert alert);
}
