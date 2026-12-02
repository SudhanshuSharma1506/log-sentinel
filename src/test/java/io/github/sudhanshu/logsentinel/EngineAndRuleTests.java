package io.github.sudhanshu.logsentinel;

import io.github.sudhanshu.logsentinel.engine.BruteForceRule;
import io.github.sudhanshu.logsentinel.engine.CompromiseAfterFailureRule;
import io.github.sudhanshu.logsentinel.engine.HttpDirectoryScanRule;
import io.github.sudhanshu.logsentinel.engine.HttpInjectionRule;
import io.github.sudhanshu.logsentinel.engine.LogSentinelEngine;
import io.github.sudhanshu.logsentinel.engine.UsernameSprayRule;
import io.github.sudhanshu.logsentinel.model.Alert;
import io.github.sudhanshu.logsentinel.model.AnalysisSummary;
import io.github.sudhanshu.logsentinel.model.DetectorConfig;
import io.github.sudhanshu.logsentinel.model.EventType;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.model.Severity;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static io.github.sudhanshu.logsentinel.Assertions.assertEquals;
import static io.github.sudhanshu.logsentinel.Assertions.assertFalse;
import static io.github.sudhanshu.logsentinel.Assertions.assertTrue;

final class EngineAndRuleTests {

    void bruteForceRespectsSlidingWindowAndCooldown() {
        DetectorConfig config = new DetectorConfig(3, 3, 3, 2, Duration.ofSeconds(10), Duration.ofSeconds(30));
        BruteForceRule rule = new BruteForceRule(config);
        Instant t0 = Instant.parse("2026-12-03T01:00:00Z");

        // Two old events that expire before the 3rd event (15 seconds later > 10s window)
        assertTrue(rule.evaluate(authFail("203.0.113.10", "root", t0)).isEmpty(), "1st fail below threshold");
        assertTrue(rule.evaluate(authFail("203.0.113.10", "root", t0.plusSeconds(2))).isEmpty(), "2nd fail below threshold");
        assertTrue(rule.evaluate(authFail("203.0.113.10", "root", t0.plusSeconds(15))).isEmpty(), "Prior events expired");

        // Now 2 more inside the 10s window -> triggers on 3rd
        assertTrue(rule.evaluate(authFail("203.0.113.10", "root", t0.plusSeconds(17))).isEmpty(), "2nd in window");
        var alert = rule.evaluate(authFail("203.0.113.10", "root", t0.plusSeconds(19)));
        assertTrue(alert.isPresent(), "3rd in window should alert");
        assertEquals(Severity.HIGH, alert.get().severity(), "Brute force severity");

        // Immediate 4th event is suppressed by 30s cooldown
        assertTrue(rule.evaluate(authFail("203.0.113.10", "root", t0.plusSeconds(20))).isEmpty(), "Cooldown suppresses duplicate");
    }

    void usernameSprayTriggersOnDistinctAccounts() {
        DetectorConfig config = new DetectorConfig(10, 3, 5, 3, Duration.ofSeconds(60), Duration.ofSeconds(60));
        UsernameSprayRule rule = new UsernameSprayRule(config);
        Instant t0 = Instant.parse("2026-12-03T01:00:00Z");

        assertTrue(rule.evaluate(authFail("192.0.2.50", "alice", t0)).isEmpty(), "1 distinct user");
        assertTrue(rule.evaluate(authFail("192.0.2.50", "alice", t0.plusSeconds(1))).isEmpty(), "Duplicate user does not count");
        assertTrue(rule.evaluate(authFail("192.0.2.50", "bob", t0.plusSeconds(2))).isEmpty(), "2 distinct users");

        var alert = rule.evaluate(authFail("192.0.2.50", "charlie", t0.plusSeconds(3)));
        assertTrue(alert.isPresent(), "3 distinct users should trigger spray alert");
        assertEquals(UsernameSprayRule.RULE_ID, alert.get().ruleId(), "Spray rule ID");
    }

    void httpRuleDetectsInjectionAndDirectoryScan() {
        DetectorConfig config = new DetectorConfig(5, 4, 3, 3, Duration.ofSeconds(60), Duration.ofSeconds(60));
        HttpInjectionRule injectionRule = new HttpInjectionRule(config);
        HttpDirectoryScanRule scanRule = new HttpDirectoryScanRule(config);
        Instant t0 = Instant.parse("2026-12-03T01:00:00Z");

        LogEvent e1 = httpReq("198.51.100.70", "GET /items?id=1%20UNION%20SELECT%201", 403, t0);
        var sqli = injectionRule.evaluate(e1);
        assertTrue(sqli.isPresent(), "SQLi probe should alert immediately");
        assertEquals(Severity.CRITICAL, sqli.get().severity(), "SQLi severity");
        assertTrue(scanRule.evaluate(e1).isEmpty(), "1st 4xx below scan threshold");

        assertTrue(scanRule.evaluate(httpReq("198.51.100.70", "GET /.env", 404, t0.plusSeconds(1))).isEmpty(), "2nd 4xx");
        var scan = scanRule.evaluate(httpReq("198.51.100.70", "GET /wp-admin", 404, t0.plusSeconds(2)));
        assertTrue(scan.isPresent(), "3rd 4xx/probe should trigger directory scan alert");
        assertEquals(HttpDirectoryScanRule.RULE_ID, scan.get().ruleId(), "Scan rule ID");
    }

    void compromiseRuleDetectsSuccessAfterFailuresAndClearsState() {
        DetectorConfig config = new DetectorConfig(5, 4, 5, 3, Duration.ofSeconds(60), Duration.ofSeconds(60));
        CompromiseAfterFailureRule rule = new CompromiseAfterFailureRule(config);
        Instant t0 = Instant.parse("2026-12-03T01:00:00Z");

        rule.evaluate(authFail("192.0.2.77", "ops", t0));
        rule.evaluate(authFail("192.0.2.77", "ops", t0.plusSeconds(2)));
        rule.evaluate(authFail("192.0.2.77", "ops", t0.plusSeconds(4)));

        var alert = rule.evaluate(new LogEvent(
                t0.plusSeconds(6), "192.0.2.77", EventType.AUTH_SUCCESS, "ops",
                "ssh@bastion", 0, "", "auth.log", 4, "raw"
        ));
        assertTrue(alert.isPresent(), "Success after 3 failures must emit CRITICAL alert");
        assertEquals(Severity.CRITICAL, alert.get().severity(), "Compromise severity");

        // Subsequent clean login should not re-trigger
        var secondLogin = rule.evaluate(new LogEvent(
                t0.plusSeconds(70), "192.0.2.77", EventType.AUTH_SUCCESS, "ops",
                "ssh@bastion", 0, "", "auth.log", 5, "raw"
        ));
        assertFalse(secondLogin.isPresent(), "Cleared state should not re-trigger");
    }

    void analyzesSampleLogsEndToEnd() throws IOException {
        LogSentinelEngine engine = new LogSentinelEngine(DetectorConfig.defaults());
        List<Path> samples = List.of(
                Path.of("samples/auth.log"),
                Path.of("samples/access.log"),
                Path.of("samples/events.jsonl")
        );
        AnalysisSummary summary = engine.analyzeFiles(samples, Severity.LOW);

        assertTrue(summary.totalLines() >= 30, "Expected sample lines scanned");
        assertEquals(0L, summary.unparsedLines(), "All sample lines should parse cleanly");
        assertTrue(summary.alerts().size() >= 6, "Expected multiple threats across sample logs");

        List<String> ruleIds = new ArrayList<>();
        for (Alert alert : summary.alerts()) {
            ruleIds.add(alert.ruleId());
        }
        assertTrue(ruleIds.contains(BruteForceRule.RULE_ID), "Sample should trigger brute force");
        assertTrue(ruleIds.contains(UsernameSprayRule.RULE_ID), "Sample should trigger username spray");
        assertTrue(ruleIds.contains(HttpInjectionRule.RULE_ID), "Sample should trigger injection probe");
        assertTrue(ruleIds.contains(HttpDirectoryScanRule.RULE_ID), "Sample should trigger directory scan");
        assertTrue(ruleIds.contains(CompromiseAfterFailureRule.RULE_ID), "Sample should trigger compromise after failure");

        String firstIp = summary.topOffendingIps().keySet().iterator().next();
        assertEquals("198.51.100.99", firstIp, "Top offending IP should be sorted first");
    }

    private static LogEvent authFail(String ip, String user, Instant ts) {
        return new LogEvent(ts, ip, EventType.AUTH_FAILURE, user, "ssh@bastion", 0, "", "auth.log", 1, "raw");
    }

    private static LogEvent httpReq(String ip, String target, int status, Instant ts) {
        return new LogEvent(ts, ip, EventType.HTTP_REQUEST, "", target, status, "curl", "access.log", 1, "raw");
    }
}
