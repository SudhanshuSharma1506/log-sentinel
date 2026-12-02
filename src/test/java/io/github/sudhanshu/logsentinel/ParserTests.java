package io.github.sudhanshu.logsentinel;

import io.github.sudhanshu.logsentinel.model.EventType;
import io.github.sudhanshu.logsentinel.model.LogEvent;
import io.github.sudhanshu.logsentinel.parser.CompositeLogParser;
import io.github.sudhanshu.logsentinel.parser.HttpAccessLogParser;
import io.github.sudhanshu.logsentinel.parser.JsonLinesLogParser;
import io.github.sudhanshu.logsentinel.parser.SshAuthLogParser;

import java.time.Instant;
import java.util.Optional;

import static io.github.sudhanshu.logsentinel.Assertions.assertEquals;
import static io.github.sudhanshu.logsentinel.Assertions.assertTrue;

final class ParserTests {

    void parsesSshFailedInvalidAndAccepted() {
        SshAuthLogParser parser = new SshAuthLogParser(2026);

        Optional<LogEvent> failed = parser.parse(
                "Dec  3 01:10:01 bastion-01 sshd[4210]: Failed password for invalid user admin from 203.0.113.45 port 44120 ssh2",
                "auth.log", 1
        );
        assertTrue(failed.isPresent(), "SSH failed line should parse");
        assertEquals(EventType.AUTH_FAILURE, failed.get().type(), "SSH failed event type");
        assertEquals("203.0.113.45", failed.get().sourceIp(), "SSH failed source IP");
        assertEquals("admin", failed.get().username(), "SSH failed username");
        assertEquals(Instant.parse("2026-12-03T01:10:01Z"), failed.get().timestamp(), "SSH timestamp");

        Optional<LogEvent> accepted = parser.parse(
                "Dec 12 09:30:00 bastion-01 sshd[4211]: Accepted publickey for deploy from 198.51.100.12 port 51234 ssh2",
                "auth.log", 2
        );
        assertTrue(accepted.isPresent(), "SSH accepted line should parse");
        assertEquals(EventType.AUTH_SUCCESS, accepted.get().type(), "SSH accepted event type");
        assertEquals("deploy", accepted.get().username(), "SSH accepted username");
    }

    void parsesSudoFailure() {
        SshAuthLogParser parser = new SshAuthLogParser(2026);
        Optional<LogEvent> sudo = parser.parse(
                "Dec  3 01:14:30 bastion-01 sudo[4400]: pam_unix(sudo:auth): authentication failure; logname=intern uid=1003 tty=/dev/pts/1 rhost=198.51.100.88 user=root",
                "auth.log", 14
        );
        assertTrue(sudo.isPresent(), "Sudo failure should parse");
        assertEquals(EventType.SUDO_FAILURE, sudo.get().type(), "Sudo event type");
        assertEquals("198.51.100.88", sudo.get().sourceIp(), "Sudo rhost");
        assertEquals("root", sudo.get().username(), "Sudo target user");
    }

    void parsesHttpCombinedAccessLog() {
        HttpAccessLogParser parser = new HttpAccessLogParser();
        Optional<LogEvent> event = parser.parse(
                "198.51.100.99 - alice [03/Dec/2026:01:11:05 +0000] \"GET /api/users?id=1%20UNION%20SELECT HTTP/1.1\" 403 210 \"-\" \"sqlmap/1.8\"",
                "access.log", 4
        );
        assertTrue(event.isPresent(), "HTTP access log should parse");
        assertEquals(EventType.HTTP_REQUEST, event.get().type(), "HTTP event type");
        assertEquals(403, event.get().statusCode(), "HTTP status");
        assertEquals("alice", event.get().username(), "HTTP user");
        assertEquals("sqlmap/1.8", event.get().userAgent(), "HTTP user agent");
    }

    void parsesJsonLinesWithEscapes() {
        JsonLinesLogParser parser = new JsonLinesLogParser();
        Optional<LogEvent> event = parser.parse(
                "{\"timestamp\":\"2026-12-03T01:15:01Z\",\"ip\":\"203.0.113.200\",\"event\":\"AUTH_FAILURE\",\"user\":\"a\\\"b\",\"path\":\"/auth/token\",\"status\":401}",
                "events.jsonl", 1
        );
        assertTrue(event.isPresent(), "JSONL event should parse");
        assertEquals(EventType.AUTH_FAILURE, event.get().type(), "JSONL event type");
        assertEquals("a\"b", event.get().username(), "Unescaped quote in username");
        assertEquals(401, event.get().statusCode(), "JSONL status");
    }

    void ignoresUnrecognizedOrBlankLines() {
        CompositeLogParser parser = CompositeLogParser.defaultParsers();
        assertTrue(parser.parse("", "x.log", 1).isEmpty(), "Empty line ignored");
        assertTrue(parser.parse("random diagnostic noise without format", "x.log", 2).isEmpty(), "Noise ignored");
    }
}
