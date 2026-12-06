package com.security.analyzer.model;

import com.security.analyzer.config.AppTheme;

import java.awt.Color;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Represents a single parsed log entry with extracted metadata and threat analysis.
 * Immutable data class with rich parsing capabilities for various log formats.
 */
public final class LogEntry {

    // Common timestamp patterns for auto-detection
    private static final List<Pattern> TIMESTAMP_PATTERNS = List.of(
        // ISO 8601 variants
        Pattern.compile("^(\\d{4}-\\d{2}-\\d{2}[T\\s]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)"),
        Pattern.compile("^(\\d{4}/\\d{2}/\\d{2}[\\s]\\d{2}:\\d{2}:\\d{2})"),
        // Syslog format: Jan 15 10:30:45
        Pattern.compile("^([A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})"),
        // Common log format: 15/Jan/2024:10:30:45
        Pattern.compile("^(\\d{2}/[A-Za-z]{3}/\\d{4}:\\d{2}:\\d{2}:\\d{2})"),
        // Simple: 2024-01-15 10:30:45
        Pattern.compile("^(\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})"),
        // With milliseconds: 2024-01-15 10:30:45.123
        Pattern.compile("^(\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2}\\.\\d{3})"),
        // Unix timestamp
        Pattern.compile("^(\\d{10,13})")
    );

    private static final Pattern LEVEL_PATTERN = Pattern.compile("\\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL|ALERT|EMERG|NOTICE|SEVERE|FINE|FINER|FINEST)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern SOURCE_PATTERN = Pattern.compile("\\[([^\\]]+)\\]");
    private static final Pattern IP_PATTERN = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern PID_PATTERN = Pattern.compile("\\[(\\d+)\\]");

    private final String rawLine;
    private final int lineNumber;
    private final String timestamp;
    private final Instant parsedTimestamp;
    private final String level;
    private final SeverityLevel severity;
    private final String source;
    private final String message;
    private final String loggerName;
    private final String threadName;
    private final long processId;
    private final String hostName;
    private final List<String> extractedIPs;
    private final Map<String, String> structuredFields;
    private final boolean suspicious;
    private final List<ThreatMatch> threatMatches;
    private final Instant receivedAt;

    private LogEntry(Builder builder) {
        this.rawLine = builder.rawLine;
        this.lineNumber = builder.lineNumber;
        this.timestamp = builder.timestamp;
        this.parsedTimestamp = builder.parsedTimestamp;
        this.level = builder.level;
        this.severity = builder.severity;
        this.source = builder.source;
        this.message = builder.message;
        this.loggerName = builder.loggerName;
        this.threadName = builder.threadName;
        this.processId = builder.processId;
        this.hostName = builder.hostName;
        this.extractedIPs = Collections.unmodifiableList(new ArrayList<>(builder.extractedIPs));
        this.structuredFields = Collections.unmodifiableMap(new LinkedHashMap<>(builder.structuredFields));
        this.suspicious = builder.suspicious;
        this.threatMatches = Collections.unmodifiableList(new ArrayList<>(builder.threatMatches));
        this.receivedAt = builder.receivedAt != null ? builder.receivedAt : Instant.now();
    }

    // ============================================================
    // FACTORY METHODS
    // ============================================================

    /**
     * Parse a raw log line into a LogEntry.
     */
    public static LogEntry parse(String rawLine, int lineNumber, List<ThreatRule> rules) {
        Builder builder = new Builder(rawLine, lineNumber);
        builder.extractTimestamp();
        builder.extractLevel();
        builder.extractSource();
        builder.extractMessage();
        builder.extractIPs();
        builder.extractProcessId();
        
        // Apply threat rules
        if (rules != null && !rules.isEmpty()) {
            builder.applyThreatRules(rules);
        }
        
        return builder.build();
    }

    /**
     * Parse multiple log lines.
     */
    public static List<LogEntry> parseLines(List<String> lines, List<ThreatRule> rules) {
        List<LogEntry> entries = new ArrayList<>(lines.size());
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line != null && !line.trim().isEmpty()) {
                entries.add(parse(line, i + 1, rules));
            }
        }
        return entries;
    }

    // ============================================================
    // GETTERS
    // ============================================================

    public String getRawLine() { return rawLine; }
    public int getLineNumber() { return lineNumber; }
    public String getTimestamp() { return timestamp; }
    public Instant getParsedTimestamp() { return parsedTimestamp; }
    public String getLevel() { return level; }
    public SeverityLevel getSeverity() { return severity; }
    public String getSource() { return source; }
    public String getMessage() { return message; }
    public String getLoggerName() { return loggerName; }
    public String getThreadName() { return threadName; }
    public long getProcessId() { return processId; }
    public String getHostName() { return hostName; }
    public List<String> getExtractedIPs() { return extractedIPs; }
    public Map<String, String> getStructuredFields() { return structuredFields; }
    public boolean isSuspicious() { return suspicious; }
    public List<ThreatMatch> getThreatMatches() { return threatMatches; }
    public Instant getReceivedAt() { return receivedAt; }

    /**
     * Get the highest severity among threat matches, or entry severity.
     */
    public SeverityLevel getEffectiveSeverity() {
        SeverityLevel max = severity;
        for (ThreatMatch match : threatMatches) {
            if (match.getRule().getSeverity().getOrdinalValue() > max.getOrdinalValue()) {
                max = match.getRule().getSeverity();
            }
        }
        return max;
    }

    /**
     * Get display color for this entry based on effective severity.
     */
    public Color getDisplayColor() {
        return getEffectiveSeverity().getColor();
    }

    /**
     * Get short display timestamp (time only if today).
     */
    public String getDisplayTimestamp() {
        if (parsedTimestamp == null) return timestamp;
        LocalDateTime ldt = LocalDateTime.ofInstant(parsedTimestamp, ZoneId.systemDefault());
        LocalDateTime now = LocalDateTime.now();
        if (ldt.toLocalDate().equals(now.toLocalDate())) {
            return ldt.format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        }
        return ldt.format(DateTimeFormatter.ofPattern("MM-dd HH:mm:ss"));
    }

    /**
     * Get formatted tooltip with all details.
     */
    public String getTooltip() {
        StringBuilder sb = new StringBuilder();
        sb.append("<html><body style='font-family: monospace; white-space: pre;'>");
        sb.append("<b>Line:</b> ").append(lineNumber).append("<br/>");
        sb.append("<b>Time:</b> ").append(timestamp).append("<br/>");
        sb.append("<b>Level:</b> ").append(level).append("<br/>");
        if (source != null && !source.isEmpty()) {
            sb.append("<b>Source:</b> ").append(source).append("<br/>");
        }
        if (loggerName != null && !loggerName.isEmpty()) {
            sb.append("<b>Logger:</b> ").append(loggerName).append("<br/>");
        }
        if (processId > 0) {
            sb.append("<b>PID:</b> ").append(processId).append("<br/>");
        }
        if (!extractedIPs.isEmpty()) {
            sb.append("<b>IPs:</b> ").append(String.join(", ", extractedIPs)).append("<br/>");
        }
        if (!threatMatches.isEmpty()) {
            sb.append("<b>Threats:</b><br/>");
            for (ThreatMatch m : threatMatches) {
                sb.append("  &bull; ").append(m.getRule().getName())
                  .append(" (").append(m.getRule().getSeverity().getShortName()).append(")<br/>");
            }
        }
        sb.append("<hr/><b>Message:</b><br/>");
        sb.append(escapeHtml(message));
        sb.append("</body></html>");
        return sb.toString();
    }

    private static String escapeHtml(String s) {
        return s.replace("&", "&")
                .replace("<", "<")
                .replace(">", ">")
                .replace("\"", "&quot;")
                .replace("'", "'")
                .replace("\n", "<br/>")
                .replace("\t", "&nbsp;&nbsp;&nbsp;&nbsp;");
    }

    @Override
    public String toString() {
        return String.format("[%s] %-7s | %-20s | %s", timestamp, level, 
            source != null ? source : "system", message);
    }

    // ============================================================
    // BUILDER
    // ============================================================

    public static class Builder {
        private final String rawLine;
        private final int lineNumber;
        private String timestamp;
        private Instant parsedTimestamp;
        private String level;
        private SeverityLevel severity;
        private String source;
        private String message;
        private String loggerName;
        private String threadName;
        private long processId = -1;
        private String hostName;
        private final List<String> extractedIPs = new ArrayList<>();
        private final Map<String, String> structuredFields = new LinkedHashMap<>();
        private boolean suspicious = false;
        private final List<ThreatMatch> threatMatches = new ArrayList<>();
        private Instant receivedAt;

        public Builder(String rawLine, int lineNumber) {
            this.rawLine = rawLine;
            this.lineNumber = lineNumber;
        }

        public Builder extractTimestamp() {
            for (Pattern p : TIMESTAMP_PATTERNS) {
                Matcher m = p.matcher(rawLine);
                if (m.find()) {
                    String ts = m.group(1);
                    this.timestamp = ts;
                    this.parsedTimestamp = parseTimestamp(ts);
                    break;
                }
            }
            if (this.timestamp == null) {
                this.timestamp = "Line " + lineNumber;
            }
            return this;
        }

        public Builder extractLevel() {
            Matcher m = LEVEL_PATTERN.matcher(rawLine);
            if (m.find()) {
                this.level = m.group(1).toUpperCase();
                this.severity = mapLevelToSeverity(this.level);
            } else {
                this.level = "INFO";
                this.severity = SeverityLevel.INFO;
            }
            return this;
        }

        public Builder extractSource() {
            // Try [source] pattern
            Matcher m = SOURCE_PATTERN.matcher(rawLine);
            if (m.find()) {
                this.source = m.group(1);
                // Check if it looks like a logger name (contains dots)
                if (source.contains(".")) {
                    this.loggerName = source;
                    this.source = "application";
                }
            }
            // Try to extract from structured fields
            if (this.source == null || this.source.isEmpty()) {
                this.source = "system";
            }
            return this;
        }

        public Builder extractMessage() {
            // Remove timestamp and level from message
            String msg = rawLine;
            
            // Remove timestamp prefix
            if (timestamp != null && !timestamp.startsWith("Line ")) {
                msg = msg.substring(msg.indexOf(timestamp) + timestamp.length()).trim();
            }
            
            // Remove leading brackets/source
            if (source != null && !source.isEmpty()) {
                String sourcePattern = "\\[" + Pattern.quote(source) + "\\]\\s*";
                msg = msg.replaceFirst(sourcePattern, "");
            }
            
            // Remove level if at start
            msg = msg.replaceFirst("^\\s*" + Pattern.quote(level) + "\\s*[:]?\\s*", "");
            
            this.message = msg.trim();
            return this;
        }

        public Builder extractIPs() {
            Matcher m = IP_PATTERN.matcher(rawLine);
            while (m.find()) {
                String ip = m.group();
                if (isValidIP(ip)) {
                    extractedIPs.add(ip);
                }
            }
            // Remove duplicates
            Set<String> unique = new LinkedHashSet<>(extractedIPs);
            extractedIPs.clear();
            extractedIPs.addAll(unique);
            return this;
        }

        public Builder extractProcessId() {
            Matcher m = PID_PATTERN.matcher(rawLine);
            if (m.find()) {
                try {
                    this.processId = Long.parseLong(m.group(1));
                } catch (NumberFormatException ignored) {}
            }
            return this;
        }

        public Builder applyThreatRules(List<ThreatRule> rules) {
            for (ThreatRule rule : rules) {
                if (!rule.isEnabled()) continue;
                Matcher m = rule.getPattern().matcher(rawLine);
                if (m.find()) {
                    suspicious = true;
                    threatMatches.add(new ThreatMatch(rule, m.group()));
                }
            }
            return this;
        }

        public Builder receivedAt(Instant instant) {
            this.receivedAt = instant;
            return this;
        }

        // Direct field setters for synthetic/test data creation
        public Builder timestamp(String timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        public Builder parsedTimestamp(Instant parsedTimestamp) {
            this.parsedTimestamp = parsedTimestamp;
            return this;
        }

        public Builder level(String level) {
            this.level = level;
            return this;
        }

        public Builder severity(SeverityLevel severity) {
            this.severity = severity;
            return this;
        }

        public Builder source(String source) {
            this.source = source;
            return this;
        }

        public Builder message(String message) {
            this.message = message;
            return this;
        }

        public Builder loggerName(String loggerName) {
            this.loggerName = loggerName;
            return this;
        }

        public Builder threadName(String threadName) {
            this.threadName = threadName;
            return this;
        }

        public Builder processId(long processId) {
            this.processId = processId;
            return this;
        }

        public Builder hostName(String hostName) {
            this.hostName = hostName;
            return this;
        }

        public Builder suspicious(boolean suspicious) {
            this.suspicious = suspicious;
            return this;
        }

        public Builder addThreatMatch(ThreatMatch match) {
            this.threatMatches.add(match);
            return this;
        }

        public LogEntry build() {
            return new LogEntry(this);
        }
    }

    // ============================================================
    // HELPER METHODS
    // ============================================================

    private static Instant parseTimestamp(String ts) {
        if (ts == null) return null;
        
        // Try Unix timestamp first
        if (ts.matches("\\d{10,13}")) {
            try {
                long epoch = Long.parseLong(ts);
                if (epoch > 1_000_000_000_000L) {
                    // Milliseconds
                    return Instant.ofEpochMilli(epoch);
                } else {
                    // Seconds
                    return Instant.ofEpochSecond(epoch);
                }
            } catch (NumberFormatException ignored) {}
        }
        
        // Try various formats
        String[] formats = {
            "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
            "yyyy-MM-dd'T'HH:mm:ssXXX",
            "yyyy-MM-dd'T'HH:mm:ss.SSS",
            "yyyy-MM-dd'T'HH:mm:ss",
            "yyyy-MM-dd HH:mm:ss.SSS",
            "yyyy-MM-dd HH:mm:ss",
            "yyyy/MM/dd HH:mm:ss",
            "MMM dd HH:mm:ss",
            "dd/MMM/yyyy:HH:mm:ss"
        };
        
        for (String fmt : formats) {
            try {
                DateTimeFormatter formatter = DateTimeFormatter.ofPattern(fmt);
                if (fmt.contains("XXX") || fmt.contains("XX")) {
                    // Has timezone
                    return LocalDateTime.parse(ts, formatter).atZone(ZoneId.systemDefault()).toInstant();
                } else {
                    return LocalDateTime.parse(ts, formatter).atZone(ZoneId.systemDefault()).toInstant();
                }
            } catch (DateTimeParseException ignored) {}
        }
        
        return null;
    }

    private static SeverityLevel mapLevelToSeverity(String level) {
        if (level == null) return SeverityLevel.INFO;
        return switch (level.toUpperCase()) {
            case "TRACE", "DEBUG", "FINE", "FINER", "FINEST" -> SeverityLevel.INFO;
            case "INFO", "NOTICE", "INFORMATION" -> SeverityLevel.INFO;
            case "WARN", "WARNING" -> SeverityLevel.MEDIUM;
            case "ERROR", "SEVERE" -> SeverityLevel.HIGH;
            case "CRITICAL", "FATAL", "ALERT", "EMERG" -> SeverityLevel.CRITICAL;
            default -> SeverityLevel.INFO;
        };
    }

    private static boolean isValidIP(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false;
        for (String part : parts) {
            try {
                int val = Integer.parseInt(part);
                if (val < 0 || val > 255) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        // Filter out obvious non-IPs like version numbers
        if (ip.startsWith("0.") || ip.equals("127.0.0.1") || ip.equals("0.0.0.0")) {
            // Still valid but might be noise
        }
        return true;
    }

    // ============================================================
    // THREAT MATCH INNER CLASS
    // ============================================================

    public static final class ThreatMatch {
        private final ThreatRule rule;
        private final String matchedText;

        public ThreatMatch(ThreatRule rule, String matchedText) {
            this.rule = rule;
            this.matchedText = matchedText;
        }

        public ThreatRule getRule() { return rule; }
        public String getMatchedText() { return matchedText; }
    }
}