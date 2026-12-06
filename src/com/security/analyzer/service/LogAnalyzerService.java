package com.security.analyzer.service;

import com.security.analyzer.config.AppConfig;
import com.security.analyzer.config.DefaultRegexRules;
import com.security.analyzer.model.IntegrityChange;
import com.security.analyzer.model.LogEntry;
import com.security.analyzer.model.ScanReport;
import com.security.analyzer.model.SeverityLevel;
import com.security.analyzer.model.ThreatRule;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Service for analyzing log files against threat detection rules.
 * Reads log files, parses entries, applies threat rules, and produces scan reports.
 */
public final class LogAnalyzerService {

    private final AppConfig config;

    public LogAnalyzerService(AppConfig config) {
        this.config = config != null ? config : AppConfig.getInstance();
    }

    /**
     * Analyze a single log file and produce a scan report.
     */
    public ScanReport analyzeLogFile(Path logFile) throws IOException {
        List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
        return analyzeLines(lines, logFile.toString());
    }

    /**
     * Analyze log content provided as a list of lines.
     */
    public ScanReport analyzeLines(List<String> lines, String sourceName) {
        Instant start = Instant.now();
        List<ThreatRule> rules = DefaultRegexRules.getRulesByMinSeverity(config.getMinSeverity());
        List<LogEntry> entries = com.security.analyzer.model.LogEntry.parseLines(lines, rules);

        ScanReport.ScanParameters params = new ScanReport.ScanParameters();
        params.setLogFilePath(sourceName);
        params.setEnabledRuleIds(new HashSet<>(config.getEnabledRules()));
        params.setMinSeverity(config.getMinSeverity());
        params.setMaxLogLines(config.getLogMaxLines());

        ScanReport.Builder builder = new ScanReport.Builder()
            .startTime(start)
            .endTime(Instant.now())
            .parameters(params)
            .addLogEntries(entries);

        ScanReport report = builder.build();
        return populateLogSummary(report, entries);
    }

    /**
     * Analyze multiple log files.
     */
    public ScanReport analyzeMultipleFiles(List<Path> files) throws IOException {
        Instant start = Instant.now();
        List<ThreatRule> rules = DefaultRegexRules.getRulesByMinSeverity(config.getMinSeverity());
        List<LogEntry> allEntries = new ArrayList<>();

        for (Path file : files) {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            List<LogEntry> entries = com.security.analyzer.model.LogEntry.parseLines(lines, rules);
            allEntries.addAll(entries);
        }

        ScanReport.ScanParameters params = new ScanReport.ScanParameters();
        params.setEnabledRuleIds(new HashSet<>(config.getEnabledRules()));
        params.setMinSeverity(config.getMinSeverity());
        params.setMaxLogLines(config.getLogMaxLines());

        ScanReport.Builder builder = new ScanReport.Builder()
            .startTime(start)
            .endTime(Instant.now())
            .parameters(params)
            .addLogEntries(allEntries);

        ScanReport report = builder.build();
        return populateLogSummary(report, allEntries);
    }

    /**
     * Filter entries by minimum severity level.
     */
    public List<LogEntry> filterBySeverity(List<LogEntry> entries, SeverityLevel minSeverity) {
        if (minSeverity == null) return entries;
        return entries.stream()
            .filter(e -> e.getEffectiveSeverity().meetsThreshold(minSeverity))
            .collect(Collectors.toList());
    }

    /**
     * Get unique threat rules that matched in a list of entries.
     */
    public Map<ThreatRule, Long> getThreatRuleStats(List<LogEntry> entries) {
        return entries.stream()
            .flatMap(e -> e.getThreatMatches().stream())
            .collect(Collectors.groupingBy(
                com.security.analyzer.model.LogEntry.ThreatMatch::getRule,
                Collectors.counting()
            ));
    }

    // ============================================================
    // PRIVATE HELPERS
    // ============================================================

    private ScanReport populateLogSummary(ScanReport report, List<LogEntry> allEntries) {
        List<LogEntry> suspicious = report.getSuspiciousEntries();

        ScanReport.LogAnalysisSummary summary = new ScanReport.LogAnalysisSummary();
        summary.setTotalLinesAnalyzed(allEntries.size());
        summary.setSuspiciousLinesCount(suspicious.size());

        // Count by severity
        int critical = 0, high = 0, medium = 0, low = 0, info = 0;
        Map<String, Long> threatsByRule = new LinkedHashMap<>();
        Map<String, Long> threatsByCategory = new LinkedHashMap<>();
        Map<String, Long> entriesByLevel = new LinkedHashMap<>();
        Set<String> uniqueIPs = new LinkedHashSet<>();

        for (LogEntry entry : suspicious) {
            SeverityLevel sev = entry.getEffectiveSeverity();
            switch (sev) {
                case CRITICAL -> critical++;
                case HIGH -> high++;
                case MEDIUM -> medium++;
                case LOW -> low++;
                default -> info++;
            }
            for (com.security.analyzer.model.LogEntry.ThreatMatch match : entry.getThreatMatches()) {
                String ruleName = match.getRule().getName();
                threatsByRule.merge(ruleName, 1L, Long::sum);
                String catName = match.getRule().getCategory().getDisplayName();
                threatsByCategory.merge(catName, 1L, Long::sum);
            }
            uniqueIPs.addAll(entry.getExtractedIPs());
        }

        for (LogEntry entry : allEntries) {
            String level = entry.getLevel();
            entriesByLevel.merge(level, 1L, Long::sum);
        }

        summary.setCriticalThreats(critical);
        summary.setHighThreats(high);
        summary.setMediumThreats(medium);
        summary.setLowThreats(low);
        summary.setInfoThreats(info);
        summary.setThreatsByRule(threatsByRule);
        summary.setThreatsByCategory(threatsByCategory);
        summary.setEntriesByLevel(entriesByLevel);
        summary.setUniqueIPs(uniqueIPs);

        // Rebuild report with populated summary (ScanReport is immutable)
        ScanReport.Builder builder = new ScanReport.Builder()
            .scanId(report.getScanId())
            .startTime(report.getStartTime())
            .endTime(report.getEndTime())
            .parameters(report.getParameters())
            .logSummary(summary)
            .integritySummary(report.getIntegritySummary())
            .addLogEntries(report.getAllLogEntries())
            .addIntegrityChanges(report.getIntegrityChanges());

        for (Map.Entry<String, Object> e : report.getMetadata().entrySet()) {
            builder.metadata(e.getKey(), e.getValue());
        }

        return builder.build();
    }
}