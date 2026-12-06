package com.security.analyzer.service;

import com.security.analyzer.config.AppConfig;
import com.security.analyzer.model.IntegrityChange;
import com.security.analyzer.model.LogEntry;
import com.security.analyzer.model.ScanReport;
import com.security.analyzer.model.SeverityLevel;
import com.security.analyzer.model.ThreatRule;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Service for exporting scan reports in multiple formats (TXT, JSON, HTML).
 */
public final class ReportExportService {

    private final AppConfig config;
    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter FILE_DATE_FMT = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss");

    public ReportExportService(AppConfig config) {
        this.config = config != null ? config : AppConfig.getInstance();
    }

    /**
     * Export report to file based on format.
     */
    public Path exportReport(ScanReport report, String format, Path outputDir) throws IOException {
        String fileName = "scan-report_" + FILE_DATE_FMT.format(report.getEndTime().atZone(ZoneId.systemDefault())) + "." + format.toLowerCase();
        Path outputFile = outputDir.resolve(fileName);

        switch (format.toLowerCase()) {
            case "txt" -> exportTxt(report, outputFile);
            case "json" -> exportJson(report, outputFile);
            case "html" -> exportHtml(report, outputFile);
            default -> throw new IllegalArgumentException("Unsupported format: " + format);
        }

        return outputFile;
    }

    /**
     * Export report to TXT format.
     */
    public void exportTxt(ScanReport report, Path outputFile) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(outputFile, StandardCharsets.UTF_8)) {
            writer.write(generateTxtReport(report));
        }
    }

    /**
     * Export report to JSON format.
     */
    public void exportJson(ScanReport report, Path outputFile) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(outputFile, StandardCharsets.UTF_8)) {
            writer.write(generateJsonReport(report));
        }
    }

    /**
     * Export report to HTML format.
     */
    public void exportHtml(ScanReport report, Path outputFile) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(outputFile, StandardCharsets.UTF_8)) {
            writer.write(generateHtmlReport(report));
        }
    }

    /**
     * Get available export formats.
     */
    public static List<String> getAvailableFormats() {
        return List.of("txt", "json", "html");
    }

    // ============================================================
    // TXT GENERATION
    // ============================================================

    private String generateTxtReport(ScanReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("╔══════════════════════════════════════════════════════════════════════════════╗\n");
        sb.append("║                    CYBERSECURITY LOG ANALYSIS & FIM REPORT                   ║\n");
        sb.append("╚══════════════════════════════════════════════════════════════════════════════╝\n\n");

        // Metadata
        sb.append("SCAN INFORMATION\n");
        sb.append("──────────────────────────────────────────────────────────────────────────────\n");
        sb.append(String.format("  Scan ID      : %s\n", report.getScanId()));
        sb.append(String.format("  Start Time   : %s\n", DATE_FMT.format(report.getStartTime().atZone(ZoneId.systemDefault()))));
        sb.append(String.format("  End Time     : %s\n", DATE_FMT.format(report.getEndTime().atZone(ZoneId.systemDefault()))));
        sb.append(String.format("  Duration     : %s\n", formatDuration(report.getDuration())));
        sb.append(String.format("  Overall Risk : %s\n", report.getOverallRiskLevel().getDisplayName()));
        sb.append("\n");

        // Parameters
        ScanReport.ScanParameters params = report.getParameters();
        if (params != null) {
            sb.append("SCAN PARAMETERS\n");
            sb.append("──────────────────────────────────────────────────────────────────────────────\n");
            if (params.getLogFilePath() != null) sb.append(String.format("  Log File       : %s\n", params.getLogFilePath()));
            if (params.getTargetDirectory() != null) sb.append(String.format("  Target Dir     : %s\n", params.getTargetDirectory()));
            if (params.getBaselinePath() != null) sb.append(String.format("  Baseline       : %s\n", params.getBaselinePath()));
            sb.append(String.format("  Min Severity   : %s\n", params.getMinSeverity().getDisplayName()));
            sb.append(String.format("  Recursive Scan : %s\n", params.isRecursiveScan() ? "Yes" : "No"));
            sb.append("\n");
        }

        // Log Analysis Summary
        ScanReport.LogAnalysisSummary logSummary = report.getLogSummary();
        if (logSummary != null) {
            sb.append("LOG ANALYSIS SUMMARY\n");
            sb.append("──────────────────────────────────────────────────────────────────────────────\n");
            sb.append(String.format("  Total Lines Analyzed : %d\n", logSummary.getTotalLinesAnalyzed()));
            sb.append(String.format("  Suspicious Lines     : %d (%.2f%%)\n", 
                logSummary.getSuspiciousLinesCount(), logSummary.getThreatPercentage()));
            sb.append(String.format("  Critical Threats     : %d\n", logSummary.getCriticalThreats()));
            sb.append(String.format("  High Threats         : %d\n", logSummary.getHighThreats()));
            sb.append(String.format("  Medium Threats       : %d\n", logSummary.getMediumThreats()));
            sb.append(String.format("  Low Threats          : %d\n", logSummary.getLowThreats()));
            sb.append(String.format("  Info Threats         : %d\n", logSummary.getInfoThreats()));
            if (logSummary.getAnalysisDuration() != null) {
                sb.append(String.format("  Analysis Duration    : %s\n", formatDuration(logSummary.getAnalysisDuration())));
            }
            sb.append("\n");

            if (!logSummary.getThreatsByCategory().isEmpty()) {
                sb.append("  Threats by Category:\n");
                for (Map.Entry<String, Long> e : logSummary.getThreatsByCategory().entrySet()) {
                    sb.append(String.format("    %s: %d\n", e.getKey(), e.getValue()));
                }
                sb.append("\n");
            }

            if (!logSummary.getThreatsByRule().isEmpty()) {
                sb.append("  Top Threat Rules:\n");
                int count = 0;
                for (Map.Entry<String, Long> e : logSummary.getThreatsByRule().entrySet()) {
                    sb.append(String.format("    %s: %d\n", e.getKey(), e.getValue()));
                    if (++count >= 10) break;
                }
                sb.append("\n");
            }

            if (!logSummary.getUniqueIPs().isEmpty()) {
                sb.append("  Suspicious IPs: ");
                sb.append(String.join(", ", logSummary.getUniqueIPs()));
                sb.append("\n\n");
            }
        }

        // Integrity Summary
        ScanReport.IntegritySummary fimSummary = report.getIntegritySummary();
        if (fimSummary != null && (fimSummary.getTotalFilesScanned() > 0 || fimSummary.getChangesDetected() > 0)) {
            sb.append("FILE INTEGRITY SUMMARY\n");
            sb.append("──────────────────────────────────────────────────────────────────────────────\n");
            sb.append(String.format("  Files in Baseline   : %d\n", fimSummary.getTotalFilesInBaseline()));
            sb.append(String.format("  Files Scanned       : %d\n", fimSummary.getTotalFilesScanned()));
            sb.append(String.format("  Changes Detected    : %d (%.2f%%)\n", 
                fimSummary.getChangesDetected(), fimSummary.getChangePercentage()));
            sb.append(String.format("  Created             : %d\n", fimSummary.getCreatedCount()));
            sb.append(String.format("  Modified            : %d\n", fimSummary.getModifiedCount()));
            sb.append(String.format("  Deleted             : %d\n", fimSummary.getDeletedCount()));
            sb.append(String.format("  Permissions Changed : %d\n", fimSummary.getPermissionsChangedCount()));
            sb.append(String.format("  Owner Changed       : %d\n", fimSummary.getOwnerChangedCount()));
            sb.append(String.format("  Content Mismatch    : %d\n", fimSummary.getContentMismatchCount()));
            if (fimSummary.getScanDuration() != null) {
                sb.append(String.format("  Scan Duration       : %s\n", formatDuration(fimSummary.getScanDuration())));
            }
            sb.append("\n");
        }

        // Detailed Findings
        if (!report.getSuspiciousEntries().isEmpty()) {
            sb.append("SUSPICIOUS LOG ENTRIES\n");
            sb.append("═══════════════════════════════════════════════════════════════════════════════\n\n");
            
            for (LogEntry entry : report.getSuspiciousEntries()) {
                sb.append(formatLogEntryTxt(entry));
                sb.append("\n");
            }
        }

        if (!report.getIntegrityChanges().isEmpty()) {
            sb.append("FILE INTEGRITY CHANGES\n");
            sb.append("═══════════════════════════════════════════════════════════════════════════════\n\n");
            
            for (IntegrityChange change : report.getIntegrityChanges()) {
                sb.append(formatIntegrityChangeTxt(change));
                sb.append("\n");
            }
        }

        sb.append("═══════════════════════════════════════════════════════════════════════════════\n");
        sb.append("End of Report\n");
        sb.append("═══════════════════════════════════════════════════════════════════════════════\n");

        return sb.toString();
    }

    private String formatLogEntryTxt(LogEntry entry) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("[%s] %s | Line %d\n", 
            entry.getEffectiveSeverity().getShortName(),
            entry.getDisplayTimestamp(),
            entry.getLineNumber()));
        sb.append(String.format("  Source: %s | Level: %s\n", entry.getSource(), entry.getLevel()));
        sb.append(String.format("  Message: %s\n", entry.getMessage()));
        if (!entry.getExtractedIPs().isEmpty()) {
            sb.append(String.format("  IPs: %s\n", String.join(", ", entry.getExtractedIPs())));
        }
        if (!entry.getThreatMatches().isEmpty()) {
            sb.append("  Threat Matches:\n");
            for (LogEntry.ThreatMatch match : entry.getThreatMatches()) {
                sb.append(String.format("    - %s (%s) [%s]\n", 
                    match.getRule().getName(),
                    match.getRule().getCategory().getDisplayName(),
                    match.getRule().getSeverity().getDisplayName()));
            }
        }
        return sb.toString();
    }

    private String formatIntegrityChangeTxt(IntegrityChange change) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("[%s] %s\n", change.getType().getDisplayName(), change.getRelativePath()));
        sb.append(String.format("  Severity: %s\n", change.getSeverity().getDisplayName()));
        sb.append(String.format("  Detected: %s\n", DATE_FMT.format(change.getDetectedAt().atZone(ZoneId.systemDefault()))));
        sb.append(String.format("  Description: %s\n", change.getDescription()));
        
        if (change.getType() == IntegrityChange.Type.CONTENT_MISMATCH || change.hasHashMismatch()) {
            sb.append(String.format("  Baseline Hash: %s\n", change.getShortBaselineHash()));
            sb.append(String.format("  Current Hash:  %s\n", change.getShortCurrentHash()));
        }
        if (change.hasSizeChange()) {
            sb.append(String.format("  Size Change: %s (%d -> %d bytes)\n", 
                change.getFormattedSizeDifference(), change.getBaselineSize(), change.getCurrentSize()));
        }
        if (change.getBaselinePermissions() != null || change.getCurrentPermissions() != null) {
            sb.append(String.format("  Permissions: %s -> %s\n", 
                change.getBaselinePermissions(), change.getCurrentPermissions()));
        }
        if (change.getBaselineOwner() != null || change.getCurrentOwner() != null) {
            sb.append(String.format("  Owner: %s -> %s\n", 
                change.getBaselineOwner(), change.getCurrentOwner()));
        }
        return sb.toString();
    }

    // ============================================================
    // JSON GENERATION
    // ============================================================

    private String generateJsonReport(ScanReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append(String.format("  \"scanId\": \"%s\",\n", escapeJson(report.getScanId())));
        sb.append(String.format("  \"startTime\": \"%s\",\n", report.getStartTime().toString()));
        sb.append(String.format("  \"endTime\": \"%s\",\n", report.getEndTime().toString()));
        sb.append(String.format("  \"durationMs\": %d,\n", report.getDuration().toMillis()));
        sb.append(String.format("  \"overallRisk\": \"%s\",\n", report.getOverallRiskLevel().name()));
        sb.append(String.format("  \"totalFindings\": %d,\n", report.getTotalFindings()));
        sb.append(String.format("  \"criticalCount\": %d,\n", report.getCriticalCount()));
        sb.append(String.format("  \"highCount\": %d,\n", report.getHighCount()));

        // Parameters
        ScanReport.ScanParameters params = report.getParameters();
        if (params != null) {
            sb.append("  \"parameters\": {\n");
            if (params.getLogFilePath() != null) sb.append(String.format("    \"logFilePath\": \"%s\",\n", escapeJson(params.getLogFilePath())));
            if (params.getTargetDirectory() != null) sb.append(String.format("    \"targetDirectory\": \"%s\",\n", escapeJson(params.getTargetDirectory())));
            if (params.getBaselinePath() != null) sb.append(String.format("    \"baselinePath\": \"%s\",\n", escapeJson(params.getBaselinePath())));
            sb.append(String.format("    \"minSeverity\": \"%s\",\n", params.getMinSeverity().name()));
            sb.append(String.format("    \"recursiveScan\": %s,\n", params.isRecursiveScan()));
            sb.append("  },\n");
        }

        // Log Summary
        ScanReport.LogAnalysisSummary logSummary = report.getLogSummary();
        if (logSummary != null) {
            sb.append("  \"logAnalysis\": {\n");
            sb.append(String.format("    \"totalLinesAnalyzed\": %d,\n", logSummary.getTotalLinesAnalyzed()));
            sb.append(String.format("    \"suspiciousLinesCount\": %d,\n", logSummary.getSuspiciousLinesCount()));
            sb.append(String.format("    \"threatPercentage\": %.2f,\n", logSummary.getThreatPercentage()));
            sb.append(String.format("    \"criticalThreats\": %d,\n", logSummary.getCriticalThreats()));
            sb.append(String.format("    \"highThreats\": %d,\n", logSummary.getHighThreats()));
            sb.append(String.format("    \"mediumThreats\": %d,\n", logSummary.getMediumThreats()));
            sb.append(String.format("    \"lowThreats\": %d,\n", logSummary.getLowThreats()));
            sb.append(String.format("    \"infoThreats\": %d,\n", logSummary.getInfoThreats()));
            if (logSummary.getAnalysisDuration() != null) {
                sb.append(String.format("    \"analysisDurationMs\": %d,\n", logSummary.getAnalysisDuration().toMillis()));
            }
            sb.append("    \"threatsByCategory\": ").append(mapToJson(logSummary.getThreatsByCategory())).append(",\n");
            sb.append("    \"threatsByRule\": ").append(mapToJson(logSummary.getThreatsByRule())).append(",\n");
            sb.append("    \"entriesByLevel\": ").append(mapToJson(logSummary.getEntriesByLevel())).append(",\n");
            sb.append("    \"uniqueIPs\": ").append(setToJson(logSummary.getUniqueIPs())).append("\n");
            sb.append("  },\n");
        }

        // Integrity Summary
        ScanReport.IntegritySummary fimSummary = report.getIntegritySummary();
        if (fimSummary != null) {
            sb.append("  \"integrityAnalysis\": {\n");
            sb.append(String.format("    \"totalFilesInBaseline\": %d,\n", fimSummary.getTotalFilesInBaseline()));
            sb.append(String.format("    \"totalFilesScanned\": %d,\n", fimSummary.getTotalFilesScanned()));
            sb.append(String.format("    \"changesDetected\": %d,\n", fimSummary.getChangesDetected()));
            sb.append(String.format("    \"changePercentage\": %.2f,\n", fimSummary.getChangePercentage()));
            sb.append(String.format("    \"createdCount\": %d,\n", fimSummary.getCreatedCount()));
            sb.append(String.format("    \"modifiedCount\": %d,\n", fimSummary.getModifiedCount()));
            sb.append(String.format("    \"deletedCount\": %d,\n", fimSummary.getDeletedCount()));
            sb.append(String.format("    \"permissionsChangedCount\": %d,\n", fimSummary.getPermissionsChangedCount()));
            sb.append(String.format("    \"ownerChangedCount\": %d,\n", fimSummary.getOwnerChangedCount()));
            sb.append(String.format("    \"contentMismatchCount\": %d,\n", fimSummary.getContentMismatchCount()));
            if (fimSummary.getScanDuration() != null) {
                sb.append(String.format("    \"scanDurationMs\": %d,\n", fimSummary.getScanDuration().toMillis()));
            }
            sb.append("    \"changesByType\": ").append(mapToJson(fimSummary.getChangesByType())).append(",\n");
            sb.append("    \"changesBySeverity\": ").append(mapToJson(fimSummary.getChangesBySeverity())).append("\n");
            sb.append("  },\n");
        }

        // Suspicious Entries
        sb.append("  \"suspiciousEntries\": [\n");
        for (int i = 0; i < report.getSuspiciousEntries().size(); i++) {
            LogEntry entry = report.getSuspiciousEntries().get(i);
            sb.append("    ").append(logEntryToJson(entry));
            if (i < report.getSuspiciousEntries().size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append("  ],\n");

        // Integrity Changes
        sb.append("  \"integrityChanges\": [\n");
        for (int i = 0; i < report.getIntegrityChanges().size(); i++) {
            IntegrityChange change = report.getIntegrityChanges().get(i);
            sb.append("    ").append(integrityChangeToJson(change));
            if (i < report.getIntegrityChanges().size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private String logEntryToJson(LogEntry entry) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append(String.format("      \"lineNumber\": %d,\n", entry.getLineNumber()));
        sb.append(String.format("      \"timestamp\": \"%s\",\n", entry.getParsedTimestamp() != null ? entry.getParsedTimestamp().toString() : ""));
        sb.append(String.format("      \"receivedAt\": \"%s\",\n", entry.getReceivedAt().toString()));
        sb.append(String.format("      \"level\": \"%s\",\n", escapeJson(entry.getLevel())));
        sb.append(String.format("      \"severity\": \"%s\",\n", entry.getEffectiveSeverity().name()));
        sb.append(String.format("      \"source\": \"%s\",\n", escapeJson(entry.getSource())));
        sb.append(String.format("      \"message\": \"%s\",\n", escapeJson(entry.getMessage())));
        sb.append(String.format("      \"loggerName\": \"%s\",\n", escapeJson(entry.getLoggerName())));
        sb.append(String.format("      \"threadName\": \"%s\",\n", escapeJson(entry.getThreadName())));
        sb.append(String.format("      \"processId\": \"%s\",\n", String.valueOf(entry.getProcessId())));
        sb.append(String.format("      \"hostName\": \"%s\",\n", escapeJson(entry.getHostName())));
        sb.append("      \"extractedIPs\": ").append(setToJson(new java.util.LinkedHashSet<>(entry.getExtractedIPs()))).append(",\n");
        sb.append("      \"threatMatches\": [\n");
        for (int i = 0; i < entry.getThreatMatches().size(); i++) {
            LogEntry.ThreatMatch match = entry.getThreatMatches().get(i);
            sb.append("        {\n");
            sb.append(String.format("          \"ruleId\": \"%s\",\n", escapeJson(match.getRule().getId())));
            sb.append(String.format("          \"ruleName\": \"%s\",\n", escapeJson(match.getRule().getName())));
            sb.append(String.format("          \"category\": \"%s\",\n", match.getRule().getCategory().name()));
            sb.append(String.format("          \"severity\": \"%s\",\n", match.getRule().getSeverity().name()));
            sb.append(String.format("          \"matchedText\": \"%s\"\n", escapeJson(match.getMatchedText())));
            sb.append("        }");
            if (i < entry.getThreatMatches().size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append("      ]\n");
        sb.append("    }");
        return sb.toString();
    }

    private String integrityChangeToJson(IntegrityChange change) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append(String.format("      \"type\": \"%s\",\n", change.getType().name()));
        sb.append(String.format("      \"relativePath\": \"%s\",\n", escapeJson(change.getRelativePath())));
        sb.append(String.format("      \"severity\": \"%s\",\n", change.getSeverity().name()));
        sb.append(String.format("      \"detectedAt\": \"%s\",\n", change.getDetectedAt().toString()));
        sb.append(String.format("      \"description\": \"%s\",\n", escapeJson(change.getDescription())));
        if (change.getBaselineHash() != null) sb.append(String.format("      \"baselineHash\": \"%s\",\n", escapeJson(change.getBaselineHash())));
        if (change.getCurrentHash() != null) sb.append(String.format("      \"currentHash\": \"%s\",\n", escapeJson(change.getCurrentHash())));
        if (change.getBaselineSize() >= 0) sb.append(String.format("      \"baselineSize\": %d,\n", change.getBaselineSize()));
        if (change.getCurrentSize() >= 0) sb.append(String.format("      \"currentSize\": %d,\n", change.getCurrentSize()));
        if (change.getBaselineModified() != null) sb.append(String.format("      \"baselineModified\": \"%s\",\n", change.getBaselineModified().toString()));
        if (change.getCurrentModified() != null) sb.append(String.format("      \"currentModified\": \"%s\",\n", change.getCurrentModified().toString()));
        if (change.getBaselinePermissions() != null) sb.append(String.format("      \"baselinePermissions\": \"%s\",\n", escapeJson(change.getBaselinePermissions())));
        if (change.getCurrentPermissions() != null) sb.append(String.format("      \"currentPermissions\": \"%s\",\n", escapeJson(change.getCurrentPermissions())));
        if (change.getBaselineOwner() != null) sb.append(String.format("      \"baselineOwner\": \"%s\",\n", escapeJson(change.getBaselineOwner())));
        if (change.getCurrentOwner() != null) sb.append(String.format("      \"currentOwner\": \"%s\"\n", escapeJson(change.getCurrentOwner())));
        sb.append("    }");
        return sb.toString();
    }

    private String mapToJson(Map<String, Long> map) {
        if (map == null || map.isEmpty()) return "{}";
        StringBuilder sb = new StringBuilder("{");
        int i = 0;
        for (Map.Entry<String, Long> e : map.entrySet()) {
            sb.append(String.format("\"%s\":%d", escapeJson(e.getKey()), e.getValue()));
            if (++i < map.size()) sb.append(",");
        }
        sb.append("}");
        return sb.toString();
    }

    private String setToJson(Set<String> set) {
        if (set == null || set.isEmpty()) return "[]";
        StringBuilder sb = new StringBuilder("[");
        int i = 0;
        for (String s : set) {
            sb.append(String.format("\"%s\"", escapeJson(s)));
            if (++i < set.size()) sb.append(",");
        }
        sb.append("]");
        return sb.toString();
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    // ============================================================
    // HTML GENERATION
    // ============================================================

    private String generateHtmlReport(ScanReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
        sb.append("<meta charset=\"UTF-8\">\n");
        sb.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
        sb.append("<title>Cybersecurity Scan Report - ").append(escapeHtml(report.getScanId().substring(0, 8))).append("</title>\n");
        sb.append(getHtmlStyles());
        sb.append("</head>\n<body>\n");
        sb.append("<div class=\"container\">\n");

        // Header
        sb.append("<header class=\"report-header\">\n");
        sb.append("  <h1>🛡️ Cybersecurity Log Analysis & FIM Report</h1>\n");
        sb.append("  <div class=\"scan-id\">Scan ID: ").append(escapeHtml(report.getScanId())).append("</div>\n");
        sb.append("</header>\n");

        // Summary Cards
        sb.append("<section class=\"summary-cards\">\n");
        appendSummaryCard(sb, "Overall Risk", report.getOverallRiskLevel().getDisplayName(), 
            "risk-" + report.getOverallRiskLevel().name().toLowerCase());
        appendSummaryCard(sb, "Duration", formatDuration(report.getDuration()), "info");
        appendSummaryCard(sb, "Total Findings", String.valueOf(report.getTotalFindings()), "info");
        appendSummaryCard(sb, "Critical", String.valueOf(report.getCriticalCount()), "critical");
        appendSummaryCard(sb, "High", String.valueOf(report.getHighCount()), "high");
        sb.append("</section>\n");

        // Parameters
        ScanReport.ScanParameters params = report.getParameters();
        if (params != null) {
            sb.append("<section class=\"card\">\n");
            sb.append("  <h2>⚙️ Scan Parameters</h2>\n");
            sb.append("  <table class=\"params-table\">\n");
            if (params.getLogFilePath() != null) appendParamRow(sb, "Log File", params.getLogFilePath());
            if (params.getTargetDirectory() != null) appendParamRow(sb, "Target Directory", params.getTargetDirectory());
            if (params.getBaselinePath() != null) appendParamRow(sb, "Baseline", params.getBaselinePath());
            appendParamRow(sb, "Min Severity", params.getMinSeverity().getDisplayName());
            appendParamRow(sb, "Recursive Scan", params.isRecursiveScan() ? "Yes" : "No");
            sb.append("  </table>\n");
            sb.append("</section>\n");
        }

        // Log Analysis
        ScanReport.LogAnalysisSummary logSummary = report.getLogSummary();
        if (logSummary != null) {
            sb.append("<section class=\"card\">\n");
            sb.append("  <h2>📊 Log Analysis Summary</h2>\n");
            sb.append("  <div class=\"stats-grid\">\n");
            appendStat(sb, "Total Lines", logSummary.getTotalLinesAnalyzed());
            appendStat(sb, "Suspicious", logSummary.getSuspiciousLinesCount(), String.format("%.2f%%", logSummary.getThreatPercentage()));
            appendStat(sb, "Critical", logSummary.getCriticalThreats(), "critical");
            appendStat(sb, "High", logSummary.getHighThreats(), "high");
            appendStat(sb, "Medium", logSummary.getMediumThreats(), "medium");
            appendStat(sb, "Low", logSummary.getLowThreats(), "low");
            appendStat(sb, "Info", logSummary.getInfoThreats(), "info");
            sb.append("  </div>\n");

            if (!logSummary.getThreatsByCategory().isEmpty()) {
                sb.append("  <h3>Threats by Category</h3>\n");
                sb.append("  <table class=\"data-table\">\n");
                sb.append("    <thead><tr><th>Category</th><th>Count</th></tr></thead><tbody>\n");
                for (Map.Entry<String, Long> e : logSummary.getThreatsByCategory().entrySet()) {
                    sb.append(String.format("    <tr><td>%s</td><td>%d</td></tr>\n", escapeHtml(e.getKey()), e.getValue()));
                }
                sb.append("  </tbody></table>\n");
            }

            if (!logSummary.getThreatsByRule().isEmpty()) {
                sb.append("  <h3>Top Threat Rules</h3>\n");
                sb.append("  <table class=\"data-table\">\n");
                sb.append("    <thead><tr><th>Rule</th><th>Matches</th></tr></thead><tbody>\n");
                int count = 0;
                for (Map.Entry<String, Long> e : logSummary.getThreatsByRule().entrySet()) {
                    sb.append(String.format("    <tr><td>%s</td><td>%d</td></tr>\n", escapeHtml(e.getKey()), e.getValue()));
                    if (++count >= 15) break;
                }
                sb.append("  </tbody></table>\n");
            }

            if (!logSummary.getUniqueIPs().isEmpty()) {
                sb.append("  <h3>Suspicious IPs</h3>\n");
                sb.append("  <div class=\"ip-list\">");
                for (String ip : logSummary.getUniqueIPs()) {
                    sb.append("<span class=\"ip-badge\">").append(escapeHtml(ip)).append("</span>");
                }
                sb.append("</div>\n");
            }
            sb.append("</section>\n");
        }

        // Integrity Analysis
        ScanReport.IntegritySummary fimSummary = report.getIntegritySummary();
        if (fimSummary != null && (fimSummary.getTotalFilesScanned() > 0 || fimSummary.getChangesDetected() > 0)) {
            sb.append("<section class=\"card\">\n");
            sb.append("  <h2>📁 File Integrity Summary</h2>\n");
            sb.append("  <div class=\"stats-grid\">\n");
            appendStat(sb, "Files in Baseline", fimSummary.getTotalFilesInBaseline());
            appendStat(sb, "Files Scanned", fimSummary.getTotalFilesScanned());
            appendStat(sb, "Changes Detected", fimSummary.getChangesDetected(), String.format("%.2f%%", fimSummary.getChangePercentage()));
            appendStat(sb, "Created", fimSummary.getCreatedCount(), "created");
            appendStat(sb, "Modified", fimSummary.getModifiedCount(), "modified");
            appendStat(sb, "Deleted", fimSummary.getDeletedCount(), "deleted");
            appendStat(sb, "Perms Changed", fimSummary.getPermissionsChangedCount(), "permissions");
            appendStat(sb, "Content Mismatch", fimSummary.getContentMismatchCount(), "mismatch");
            sb.append("  </div>\n");
            sb.append("</section>\n");
        }

        // Suspicious Entries
        if (!report.getSuspiciousEntries().isEmpty()) {
            sb.append("<section class=\"card\">\n");
            sb.append("  <h2>🔍 Suspicious Log Entries (").append(report.getSuspiciousEntries().size()).append(")</h2>\n");
            sb.append("  <div class=\"table-responsive\">\n");
            sb.append("  <table class=\"data-table log-table\">\n");
            sb.append("    <thead><tr><th>Severity</th><th>Time</th><th>Source</th><th>Message</th><th>Threats</th></tr></thead>\n");
            sb.append("    <tbody>\n");
            for (LogEntry entry : report.getSuspiciousEntries()) {
                sb.append("    <tr class=\"severity-").append(entry.getEffectiveSeverity().name().toLowerCase()).append("\">\n");
                sb.append("      <td><span class=\"badge ").append(entry.getEffectiveSeverity().name().toLowerCase()).append("\">")
                  .append(entry.getEffectiveSeverity().getShortName()).append("</span></td>\n");
                sb.append("      <td>").append(escapeHtml(entry.getDisplayTimestamp())).append("</td>\n");
                sb.append("      <td>").append(escapeHtml(entry.getSource())).append("</td>\n");
                sb.append("      <td class=\"message-cell\">").append(escapeHtml(truncate(entry.getMessage(), 120))).append("</td>\n");
                sb.append("      <td>");
                for (LogEntry.ThreatMatch match : entry.getThreatMatches()) {
                    sb.append("<span class=\"rule-badge\">").append(escapeHtml(match.getRule().getName())).append("</span> ");
                }
                sb.append("</td>\n");
                sb.append("    </tr>\n");
            }
            sb.append("    </tbody>\n");
            sb.append("  </table>\n");
            sb.append("  </div>\n");
            sb.append("</section>\n");
        }

        // Integrity Changes
        if (!report.getIntegrityChanges().isEmpty()) {
            sb.append("<section class=\"card\">\n");
            sb.append("  <h2>📝 File Integrity Changes (").append(report.getIntegrityChanges().size()).append(")</h2>\n");
            sb.append("  <div class=\"table-responsive\">\n");
            sb.append("  <table class=\"data-table\">\n");
            sb.append("    <thead><tr><th>Type</th><th>Path</th><th>Severity</th><th>Details</th></tr></thead>\n");
            sb.append("    <tbody>\n");
            for (IntegrityChange change : report.getIntegrityChanges()) {
                sb.append("    <tr class=\"severity-").append(change.getSeverity().name().toLowerCase()).append("\">\n");
                sb.append("      <td><span class=\"badge\">").append(escapeHtml(change.getType().getDisplayName())).append("</span></td>\n");
                sb.append("      <td class=\"path-cell\">").append(escapeHtml(change.getRelativePath())).append("</td>\n");
                sb.append("      <td><span class=\"badge ").append(change.getSeverity().name().toLowerCase()).append("\">")
                  .append(change.getSeverity().getShortName()).append("</span></td>\n");
                sb.append("      <td>").append(escapeHtml(change.getDescription())).append("</td>\n");
                sb.append("    </tr>\n");
            }
            sb.append("    </tbody>\n");
            sb.append("  </table>\n");
            sb.append("  </div>\n");
            sb.append("</section>\n");
        }

        // Footer
        sb.append("<footer class=\"report-footer\">\n");
        sb.append("  Generated: ").append(DATE_FMT.format(report.getEndTime().atZone(ZoneId.systemDefault()))).append("\n");
        sb.append("</footer>\n");

        sb.append("</div>\n</body>\n</html>\n");
        return sb.toString();
    }

    private void appendSummaryCard(StringBuilder sb, String label, String value, String variant) {
        sb.append(String.format("  <div class=\"summary-card %s\">\n", variant));
        sb.append(String.format("    <div class=\"label\">%s</div>\n", escapeHtml(label)));
        sb.append(String.format("    <div class=\"value\">%s</div>\n", escapeHtml(value)));
        sb.append("  </div>\n");
    }

    private void appendParamRow(StringBuilder sb, String label, String value) {
        sb.append(String.format("    <tr><td>%s</td><td>%s</td></tr>\n", escapeHtml(label), escapeHtml(value)));
    }

    private void appendStat(StringBuilder sb, String label, Object value) {
        appendStat(sb, label, value, null);
    }

    private void appendStat(StringBuilder sb, String label, Object value, String extra) {
        sb.append("    <div class=\"stat\">\n");
        sb.append(String.format("      <div class=\"stat-label\">%s</div>\n", escapeHtml(label)));
        sb.append(String.format("      <div class=\"stat-value\">%s</div>\n", escapeHtml(value.toString())));
        if (extra != null) {
            sb.append(String.format("      <div class=\"stat-extra %s\">%s</div>\n", extra.toLowerCase(), escapeHtml(extra)));
        }
        sb.append("    </div>\n");
    }

    private String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&")
                .replace("<", "<")
                .replace(">", ">")
                .replace("\"", "&quot;")
                .replace("'", "'");
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }

    private String formatDuration(Duration d) {
        if (d == null) return "N/A";
        long ms = d.toMillis();
        if (ms < 1000) return ms + "ms";
        long s = d.getSeconds();
        if (s < 60) return s + "s";
        long m = s / 60;
        if (m < 60) return m + "m " + (s % 60) + "s";
        long h = m / 60;
        return h + "h " + (m % 60) + "m";
    }

    private String getHtmlStyles() {
        return """
            <style>
            * { box-sizing: border-box; margin: 0; padding: 0; }
            body { font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif; background: #1a1d23; color: #e8eaed; line-height: 1.6; }
            .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
            .report-header { text-align: center; margin-bottom: 30px; padding: 20px; background: #21252d; border-radius: 8px; border: 1px solid #3a3f4a; }
            .report-header h1 { font-size: 1.8rem; color: #0d6ef7; margin-bottom: 10px; }
            .scan-id { font-family: monospace; color: #a0a8b8; font-size: 0.9rem; }
            
            .summary-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 15px; margin-bottom: 25px; }
            .summary-card { background: #21252d; border: 1px solid #3a3f4a; border-radius: 8px; padding: 20px; text-align: center; }
            .summary-card .label { font-size: 0.85rem; color: #a0a8b8; margin-bottom: 5px; text-transform: uppercase; letter-spacing: 0.5px; }
            .summary-card .value { font-size: 1.5rem; font-weight: 600; }
            .summary-card.risk-critical .value { color: #ef4444; }
            .summary-card.risk-high .value { color: #f97316; }
            .summary-card.risk-medium .value { color: #f59e0b; }
            .summary-card.risk-low .value { color: #0d6ef7; }
            .summary-card.risk-info .value { color: #06b6d4; }
            .summary-card.info .value { color: #e8eaed; }
            
            .card { background: #21252d; border: 1px solid #3a3f4a; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
            .card h2 { color: #0d6ef7; margin-bottom: 15px; font-size: 1.2rem; display: flex; align-items: center; gap: 8px; }
            .card h3 { color: #a0a8b8; margin: 20px 0 10px; font-size: 1rem; }
            
            .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 15px; margin-bottom: 20px; }
            .stat { text-align: center; padding: 15px; background: #1a1d23; border-radius: 6px; border: 1px solid #3a3f4a; }
            .stat-label { font-size: 0.8rem; color: #a0a8b8; margin-bottom: 5px; text-transform: uppercase; }
            .stat-value { font-size: 1.8rem; font-weight: 600; color: #e8eaed; }
            .stat-extra { font-size: 0.75rem; margin-top: 4px; }
            .stat-extra.critical { color: #ef4444; }
            .stat-extra.high { color: #f97316; }
            .stat-extra.medium { color: #f59e0b; }
            .stat-extra.low { color: #0d6ef7; }
            .stat-extra.info { color: #06b6d4; }
            .stat-extra.created { color: #10b981; }
            .stat-extra.modified { color: #f59e0b; }
            .stat-extra.deleted { color: #ef4444; }
            .stat-extra.permissions { color: #a855f7; }
            .stat-extra.mismatch { color: #ef4444; }
            
            .params-table, .data-table { width: 100%; border-collapse: collapse; }
            .params-table td, .data-table th, .data-table td { padding: 10px 12px; border-bottom: 1px solid #3a3f4a; }
            .params-table td:first-child { color: #a0a8b8; width: 30%; font-weight: 500; }
            .data-table th { text-align: left; color: #a0a8b8; font-weight: 600; background: #2c313a; }
            .data-table tr:hover { background: #2c313a; }
            .data-table .message-cell { max-width: 400px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
            .data-table .path-cell { font-family: monospace; font-size: 0.9rem; max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
            
            .table-responsive { overflow-x: auto; }
            
            .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
            .badge.critical { background: #ef4444; color: white; }
            .badge.high { background: #f97316; color: white; }
            .badge.medium { background: #f59e0b; color: #1a1d23; }
            .badge.low { background: #0d6ef7; color: white; }
            .badge.info { background: #06b6d4; color: #1a1d23; }
            .badge.created { background: #10b981; color: white; }
            .badge.modified { background: #f59e0b; color: #1a1d23; }
            .badge.deleted { background: #ef4444; color: white; }
            .badge.permissions { background: #a855f7; color: white; }
            
            .rule-badge { background: #2c313a; color: #0d6ef7; padding: 2px 6px; border-radius: 3px; font-size: 0.7rem; margin-right: 4px; display: inline-block; margin-bottom: 2px; }
            .ip-badge { background: #2c313a; color: #a855f7; padding: 2px 8px; border-radius: 3px; font-size: 0.75rem; font-family: monospace; margin: 2px; display: inline-block; }
            .ip-list { display: flex; flex-wrap: wrap; gap: 4px; }
            
            .severity-critical td { border-left: 3px solid #ef4444; }
            .severity-high td { border-left: 3px solid #f97316; }
            .severity-medium td { border-left: 3px solid #f59e0b; }
            .severity-low td { border-left: 3px solid #0d6ef7; }
            .severity-info td { border-left: 3px solid #06b6d4; }
            
            .report-footer { text-align: center; margin-top: 30px; padding: 20px; color: #707a8a; font-size: 0.85rem; border-top: 1px solid #3a3f4a; }
            </style>
            """;
    }
}