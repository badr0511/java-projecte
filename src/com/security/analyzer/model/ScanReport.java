package com.security.analyzer.model;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Comprehensive scan report containing log analysis and file integrity results.
 * Provides summary statistics, threat assessments, and export capabilities.
 */
public final class ScanReport {

    private final String scanId;
    private final Instant startTime;
    private final Instant endTime;
    private final Duration duration;
    private final ScanParameters parameters;
    private final LogAnalysisSummary logSummary;
    private final IntegritySummary integritySummary;
    private final List<LogEntry> allLogEntries;
    private final List<LogEntry> suspiciousEntries;
    private final List<IntegrityChange> integrityChanges;
    private final Map<String, Object> metadata;

    private ScanReport(Builder builder) {
        this.scanId = builder.scanId != null ? builder.scanId : UUID.randomUUID().toString();
        this.startTime = builder.startTime != null ? builder.startTime : Instant.now();
        this.endTime = builder.endTime != null ? builder.endTime : Instant.now();
        this.duration = Duration.between(startTime, endTime);
        this.parameters = builder.parameters != null ? builder.parameters : new ScanParameters();
        this.logSummary = builder.logSummary != null ? builder.logSummary : new LogAnalysisSummary();
        this.integritySummary = builder.integritySummary != null ? builder.integritySummary : new IntegritySummary();
        this.allLogEntries = Collections.unmodifiableList(new ArrayList<>(builder.allLogEntries));
        this.suspiciousEntries = Collections.unmodifiableList(new ArrayList<>(builder.suspiciousEntries));
        this.integrityChanges = Collections.unmodifiableList(new ArrayList<>(builder.integrityChanges));
        this.metadata = Collections.unmodifiableMap(new LinkedHashMap<>(builder.metadata));
    }

    // ============================================================
    // GETTERS
    // ============================================================

    public String getScanId() { return scanId; }
    public Instant getStartTime() { return startTime; }
    public Instant getEndTime() { return endTime; }
    public Duration getDuration() { return duration; }
    public ScanParameters getParameters() { return parameters; }
    public LogAnalysisSummary getLogSummary() { return logSummary; }
    public IntegritySummary getIntegritySummary() { return integritySummary; }
    public List<LogEntry> getAllLogEntries() { return allLogEntries; }
    public List<LogEntry> getSuspiciousEntries() { return suspiciousEntries; }
    public List<IntegrityChange> getIntegrityChanges() { return integrityChanges; }
    public Map<String, Object> getMetadata() { return metadata; }

    // ============================================================
    // COMPUTED PROPERTIES
    // ============================================================

    /**
     * Get overall risk level based on findings.
     */
    public SeverityLevel getOverallRiskLevel() {
        SeverityLevel max = SeverityLevel.INFO;
        
        // Check log threats
        for (LogEntry entry : suspiciousEntries) {
            SeverityLevel entrySeverity = entry.getEffectiveSeverity();
            if (entrySeverity.getOrdinalValue() > max.getOrdinalValue()) {
                max = entrySeverity;
            }
        }
        
        // Check integrity changes
        for (IntegrityChange change : integrityChanges) {
            if (change.getSeverity().getOrdinalValue() > max.getOrdinalValue()) {
                max = change.getSeverity();
            }
        }
        
        return max;
    }

    /**
     * Get total number of findings.
     */
    public int getTotalFindings() {
        return suspiciousEntries.size() + integrityChanges.size();
    }

    /**
     * Get critical findings count.
     */
    public int getCriticalCount() {
        int count = 0;
        for (LogEntry e : suspiciousEntries) {
            if (e.getEffectiveSeverity() == SeverityLevel.CRITICAL) count++;
        }
        for (IntegrityChange c : integrityChanges) {
            if (c.getSeverity() == SeverityLevel.CRITICAL) count++;
        }
        return count;
    }

    /**
     * Get high findings count.
     */
    public int getHighCount() {
        int count = 0;
        for (LogEntry e : suspiciousEntries) {
            if (e.getEffectiveSeverity() == SeverityLevel.HIGH) count++;
        }
        for (IntegrityChange c : integrityChanges) {
            if (c.getSeverity() == SeverityLevel.HIGH) count++;
        }
        return count;
    }

    /**
     * Get entries by severity.
     */
    public List<LogEntry> getSuspiciousEntriesBySeverity(SeverityLevel level) {
        return suspiciousEntries.stream()
            .filter(e -> e.getEffectiveSeverity() == level)
            .collect(Collectors.toList());
    }

    /**
     * Get integrity changes by type.
     */
    public List<IntegrityChange> getIntegrityChangesByType(IntegrityChange.Type type) {
        return integrityChanges.stream()
            .filter(c -> c.getType() == type)
            .collect(Collectors.toList());
    }

    /**
     * Get top threat rules triggered.
     */
    public Map<ThreatRule, Long> getTopThreatRules(int limit) {
        return suspiciousEntries.stream()
            .flatMap(e -> e.getThreatMatches().stream())
            .collect(Collectors.groupingBy(
                LogEntry.ThreatMatch::getRule,
                Collectors.counting()
            ))
            .entrySet().stream()
            .sorted(Map.Entry.<ThreatRule, Long>comparingByValue().reversed())
            .limit(limit)
            .collect(Collectors.toMap(
                Map.Entry::getKey,
                Map.Entry::getValue,
                (a, b) -> a,
                LinkedHashMap::new
            ));
    }

    /**
     * Get unique IPs from suspicious entries.
     */
    public Set<String> getSuspiciousIPs() {
        return suspiciousEntries.stream()
            .flatMap(e -> e.getExtractedIPs().stream())
            .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    // ============================================================
    // SUMMARY CLASSES
    // ============================================================

    public static class ScanParameters {
        private String logFilePath;
        private String baselinePath;
        private String targetDirectory;
        private Set<String> enabledRuleIds;
        private SeverityLevel minSeverity;
        private boolean recursiveScan;
        private List<String> excludePatterns;
        private int maxLogLines;

        // Getters and setters
        public String getLogFilePath() { return logFilePath; }
        public void setLogFilePath(String logFilePath) { this.logFilePath = logFilePath; }
        public String getBaselinePath() { return baselinePath; }
        public void setBaselinePath(String baselinePath) { this.baselinePath = baselinePath; }
        public String getTargetDirectory() { return targetDirectory; }
        public void setTargetDirectory(String targetDirectory) { this.targetDirectory = targetDirectory; }
        public Set<String> getEnabledRuleIds() { return enabledRuleIds; }
        public void setEnabledRuleIds(Set<String> enabledRuleIds) { this.enabledRuleIds = enabledRuleIds; }
        public SeverityLevel getMinSeverity() { return minSeverity; }
        public void setMinSeverity(SeverityLevel minSeverity) { this.minSeverity = minSeverity; }
        public boolean isRecursiveScan() { return recursiveScan; }
        public void setRecursiveScan(boolean recursiveScan) { this.recursiveScan = recursiveScan; }
        public List<String> getExcludePatterns() { return excludePatterns; }
        public void setExcludePatterns(List<String> excludePatterns) { this.excludePatterns = excludePatterns; }
        public int getMaxLogLines() { return maxLogLines; }
        public void setMaxLogLines(int maxLogLines) { this.maxLogLines = maxLogLines; }
    }

    public static class LogAnalysisSummary {
        private int totalLinesAnalyzed = 0;
        private int suspiciousLinesCount = 0;
        private int criticalThreats = 0;
        private int highThreats = 0;
        private int mediumThreats = 0;
        private int lowThreats = 0;
        private int infoThreats = 0;
        private Map<String, Long> threatsByRule = new LinkedHashMap<>();
        private Map<String, Long> threatsByCategory = new LinkedHashMap<>();
        private Map<String, Long> entriesByLevel = new LinkedHashMap<>();
        private Set<String> uniqueIPs = new LinkedHashSet<>();
        private Duration analysisDuration;

        // Getters and setters
        public int getTotalLinesAnalyzed() { return totalLinesAnalyzed; }
        public void setTotalLinesAnalyzed(int totalLinesAnalyzed) { this.totalLinesAnalyzed = totalLinesAnalyzed; }
        public int getSuspiciousLinesCount() { return suspiciousLinesCount; }
        public void setSuspiciousLinesCount(int suspiciousLinesCount) { this.suspiciousLinesCount = suspiciousLinesCount; }
        public int getCriticalThreats() { return criticalThreats; }
        public void setCriticalThreats(int criticalThreats) { this.criticalThreats = criticalThreats; }
        public int getHighThreats() { return highThreats; }
        public void setHighThreats(int highThreats) { this.highThreats = highThreats; }
        public int getMediumThreats() { return mediumThreats; }
        public void setMediumThreats(int mediumThreats) { this.mediumThreats = mediumThreats; }
        public int getLowThreats() { return lowThreats; }
        public void setLowThreats(int lowThreats) { this.lowThreats = lowThreats; }
        public int getInfoThreats() { return infoThreats; }
        public void setInfoThreats(int infoThreats) { this.infoThreats = infoThreats; }
        public Map<String, Long> getThreatsByRule() { return threatsByRule; }
        public void setThreatsByRule(Map<String, Long> threatsByRule) { this.threatsByRule = threatsByRule; }
        public Map<String, Long> getThreatsByCategory() { return threatsByCategory; }
        public void setThreatsByCategory(Map<String, Long> threatsByCategory) { this.threatsByCategory = threatsByCategory; }
        public Map<String, Long> getEntriesByLevel() { return entriesByLevel; }
        public void setEntriesByLevel(Map<String, Long> entriesByLevel) { this.entriesByLevel = entriesByLevel; }
        public Set<String> getUniqueIPs() { return uniqueIPs; }
        public void setUniqueIPs(Set<String> uniqueIPs) { this.uniqueIPs = uniqueIPs; }
        public Duration getAnalysisDuration() { return analysisDuration; }
        public void setAnalysisDuration(Duration analysisDuration) { this.analysisDuration = analysisDuration; }

        public double getThreatPercentage() {
            return totalLinesAnalyzed > 0 ? (suspiciousLinesCount * 100.0 / totalLinesAnalyzed) : 0;
        }
    }

    public static class IntegritySummary {
        private int totalFilesScanned = 0;
        private int totalFilesInBaseline = 0;
        private int changesDetected = 0;
        private int createdCount = 0;
        private int modifiedCount = 0;
        private int deletedCount = 0;
        private int permissionsChangedCount = 0;
        private int ownerChangedCount = 0;
        private int renamedCount = 0;
        private int contentMismatchCount = 0;
        private long totalSizeScanned = 0;
        private long totalSizeChanged = 0;
        private Duration scanDuration;
        private Map<String, Long> changesByType = new LinkedHashMap<>();
        private Map<String, Long> changesBySeverity = new LinkedHashMap<>();

        // Getters and setters
        public int getTotalFilesScanned() { return totalFilesScanned; }
        public void setTotalFilesScanned(int totalFilesScanned) { this.totalFilesScanned = totalFilesScanned; }
        public int getTotalFilesInBaseline() { return totalFilesInBaseline; }
        public void setTotalFilesInBaseline(int totalFilesInBaseline) { this.totalFilesInBaseline = totalFilesInBaseline; }
        public int getChangesDetected() { return changesDetected; }
        public void setChangesDetected(int changesDetected) { this.changesDetected = changesDetected; }
        public int getCreatedCount() { return createdCount; }
        public void setCreatedCount(int createdCount) { this.createdCount = createdCount; }
        public int getModifiedCount() { return modifiedCount; }
        public void setModifiedCount(int modifiedCount) { this.modifiedCount = modifiedCount; }
        public int getDeletedCount() { return deletedCount; }
        public void setDeletedCount(int deletedCount) { this.deletedCount = deletedCount; }
        public int getPermissionsChangedCount() { return permissionsChangedCount; }
        public void setPermissionsChangedCount(int permissionsChangedCount) { this.permissionsChangedCount = permissionsChangedCount; }
        public int getOwnerChangedCount() { return ownerChangedCount; }
        public void setOwnerChangedCount(int ownerChangedCount) { this.ownerChangedCount = ownerChangedCount; }
        public int getRenamedCount() { return renamedCount; }
        public void setRenamedCount(int renamedCount) { this.renamedCount = renamedCount; }
        public int getContentMismatchCount() { return contentMismatchCount; }
        public void setContentMismatchCount(int contentMismatchCount) { this.contentMismatchCount = contentMismatchCount; }
        public long getTotalSizeScanned() { return totalSizeScanned; }
        public void setTotalSizeScanned(long totalSizeScanned) { this.totalSizeScanned = totalSizeScanned; }
        public long getTotalSizeChanged() { return totalSizeChanged; }
        public void setTotalSizeChanged(long totalSizeChanged) { this.totalSizeChanged = totalSizeChanged; }
        public Duration getScanDuration() { return scanDuration; }
        public void setScanDuration(Duration scanDuration) { this.scanDuration = scanDuration; }
        public Map<String, Long> getChangesByType() { return changesByType; }
        public void setChangesByType(Map<String, Long> changesByType) { this.changesByType = changesByType; }
        public Map<String, Long> getChangesBySeverity() { return changesBySeverity; }
        public void setChangesBySeverity(Map<String, Long> changesBySeverity) { this.changesBySeverity = changesBySeverity; }

        public double getChangePercentage() {
            return totalFilesInBaseline > 0 ? (changesDetected * 100.0 / totalFilesInBaseline) : 0;
        }
    }

    // ============================================================
    // BUILDER
    // ============================================================

    public static class Builder {
        private String scanId;
        private Instant startTime;
        private Instant endTime;
        private ScanParameters parameters;
        private LogAnalysisSummary logSummary;
        private IntegritySummary integritySummary;
        private final List<LogEntry> allLogEntries = new ArrayList<>();
        private final List<LogEntry> suspiciousEntries = new ArrayList<>();
        private final List<IntegrityChange> integrityChanges = new ArrayList<>();
        private final Map<String, Object> metadata = new LinkedHashMap<>();

        public Builder scanId(String scanId) {
            this.scanId = scanId;
            return this;
        }

        public Builder startTime(Instant startTime) {
            this.startTime = startTime;
            return this;
        }

        public Builder endTime(Instant endTime) {
            this.endTime = endTime;
            return this;
        }

        public Builder parameters(ScanParameters parameters) {
            this.parameters = parameters;
            return this;
        }

        public Builder logSummary(LogAnalysisSummary logSummary) {
            this.logSummary = logSummary;
            return this;
        }

        public Builder integritySummary(IntegritySummary integritySummary) {
            this.integritySummary = integritySummary;
            return this;
        }

        public Builder addLogEntry(LogEntry entry) {
            this.allLogEntries.add(entry);
            if (entry.isSuspicious()) {
                this.suspiciousEntries.add(entry);
            }
            return this;
        }

        public Builder addLogEntries(List<LogEntry> entries) {
            for (LogEntry e : entries) {
                addLogEntry(e);
            }
            return this;
        }

        public Builder addIntegrityChange(IntegrityChange change) {
            this.integrityChanges.add(change);
            return this;
        }

        public Builder addIntegrityChanges(List<IntegrityChange> changes) {
            this.integrityChanges.addAll(changes);
            return this;
        }

        public Builder metadata(String key, Object value) {
            if (key != null && value != null) {
                metadata.put(key, value);
            }
            return this;
        }

        public ScanReport build() {
            return new ScanReport(this);
        }
    }

    @Override
    public String toString() {
        return String.format("ScanReport[id=%s, duration=%s, logs=%d, suspicious=%d, integrity_changes=%d, risk=%s]",
            scanId.substring(0, 8), duration, allLogEntries.size(), suspiciousEntries.size(),
            integrityChanges.size(), getOverallRiskLevel().getShortName());
    }
}