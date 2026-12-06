package com.security.analyzer.service;

import com.security.analyzer.config.AppConfig;
import com.security.analyzer.model.FileHashRecord;
import com.security.analyzer.model.IntegrityChange;
import com.security.analyzer.model.ScanReport;
import com.security.analyzer.model.SeverityLevel;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Service for File Integrity Monitoring (FIM).
 * Creates baselines, computes hashes, detects changes, and manages real-time monitoring.
 */
public final class FileIntegrityService {

    private final AppConfig config;
    private final String hashAlgorithm = "SHA-256";

    public FileIntegrityService(AppConfig config) {
        this.config = config != null ? config : AppConfig.getInstance();
    }

    // ============================================================
    // BASELINE MANAGEMENT
    // ============================================================

    /**
     * Create a baseline of file hashes for a directory.
     */
    public Map<String, FileHashRecord> createBaseline(Path targetDir) throws IOException {
        Map<String, FileHashRecord> baseline = new LinkedHashMap<>();
        scanDirectory(targetDir, targetDir, baseline);
        return baseline;
    }

    /**
     * Save baseline to file.
     */
    public void saveBaseline(Map<String, FileHashRecord> baseline, Path baselineFile) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("# File Integrity Baseline");
        lines.add("# Generated: " + Instant.now());
        lines.add("# Algorithm: " + hashAlgorithm);
        lines.add("# Format: relativePath|hash|sizeBytes|lastModified|recordedAt|algorithm|permissions|owner");
        lines.add("");

        for (FileHashRecord record : baseline.values()) {
            lines.add(record.toBaselineLine());
        }

        Files.write(baselineFile, lines, StandardCharsets.UTF_8);
    }

    /**
     * Load baseline from file.
     */
    public Map<String, FileHashRecord> loadBaseline(Path baselineFile) throws IOException {
        Map<String, FileHashRecord> baseline = new LinkedHashMap<>();
        List<String> lines = Files.readAllLines(baselineFile, StandardCharsets.UTF_8);

        for (String line : lines) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            try {
                FileHashRecord record = FileHashRecord.fromBaselineLine(line);
                baseline.put(record.getRelativePath(), record);
            } catch (Exception e) {
                System.err.println("Failed to parse baseline line: " + line);
            }
        }
        return baseline;
    }

    // ============================================================
    // SCAN & COMPARISON
    // ============================================================

    /**
     * Scan directory and compare against baseline.
     */
    public ScanReport scanAndCompare(Path targetDir, Map<String, FileHashRecord> baseline) throws IOException {
        Instant start = Instant.now();
        Map<String, FileHashRecord> current = createBaseline(targetDir);
        List<IntegrityChange> changes = compareBaselines(baseline, current, targetDir);

        ScanReport.ScanParameters params = new ScanReport.ScanParameters();
        params.setTargetDirectory(targetDir.toString());
        params.setBaselinePath(config.getLastBaselineDir().toString());
        params.setRecursiveScan(config.isFimRecursive());

        ScanReport.Builder builder = new ScanReport.Builder()
            .startTime(start)
            .endTime(Instant.now())
            .parameters(params)
            .addIntegrityChanges(changes);

        return populateIntegritySummary(builder.build(), changes, baseline, current);
    }

    /**
     * Compare two baselines and detect changes.
     */
    public List<IntegrityChange> compareBaselines(
            Map<String, FileHashRecord> baseline,
            Map<String, FileHashRecord> current,
            Path targetDir) {

        List<IntegrityChange> changes = new ArrayList<>();
        Set<String> allPaths = new LinkedHashSet<>();
        allPaths.addAll(baseline.keySet());
        allPaths.addAll(current.keySet());

        for (String path : allPaths) {
            FileHashRecord baseRecord = baseline.get(path);
            FileHashRecord currRecord = current.get(path);

            if (baseRecord == null && currRecord != null) {
                // CREATED
                changes.add(new IntegrityChange.Builder(IntegrityChange.Type.CREATED, path)
                    .currentHash(currRecord.getHash())
                    .currentSize(currRecord.getSizeBytes())
                    .currentModified(currRecord.getLastModified())
                    .currentPermissions(currRecord.getExtendedAttributes() != null ? 
                        currRecord.getExtendedAttributes().get("permissions") : null)
                    .currentOwner(currRecord.getExtendedAttributes() != null ?
                        currRecord.getExtendedAttributes().get("owner") : null)
                    .build());

            } else if (baseRecord != null && currRecord == null) {
                // DELETED
                changes.add(new IntegrityChange.Builder(IntegrityChange.Type.DELETED, path)
                    .baselineHash(baseRecord.getHash())
                    .baselineSize(baseRecord.getSizeBytes())
                    .baselineModified(baseRecord.getLastModified())
                    .baselinePermissions(baseRecord.getExtendedAttributes() != null ?
                        baseRecord.getExtendedAttributes().get("permissions") : null)
                    .baselineOwner(baseRecord.getExtendedAttributes() != null ?
                        baseRecord.getExtendedAttributes().get("owner") : null)
                    .build());

            } else if (baseRecord != null && currRecord != null) {
                // Check for modifications
                if (!baseRecord.getHash().equals(currRecord.getHash())) {
                    // CONTENT MISMATCH
                    changes.add(new IntegrityChange.Builder(IntegrityChange.Type.CONTENT_MISMATCH, path)
                        .baselineHash(baseRecord.getHash())
                        .currentHash(currRecord.getHash())
                        .baselineSize(baseRecord.getSizeBytes())
                        .currentSize(currRecord.getSizeBytes())
                        .baselineModified(baseRecord.getLastModified())
                        .currentModified(currRecord.getLastModified())
                        .baselinePermissions(baseRecord.getExtendedAttributes() != null ?
                            baseRecord.getExtendedAttributes().get("permissions") : null)
                        .currentPermissions(currRecord.getExtendedAttributes() != null ?
                            currRecord.getExtendedAttributes().get("permissions") : null)
                        .baselineOwner(baseRecord.getExtendedAttributes() != null ?
                            baseRecord.getExtendedAttributes().get("owner") : null)
                        .currentOwner(currRecord.getExtendedAttributes() != null ?
                            currRecord.getExtendedAttributes().get("owner") : null)
                        .build());
                } else if (baseRecord.getSizeBytes() != currRecord.getSizeBytes()) {
                    // MODIFIED (size changed but hash same — unlikely but possible)
                    changes.add(new IntegrityChange.Builder(IntegrityChange.Type.MODIFIED, path)
                        .baselineHash(baseRecord.getHash())
                        .currentHash(currRecord.getHash())
                        .baselineSize(baseRecord.getSizeBytes())
                        .currentSize(currRecord.getSizeBytes())
                        .baselineModified(baseRecord.getLastModified())
                        .currentModified(currRecord.getLastModified())
                        .build());
                } else if (!Objects.equals(baseRecord.getLastModified(), currRecord.getLastModified())) {
                    // MODIFIED (timestamp changed)
                    changes.add(new IntegrityChange.Builder(IntegrityChange.Type.MODIFIED, path)
                        .baselineHash(baseRecord.getHash())
                        .currentHash(currRecord.getHash())
                        .baselineSize(baseRecord.getSizeBytes())
                        .currentSize(currRecord.getSizeBytes())
                        .baselineModified(baseRecord.getLastModified())
                        .currentModified(currRecord.getLastModified())
                        .build());
                } else {
                    // Check permissions/owner changes
                    String basePerms = baseRecord.getExtendedAttributes() != null ?
                        baseRecord.getExtendedAttributes().get("permissions") : null;
                    String currPerms = currRecord.getExtendedAttributes() != null ?
                        currRecord.getExtendedAttributes().get("permissions") : null;
                    String baseOwner = baseRecord.getExtendedAttributes() != null ?
                        baseRecord.getExtendedAttributes().get("owner") : null;
                    String currOwner = currRecord.getExtendedAttributes() != null ?
                        currRecord.getExtendedAttributes().get("owner") : null;

                    if (!Objects.equals(basePerms, currPerms) && basePerms != null && currPerms != null) {
                        changes.add(new IntegrityChange.Builder(IntegrityChange.Type.PERMISSIONS_CHANGED, path)
                            .baselineHash(baseRecord.getHash())
                            .currentHash(currRecord.getHash())
                            .baselinePermissions(basePerms)
                            .currentPermissions(currPerms)
                            .build());
                    } else if (!Objects.equals(baseOwner, currOwner) && baseOwner != null && currOwner != null) {
                        changes.add(new IntegrityChange.Builder(IntegrityChange.Type.OWNER_CHANGED, path)
                            .baselineHash(baseRecord.getHash())
                            .currentHash(currRecord.getHash())
                            .baselineOwner(baseOwner)
                            .currentOwner(currOwner)
                            .build());
                    }
                }
            }
        }

        return changes;
    }

    // ============================================================
    // FILE HASHING
    // ============================================================

    /**
     * Compute SHA-256 hash of a file.
     */
    public String computeHash(Path file) throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance(hashAlgorithm);
        try (InputStream is = Files.newInputStream(file)) {
            byte[] buffer = new byte[8192];
            int bytesRead;
            while ((bytesRead = is.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
            }
        }
        byte[] hash = digest.digest();
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    /**
     * Get file permissions as string.
     */
    public String getFilePermissions(Path file) throws IOException {
        Set<PosixFilePermission> perms = Files.getPosixFilePermissions(file);
        return PosixFilePermissions.toString(perms);
    }

    /**
     * Get file owner as string.
     */
    public String getFileOwner(Path file) throws IOException {
        UserPrincipal owner = Files.getOwner(file);
        return owner.getName();
    }

    // ============================================================
    // PRIVATE HELPERS
    // ============================================================

    private void scanDirectory(Path root, Path targetDir, Map<String, FileHashRecord> baseline) throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(targetDir)) {
            for (Path entry : stream) {
                if (shouldExclude(entry, root)) continue;

                if (Files.isDirectory(entry)) {
                    if (config.isFimRecursive()) {
                        scanDirectory(root, entry, baseline);
                    }
                } else if (Files.isRegularFile(entry)) {
                    try {
                        String relativePath = root.relativize(entry).toString().replace('\\', '/');
                        String hash = computeHash(entry);
                        long size = Files.size(entry);
                        FileTime lastModified = Files.getLastModifiedTime(entry);
                        
                        String permissions = null;
                        String owner = null;
                        try {
                            permissions = getFilePermissions(entry);
                            owner = getFileOwner(entry);
                        } catch (Exception ignored) {
                            // Windows or unsupported filesystem
                        }

                        FileHashRecord.Builder builder = new FileHashRecord.Builder(relativePath, hash)
                            .sizeBytes(size)
                            .lastModified(lastModified.toInstant())
                            .algorithm(hashAlgorithm);

                        if (permissions != null) builder.extendedAttribute("permissions", permissions);
                        if (owner != null) builder.extendedAttribute("owner", owner);

                        baseline.put(relativePath, builder.build());

                    } catch (NoSuchAlgorithmException e) {
                        throw new IOException("Hash algorithm not available", e);
                    } catch (IOException e) {
                        System.err.println("Failed to hash file: " + entry + " - " + e.getMessage());
                    }
                }
            }
        }
    }

    private boolean shouldExclude(Path file, Path root) {
        String relative = root.relativize(file).toString().replace('\\', '/');
        for (String pattern : config.getFimExcludePatterns()) {
            if (matchPattern(relative, pattern)) return true;
        }
        return false;
    }

    private boolean matchPattern(String path, String pattern) {
        // Convert glob pattern to regex
        String regex = pattern
            .replace(".", "\\.")
            .replace("*", ".*")
            .replace("?", ".");
        return path.matches(regex);
    }

    private ScanReport populateIntegritySummary(
            ScanReport report,
            List<IntegrityChange> changes,
            Map<String, FileHashRecord> baseline,
            Map<String, FileHashRecord> current) {

        ScanReport.IntegritySummary summary = new ScanReport.IntegritySummary();
        summary.setTotalFilesInBaseline(baseline.size());
        summary.setTotalFilesScanned(current.size());
        summary.setChangesDetected(changes.size());

        long totalSizeScanned = current.values().stream()
            .mapToLong(FileHashRecord::getSizeBytes)
            .sum();
        summary.setTotalSizeScanned(totalSizeScanned);

        long totalSizeChanged = changes.stream()
            .mapToLong(c -> Math.abs(c.getSizeDifference()))
            .sum();
        summary.setTotalSizeChanged(totalSizeChanged);

        Map<String, Long> changesByType = new LinkedHashMap<>();
        Map<String, Long> changesBySeverity = new LinkedHashMap<>();

        for (IntegrityChange change : changes) {
            String typeName = change.getType().getDisplayName();
            changesByType.merge(typeName, 1L, Long::sum);
            
            String sevName = change.getSeverity().getDisplayName();
            changesBySeverity.merge(sevName, 1L, Long::sum);

            switch (change.getType()) {
                case CREATED -> summary.setCreatedCount(summary.getCreatedCount() + 1);
                case MODIFIED -> summary.setModifiedCount(summary.getModifiedCount() + 1);
                case DELETED -> summary.setDeletedCount(summary.getDeletedCount() + 1);
                case PERMISSIONS_CHANGED -> summary.setPermissionsChangedCount(summary.getPermissionsChangedCount() + 1);
                case OWNER_CHANGED -> summary.setOwnerChangedCount(summary.getOwnerChangedCount() + 1);
                case RENAMED -> summary.setRenamedCount(summary.getRenamedCount() + 1);
                case CONTENT_MISMATCH -> summary.setContentMismatchCount(summary.getContentMismatchCount() + 1);
            }
        }

        summary.setChangesByType(changesByType);
        summary.setChangesBySeverity(changesBySeverity);

        // Rebuild report with summary
        ScanReport.Builder builder = new ScanReport.Builder()
            .scanId(report.getScanId())
            .startTime(report.getStartTime())
            .endTime(report.getEndTime())
            .parameters(report.getParameters())
            .logSummary(report.getLogSummary())
            .integritySummary(summary)
            .addLogEntries(report.getAllLogEntries())
            .addIntegrityChanges(report.getIntegrityChanges());

        for (Map.Entry<String, Object> e : report.getMetadata().entrySet()) {
            builder.metadata(e.getKey(), e.getValue());
        }

        return builder.build();
    }
}