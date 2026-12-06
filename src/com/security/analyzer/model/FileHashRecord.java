package com.security.analyzer.model;

import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.*;

/**
 * Represents a file's integrity hash record in the baseline.
 * Contains the file's relative path, SHA-256 hash, size, modification time, and metadata.
 */
public final class FileHashRecord {

    private final String relativePath;
    private final String hash; // SHA-256 hex string
    private final long sizeBytes;
    private final Instant lastModified;
    private final Instant recordedAt;
    private final String algorithm;
    private final Map<String, String> extendedAttributes;

    private FileHashRecord(Builder builder) {
        this.relativePath = Objects.requireNonNull(builder.relativePath, "Relative path cannot be null");
        this.hash = Objects.requireNonNull(builder.hash, "Hash cannot be null").toLowerCase();
        this.sizeBytes = builder.sizeBytes;
        this.lastModified = builder.lastModified != null ? builder.lastModified : Instant.now();
        this.recordedAt = builder.recordedAt != null ? builder.recordedAt : Instant.now();
        this.algorithm = builder.algorithm != null ? builder.algorithm : "SHA-256";
        this.extendedAttributes = Collections.unmodifiableMap(new LinkedHashMap<>(builder.extendedAttributes));
    }

    // ============================================================
    // GETTERS
    // ============================================================

    public String getRelativePath() { return relativePath; }
    public String getHash() { return hash; }
    public long getSizeBytes() { return sizeBytes; }
    public Instant getLastModified() { return lastModified; }
    public Instant getRecordedAt() { return recordedAt; }
    public String getAlgorithm() { return algorithm; }
    public Map<String, String> getExtendedAttributes() { return extendedAttributes; }

    /**
     * Get formatted file size (e.g., "1.2 MB").
     */
    public String getFormattedSize() {
        if (sizeBytes < 1024) return sizeBytes + " B";
        if (sizeBytes < 1024 * 1024) return String.format("%.1f KB", sizeBytes / 1024.0);
        if (sizeBytes < 1024 * 1024 * 1024) return String.format("%.1f MB", sizeBytes / (1024.0 * 1024.0));
        return String.format("%.1f GB", sizeBytes / (1024.0 * 1024.0 * 1024.0));
    }

    /**
     * Get short hash for display (first 16 chars).
     */
    public String getShortHash() {
        return hash.length() > 16 ? hash.substring(0, 16) + "..." : hash;
    }

    /**
     * Check if hash matches another record's hash.
     */
    public boolean hashMatches(FileHashRecord other) {
        return other != null && this.hash.equals(other.hash);
    }

    /**
     * Convert to baseline file format line: path|hash|size|modified|recorded
     */
    public String toBaselineLine() {
        return String.join("|",
            relativePath,
            hash,
            String.valueOf(sizeBytes),
            lastModified.toString(),
            recordedAt.toString(),
            algorithm
        );
    }

    /**
     * Parse from baseline file format line.
     */
    public static FileHashRecord fromBaselineLine(String line) {
        String[] parts = line.split("\\|", -1);
        if (parts.length < 3) {
            throw new IllegalArgumentException("Invalid baseline line format: " + line);
        }
        Builder builder = new Builder(parts[0], parts[1])
            .sizeBytes(Long.parseLong(parts[2]));
        if (parts.length > 3 && !parts[3].isEmpty()) {
            builder.lastModified(Instant.parse(parts[3]));
        }
        if (parts.length > 4 && !parts[4].isEmpty()) {
            builder.recordedAt(Instant.parse(parts[4]));
        }
        if (parts.length > 5 && !parts[5].isEmpty()) {
            builder.algorithm(parts[5]);
        }
        return builder.build();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FileHashRecord)) return false;
        FileHashRecord that = (FileHashRecord) o;
        return Objects.equals(relativePath, that.relativePath);
    }

    @Override
    public int hashCode() {
        return Objects.hash(relativePath);
    }

    @Override
    public String toString() {
        return String.format("%s | %s | %s", relativePath, getShortHash(), getFormattedSize());
    }

    // ============================================================
    // BUILDER
    // ============================================================

    public static class Builder {
        private final String relativePath;
        private final String hash;
        private long sizeBytes = 0;
        private Instant lastModified;
        private Instant recordedAt;
        private String algorithm = "SHA-256";
        private final Map<String, String> extendedAttributes = new LinkedHashMap<>();

        public Builder(String relativePath, String hash) {
            this.relativePath = relativePath;
            this.hash = hash;
        }

        public Builder sizeBytes(long sizeBytes) {
            this.sizeBytes = sizeBytes;
            return this;
        }

        public Builder lastModified(Instant lastModified) {
            this.lastModified = lastModified;
            return this;
        }

        public Builder recordedAt(Instant recordedAt) {
            this.recordedAt = recordedAt;
            return this;
        }

        public Builder algorithm(String algorithm) {
            this.algorithm = algorithm;
            return this;
        }

        public Builder extendedAttribute(String key, String value) {
            if (key != null && value != null) {
                extendedAttributes.put(key, value);
            }
            return this;
        }

        public FileHashRecord build() {
            return new FileHashRecord(this);
        }
    }
}