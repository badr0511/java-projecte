package com.security.analyzer.model;

import com.security.analyzer.config.AppTheme;

import java.awt.*;
import java.time.Instant;
import java.util.Objects;

/**
 * Represents a detected file integrity change (created, modified, deleted, permissions, etc.).
 * Contains baseline vs current comparison details and severity assessment.
 */
public final class IntegrityChange {

    public enum Type {
        CREATED("Created", "🆕", AppTheme.ACCENT_GREEN, SeverityLevel.INFO),
        MODIFIED("Modified", "✏️", AppTheme.ACCENT_AMBER, SeverityLevel.MEDIUM),
        DELETED("Deleted", "🗑️", AppTheme.ACCENT_RED, SeverityLevel.HIGH),
        PERMISSIONS_CHANGED("Permissions Changed", "🔐", AppTheme.ACCENT_PURPLE, SeverityLevel.MEDIUM),
        OWNER_CHANGED("Owner Changed", "👤", AppTheme.ACCENT_PURPLE, SeverityLevel.MEDIUM),
        RENAMED("Renamed", "🔄", AppTheme.ACCENT_BLUE, SeverityLevel.LOW),
        CONTENT_MISMATCH("Content Mismatch", "⚠️", AppTheme.ACCENT_RED, SeverityLevel.CRITICAL);

        private final String displayName;
        private final String icon;
        private final Color color;
        private final SeverityLevel defaultSeverity;

        Type(String displayName, String icon, Color color, SeverityLevel defaultSeverity) {
            this.displayName = displayName;
            this.icon = icon;
            this.color = color;
            this.defaultSeverity = defaultSeverity;
        }

        public String getDisplayName() { return displayName; }
        public String getIcon() { return icon; }
        public Color getColor() { return color; }
        public SeverityLevel getDefaultSeverity() { return defaultSeverity; }
    }

    private final Type type;
    private final String relativePath;
    private final String baselineHash;
    private final String currentHash;
    private final long baselineSize;
    private final long currentSize;
    private final Instant baselineModified;
    private final Instant currentModified;
    private final String baselinePermissions;
    private final String currentPermissions;
    private final String baselineOwner;
    private final String currentOwner;
    private final SeverityLevel severity;
    private final Instant detectedAt;
    private final String description;

    private IntegrityChange(Builder builder) {
        this.type = Objects.requireNonNull(builder.type, "Type cannot be null");
        this.relativePath = Objects.requireNonNull(builder.relativePath, "Relative path cannot be null");
        this.baselineHash = builder.baselineHash;
        this.currentHash = builder.currentHash;
        this.baselineSize = builder.baselineSize;
        this.currentSize = builder.currentSize;
        this.baselineModified = builder.baselineModified;
        this.currentModified = builder.currentModified;
        this.baselinePermissions = builder.baselinePermissions;
        this.currentPermissions = builder.currentPermissions;
        this.baselineOwner = builder.baselineOwner;
        this.currentOwner = builder.currentOwner;
        this.severity = builder.severity != null ? builder.severity : type.getDefaultSeverity();
        this.detectedAt = builder.detectedAt != null ? builder.detectedAt : Instant.now();
        this.description = builder.description != null ? builder.description : generateDefaultDescription();
    }

    // ============================================================
    // GETTERS
    // ============================================================

    public Type getType() { return type; }
    public String getRelativePath() { return relativePath; }
    public String getBaselineHash() { return baselineHash; }
    public String getCurrentHash() { return currentHash; }
    public long getBaselineSize() { return baselineSize; }
    public long getCurrentSize() { return currentSize; }
    public Instant getBaselineModified() { return baselineModified; }
    public Instant getCurrentModified() { return currentModified; }
    public String getBaselinePermissions() { return baselinePermissions; }
    public String getCurrentPermissions() { return currentPermissions; }
    public String getBaselineOwner() { return baselineOwner; }
    public String getCurrentOwner() { return currentOwner; }
    public SeverityLevel getSeverity() { return severity; }
    public Instant getDetectedAt() { return detectedAt; }
    public String getDescription() { return description; }

    /**
     * Get display color based on severity.
     */
    public Color getDisplayColor() {
        return severity.getColor();
    }

    /**
     * Get short hash for display.
     */
    public String getShortBaselineHash() {
        return baselineHash != null && baselineHash.length() > 16 ? baselineHash.substring(0, 16) + "..." : baselineHash;
    }

    public String getShortCurrentHash() {
        return currentHash != null && currentHash.length() > 16 ? currentHash.substring(0, 16) + "..." : currentHash;
    }

    /**
     * Check if this change has hash mismatch (content modified).
     */
    public boolean hasHashMismatch() {
        return baselineHash != null && currentHash != null && !baselineHash.equals(currentHash);
    }

    /**
     * Check if file size changed.
     */
    public boolean hasSizeChange() {
        return baselineSize >= 0 && currentSize >= 0 && baselineSize != currentSize;
    }

    /**
     * Get size difference (positive = grew, negative = shrank).
     */
    public long getSizeDifference() {
        if (baselineSize < 0 || currentSize < 0) return 0;
        return currentSize - baselineSize;
    }

    /**
     * Get formatted size difference.
     */
    public String getFormattedSizeDifference() {
        long diff = getSizeDifference();
        if (diff == 0) return "0 B";
        String sign = diff > 0 ? "+" : "";
        return sign + formatBytes(Math.abs(diff));
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        if (bytes < 1024 * 1024 * 1024) return String.format("%.1f MB", bytes / (1024.0 * 1024.0));
        return String.format("%.1f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }

    private String generateDefaultDescription() {
        return switch (type) {
            case CREATED -> "New file created: " + relativePath;
            case MODIFIED -> "File modified: " + relativePath + (hasHashMismatch() ? " (content changed)" : "");
            case DELETED -> "File deleted: " + relativePath;
            case PERMISSIONS_CHANGED -> "Permissions changed: " + relativePath + 
                (baselinePermissions != null && currentPermissions != null ? " (" + baselinePermissions + " -> " + currentPermissions + ")" : "");
            case OWNER_CHANGED -> "Owner changed: " + relativePath + 
                (baselineOwner != null && currentOwner != null ? " (" + baselineOwner + " -> " + currentOwner + ")" : "");
            case RENAMED -> "File renamed: " + relativePath;
            case CONTENT_MISMATCH -> "Content mismatch detected: " + relativePath;
        };
    }

    @Override
    public String toString() {
        return String.format("[%s] %s | %s", type.getDisplayName(), relativePath, 
            hasHashMismatch() ? "HASH MISMATCH" : (hasSizeChange() ? getFormattedSizeDifference() : "OK"));
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof IntegrityChange)) return false;
        IntegrityChange that = (IntegrityChange) o;
        return type == that.type && Objects.equals(relativePath, that.relativePath);
    }

    @Override
    public int hashCode() {
        return Objects.hash(type, relativePath);
    }

    // ============================================================
    // BUILDER
    // ============================================================

    public static class Builder {
        private Type type;
        private String relativePath;
        private String baselineHash;
        private String currentHash;
        private long baselineSize = -1;
        private long currentSize = -1;
        private Instant baselineModified;
        private Instant currentModified;
        private String baselinePermissions;
        private String currentPermissions;
        private String baselineOwner;
        private String currentOwner;
        private SeverityLevel severity;
        private Instant detectedAt;
        private String description;

        public Builder(Type type, String relativePath) {
            this.type = type;
            this.relativePath = relativePath;
        }

        public Builder baselineHash(String hash) {
            this.baselineHash = hash != null ? hash.toLowerCase() : null;
            return this;
        }

        public Builder currentHash(String hash) {
            this.currentHash = hash != null ? hash.toLowerCase() : null;
            return this;
        }

        public Builder baselineSize(long size) {
            this.baselineSize = size;
            return this;
        }

        public Builder currentSize(long size) {
            this.currentSize = size;
            return this;
        }

        public Builder baselineModified(Instant instant) {
            this.baselineModified = instant;
            return this;
        }

        public Builder currentModified(Instant instant) {
            this.currentModified = instant;
            return this;
        }

        public Builder baselinePermissions(String perms) {
            this.baselinePermissions = perms;
            return this;
        }

        public Builder currentPermissions(String perms) {
            this.currentPermissions = perms;
            return this;
        }

        public Builder baselineOwner(String owner) {
            this.baselineOwner = owner;
            return this;
        }

        public Builder currentOwner(String owner) {
            this.currentOwner = owner;
            return this;
        }

        public Builder severity(SeverityLevel severity) {
            this.severity = severity;
            return this;
        }

        public Builder detectedAt(Instant instant) {
            this.detectedAt = instant;
            return this;
        }

        public Builder description(String description) {
            this.description = description;
            return this;
        }

        public IntegrityChange build() {
            return new IntegrityChange(this);
        }
    }
}