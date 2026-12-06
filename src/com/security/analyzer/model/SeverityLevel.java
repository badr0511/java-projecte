package com.security.analyzer.model;

import com.security.analyzer.config.AppTheme;

import java.awt.*;

/**
 * Enumeration of threat severity levels with associated colors and display properties.
 * Ordered from lowest to highest severity for proper filtering and sorting.
 */
public enum SeverityLevel {
    INFO(0, "Info", "Informational", AppTheme.SEVERITY_INFO, "ℹ"),
    LOW(1, "Low", "Low Risk", AppTheme.SEVERITY_LOW, "▼"),
    MEDIUM(2, "Medium", "Medium Risk", AppTheme.SEVERITY_MEDIUM, "▲"),
    HIGH(3, "High", "High Risk", AppTheme.SEVERITY_HIGH, "◆"),
    CRITICAL(4, "Critical", "Critical Risk", AppTheme.SEVERITY_CRITICAL, "🔴");

    private final int ordinalValue;
    private final String shortName;
    private final String displayName;
    private final Color color;
    private final String icon;

    SeverityLevel(int ordinalValue, String shortName, String displayName, Color color, String icon) {
        this.ordinalValue = ordinalValue;
        this.shortName = shortName;
        this.displayName = displayName;
        this.color = color;
        this.icon = icon;
    }

    public int getOrdinalValue() { return ordinalValue; }
    public String getShortName() { return shortName; }
    public String getDisplayName() { return displayName; }
    public Color getColor() { return color; }
    public String getIcon() { return icon; }

    /**
     * Get severity level from string (case-insensitive).
     */
    public static SeverityLevel fromString(String value) {
        if (value == null) return INFO;
        try {
            return valueOf(value.toUpperCase());
        } catch (IllegalArgumentException e) {
            // Try matching by short name
            for (SeverityLevel level : values()) {
                if (level.shortName.equalsIgnoreCase(value) || level.displayName.equalsIgnoreCase(value)) {
                    return level;
                }
            }
            return INFO;
        }
    }

    /**
     * Check if this severity meets or exceeds the minimum threshold.
     */
    public boolean meetsThreshold(SeverityLevel threshold) {
        return this.ordinalValue >= threshold.ordinalValue;
    }

    /**
     * Get all severity levels at or above the given threshold.
     */
    public static SeverityLevel[] getAtOrAbove(SeverityLevel threshold) {
        return java.util.Arrays.stream(values())
            .filter(l -> l.meetsThreshold(threshold))
            .toArray(SeverityLevel[]::new);
    }
}