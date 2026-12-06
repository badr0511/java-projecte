package com.security.analyzer.model;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Represents a threat detection rule with regex pattern, severity, category, and metadata.
 * Rules can be enabled/disabled and customized at runtime.
 */
public final class ThreatRule {

    public enum Category {
        AUTHENTICATION("Authentication", "🔐"),
        PRIVILEGE_ESCALATION("Privilege Escalation", "⬆"),
        NETWORK_INTRUSION("Network Intrusion", "🌐"),
        WEB_ATTACK("Web Attack", "🕷"),
        MALWARE("Malware / Tools", "🦠"),
        DATA_LOSS("Data Loss", "💾"),
        SYSTEM_ERROR("System Error", "⚙"),
        CONFIGURATION("Configuration", "🔧"),
        COMPLIANCE("Compliance", "📋");

        private final String displayName;
        private final String icon;

        Category(String displayName, String icon) {
            this.displayName = displayName;
            this.icon = icon;
        }

        public String getDisplayName() { return displayName; }
        public String getIcon() { return icon; }
    }

    private final String id;
    private final String name;
    private final Pattern pattern;
    private final SeverityLevel severity;
    private final Category category;
    private final String description;
    private final String mitreAttackId;
    private final List<String> tags;
    private final boolean enabled;
    private final int priority;
    private final Map<String, Object> metadata;

    private ThreatRule(Builder builder) {
        this.id = builder.id;
        this.name = builder.name;
        this.pattern = builder.pattern;
        this.severity = builder.severity;
        this.category = builder.category;
        this.description = builder.description;
        this.mitreAttackId = builder.mitreAttackId;
        this.tags = Collections.unmodifiableList(new ArrayList<>(builder.tags));
        this.enabled = builder.enabled;
        this.priority = builder.priority;
        this.metadata = Collections.unmodifiableMap(new LinkedHashMap<>(builder.metadata));
    }

    // ============================================================
    // GETTERS
    // ============================================================

    public String getId() { return id; }
    public String getName() { return name; }
    public Pattern getPattern() { return pattern; }
    public SeverityLevel getSeverity() { return severity; }
    public Category getCategory() { return category; }
    public String getDescription() { return description; }
    public String getMitreAttackId() { return mitreAttackId; }
    public List<String> getTags() { return tags; }
    public boolean isEnabled() { return enabled; }
    public int getPriority() { return priority; }
    public Map<String, Object> getMetadata() { return metadata; }

    /**
     * Test if a log line matches this rule.
     */
    public boolean matches(String line) {
        return pattern.matcher(line).find();
    }

    /**
     * Get the matcher for a specific line.
     */
    public java.util.regex.Matcher matcher(String line) {
        return pattern.matcher(line);
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (%s)", severity.getShortName(), name, category.getDisplayName());
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ThreatRule)) return false;
        ThreatRule that = (ThreatRule) o;
        return Objects.equals(id, that.id);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id);
    }

    // ============================================================
    // BUILDER
    // ============================================================

    public static class Builder {
        private final String id;
        private final String name;
        private Pattern pattern;
        private SeverityLevel severity = SeverityLevel.MEDIUM;
        private Category category = Category.SYSTEM_ERROR;
        private String description = "";
        private String mitreAttackId = "";
        private final List<String> tags = new ArrayList<>();
        private boolean enabled = true;
        private int priority = 100;
        private final Map<String, Object> metadata = new LinkedHashMap<>();

        public Builder(String id, String name) {
            this.id = Objects.requireNonNull(id, "Rule ID cannot be null");
            this.name = Objects.requireNonNull(name, "Rule name cannot be null");
        }

        public Builder pattern(String regex) {
            this.pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
            return this;
        }

        public Builder pattern(Pattern pattern) {
            this.pattern = Objects.requireNonNull(pattern, "Pattern cannot be null");
            return this;
        }

        public Builder severity(SeverityLevel severity) {
            this.severity = Objects.requireNonNull(severity, "Severity cannot be null");
            return this;
        }

        public Builder category(Category category) {
            this.category = Objects.requireNonNull(category, "Category cannot be null");
            return this;
        }

        public Builder description(String description) {
            this.description = description;
            return this;
        }

        public Builder mitreAttackId(String mitreAttackId) {
            this.mitreAttackId = mitreAttackId;
            return this;
        }

        public Builder addTag(String tag) {
            if (tag != null && !tag.isEmpty()) {
                this.tags.add(tag);
            }
            return this;
        }

        public Builder tags(List<String> tags) {
            this.tags.clear();
            if (tags != null) this.tags.addAll(tags);
            return this;
        }

        public Builder enabled(boolean enabled) {
            this.enabled = enabled;
            return this;
        }

        public Builder priority(int priority) {
            this.priority = priority;
            return this;
        }

        public Builder metadata(String key, Object value) {
            if (key != null && value != null) {
                this.metadata.put(key, value);
            }
            return this;
        }

        public ThreatRule build() {
            Objects.requireNonNull(pattern, "Pattern must be set");
            return new ThreatRule(this);
        }
    }

    // ============================================================
    // FACTORY METHODS
    // ============================================================

    /**
     * Create a simple rule from a regex string.
     */
    public static ThreatRule create(String id, String name, String regex, SeverityLevel severity, Category category) {
        return new Builder(id, name)
            .pattern(regex)
            .severity(severity)
            .category(category)
            .build();
    }

    /**
     * Create a disabled rule (for future use).
     */
    public static ThreatRule disabled(String id, String name, String regex, SeverityLevel severity, Category category) {
        return new Builder(id, name)
            .pattern(regex)
            .severity(severity)
            .category(category)
            .enabled(false)
            .build();
    }
}