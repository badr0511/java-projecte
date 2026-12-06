package com.security.analyzer.config;

import com.security.analyzer.model.SeverityLevel;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.prefs.Preferences;

/**
 * Application configuration management with persistent storage via Java Preferences API.
 * Handles user preferences, default paths, analysis settings, and UI state.
 */
public final class AppConfig {

    // ============================================================
    // CONFIGURATION KEYS
    // ============================================================
    
    private static final String NODE_PATH = "/com/security/analyzer";
    
    private static final String KEY_LAST_LOG_DIR = "lastLogDir";
    private static final String KEY_LAST_BASELINE_DIR = "lastBaselineDir";
    private static final String KEY_LAST_TARGET_DIR = "lastTargetDir";
    private static final String KEY_LAST_REPORT_DIR = "lastReportDir";
    private static final String KEY_AUTO_REFRESH = "autoRefresh";
    private static final String KEY_REFRESH_INTERVAL = "refreshInterval";
    private static final String KEY_MIN_SEVERITY = "minSeverity";
    private static final String KEY_ENABLED_RULES = "enabledRules";
    private static final String KEY_SIDEBAR_EXPANDED = "sidebarExpanded";
    private static final String KEY_WINDOW_WIDTH = "windowWidth";
    private static final String KEY_WINDOW_HEIGHT = "windowHeight";
    private static final String KEY_WINDOW_X = "windowX";
    private static final String KEY_WINDOW_Y = "windowY";
    private static final String KEY_WINDOW_MAXIMIZED = "windowMaximized";
    private static final String KEY_THEME_VARIANT = "themeVariant";
    private static final String KEY_FIM_RECURSIVE = "fimRecursive";
    private static final String KEY_FIM_FOLLOW_SYMLINKS = "fimFollowSymlinks";
    private static final String KEY_FIM_EXCLUDE_PATTERNS = "fimExcludePatterns";
    private static final String KEY_LOG_MAX_LINES = "logMaxLines";
    private static final String KEY_LOG_ENCODING = "logEncoding";
    private static final String KEY_REALTIME_WATCH = "realtimeWatch";
    private static final String KEY_REPORT_FORMAT = "reportFormat";
    private static final String KEY_SHOW_LINE_NUMBERS = "showLineNumbers";
    private static final String KEY_WORD_WRAP = "wordWrap";
    private static final String KEY_LAST_SELECTED_TAB = "lastSelectedTab";
    private static final String KEY_ANTI_ALIASING_ENABLED = "antiAliasingEnabled";
    private static final String KEY_EXPORT_DIR = "exportDirectory";
    private static final String KEY_CASE_SENSITIVE = "caseSensitive";
    private static final String KEY_INCLUDE_STACK_TRACES = "includeStackTraces";
    private static final String KEY_FIM_MAX_FILE_SIZE_MB = "fimMaxFileSizeMb";
    private static final String KEY_FIM_USE_SHA512 = "fimUseSha512";
    private static final String KEY_FIM_DEBOUNCE_MS = "fimDebounceMs";
    private static final String KEY_ANIMATIONS_ENABLED = "animationsEnabled";
    private static final String KEY_BASE_FONT_SIZE = "baseFontSize";
    
    // ============================================================
    // DEFAULTS
    // ============================================================
    
    public static final Path DEFAULT_LOG_DIR = Paths.get("sample-logs").toAbsolutePath();
    public static final Path DEFAULT_BASELINE_DIR = Paths.get("baselines").toAbsolutePath();
    public static final Path DEFAULT_TARGET_DIR = Paths.get(".").toAbsolutePath();
    public static final Path DEFAULT_REPORT_DIR = Paths.get("reports").toAbsolutePath();
    public static final Path DEFAULT_EXPORT_DIR = Paths.get("reports").toAbsolutePath();
    
    public static final boolean DEFAULT_AUTO_REFRESH = true;
    public static final int DEFAULT_REFRESH_INTERVAL = 5000; // ms
    public static final SeverityLevel DEFAULT_MIN_SEVERITY = SeverityLevel.LOW;
    public static final boolean DEFAULT_SIDEBAR_EXPANDED = true;
    public static final int DEFAULT_WINDOW_WIDTH = 1400;
    public static final int DEFAULT_WINDOW_HEIGHT = 900;
    public static final boolean DEFAULT_WINDOW_MAXIMIZED = false;
    public static final String DEFAULT_THEME_VARIANT = "dark"; // dark, light, auto
    public static final boolean DEFAULT_FIM_RECURSIVE = true;
    public static final boolean DEFAULT_FIM_FOLLOW_SYMLINKS = false;
    public static final List<String> DEFAULT_FIM_EXCLUDE_PATTERNS = List.of(
        "*.tmp", "*.temp", "*.log", "*.bak", "*~", ".git/*", "node_modules/*", "target/*", "out/*", "build/*"
    );
    public static final int DEFAULT_LOG_MAX_LINES = 100000;
    public static final String DEFAULT_LOG_ENCODING = "UTF-8";
    public static final boolean DEFAULT_REALTIME_WATCH = false;
    public static final String DEFAULT_REPORT_FORMAT = "txt"; // txt, json, html
    public static final boolean DEFAULT_SHOW_LINE_NUMBERS = true;
    public static final boolean DEFAULT_WORD_WRAP = false;
    public static final int DEFAULT_LAST_SELECTED_TAB = 0;
    public static final boolean DEFAULT_ANTI_ALIASING_ENABLED = true;
    public static final boolean DEFAULT_CASE_SENSITIVE = false;
    public static final boolean DEFAULT_INCLUDE_STACK_TRACES = true;
    public static final int DEFAULT_FIM_MAX_FILE_SIZE_MB = 100;
    public static final boolean DEFAULT_FIM_USE_SHA512 = false;
    public static final int DEFAULT_FIM_DEBOUNCE_MS = 500;
    public static final boolean DEFAULT_ANIMATIONS_ENABLED = true;
    public static final int DEFAULT_BASE_FONT_SIZE = 14;
    
    // ============================================================
    // PREFERENCES INSTANCE
    // ============================================================
    
    private static final Preferences PREFS = Preferences.userNodeForPackage(AppConfig.class);
    
    // ============================================================
    // CACHED VALUES
    // ============================================================
    
    private static volatile AppConfig instance;
    private static final Object INSTANCE_LOCK = new Object();
    
    // Cached config values
    private Path lastLogDir;
    private Path lastBaselineDir;
    private Path lastTargetDir;
    private Path lastReportDir;
    private boolean autoRefresh;
    private int refreshInterval;
    private SeverityLevel minSeverity;
    private Set<String> enabledRules;
    private boolean sidebarExpanded;
    private int windowWidth;
    private int windowHeight;
    private int windowX;
    private int windowY;
    private boolean windowMaximized;
    private String themeVariant;
    private boolean fimRecursive;
    private boolean fimFollowSymlinks;
    private List<String> fimExcludePatterns;
    private int logMaxLines;
    private String logEncoding;
    private boolean realtimeWatch;
    private String reportFormat;
    private boolean showLineNumbers;
    private boolean wordWrap;
    private int lastSelectedTab;
    private boolean antiAliasingEnabled;
    private Path exportDirectory;
    private boolean caseSensitive;
    private boolean includeStackTraces;
    private int fimMaxFileSizeMb;
    private boolean fimUseSha512;
    private int fimDebounceMs;
    private boolean animationsEnabled;
    private int baseFontSize;
    
    // ============================================================
    // SINGLETON ACCESS
    // ============================================================
    
    private AppConfig() {
        load();
    }
    
    public static AppConfig getInstance() {
        if (instance == null) {
            synchronized (INSTANCE_LOCK) {
                if (instance == null) {
                    instance = new AppConfig();
                }
            }
        }
        return instance;
    }
    
    // ============================================================
    // LOAD / SAVE
    // ============================================================
    
    private void load() {
        // Paths
        lastLogDir = Paths.get(PREFS.get(KEY_LAST_LOG_DIR, DEFAULT_LOG_DIR.toString()));
        lastBaselineDir = Paths.get(PREFS.get(KEY_LAST_BASELINE_DIR, DEFAULT_BASELINE_DIR.toString()));
        lastTargetDir = Paths.get(PREFS.get(KEY_LAST_TARGET_DIR, DEFAULT_TARGET_DIR.toString()));
        lastReportDir = Paths.get(PREFS.get(KEY_LAST_REPORT_DIR, DEFAULT_REPORT_DIR.toString()));
        
        // Analysis settings
        autoRefresh = PREFS.getBoolean(KEY_AUTO_REFRESH, DEFAULT_AUTO_REFRESH);
        refreshInterval = PREFS.getInt(KEY_REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL);
        minSeverity = SeverityLevel.valueOf(PREFS.get(KEY_MIN_SEVERITY, DEFAULT_MIN_SEVERITY.name()));
        
        // Enabled rules (comma-separated)
        String rulesStr = PREFS.get(KEY_ENABLED_RULES, "");
        if (rulesStr.isEmpty()) {
            enabledRules = DefaultRegexRules.getRuleIds();
        } else {
            enabledRules = new LinkedHashSet<>(Arrays.asList(rulesStr.split(",")));
        }
        
        // UI state
        sidebarExpanded = PREFS.getBoolean(KEY_SIDEBAR_EXPANDED, DEFAULT_SIDEBAR_EXPANDED);
        windowWidth = PREFS.getInt(KEY_WINDOW_WIDTH, DEFAULT_WINDOW_WIDTH);
        windowHeight = PREFS.getInt(KEY_WINDOW_HEIGHT, DEFAULT_WINDOW_HEIGHT);
        windowX = PREFS.getInt(KEY_WINDOW_X, -1); // -1 means center
        windowY = PREFS.getInt(KEY_WINDOW_Y, -1);
        windowMaximized = PREFS.getBoolean(KEY_WINDOW_MAXIMIZED, DEFAULT_WINDOW_MAXIMIZED);
        themeVariant = PREFS.get(KEY_THEME_VARIANT, DEFAULT_THEME_VARIANT);
        
        // FIM settings
        fimRecursive = PREFS.getBoolean(KEY_FIM_RECURSIVE, DEFAULT_FIM_RECURSIVE);
        fimFollowSymlinks = PREFS.getBoolean(KEY_FIM_FOLLOW_SYMLINKS, DEFAULT_FIM_FOLLOW_SYMLINKS);
        String excludeStr = PREFS.get(KEY_FIM_EXCLUDE_PATTERNS, String.join(",", DEFAULT_FIM_EXCLUDE_PATTERNS));
        fimExcludePatterns = Arrays.asList(excludeStr.split(","));
        
        // Log settings
        logMaxLines = PREFS.getInt(KEY_LOG_MAX_LINES, DEFAULT_LOG_MAX_LINES);
        logEncoding = PREFS.get(KEY_LOG_ENCODING, DEFAULT_LOG_ENCODING);
        
        // Real-time monitoring
        realtimeWatch = PREFS.getBoolean(KEY_REALTIME_WATCH, DEFAULT_REALTIME_WATCH);
        
        // Report settings
        reportFormat = PREFS.get(KEY_REPORT_FORMAT, DEFAULT_REPORT_FORMAT);
        
        // Editor settings
        showLineNumbers = PREFS.getBoolean(KEY_SHOW_LINE_NUMBERS, DEFAULT_SHOW_LINE_NUMBERS);
        wordWrap = PREFS.getBoolean(KEY_WORD_WRAP, DEFAULT_WORD_WRAP);
        
        // Window & UI state
        lastSelectedTab = PREFS.getInt(KEY_LAST_SELECTED_TAB, DEFAULT_LAST_SELECTED_TAB);
        antiAliasingEnabled = PREFS.getBoolean(KEY_ANTI_ALIASING_ENABLED, DEFAULT_ANTI_ALIASING_ENABLED);
        exportDirectory = Paths.get(PREFS.get(KEY_EXPORT_DIR, DEFAULT_EXPORT_DIR.toString()));
        
        // Additional settings
        caseSensitive = PREFS.getBoolean(KEY_CASE_SENSITIVE, DEFAULT_CASE_SENSITIVE);
        includeStackTraces = PREFS.getBoolean(KEY_INCLUDE_STACK_TRACES, DEFAULT_INCLUDE_STACK_TRACES);
        fimMaxFileSizeMb = PREFS.getInt(KEY_FIM_MAX_FILE_SIZE_MB, DEFAULT_FIM_MAX_FILE_SIZE_MB);
        fimUseSha512 = PREFS.getBoolean(KEY_FIM_USE_SHA512, DEFAULT_FIM_USE_SHA512);
        fimDebounceMs = PREFS.getInt(KEY_FIM_DEBOUNCE_MS, DEFAULT_FIM_DEBOUNCE_MS);
        animationsEnabled = PREFS.getBoolean(KEY_ANIMATIONS_ENABLED, DEFAULT_ANIMATIONS_ENABLED);
        baseFontSize = PREFS.getInt(KEY_BASE_FONT_SIZE, DEFAULT_BASE_FONT_SIZE);
    }
    
    public void save() {
        // Paths
        PREFS.put(KEY_LAST_LOG_DIR, lastLogDir.toString());
        PREFS.put(KEY_LAST_BASELINE_DIR, lastBaselineDir.toString());
        PREFS.put(KEY_LAST_TARGET_DIR, lastTargetDir.toString());
        PREFS.put(KEY_LAST_REPORT_DIR, lastReportDir.toString());
        
        // Analysis settings
        PREFS.putBoolean(KEY_AUTO_REFRESH, autoRefresh);
        PREFS.putInt(KEY_REFRESH_INTERVAL, refreshInterval);
        PREFS.put(KEY_MIN_SEVERITY, minSeverity.name());
        PREFS.put(KEY_ENABLED_RULES, String.join(",", enabledRules));
        
        // UI state
        PREFS.putBoolean(KEY_SIDEBAR_EXPANDED, sidebarExpanded);
        PREFS.putInt(KEY_WINDOW_WIDTH, windowWidth);
        PREFS.putInt(KEY_WINDOW_HEIGHT, windowHeight);
        PREFS.putInt(KEY_WINDOW_X, windowX);
        PREFS.putInt(KEY_WINDOW_Y, windowY);
        PREFS.putBoolean(KEY_WINDOW_MAXIMIZED, windowMaximized);
        PREFS.put(KEY_THEME_VARIANT, themeVariant);
        
        // FIM settings
        PREFS.putBoolean(KEY_FIM_RECURSIVE, fimRecursive);
        PREFS.putBoolean(KEY_FIM_FOLLOW_SYMLINKS, fimFollowSymlinks);
        PREFS.put(KEY_FIM_EXCLUDE_PATTERNS, String.join(",", fimExcludePatterns));
        
        // Log settings
        PREFS.putInt(KEY_LOG_MAX_LINES, logMaxLines);
        PREFS.put(KEY_LOG_ENCODING, logEncoding);
        
        // Real-time monitoring
        PREFS.putBoolean(KEY_REALTIME_WATCH, realtimeWatch);
        
        // Report settings
        PREFS.put(KEY_REPORT_FORMAT, reportFormat);
        
        // Editor settings
        PREFS.putBoolean(KEY_SHOW_LINE_NUMBERS, showLineNumbers);
        PREFS.putBoolean(KEY_WORD_WRAP, wordWrap);
        
        // Window & UI state
        PREFS.putInt(KEY_LAST_SELECTED_TAB, lastSelectedTab);
        PREFS.putBoolean(KEY_ANTI_ALIASING_ENABLED, antiAliasingEnabled);
        PREFS.put(KEY_EXPORT_DIR, exportDirectory.toString());
        
        // Additional settings
        PREFS.putBoolean(KEY_CASE_SENSITIVE, caseSensitive);
        PREFS.putBoolean(KEY_INCLUDE_STACK_TRACES, includeStackTraces);
        PREFS.putInt(KEY_FIM_MAX_FILE_SIZE_MB, fimMaxFileSizeMb);
        PREFS.putBoolean(KEY_FIM_USE_SHA512, fimUseSha512);
        PREFS.putInt(KEY_FIM_DEBOUNCE_MS, fimDebounceMs);
        PREFS.putBoolean(KEY_ANIMATIONS_ENABLED, animationsEnabled);
        PREFS.putInt(KEY_BASE_FONT_SIZE, baseFontSize);
        
        try {
            PREFS.flush();
        } catch (Exception e) {
            // Ignore flush errors
        }
    }
    
    public void resetToDefaults() {
        lastLogDir = DEFAULT_LOG_DIR;
        lastBaselineDir = DEFAULT_BASELINE_DIR;
        lastTargetDir = DEFAULT_TARGET_DIR;
        lastReportDir = DEFAULT_REPORT_DIR;
        autoRefresh = DEFAULT_AUTO_REFRESH;
        refreshInterval = DEFAULT_REFRESH_INTERVAL;
        minSeverity = DEFAULT_MIN_SEVERITY;
        enabledRules = DefaultRegexRules.getRuleIds();
        sidebarExpanded = DEFAULT_SIDEBAR_EXPANDED;
        windowWidth = DEFAULT_WINDOW_WIDTH;
        windowHeight = DEFAULT_WINDOW_HEIGHT;
        windowX = -1;
        windowY = -1;
        windowMaximized = DEFAULT_WINDOW_MAXIMIZED;
        themeVariant = DEFAULT_THEME_VARIANT;
        fimRecursive = DEFAULT_FIM_RECURSIVE;
        fimFollowSymlinks = DEFAULT_FIM_FOLLOW_SYMLINKS;
        fimExcludePatterns = new ArrayList<>(DEFAULT_FIM_EXCLUDE_PATTERNS);
        logMaxLines = DEFAULT_LOG_MAX_LINES;
        logEncoding = DEFAULT_LOG_ENCODING;
        realtimeWatch = DEFAULT_REALTIME_WATCH;
        reportFormat = DEFAULT_REPORT_FORMAT;
        showLineNumbers = DEFAULT_SHOW_LINE_NUMBERS;
        wordWrap = DEFAULT_WORD_WRAP;
        lastSelectedTab = DEFAULT_LAST_SELECTED_TAB;
        antiAliasingEnabled = DEFAULT_ANTI_ALIASING_ENABLED;
        exportDirectory = DEFAULT_EXPORT_DIR;
        caseSensitive = DEFAULT_CASE_SENSITIVE;
        includeStackTraces = DEFAULT_INCLUDE_STACK_TRACES;
        fimMaxFileSizeMb = DEFAULT_FIM_MAX_FILE_SIZE_MB;
        fimUseSha512 = DEFAULT_FIM_USE_SHA512;
        fimDebounceMs = DEFAULT_FIM_DEBOUNCE_MS;
        animationsEnabled = DEFAULT_ANIMATIONS_ENABLED;
        baseFontSize = DEFAULT_BASE_FONT_SIZE;
        save();
    }
    
    // ============================================================
    // GETTERS / SETTERS
    // ============================================================
    
    // Path getters/setters
    public Path getLastLogDir() { return lastLogDir; }
    public void setLastLogDir(Path path) { this.lastLogDir = path; save(); }
    
    public Path getLastBaselineDir() { return lastBaselineDir; }
    public void setLastBaselineDir(Path path) { this.lastBaselineDir = path; save(); }
    
    public Path getLastTargetDir() { return lastTargetDir; }
    public void setLastTargetDir(Path path) { this.lastTargetDir = path; save(); }
    
    public Path getLastReportDir() { return lastReportDir; }
    public void setLastReportDir(Path path) { this.lastReportDir = path; save(); }

    public Path getExportDirectory() { return exportDirectory; }
    public void setExportDirectory(Path path) { this.exportDirectory = path; save(); }
    
    // Analysis settings
    public boolean isAutoRefresh() { return autoRefresh; }
    public void setAutoRefresh(boolean autoRefresh) { this.autoRefresh = autoRefresh; save(); }
    
    public int getRefreshInterval() { return refreshInterval; }
    public void setRefreshInterval(int interval) { this.refreshInterval = Math.max(1000, interval); save(); }
    
    public SeverityLevel getMinSeverity() { return minSeverity; }
    public void setMinSeverity(SeverityLevel level) { this.minSeverity = level; save(); }
    
    public Set<String> getEnabledRules() { return Collections.unmodifiableSet(enabledRules); }
    public void setEnabledRules(Set<String> rules) { this.enabledRules = new LinkedHashSet<>(rules); save(); }
    public void toggleRule(String ruleId) { 
        if (enabledRules.contains(ruleId)) {
            enabledRules.remove(ruleId);
        } else {
            enabledRules.add(ruleId);
        }
        save();
    }
    public boolean isRuleEnabled(String ruleId) { return enabledRules.contains(ruleId); }
    
    // UI state
    public boolean isSidebarExpanded() { return sidebarExpanded; }
    public void setSidebarExpanded(boolean expanded) { this.sidebarExpanded = expanded; save(); }
    
    public int getWindowWidth() { return windowWidth; }
    public void setWindowWidth(int width) { this.windowWidth = width; save(); }
    
    public int getWindowHeight() { return windowHeight; }
    public void setWindowHeight(int height) { this.windowHeight = height; save(); }
    
    public int getWindowX() { return windowX; }
    public void setWindowX(int x) { this.windowX = x; save(); }
    
    public int getWindowY() { return windowY; }
    public void setWindowY(int y) { this.windowY = y; save(); }
    
    public boolean isWindowMaximized() { return windowMaximized; }
    public void setWindowMaximized(boolean maximized) { this.windowMaximized = maximized; save(); }
    
    public String getThemeVariant() { return themeVariant; }
    public void setThemeVariant(String variant) { this.themeVariant = variant; save(); }
    
    // FIM settings
    public boolean isFimRecursive() { return fimRecursive; }
    public void setFimRecursive(boolean recursive) { this.fimRecursive = recursive; save(); }
    
    public boolean isFimFollowSymlinks() { return fimFollowSymlinks; }
    public void setFimFollowSymlinks(boolean follow) { this.fimFollowSymlinks = follow; save(); }
    
    public List<String> getFimExcludePatterns() { return Collections.unmodifiableList(fimExcludePatterns); }
    public void setFimExcludePatterns(List<String> patterns) { this.fimExcludePatterns = new ArrayList<>(patterns); save(); }
    
    // Log settings
    public int getLogMaxLines() { return logMaxLines; }
    public void setLogMaxLines(int lines) { this.logMaxLines = Math.max(1000, lines); save(); }
    
    public String getLogEncoding() { return logEncoding; }
    public void setLogEncoding(String encoding) { this.logEncoding = encoding; save(); }
    
    // Real-time monitoring
    public boolean isRealtimeWatch() { return realtimeWatch; }
    public void setRealtimeWatch(boolean watch) { this.realtimeWatch = watch; save(); }
    
    // Analysis settings
    public boolean isCaseSensitive() { return caseSensitive; }
    public void setCaseSensitive(boolean caseSensitive) { this.caseSensitive = caseSensitive; save(); }
    
    public boolean isIncludeStackTraces() { return includeStackTraces; }
    public void setIncludeStackTraces(boolean includeStackTraces) { this.includeStackTraces = includeStackTraces; save(); }
    
    // FIM advanced settings
    public int getFimMaxFileSizeMb() { return fimMaxFileSizeMb; }
    public void setFimMaxFileSizeMb(int mb) { this.fimMaxFileSizeMb = Math.max(1, mb); save(); }
    
    public boolean isFimUseSha512() { return fimUseSha512; }
    public void setFimUseSha512(boolean useSha512) { this.fimUseSha512 = useSha512; save(); }
    
    public int getFimDebounceMs() { return fimDebounceMs; }
    public void setFimDebounceMs(int ms) { this.fimDebounceMs = Math.max(100, ms); save(); }
    
    // Real-time monitoring aliases
    public boolean isRealTimeMonitoringEnabled() { return isRealtimeWatch(); }
    public void setRealtimeMonitoringEnabled(boolean enabled) { setRealtimeWatch(enabled); }
    
    // Appearance settings
    public boolean isAnimationsEnabled() { return animationsEnabled; }
    public void setAnimationsEnabled(boolean enabled) { this.animationsEnabled = enabled; save(); }
    
    public int getBaseFontSize() { return baseFontSize; }
    public void setBaseFontSize(int size) { this.baseFontSize = Math.max(10, Math.min(18, size)); save(); }
    
    // Auto-refresh aliases (seconds-based API used by Settings UI)
    public void setAutoRefreshEnabled(boolean enabled) { setAutoRefresh(enabled); }
    public void setRefreshIntervalSeconds(int seconds) { setRefreshInterval(seconds * 1000); }
    
    // Rule toggle (single rule)
    public void setRuleEnabled(String ruleId, boolean enabled) {
        if (enabled) {
            enabledRules.add(ruleId);
        } else {
            enabledRules.remove(ruleId);
        }
        save();
    }
    
    // Report settings
    public String getReportFormat() { return reportFormat; }
    public void setReportFormat(String format) { this.reportFormat = format; save(); }
    
    // Editor settings
    public boolean isShowLineNumbers() { return showLineNumbers; }
    public void setShowLineNumbers(boolean show) { this.showLineNumbers = show; save(); }
    
    public boolean isWordWrap() { return wordWrap; }
    public void setWordWrap(boolean wrap) { this.wordWrap = wrap; save(); }

    // Window bounds
    public java.awt.Rectangle getWindowBounds() {
        return new java.awt.Rectangle(windowX, windowY, windowWidth, windowHeight);
    }
    public void setWindowBounds(java.awt.Rectangle bounds) {
        if (bounds != null) {
            this.windowX = bounds.x;
            this.windowY = bounds.y;
            this.windowWidth = bounds.width;
            this.windowHeight = bounds.height;
            save();
        }
    }
    
    // Last selected tab
    public int getLastSelectedTab() { return lastSelectedTab; }
    public void setLastSelectedTab(int tab) { this.lastSelectedTab = tab; save(); }

    // Anti-aliasing
    public boolean isAntiAliasingEnabled() { return antiAliasingEnabled; }
    public void setAntiAliasingEnabled(boolean enabled) { this.antiAliasingEnabled = enabled; save(); }

    // Auto-refresh (alias for isAutoRefresh)
    public boolean isAutoRefreshEnabled() { return isAutoRefresh(); }
    public int getRefreshIntervalSeconds() { return refreshInterval / 1000; }

    // Export/Import configuration
    public void exportToFile(java.nio.file.Path path) throws java.io.IOException {
        java.util.Properties props = new java.util.Properties();
        props.setProperty("lastLogDir", lastLogDir.toString());
        props.setProperty("lastBaselineDir", lastBaselineDir.toString());
        props.setProperty("lastTargetDir", lastTargetDir.toString());
        props.setProperty("lastReportDir", lastReportDir.toString());
        props.setProperty("autoRefresh", String.valueOf(autoRefresh));
        props.setProperty("refreshInterval", String.valueOf(refreshInterval));
        props.setProperty("minSeverity", minSeverity.name());
        props.setProperty("enabledRules", String.join(",", enabledRules));
        props.setProperty("sidebarExpanded", String.valueOf(sidebarExpanded));
        props.setProperty("windowWidth", String.valueOf(windowWidth));
        props.setProperty("windowHeight", String.valueOf(windowHeight));
        props.setProperty("windowX", String.valueOf(windowX));
        props.setProperty("windowY", String.valueOf(windowY));
        props.setProperty("windowMaximized", String.valueOf(windowMaximized));
        props.setProperty("themeVariant", themeVariant);
        props.setProperty("fimRecursive", String.valueOf(fimRecursive));
        props.setProperty("fimFollowSymlinks", String.valueOf(fimFollowSymlinks));
        props.setProperty("fimExcludePatterns", String.join(";", fimExcludePatterns));
        props.setProperty("logMaxLines", String.valueOf(logMaxLines));
        props.setProperty("logEncoding", logEncoding);
        props.setProperty("realtimeWatch", String.valueOf(realtimeWatch));
        props.setProperty("reportFormat", reportFormat);
        props.setProperty("showLineNumbers", String.valueOf(showLineNumbers));
        props.setProperty("wordWrap", String.valueOf(wordWrap));
        props.setProperty("antiAliasingEnabled", String.valueOf(antiAliasingEnabled));
        props.setProperty("exportDirectory", exportDirectory.toString());
        props.setProperty("caseSensitive", String.valueOf(caseSensitive));
        props.setProperty("includeStackTraces", String.valueOf(includeStackTraces));
        
        try (java.io.FileOutputStream fos = new java.io.FileOutputStream(path.toFile())) {
            props.store(fos, "Security Log Analyzer Configuration Export");
        }
    }
    
    public void importFromFile(java.nio.file.Path path) throws java.io.IOException {
        java.util.Properties props = new java.util.Properties();
        try (java.io.FileInputStream fis = new java.io.FileInputStream(path.toFile())) {
            props.load(fis);
        }
        
        this.lastLogDir = java.nio.file.Paths.get(props.getProperty("lastLogDir", DEFAULT_LOG_DIR.toString()));
        this.lastBaselineDir = java.nio.file.Paths.get(props.getProperty("lastBaselineDir", DEFAULT_BASELINE_DIR.toString()));
        this.lastTargetDir = java.nio.file.Paths.get(props.getProperty("lastTargetDir", DEFAULT_TARGET_DIR.toString()));
        this.lastReportDir = java.nio.file.Paths.get(props.getProperty("lastReportDir", DEFAULT_REPORT_DIR.toString()));
        this.autoRefresh = Boolean.parseBoolean(props.getProperty("autoRefresh", String.valueOf(DEFAULT_AUTO_REFRESH)));
        this.refreshInterval = Integer.parseInt(props.getProperty("refreshInterval", String.valueOf(DEFAULT_REFRESH_INTERVAL)));
        this.minSeverity = SeverityLevel.valueOf(props.getProperty("minSeverity", DEFAULT_MIN_SEVERITY.name()));
        
        String rules = props.getProperty("enabledRules", "");
        this.enabledRules = new java.util.LinkedHashSet<>();
        if (!rules.isEmpty()) {
            this.enabledRules.addAll(java.util.Arrays.asList(rules.split(",")));
        }
        
        this.sidebarExpanded = Boolean.parseBoolean(props.getProperty("sidebarExpanded", String.valueOf(DEFAULT_SIDEBAR_EXPANDED)));
        this.windowWidth = Integer.parseInt(props.getProperty("windowWidth", String.valueOf(DEFAULT_WINDOW_WIDTH)));
        this.windowHeight = Integer.parseInt(props.getProperty("windowHeight", String.valueOf(DEFAULT_WINDOW_HEIGHT)));
        this.windowX = Integer.parseInt(props.getProperty("windowX", "0"));
        this.windowY = Integer.parseInt(props.getProperty("windowY", "0"));
        this.windowMaximized = Boolean.parseBoolean(props.getProperty("windowMaximized", String.valueOf(DEFAULT_WINDOW_MAXIMIZED)));
        this.themeVariant = props.getProperty("themeVariant", DEFAULT_THEME_VARIANT);
        this.fimRecursive = Boolean.parseBoolean(props.getProperty("fimRecursive", String.valueOf(DEFAULT_FIM_RECURSIVE)));
        this.fimFollowSymlinks = Boolean.parseBoolean(props.getProperty("fimFollowSymlinks", String.valueOf(DEFAULT_FIM_FOLLOW_SYMLINKS)));
        
        String patterns = props.getProperty("fimExcludePatterns", "");
        this.fimExcludePatterns = new java.util.ArrayList<>();
        if (!patterns.isEmpty()) {
            this.fimExcludePatterns.addAll(java.util.Arrays.asList(patterns.split(";")));
        }
        
        this.logMaxLines = Integer.parseInt(props.getProperty("logMaxLines", String.valueOf(DEFAULT_LOG_MAX_LINES)));
        this.logEncoding = props.getProperty("logEncoding", DEFAULT_LOG_ENCODING);
        this.realtimeWatch = Boolean.parseBoolean(props.getProperty("realtimeWatch", String.valueOf(DEFAULT_REALTIME_WATCH)));
        this.reportFormat = props.getProperty("reportFormat", DEFAULT_REPORT_FORMAT);
        this.showLineNumbers = Boolean.parseBoolean(props.getProperty("showLineNumbers", String.valueOf(DEFAULT_SHOW_LINE_NUMBERS)));
        this.wordWrap = Boolean.parseBoolean(props.getProperty("wordWrap", String.valueOf(DEFAULT_WORD_WRAP)));
        
        // New fields
        this.antiAliasingEnabled = Boolean.parseBoolean(props.getProperty("antiAliasingEnabled", "true"));
        this.exportDirectory = java.nio.file.Paths.get(props.getProperty("exportDirectory", DEFAULT_EXPORT_DIR.toString()));
        
        save();
    }

    // ============================================================
    // UTILITY
    // ============================================================
    
    /**
     * Get available report formats.
     */
    public static List<String> getAvailableReportFormats() {
        return List.of("txt", "json", "html");
    }
    
    /**
     * Get available theme variants.
     */
    public static List<String> getAvailableThemeVariants() {
        return List.of("dark", "light", "auto");
    }
    
    /**
     * Get available log encodings.
     */
    public static List<String> getAvailableEncodings() {
        return List.of("UTF-8", "UTF-16", "ISO-8859-1", "Windows-1252", "ASCII");
    }
}