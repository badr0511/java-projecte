package com.security.analyzer.config;

import com.security.analyzer.model.ThreatRule;
import com.security.analyzer.model.SeverityLevel;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Centralized registry of default threat detection regex rules.
 * Each rule defines a pattern, severity, category, and description for log analysis.
 * Rules can be extended or overridden via configuration.
 */
public final class DefaultRegexRules {

    // ============================================================
    // RULE DEFINITIONS
    // ============================================================

    /**
     * Failed login attempts - brute force, invalid credentials, access denied.
     */
    public static final ThreatRule FAILED_LOGIN = new ThreatRule.Builder("failed-login", "Failed Login Attempt")
        .pattern("(?i)(failed|failure|invalid|refus[ée]?|échec|denied|rejected|unauthorized|non.?autoris[ée]|bad.?password|incorrect.?password|authentication.?failed|login.?failed)")
        .severity(SeverityLevel.MEDIUM)
        .category(ThreatRule.Category.AUTHENTICATION)
        .description("Detects failed login attempts, invalid credentials, and access denied events")
        .build();

    /**
     * Successful login after failures - potential credential stuffing success.
     */
    public static final ThreatRule SUCCESS_AFTER_FAILURE = new ThreatRule.Builder("success-after-failure", "Successful Login After Failures")
        .pattern("(?i)(accepted|successful|logged in|session opened).*?(?i)(after|following).*?(?i)(failed|failure|invalid|denied|rejected)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.AUTHENTICATION)
        .description("Detects successful authentication immediately following failed attempts")
        .build();

    /**
     * Brute force attack patterns - multiple rapid failures.
     */
    public static final ThreatRule BRUTE_FORCE = new ThreatRule.Builder("brute-force", "Brute Force Attack")
        .pattern("(?i)(brute.?force|tentatives multiples|multiple attempts|account lock|verrouillage|too many attempts|exceeded max|rate limit|throttle)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.AUTHENTICATION)
        .description("Detects brute force attack indicators and account lockout events")
        .build();

    /**
     * Privilege escalation - sudo, su, elevation attempts.
     */
    public static final ThreatRule PRIVILEGE_ESCALATION = new ThreatRule.Builder("privilege-escalation", "Privilege Escalation")
        .pattern("(?i)(sudo|su\\s|escalade|privilege escalation|élévation de privilège|runas|uac bypass|bypass uac|elevation|admin.*?gain|root.*?gain)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.PRIVILEGE_ESCALATION)
        .description("Detects privilege escalation attempts and administrative command execution")
        .build();

    /**
     * Critical system errors - kernel panic, OOM, fatal errors.
     */
    public static final ThreatRule CRITICAL_ERROR = new ThreatRule.Builder("critical-error", "Critical System Error")
        .pattern("(?i)(critical|fatal|erreur critique|erreur fatale|panic|kernel panic|out of memory|outofmemory|stack overflow|segmentation fault|segfault|abort|crash|dump)")
        .severity(SeverityLevel.CRITICAL)
        .category(ThreatRule.Category.SYSTEM_ERROR)
        .description("Detects critical system errors, crashes, and kernel panics")
        .build();

    /**
     * Suspicious IP activity - failed logins from specific IPs.
     */
    public static final ThreatRule SUSPICIOUS_IP = new ThreatRule.Builder("suspicious-ip", "Suspicious IP Activity")
        .pattern("(?i)(\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b).*?(failed|denied|rejected|invalid|unauthorized|attack|scan|probe)")
        .severity(SeverityLevel.MEDIUM)
        .category(ThreatRule.Category.NETWORK_INTRUSION)
        .description("Detects suspicious IP addresses associated with failed auth or scanning")
        .build();

    /**
     * Port scanning / network reconnaissance.
     */
    public static final ThreatRule PORT_SCAN = new ThreatRule.Builder("port-scan", "Port Scanning Activity")
        .pattern("(?i)(port.?scan|nmap|masscan|zmap|syn.?scan|tcp.?scan|udp.?scan|reconnaissance|enumeration|service.?discovery)")
        .severity(SeverityLevel.MEDIUM)
        .category(ThreatRule.Category.NETWORK_INTRUSION)
        .description("Detects port scanning and network reconnaissance activities")
        .build();

    /**
     * SQL Injection attempts.
     */
    public static final ThreatRule SQL_INJECTION = new ThreatRule.Builder("sql-injection", "SQL Injection Attempt")
        .pattern("(?i)(union.?select|select.?from|insert.?into|delete.?from|drop.?table|exec|execute|xp_cmdshell|sp_|--\\s|;\\s*--|'\\s*or\\s*'1'='1|'\\s*or\\s*1=1)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.WEB_ATTACK)
        .description("Detects SQL injection attack patterns in web application logs")
        .build();

    /**
     * XSS (Cross-Site Scripting) attempts.
     */
    public static final ThreatRule XSS_ATTACK = new ThreatRule.Builder("xss-attack", "Cross-Site Scripting (XSS) Attempt")
        .pattern("(?i)(<script|javascript:|onerror=|onload=|onclick=|alert\\(|eval\\(|document\\.cookie|document\\.location|window\\.location|<iframe|<img|<svg|<body|onmouseover)")
        .severity(SeverityLevel.MEDIUM)
        .category(ThreatRule.Category.WEB_ATTACK)
        .description("Detects cross-site scripting attack payloads in web logs")
        .build();

    /**
     * Path traversal / directory traversal attempts.
     */
    public static final ThreatRule PATH_TRAVERSAL = new ThreatRule.Builder("path-traversal", "Path Traversal Attempt")
        .pattern("(?i)(\\.\\./|\\.\\.\\\\|%2e%2e%2f|%2e%2e/|\\.\\.%2f|\\.\\.%5c|etc/passwd|etc/shadow|windows/system32|boot\\.ini|autoexec\\.bat)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.WEB_ATTACK)
        .description("Detects directory traversal and file inclusion attempts")
        .build();

    /**
     * Command injection / RCE attempts.
     */
    public static final ThreatRule COMMAND_INJECTION = new ThreatRule.Builder("command-injection", "Command Injection / RCE Attempt")
        .pattern("(?i)(;\\s*(ls|cat|id|whoami|pwd|uname|ps|netstat|ifconfig|ipconfig|wget|curl|nc|netcat|bash|sh|cmd|powershell)|\\|\\s*(ls|cat|id|whoami)|`.*?`|\\$\\(.*?\\)|&&\\s*(ls|cat|id))")
        .severity(SeverityLevel.CRITICAL)
        .category(ThreatRule.Category.WEB_ATTACK)
        .description("Detects command injection and remote code execution attempts")
        .build();

    /**
     * Malware / suspicious file activity.
     */
    public static final ThreatRule MALWARE_ACTIVITY = new ThreatRule.Builder("malware-activity", "Malware / Suspicious File Activity")
        .pattern("(?i)(trojan|virus|malware|ransomware|rootkit|backdoor|keylogger|spyware|worm|botnet|c2|command.?control|beacon|payload|exploit|shellcode|meterpreter|cobalt.?strike|mimikatz|bloodhound|sharphound)")
        .severity(SeverityLevel.CRITICAL)
        .category(ThreatRule.Category.MALWARE)
        .description("Detects known malware families, tools, and indicators of compromise")
        .build();

    /**
     * Data exfiltration / large data transfers.
     */
    public static final ThreatRule DATA_EXFILTRATION = new ThreatRule.Builder("data-exfiltration", "Potential Data Exfiltration")
        .pattern("(?i)(large.?transfer|bulk.?download|mass.?export|data.?exfil|exfiltrat|upload.?sensitive|download.?database|dump.?database)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.DATA_LOSS)
        .description("Detects potential data exfiltration and bulk data access patterns")
        .build();

    /**
     * Suspicious process execution.
     */
    public static final ThreatRule SUSPICIOUS_PROCESS = new ThreatRule.Builder("suspicious-process", "Suspicious Process Execution")
        .pattern("(?i)(powershell.*?-enc|powershell.*?-e\\s|cmd.*?/c|wscript|cscript|mshta|regsvr32|rundll32|certutil.*?-decode|bitsadmin|wmic.*?process.*?create|schtasks.*?create|at\\s+\\d)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.MALWARE)
        .description("Detects suspicious process execution patterns and living-off-the-land binaries")
        .build();

    /**
     * Firewall / IPS blocks.
     */
    public static final ThreatRule FIREWALL_BLOCK = new ThreatRule.Builder("firewall-block", "Firewall / IPS Block")
        .pattern("(?i)(firewall|ips|ids|blocked|dropped|rejected|denied).*?(connection|packet|traffic|access|intrusion)")
        .severity(SeverityLevel.MEDIUM)
        .category(ThreatRule.Category.NETWORK_INTRUSION)
        .description("Detects blocked connections and intrusion prevention system alerts")
        .build();

    /**
     * Certificate / SSL anomalies.
     */
    public static final ThreatRule SSL_ANOMALY = new ThreatRule.Builder("ssl-anomaly", "SSL/TLS Certificate Anomaly")
        .pattern("(?i)(certificate|ssl|tls).*?(expired|invalid|untrusted|self.?signed|mismatch|revoked|weak|vulnerable)")
        .severity(SeverityLevel.LOW)
        .category(ThreatRule.Category.SYSTEM_ERROR)
        .description("Detects SSL/TLS certificate issues and configuration problems")
        .build();

    /**
     * Configuration changes - unauthorized.
     */
    public static final ThreatRule CONFIG_CHANGE = new ThreatRule.Builder("config-change", "Unauthorized Configuration Change")
        .pattern("(?i)(config|configuration|settings|policy|registry|group.?policy).*?(changed|modified|deleted|disabled|enabled|tampered)")
        .severity(SeverityLevel.MEDIUM)
        .category(ThreatRule.Category.PRIVILEGE_ESCALATION)
        .description("Detects unauthorized configuration and policy changes")
        .build();

    /**
     * Log tampering / clearing.
     */
    public static final ThreatRule LOG_TAMPERING = new ThreatRule.Builder("log-tampering", "Log Tampering / Clearing")
        .pattern("(?i)(audit|log|event).*?(cleared|deleted|truncated|rotated|tampered|disabled|stopped)")
        .severity(SeverityLevel.HIGH)
        .category(ThreatRule.Category.MALWARE)
        .description("Detects log clearing and audit trail tampering attempts")
        .build();

    // ============================================================
    // RULE REGISTRY
    // ============================================================

    private static final List<ThreatRule> ALL_RULES = List.of(
        FAILED_LOGIN,
        SUCCESS_AFTER_FAILURE,
        BRUTE_FORCE,
        PRIVILEGE_ESCALATION,
        CRITICAL_ERROR,
        SUSPICIOUS_IP,
        PORT_SCAN,
        SQL_INJECTION,
        XSS_ATTACK,
        PATH_TRAVERSAL,
        COMMAND_INJECTION,
        MALWARE_ACTIVITY,
        DATA_EXFILTRATION,
        SUSPICIOUS_PROCESS,
        FIREWALL_BLOCK,
        SSL_ANOMALY,
        CONFIG_CHANGE,
        LOG_TAMPERING
    );

    private static final Map<String, ThreatRule> RULE_MAP = new LinkedHashMap<>();

    static {
        for (ThreatRule rule : ALL_RULES) {
            RULE_MAP.put(rule.getId(), rule);
        }
    }

    // ============================================================
    // PUBLIC API
    // ============================================================

    private DefaultRegexRules() {}

    /**
     * Get all default threat rules.
     */
    public static List<ThreatRule> getAllRules() {
        return Collections.unmodifiableList(ALL_RULES);
    }

    /**
     * Get a rule by its ID.
     */
    public static ThreatRule getRule(String id) {
        return RULE_MAP.get(id);
    }

    /**
     * Get rules filtered by category.
     */
    public static List<ThreatRule> getRulesByCategory(ThreatRule.Category category) {
        return ALL_RULES.stream()
            .filter(r -> r.getCategory() == category)
            .toList();
    }

    /**
     * Get rules filtered by minimum severity.
     */
    public static List<ThreatRule> getRulesByMinSeverity(SeverityLevel minSeverity) {
        return ALL_RULES.stream()
            .filter(r -> r.getSeverity().ordinal() >= minSeverity.ordinal())
            .toList();
    }

    /**
     * Get all available rule IDs.
     */
    public static Set<String> getRuleIds() {
        return Collections.unmodifiableSet(RULE_MAP.keySet());
    }

    /**
     * Get all available categories.
     */
    public static Set<ThreatRule.Category> getCategories() {
        return EnumSet.allOf(ThreatRule.Category.class);
    }

    /**
     * Create a custom rule builder.
     */
    public static ThreatRule.Builder customRule(String id, String name) {
        return new ThreatRule.Builder(id, name);
    }
}