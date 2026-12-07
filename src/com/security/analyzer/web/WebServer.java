package com.security.analyzer.web;

import com.security.analyzer.config.AppConfig;
import com.security.analyzer.config.DefaultRegexRules;
import com.security.analyzer.model.IntegrityChange;
import com.security.analyzer.model.LogEntry;
import com.security.analyzer.model.ScanReport;
import com.security.analyzer.model.SeverityLevel;
import com.security.analyzer.model.ThreatRule;
import com.security.analyzer.service.FileIntegrityService;
import com.security.analyzer.service.LogAnalyzerService;
import com.security.analyzer.service.RealTimeWatcherService;
import com.security.analyzer.service.ReportExportService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.Desktop;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * Embedded HTTP Server for AEGIS SOC Command Center Web Dashboard.
 * Serves static files from web/ directory and provides REST API endpoints.
 * 
 * Pure JDK (Java 17+) - No external dependencies.
 */
public final class WebServer {

    // ============================================================
    // CONSTANTS & FIELDS
    // ============================================================

    private static final int[] PORTS = {8080, 8081, 8082};
    private static final String WEB_ROOT = "web";
    private static final DateTimeFormatter ISO_FMT = DateTimeFormatter.ISO_INSTANT;

    private final AppConfig config;
    private final LogAnalyzerService logAnalyzer;
    private final FileIntegrityService fimService;
    private final RealTimeWatcherService watcherService;
    private final ReportExportService exportService;
    private ScanReport lastScanReport;

    private HttpServer server;
    private final ConcurrentLinkedQueue<IntegrityChange> fimEventQueue = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean watcherStarted = new AtomicBoolean(false);
    private Path lastWatchedDir = null;
    private final AtomicBoolean dialogOpen = new AtomicBoolean(false);

    // ============================================================
    // CONSTRUCTOR
    // ============================================================

    public WebServer() {
        this.config = AppConfig.getInstance();
        this.logAnalyzer = new LogAnalyzerService(config);
        this.fimService = new FileIntegrityService(config);
        this.watcherService = createWatcherService();
        this.exportService = new ReportExportService(config);
    }

    // ============================================================
    // PUBLIC API
    // ============================================================

    /**
     * Start the HTTP server on the first available port.
     */
    public void start() throws IOException {
        for (int port : PORTS) {
            try {
                server = HttpServer.create(new InetSocketAddress("localhost", port), 0);
                configureEndpoints();
                server.setExecutor(Executors.newCachedThreadPool());
                server.start();
                System.out.printf("[WebServer] Started on http://localhost:%d%n", port);
                return;
            } catch (IOException e) {
                System.out.printf("[WebServer] Port %d busy, trying next...%n", port);
            }
        }
        throw new IOException("All ports (8080, 8081, 8082) are busy");
    }

    /**
     * Stop the HTTP server.
     */
    public void stop() {
        if (server != null) {
            server.stop(0);
            System.out.println("[WebServer] Stopped");
        }
        if (watcherService != null && watcherStarted.get()) {
            watcherService.stop();
            watcherStarted.set(false);
        }
    }

    /**
     * Get the base URL of the running server.
     */
    public String getBaseUrl() {
        if (server != null) {
            return String.format("http://localhost:%d", server.getAddress().getPort());
        }
        return "http://localhost:8080";
    }

    // ============================================================
    // ENDPOINT CONFIGURATION
    // ============================================================

    private void configureEndpoints() {
        // Static file serving (must be first for root)
        server.createContext("/", new StaticFileHandler());

        // REST API endpoints
        server.createContext("/api/dashboard", new DashboardHandler());
        server.createContext("/api/logs/analyze", new LogAnalyzeHandler());
        server.createContext("/api/logs/demo", new LogDemoHandler());
        server.createContext("/api/fim/baseline", new FimBaselineHandler());
        server.createContext("/api/fim/scan", new FimScanHandler());
        server.createContext("/api/fim/monitor/start", new FimMonitorStartHandler());
        server.createContext("/api/fim/monitor/stop", new FimMonitorStopHandler());
        server.createContext("/api/fim/events", new FimEventsHandler());
        server.createContext("/api/rules", new RulesHandler());
        server.createContext("/api/rules/toggle", new RulesToggleHandler());
        server.createContext("/api/config", new ConfigHandler());
        server.createContext("/api/export", new ExportHandler());
        server.createContext("/api/dialog/folder", new DialogFolderHandler());
        server.createContext("/api/dialog/file", new DialogFileHandler());
    }

    // ============================================================
    // WATCHER SERVICE SETUP
    // ============================================================

    private RealTimeWatcherService createWatcherService() {
        try {
            RealTimeWatcherService service = new RealTimeWatcherService(config, fimService);
            service.setChangeCallback(change -> {
                System.out.println("[FIM Watcher] Detected: " + change.getType() + " -> " + change.getRelativePath());
                fimEventQueue.offer(change);
                while (fimEventQueue.size() > 1000) {
                    fimEventQueue.poll();
                }
            });
            service.setErrorCallback(err -> System.err.println("[FIM Watcher] " + err));
            return service;
        } catch (IOException e) {
            System.err.println("[WebServer] Failed to create WatchService: " + e.getMessage());
            return null;
        }
    }

    // ============================================================
    // UTILITY METHODS
    // ============================================================

    private static void sendJson(HttpExchange exchange, int status, Object body) throws IOException {
        String json = toJson(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-cache, no-store, must-revalidate");
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void sendError(HttpExchange exchange, int status, String message) throws IOException {
        sendJson(exchange, status, Map.of("error", message, "timestamp", Instant.now().toString()));
    }

    private static String toJson(Object obj) {
        if (obj == null) return "null";
        if (obj instanceof String) return "\"" + escapeJson((String) obj) + "\"";
        if (obj instanceof Number || obj instanceof Boolean) return obj.toString();
        if (obj instanceof Instant) return "\"" + ISO_FMT.format((Instant) obj) + "\"";
        if (obj instanceof Path) return "\"" + escapeJson(obj.toString()) + "\"";
        if (obj instanceof Enum) return "\"" + obj.toString() + "\"";
        if (obj instanceof Collection) {
            return ((Collection<?>) obj).stream().map(WebServer::toJson).collect(Collectors.joining(",", "[", "]"));
        }
        if (obj instanceof Map) {
            return ((Map<?, ?>) obj).entrySet().stream()
                .map(e -> "\"" + escapeJson(e.getKey().toString()) + "\":" + toJson(e.getValue()))
                .collect(Collectors.joining(",", "{", "}"));
        }
        // Fallback: use reflection-like approach for objects with getters
        return toJsonBean(obj);
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    private static String toJsonBean(Object obj) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (var method : obj.getClass().getMethods()) {
            String name = method.getName();
            if ((name.startsWith("get") || name.startsWith("is")) && method.getParameterCount() == 0) {
                String propName = Character.toLowerCase(name.charAt(3)) + name.substring(4);
                if (propName.equals("class")) continue; // Skip getClass()
                try {
                    Object value = method.invoke(obj);
                    if (value != null) {
                        if (!first) sb.append(",");
                        sb.append("\"").append(propName).append("\":").append(toJson(value));
                        first = false;
                    }
                } catch (Exception ignored) {}
            }
        }
        sb.append("}");
        return sb.toString();
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> params = new HashMap<>();
        if (query == null || query.isEmpty()) return params;
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2) {
                params.put(kv[0], kv[1]);
            }
        }
        return params;
    }

    private static String readBody(HttpExchange exchange) throws IOException {
        try (InputStream is = exchange.getRequestBody()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /**
     * Unescape Windows paths from JSON-encoded strings.
     */
    private String unescapeWindowsPath(String s) {
        if (s == null) return null;
        // First unescape JSON backslashes
        s = s.replace("\\\\", "\\"); // \\ is actual backslash
        s = s.replace("\\\"", "\"");
        // Handle Windows drive letter followed by colon, e.g., "C:\path"
        // The colon after the drive letter should NOT be treated as a JSON separator
        // If the pattern is X:\ followed by path separator, keep it intact
        return s;
    }

    /**
     * Generate a demo report with synthetic log data.
     */
    private ScanReport generateDemoReport() {
        // Generate a demo report with synthetic log data
        ScanReport.Builder builder = new ScanReport.Builder()
            .scanId("demo-" + Instant.now().toEpochMilli())
            .startTime(Instant.now().minus(Duration.ofHours(1)))
            .endTime(Instant.now());

        // Add synthetic scan parameters
        ScanReport.ScanParameters params = new ScanReport.ScanParameters();
        params.setLogFilePath("C:\\logs\\demo-system.log");
        params.setTargetDirectory("C:\\inetpub\\wwwroot");
        params.setBaselinePath("C:\\security\\baseline.json");
        params.setMinSeverity(SeverityLevel.MEDIUM);
        params.setRecursiveScan(true);
        builder.parameters(params);

        // Add synthetic log analysis summary
        ScanReport.LogAnalysisSummary summary = new ScanReport.LogAnalysisSummary();
        summary.setTotalLinesAnalyzed(50000);
        summary.setSuspiciousLinesCount(127);
        summary.setCriticalThreats(12);
        summary.setHighThreats(34);
        summary.setMediumThreats(56);
        summary.setLowThreats(25);
        summary.setInfoThreats(0);
        summary.setAnalysisDuration(Duration.ofSeconds(45));
        builder.logSummary(summary);

        // Add some synthetic log entries (LogEntry objects)
        List<LogEntry> logEntries = new ArrayList<>();
        for (int i = 0; i < 127; i++) {
            Instant ts = Instant.now().minusSeconds(3600 - i * 30);
            SeverityLevel sev = SeverityLevel.values()[i % SeverityLevel.values().length];
            LogEntry entry = new LogEntry.Builder(
                "Suspicious pattern " + i + " detected in line " + (i * 47),
                (i + 1) * 47
            )
            .timestamp(ts.toString())
            .parsedTimestamp(ts)
            .level(sev.name())
            .severity(sev)
            .source("demo-system")
            .message("Suspicious pattern " + i + " detected")
            .loggerName("RULE-" + String.format("%03d", i + 1))
            .build();
            logEntries.add(entry);
        }
        builder.addLogEntries(logEntries);

        return builder.build();
    }

    // ============================================================
    // STATIC FILE HANDLER
    // ============================================================

    private static class StaticFileHandler implements HttpHandler {
        private static final Map<String, String> MIME_TYPES = Map.ofEntries(
            Map.entry("html", "text/html; charset=UTF-8"),
            Map.entry("css", "text/css; charset=UTF-8"),
            Map.entry("js", "application/javascript; charset=UTF-8"),
            Map.entry("json", "application/json; charset=UTF-8"),
            Map.entry("svg", "image/svg+xml"),
            Map.entry("png", "image/png"),
            Map.entry("ico", "image/x-icon")
        );

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String path = exchange.getRequestURI().getPath();
            if ("/".equals(path)) path = "/index.html";

            // Prevent directory traversal
            if (path.contains("..")) {
                sendError(exchange, 400, "Invalid path");
                return;
            }

            Path filePath = Paths.get(WEB_ROOT).resolve(path.substring(1)).normalize().toAbsolutePath();
            
            // Security: ensure file is under web root
            Path webRootAbs = Paths.get(WEB_ROOT).toAbsolutePath();
            if (!filePath.startsWith(webRootAbs)) {
                sendError(exchange, 403, "Forbidden");
                return;
            }

            if (!Files.exists(filePath) || Files.isDirectory(filePath)) {
                // SPA fallback: serve index.html for unknown routes
                filePath = Paths.get(WEB_ROOT, "index.html").toAbsolutePath();
            }

            String ext = "";
            int dot = filePath.toString().lastIndexOf('.');
            if (dot > 0) ext = filePath.toString().substring(dot + 1).toLowerCase();
            String mime = MIME_TYPES.getOrDefault(ext, "application/octet-stream");

            byte[] content = Files.readAllBytes(filePath);
            exchange.getResponseHeaders().set("Content-Type", mime);
            exchange.getResponseHeaders().set("Cache-Control", "no-cache, no-store, must-revalidate");
            exchange.sendResponseHeaders(200, content.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(content);
            }
        }
    }

    // ============================================================
    // API HANDLERS
    // ============================================================

    // --- Dashboard Handler ---
    private final java.util.List<IntegrityChange> fimEventHistory = new java.util.ArrayList<>();

    private class DashboardHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            Map<String, Object> dashboard = new LinkedHashMap<>();
            dashboard.put("serverStatus", "online");
            dashboard.put("serverUptime", java.time.Duration.ofMillis(System.currentTimeMillis() - startTime).toString());
            dashboard.put("fimMonitoring", watcherStarted.get());
            dashboard.put("watchedDirectories", watcherService != null ? watcherService.getWatchedDirectories().size() : 0);
            dashboard.put("connected", true);
            dashboard.put("uptimeMs", System.currentTimeMillis() - startTime);
            dashboard.put("minSeverity", config.getMinSeverity().name());
            dashboard.put("enabledRules", config.getEnabledRules().size());
            dashboard.put("totalRules", DefaultRegexRules.getRuleIds().size());

            java.util.List<IntegrityChange> allFimEvents = new java.util.ArrayList<>();
            synchronized (fimEventQueue) {
                allFimEvents.addAll(fimEventHistory);
                allFimEvents.addAll(fimEventQueue);
            }
            dashboard.put("fimEventsQueued", allFimEvents.size());
            dashboard.put("lastTargetDir", config.getLastTargetDir() != null ? config.getLastTargetDir().toString() : "");
            dashboard.put("lastBaselineDir", config.getLastBaselineDir() != null ? config.getLastBaselineDir().toString() : "");

            java.util.List<IntegrityChange> recentFimEvents = new java.util.ArrayList<>(allFimEvents);
            java.util.Collections.reverse(recentFimEvents);
            if (recentFimEvents.size() > 10) {
                recentFimEvents = recentFimEvents.subList(0, 10);
            }
            dashboard.put("recentFimEvents", recentFimEvents);

            int logsScanned = 0;
            int threatsFound = 0;
            if (lastScanReport != null) {
                ScanReport report = lastScanReport;
                logsScanned = report.getAllLogEntries().size();
                threatsFound = report.getSuspiciousEntries().size();
            }
            dashboard.put("logsScanned", logsScanned);
            dashboard.put("threatsFound", threatsFound);

            java.util.List<Map<String, Object>> threatsByCategory = new ArrayList<>();
            if (lastScanReport != null) {
                ScanReport report = lastScanReport;
                Map<String, Integer> categoryCounts = new HashMap<>();
                for (LogEntry entry : report.getAllLogEntries()) {
                    for (LogEntry.ThreatMatch match : entry.getThreatMatches()) {
                        String category = match.getRule().getCategory().getDisplayName();
                        categoryCounts.merge(category, 1, Integer::sum);
                    }
                }
                for (Map.Entry<String, Integer> e : categoryCounts.entrySet()) {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("name", e.getKey());
                    item.put("count", e.getValue());
                    item.put("severity", "medium");
                    threatsByCategory.add(item);
                }
            }
            dashboard.put("threatsByCategory", threatsByCategory);

            java.util.List<Map<String, Object>> threatsByHour = new ArrayList<>();
            if (lastScanReport != null) {
                ScanReport report = lastScanReport;
                Map<Integer, Integer> hourCounts = new HashMap<>();
                for (int i = 0; i < 24; i++) hourCounts.put(i, 0);

                Instant fallbackTime = report.getEndTime() != null ? report.getEndTime() : Instant.now();
                for (LogEntry entry : report.getSuspiciousEntries()) {
                    Instant ts = entry.getParsedTimestamp() != null ? entry.getParsedTimestamp() : fallbackTime;
                    int hour = ts.atZone(java.time.ZoneId.systemDefault()).getHour();
                    hourCounts.merge(hour, 1, Integer::sum);
                }
                for (int i = 0; i < 24; i++) {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("name", String.format("%02d:00", i));
                    item.put("count", hourCounts.getOrDefault(i, 0));
                    threatsByHour.add(item);
                }
            }
            dashboard.put("threatsByHour", threatsByHour);

            java.util.List<java.util.Map<String, Object>> recentScans = new java.util.ArrayList<>();
            if (lastScanReport != null) {
                for (LogEntry entry : lastScanReport.getSuspiciousEntries()) {
                    if (recentScans.size() >= 10) break;
                    Map<String, Object> item = new LinkedHashMap<>();
                    String tsStr = entry.getTimestamp() != null ? entry.getTimestamp() : "";
                    item.put("timestamp", tsStr);
                    item.put("time", tsStr);
                    String threatSev = entry.getSeverity() != null ? entry.getSeverity().name() : "MEDIUM";
                    if (!entry.getThreatMatches().isEmpty()) {
                        int bestRank = 99;
                        for (LogEntry.ThreatMatch m : entry.getThreatMatches()) {
                            if (m.getRule() != null && m.getRule().getSeverity() != null) {
                                String sName = m.getRule().getSeverity().name();
                                int rank = "CRITICAL".equals(sName) ? 0 : "HIGH".equals(sName) ? 1 : "MEDIUM".equals(sName) ? 2 : "LOW".equals(sName) ? 3 : 4;
                                if (rank < bestRank) { bestRank = rank; threatSev = sName; }
                            }
                        }
                    }                    item.put("severity", threatSev);
                    String ruleName = !entry.getThreatMatches().isEmpty()
                            ? entry.getThreatMatches().get(0).getRule().getName()
                            : "Unknown";
                    item.put("rule", ruleName);
                    item.put("ruleName", ruleName);
                    item.put("message", entry.getMessage() != null ? entry.getMessage() : "");
                    recentScans.add(item);
                }
            }
            dashboard.put("recentScans", recentScans);

            sendJson(exchange, 200, dashboard);
        }
    }

    // --- Config Handler ---
    private class ConfigHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            Map<String, Object> cfg = new LinkedHashMap<>();
            cfg.put("minSeverity", config.getMinSeverity().name());
            cfg.put("enabledRules", config.getEnabledRules());
            cfg.put("lastTargetDir", config.getLastTargetDir() != null ? config.getLastTargetDir().toString() : "");
            cfg.put("lastBaselineDir", config.getLastBaselineDir() != null ? config.getLastBaselineDir().toString() : "");
            cfg.put("totalRules", DefaultRegexRules.getRuleIds().size());

            sendJson(exchange, 200, cfg);
        }
    }

    // --- Log Analyze Handler ---
    private class LogAnalyzeHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            String body = readBody(exchange);
            Map<String, String> params = parseJson(body);
            
            String filePath = params.get("filePath");
            String content = params.get("content");
            boolean isDemo = "true".equals(params.get("demo"));
            
            ScanReport report;
            try {
                if (filePath != null && !filePath.isEmpty()) {
                    Path path = Paths.get(filePath);
                    if (!Files.exists(path)) {
                        sendError(exchange, 404, "Log file not found: " + filePath);
                        return;
                    }
                    report = logAnalyzer.analyzeLogFile(path);
                    config.setLastLogDir(path.getParent());
                    config.save();
                } else if (content != null && !content.isEmpty()) {
                    java.util.List<String> lines = Arrays.asList(content.split("\\r?\\n"));
                    report = logAnalyzer.analyzeLines(lines, "inline-content");
                } else if (isDemo) {
                    // Generate a demo report with synthetic log data
                    report = WebServer.this.generateDemoReport();
                    config.setLastLogDir(Paths.get("C:\\logs"));
                    config.save();
                } else {
                    sendError(exchange, 400, "Missing filePath or content");
                    return;
                }
            } catch (Exception e) {
                sendError(exchange, 500, "Analysis failed: " + e.getMessage());
                return;
            }

            // Store last report for dashboard
            WebServer.this.lastScanReport = report;

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("scanId", report.getScanId());
            result.put("timestamp", report.getEndTime().toString());
            result.put("summary", report.getLogSummary());
            
            // Build alerts/results/threats array with proper field names for frontend
            List<Map<String, Object>> alerts = report.getSuspiciousEntries().stream().limit(100).map(entry -> {
                Map<String, Object> alert = new LinkedHashMap<>();
                alert.put("lineNumber", entry.getLineNumber());
                alert.put("timestamp", entry.getTimestamp());
                alert.put("level", entry.getLevel());
                String threatSev = entry.getSeverity() != null ? entry.getSeverity().name() : "MEDIUM";
                    if (!entry.getThreatMatches().isEmpty()) {
                        int bestRank = 99;
                        for (LogEntry.ThreatMatch m : entry.getThreatMatches()) {
                            if (m.getRule() != null && m.getRule().getSeverity() != null) {
                                String sName = m.getRule().getSeverity().name();
                                int rank = "CRITICAL".equals(sName) ? 0 : "HIGH".equals(sName) ? 1 : "MEDIUM".equals(sName) ? 2 : "LOW".equals(sName) ? 3 : 4;
                                if (rank < bestRank) { bestRank = rank; threatSev = sName; }
                            }
                        }
                    }                alert.put("severity", threatSev);
                
                // Get rule name from threat matches
                String ruleName = "Unknown";
                if (!entry.getThreatMatches().isEmpty()) {
                    ruleName = entry.getThreatMatches().get(0).getRule().getName();
                }
                alert.put("ruleName", ruleName);
                alert.put("rule", ruleName);  // Alias for frontend compatibility (renderAnalysisResults uses t.rule)
                alert.put("message", entry.getMessage());
                return alert;
            }).collect(Collectors.toList());
            
            result.put("alerts", alerts);
            result.put("results", alerts);  // Alias for compatibility
            result.put("threats", alerts);  // Alias for compatibility
            result.put("suspiciousCount", report.getSuspiciousEntries().size());
            
            sendJson(exchange, 200, result);
        }

        private Map<String, String> parseJson(String json) {
            Map<String, String> result = new HashMap<>();
            if (json == null || json.trim().isEmpty()) return result;
            
            // Simple JSON parser for flat objects
            String content = json.trim();
            if (content.startsWith("{") && content.endsWith("}")) {
                content = content.substring(1, content.length() - 1);
            }
            
            // Handle string values with proper escaping
            int i = 0;
            while (i < content.length()) {
                // Skip whitespace
                while (i < content.length() && Character.isWhitespace(content.charAt(i))) i++;
                if (i >= content.length()) break;
                
                // Parse key
                if (content.charAt(i) != '"') break;
                int keyStart = ++i;
                while (i < content.length() && content.charAt(i) != '"') i++;
                if (i >= content.length()) break;
                String key = content.substring(keyStart, i);
                i++; // skip closing quote
                
                // Skip whitespace and colon
                while (i < content.length() && Character.isWhitespace(content.charAt(i))) i++;
                if (i >= content.length() || content.charAt(i) != ':') break;
                i++;
                
                // Parse value
                while (i < content.length() && Character.isWhitespace(content.charAt(i))) i++;
                if (i >= content.length()) break;
                
                String value;
                if (content.charAt(i) == '"') {
                    int valStart = ++i;
                    while (i < content.length() && content.charAt(i) != '"') {
                        if (content.charAt(i) == '\\' && i + 1 < content.length()) i += 2;
                        else i++;
                    }
                    value = content.substring(valStart, i).replace("\\\"", "\"").replace("\\\\", "\\");
                    i++; // skip closing quote
                } else {
                    int valStart = i;
                    while (i < content.length() && content.charAt(i) != ',' && content.charAt(i) != '}') i++;
                    value = content.substring(valStart, i).trim();
                }
                
                result.put(key, value);
                
                // Skip comma
                while (i < content.length() && Character.isWhitespace(content.charAt(i))) i++;
                if (i < content.length() && content.charAt(i) == ',') i++;
            }
            return result;
        }
    }

    // --- FIM Baseline Handler ---
    private class FimBaselineHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if ("GET".equals(exchange.getRequestMethod())) {
                // Return baseline info
                String baselineDir = config.getLastBaselineDir() != null ? config.getLastBaselineDir().toString() : "";
                java.util.List<String> baselines = new java.util.ArrayList<>();
                
                if (!baselineDir.isEmpty()) {
                    try (DirectoryStream<Path> stream = Files.newDirectoryStream(Paths.get(baselineDir), "*.baseline")) {
                        for (Path p : stream) baselines.add(p.getFileName().toString());
                    } catch (IOException ignored) {}
                }
                
                sendJson(exchange, 200, Map.of(
                    "baselineDir", baselineDir,
                    "baselines", baselines
                ));
            } else if ("POST".equals(exchange.getRequestMethod())) {
                // Create new baseline
                String body = readBody(exchange);
                Map<String, String> params = parseJson(body);
                String targetDir = params.get("targetDir");
                String baselineName = params.get("baselineName");
                
                if (targetDir == null || targetDir.isEmpty()) {
                    sendError(exchange, 400, "Missing targetDir");
                    return;
                }
                
                Path target = Paths.get(targetDir);
                if (!Files.isDirectory(target)) {
                    sendError(exchange, 400, "Not a directory: " + targetDir);
                    return;
                }
                
                try {
                    Map<String, com.security.analyzer.model.FileHashRecord> baseline = fimService.createBaseline(target);
                    
                    Path baselineFile;
                    if (baselineName == null || baselineName.isEmpty()) {
                        // Default to baselines/baseline.json
                        Path baseDir = config.getLastBaselineDir();
                        if (baseDir == null) baseDir = Paths.get("baselines");
                        Files.createDirectories(baseDir);
                        baselineFile = baseDir.resolve("baseline.json");
                    } else {
                        Path candidate = Paths.get(baselineName);
                        // If it's a directory or doesn't end with .json, append baseline.json
                        if (Files.isDirectory(candidate) || !baselineName.toLowerCase().endsWith(".json")) {
                            baselineFile = candidate.resolve("baseline.json");
                        } else {
                            baselineFile = candidate;
                        }
                        // Ensure parent directory exists
                        Files.createDirectories(baselineFile.getParent());
                    }
                    
                    fimService.saveBaseline(baseline, baselineFile);
                    config.setLastTargetDir(target);
                    config.setLastBaselineDir(baselineFile.getParent());
                    config.save();
                    
                    sendJson(exchange, 200, Map.of(
                        "success", true,
                        "baselineFile", baselineFile.toString(),
                        "fileCount", baseline.size(),
                        "message", "Baseline created successfully"
                    ));
                } catch (Exception e) {
                    sendError(exchange, 500, "Failed to create baseline: " + e.getMessage());
                }
            } else {
                sendError(exchange, 405, "Method not allowed");
            }
        }

        private Map<String, String> parseJson(String json) {
            // Reuse simple parser from LogAnalyzeHandler
            return new LogAnalyzeHandler().parseJson(json);
        }
    }

    // --- FIM Scan Handler ---
    private class FimScanHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            String body = readBody(exchange);
            Map<String, String> params = new LogAnalyzeHandler().parseJson(body);
            String targetDir = params.get("targetDir");
            String baselineFile = params.get("baselineFile");
            
            if (targetDir == null || targetDir.isEmpty() || baselineFile == null || baselineFile.isEmpty()) {
                sendError(exchange, 400, "Missing targetDir or baselineFile");
                return;
            }

            try {
                Path target = Paths.get(targetDir);
                Path baselinePath = Paths.get(baselineFile);
                
                // If baseline path is a directory or doesn't end with .json, append baseline.json
                if (Files.isDirectory(baselinePath) || !baselineFile.toLowerCase().endsWith(".json")) {
                    baselinePath = baselinePath.resolve("baseline.json");
                }
                
                Map<String, com.security.analyzer.model.FileHashRecord> baseline = fimService.loadBaseline(baselinePath);
                ScanReport report = fimService.scanAndCompare(target, baseline);
                
                config.setLastTargetDir(target);
                config.setLastBaselineDir(baselinePath.getParent());
                config.save();
                
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("scanId", report.getScanId());
                result.put("timestamp", report.getEndTime().toString());
                result.put("summary", report.getIntegritySummary());
                result.put("changes", report.getIntegrityChanges());
                
                sendJson(exchange, 200, result);
            } catch (Exception e) {
                sendError(exchange, 500, "Scan failed: " + e.getMessage());
            }
        }
    }

    // --- FIM Monitor Start Handler ---
    private class FimMonitorStartHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            if (watcherService == null) {
                sendError(exchange, 500, "WatchService not available");
                return;
            }

            String body = readBody(exchange);
            Map<String, String> params = new LogAnalyzeHandler().parseJson(body);
            String targetDir = params.get("targetDir");
            
            if (targetDir == null || targetDir.isEmpty()) {
                sendError(exchange, 400, "Missing targetDir");
                return;
            }

            try {
                Path target = Paths.get(targetDir);
                if (!Files.isDirectory(target)) {
                    sendError(exchange, 400, "Not a directory: " + targetDir);
                    return;
                }

                // Clear event queue
                fimEventQueue.clear();
                
                watcherService.watchDirectory(target);
                watcherStarted.set(true);
                lastWatchedDir = target;
                config.setLastTargetDir(target);
                config.save();
                
                sendJson(exchange, 200, Map.of(
                    "success", true,
                    "watchedDir", target.toString(),
                    "message", "Real-time monitoring started"
                ));
            } catch (Exception e) {
                sendError(exchange, 500, "Failed to start monitor: " + e.getMessage());
            }
        }
    }

    // --- FIM Monitor Stop Handler ---
    private class FimMonitorStopHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            if (watcherService != null && watcherStarted.get()) {
                watcherService.stop();
                watcherStarted.set(false);
                lastWatchedDir = null;
            }
            
            sendJson(exchange, 200, Map.of(
                "success", true,
                "message", "Real-time monitoring stopped"
            ));
        }
    }

    // --- FIM Events Handler ---
    private class FimEventsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            java.util.List<IntegrityChange> events = new java.util.ArrayList<>();
            synchronized (fimEventQueue) {
                IntegrityChange event;
                while ((event = fimEventQueue.poll()) != null) {
                    events.add(event);
                    fimEventHistory.add(event);
                    if (fimEventHistory.size() > 100) {
                        fimEventHistory.remove(0);
                    }
                }
            }

            int watchedCount = watcherService != null ? watcherService.getWatchedDirectories().size() : 0;

            sendJson(exchange, 200, Map.of(
                    "events", events,
                    "monitoring", watcherStarted.get(),
                    "watchedDir", lastWatchedDir != null ? lastWatchedDir.toString() : "",
                    "watchedCount", watchedCount
            ));
        }
    }

    // --- Rules Handler ---
    private class RulesHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if ("GET".equals(exchange.getRequestMethod())) {
                java.util.List<ThreatRule> allRules = DefaultRegexRules.getAllRules();
                Set<String> enabledIds = config.getEnabledRules();
                SeverityLevel minSeverity = config.getMinSeverity();
                
                java.util.List<java.util.Map<String, Object>> rules = allRules.stream().map(rule -> {
                    java.util.Map<String, Object> r = new LinkedHashMap<>();
                    r.put("id", rule.getId());
                    r.put("name", rule.getName());
                    r.put("pattern", rule.getPattern());
                    r.put("severity", rule.getSeverity().name());
                    r.put("category", rule.getCategory().name());
                    r.put("description", rule.getDescription());
                    r.put("enabled", enabledIds.contains(rule.getId()));
                    r.put("visible", rule.getSeverity().ordinal() >= minSeverity.ordinal());
                    return r;
                }).collect(Collectors.toList());
                
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("rules", rules);
                result.put("categories", DefaultRegexRules.getCategories().stream().map(Enum::name).collect(Collectors.toList()));
                result.put("minSeverity", minSeverity.name());
                result.put("enabledCount", enabledIds.size());
                
                sendJson(exchange, 200, result);
            } else if ("POST".equals(exchange.getRequestMethod())) {
                // Create custom rule
                String body = readBody(exchange);
                Map<String, String> params = new LogAnalyzeHandler().parseJson(body);
                
                String id = params.get("id");
                String name = params.get("name");
                String pattern = params.get("pattern");
                String severity = params.get("severity");
                String category = params.get("category");
                String description = params.get("description");
                
                if (id == null || name == null || pattern == null || severity == null || category == null) {
                    sendError(exchange, 400, "Missing required fields");
                    return;
                }
                
                try {
                    ThreatRule rule = DefaultRegexRules.customRule(id, name)
                        .pattern(pattern)
                        .severity(SeverityLevel.valueOf(severity.toUpperCase()))
                        .category(ThreatRule.Category.valueOf(category.toUpperCase()))
                        .description(description != null ? description : "")
                        .build();
                    
                    // Add to config's enabled rules (custom rules are enabled by default)
                    Set<String> enabled = new HashSet<>(config.getEnabledRules());
                    enabled.add(id);
                    config.setEnabledRules(enabled);
                    config.save();
                    
                    sendJson(exchange, 200, Map.of("success", true, "rule", rule.getId()));
                } catch (Exception e) {
                    sendError(exchange, 500, "Failed to create rule: " + e.getMessage());
                }
            } else {
                sendError(exchange, 405, "Method not allowed");
            }
        }
    }

    // --- Rules Toggle Handler ---
    private class RulesToggleHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            String body = readBody(exchange);
            Map<String, String> params = new LogAnalyzeHandler().parseJson(body);
            String ruleId = params.get("id");  // Fixed: was "ruleId", now "id" to match client
            String enabled = params.get("enabled");
            
            if (ruleId == null || enabled == null) {
                sendError(exchange, 400, "Missing ruleId or enabled");
                return;
            }
            
            Set<String> enabledRules = new HashSet<>(config.getEnabledRules());
            if ("true".equals(enabled)) {
                enabledRules.add(ruleId);
            } else {
                enabledRules.remove(ruleId);
            }
            
            config.setEnabledRules(enabledRules);
            config.save();
            
            sendJson(exchange, 200, Map.of("success", true, "enabled", enabledRules.contains(ruleId)));
        }
    }

    // --- Export Handler ---
    private class ExportHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            Map<String, String> params = parseQuery(exchange.getRequestURI().getQuery());
            String format = params.getOrDefault("format", "html");

            if (!ReportExportService.getAvailableFormats().contains(format.toLowerCase())) {
                sendError(exchange, 400, "Unsupported format: " + format);
                return;
            }

            try {
                ScanReport report = (WebServer.this.lastScanReport != null)
                        ? WebServer.this.lastScanReport
                        : WebServer.this.generateDemoReport();

                Path outputDir = config.getExportDirectory();
                if (outputDir == null) outputDir = Paths.get("reports");
                Files.createDirectories(outputDir);

                Path outputFile = exportService.exportReport(report, format, outputDir);

                String fileName = outputFile.getFileName().toString();
                exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
                exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");

                byte[] fileBytes = Files.readAllBytes(outputFile);
                exchange.sendResponseHeaders(200, fileBytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(fileBytes);
                }
            } catch (Exception e) {
                sendError(exchange, 500, "Export failed: " + e.getMessage());
            }
        }
    }

    // --- Dialog Folder Handler ---
    private class DialogFolderHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            try {
                String selectedPath = WebServer.this.unescapeWindowsPath(WebServer.this.showFolderDialog());
                sendJson(exchange, 200, Map.of(
                    "success", selectedPath != null,
                    "path", selectedPath
                ));
            } finally {
                dialogOpen.set(false);
            }
        }
    }

    // --- Dialog File Handler ---
    private class DialogFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"GET".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            try {
                String selectedPath = WebServer.this.unescapeWindowsPath(WebServer.this.showFileDialog());
                sendJson(exchange, 200, Map.of(
                    "success", selectedPath != null,
                    "path", selectedPath
                ));
            } finally {
                dialogOpen.set(false);
            }
        }
    }

    // ============================================================
    // NATIVE DIALOG HELPERS
    // ============================================================

    private String showFolderDialog() {
        try {
            final String[] result = { null };
            SwingUtilities.invokeAndWait(() -> {
                JFrame parent = new JFrame("Directory Chooser");
                parent.setAlwaysOnTop(true);
                JFileChooser chooser = new JFileChooser();
                chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
                chooser.setDialogTitle("Select Directory");
                
                // Set initial directory from config
                Path lastDir = config.getLastTargetDir();
                if (lastDir != null && Files.exists(lastDir)) {
                    chooser.setCurrentDirectory(lastDir.toFile());
                }
                
                int res = chooser.showOpenDialog(parent);
                if (res == JFileChooser.APPROVE_OPTION) {
                    Path selected = chooser.getSelectedFile().toPath();
                    config.setLastTargetDir(selected);
                    config.save();
                    result[0] = selected.toString();
                }
                parent.dispose();
            });
            return result[0];
        } catch (Exception e) {
            System.err.println("[Dialog] Folder chooser error: " + e.getMessage());
            return null;
        }
    }

    private String showFileDialog() {
        try {
            final String[] result = { null };
            SwingUtilities.invokeAndWait(() -> {
                JFrame parent = new JFrame("File Chooser");
                parent.setAlwaysOnTop(true);
                JFileChooser chooser = new JFileChooser();
                chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
                chooser.setDialogTitle("Select Log File");
                chooser.setFileFilter(new FileNameExtensionFilter("Log Files (*.log, *.txt)", "log", "txt"));
                
                // Set initial directory from config
                Path lastDir = config.getLastLogDir();
                if (lastDir != null && Files.exists(lastDir)) {
                    chooser.setCurrentDirectory(lastDir.toFile());
                }
                
                int res = chooser.showOpenDialog(parent);
                if (res == JFileChooser.APPROVE_OPTION) {
                    Path selected = chooser.getSelectedFile().toPath();
                    config.setLastLogDir(selected.getParent());
                    config.save();
                    result[0] = selected.toString();
                }
                parent.dispose();
            });
            return result[0];
        } catch (Exception e) {
            System.err.println("[Dialog] File chooser error: " + e.getMessage());
            return null;
        }
    }

    // --- Log Demo Handler ---
    private class LogDemoHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendError(exchange, 405, "Method not allowed");
                return;
            }

            try {
                ScanReport report = WebServer.this.generateDemoReport();
                WebServer.this.lastScanReport = report;

                // Build alerts/results/threats array with proper field names for frontend
                List<Map<String, Object>> alerts = report.getSuspiciousEntries().stream().limit(100).map(entry -> {
                    Map<String, Object> alert = new LinkedHashMap<>();
                    alert.put("lineNumber", entry.getLineNumber());
                    alert.put("timestamp", entry.getTimestamp());
                    alert.put("level", entry.getLevel());
                    String threatSev = entry.getSeverity() != null ? entry.getSeverity().name() : "MEDIUM";
                    if (!entry.getThreatMatches().isEmpty()) {
                        int bestRank = 99;
                        for (LogEntry.ThreatMatch m : entry.getThreatMatches()) {
                            if (m.getRule() != null && m.getRule().getSeverity() != null) {
                                String sName = m.getRule().getSeverity().name();
                                int rank = "CRITICAL".equals(sName) ? 0 : "HIGH".equals(sName) ? 1 : "MEDIUM".equals(sName) ? 2 : "LOW".equals(sName) ? 3 : 4;
                                if (rank < bestRank) { bestRank = rank; threatSev = sName; }
                            }
                        }
                    }                alert.put("severity", threatSev);
                    
                    // Get rule name from threat matches
                    String ruleName = "Unknown";
                    if (!entry.getThreatMatches().isEmpty()) {
                        ruleName = entry.getThreatMatches().get(0).getRule().getName();
                    }
                    alert.put("ruleName", ruleName);
                    alert.put("rule", ruleName);  // Alias for frontend compatibility
                    alert.put("message", entry.getMessage());
                    return alert;
                }).collect(Collectors.toList());

                ScanReport.LogAnalysisSummary summary = report.getLogSummary();
                
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("scanId", report.getScanId());
                result.put("timestamp", report.getEndTime().toString());
                result.put("threats", report.getSuspiciousEntries().size());
                result.put("criticalCount", summary.getCriticalThreats());
                result.put("highCount", summary.getHighThreats());
                result.put("mediumCount", summary.getMediumThreats());
                result.put("lowCount", summary.getLowThreats());
                result.put("totalLines", summary.getTotalLinesAnalyzed());
                result.put("alerts", alerts);
                result.put("results", alerts);  // Alias for compatibility
                result.put("suspiciousCount", report.getSuspiciousEntries().size());

                sendJson(exchange, 200, result);
            } catch (Exception e) {
                sendError(exchange, 500, "Demo report generation failed: " + e.getMessage());
            }
        }
    }

    // ============================================================
    // STARTUP TIME TRACKING
    // ============================================================

    private final long startTime = System.currentTimeMillis();

    // ============================================================
    // MAIN ENTRY POINT (for standalone testing)
    // ============================================================

    public static void main(String[] args) {
        try {
            WebServer server = new WebServer();
            server.start();
            
            // Open browser
            String url = server.getBaseUrl();
            System.out.println("[WebServer] Opening browser: " + url);
            openBrowser(url);
            
            // Keep running
            System.out.println("[WebServer] Press Ctrl+C to stop");
            Thread.currentThread().join();
        } catch (Exception e) {
            System.err.println("[WebServer] Fatal error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static void openBrowser(String url) {
        if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
            try {
                Desktop.getDesktop().browse(URI.create(url));
            } catch (Exception e) {
                System.err.println("[WebServer] Failed to open browser: " + e.getMessage());
            }
        } else {
            System.out.println("[WebServer] Desktop browse not supported. Please open manually: " + url);
        }
    }
}