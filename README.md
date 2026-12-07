# AEGIS SOC Command Center

A lightweight Security Operations Center (SOC) web application built with **Java** and **Vanilla JavaScript** for real-time log threat analysis, File Integrity Monitoring (FIM), and security reporting.

## Key Features
- **Command Dashboard:** Real-time security metrics, threat distribution by category, 24-hour threat timeline, and live alert feeds.
- **Log Analyzer & Regex Engine:** High-speed log parsing with customizable Regex detection rules (CRITICAL, HIGH, MEDIUM, LOW, INFO).
- **Real-Time File Integrity Monitoring (FIM):** Powered by Java NIO WatchService to detect file creations, modifications, and deletions instantaneously.
- **Reports & Export:** Automated HTML/JSON security report generation with severity breakdown and executive risk summary.

## Tech Stack
- **Backend:** Java (com.sun.net.httpserver, java.nio.file.WatchService, Regex Engine)
- **Frontend:** HTML5, CSS3, Vanilla JavaScript

## Quick Start
1. Run compile.bat
2. Run run.bat
3. Open http://localhost:8080 in your browser.
