package com.security.analyzer;

import com.security.analyzer.config.AppConfig;
import com.security.analyzer.web.WebServer;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;

/**
 * Main entry point for the Security Log Analyzer & FIM - AEGIS SOC Command Center.
 * 
 * Pure Java (JDK 17+) - No external dependencies.
 * Compile: javac -d out @sources.txt
 * Run: java -cp out com.security.analyzer.Main
 */
public class Main {

    public static void main(String[] args) {
        // Initialize configuration early
        AppConfig config = AppConfig.getInstance();

        // Start embedded HTTP server
        WebServer server = new WebServer();
        try {
            server.start();
            
            String baseUrl = server.getBaseUrl();
            System.out.printf("%n========================================%n");
            System.out.printf("  AEGIS SOC Command Center%n");
            System.out.printf("  Running at: %s%n", baseUrl);
            System.out.printf("========================================%n%n");
            
            // Open browser
            openBrowser(baseUrl);
            
            // Handle shutdown gracefully
            Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
            
            // Keep main thread alive
            System.out.println("[Main] Press Ctrl+C to stop");
            Thread.currentThread().join();
            
        } catch (IOException e) {
            System.err.println("[Main] Failed to start server: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void openBrowser(String url) {
        if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
            try {
                Desktop.getDesktop().browse(URI.create(url));
                System.out.println("[Main] Opened browser: " + url);
            } catch (Exception e) {
                System.err.println("[Main] Failed to open browser: " + e.getMessage());
            }
        } else {
            System.out.println("[Main] Desktop browse not supported. Please open manually: " + url);
        }
    }
}