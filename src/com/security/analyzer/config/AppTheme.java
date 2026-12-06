package com.security.analyzer.config;

import java.awt.*;
import java.awt.font.TextAttribute;
import java.text.AttributedString;
import java.util.Map;
import java.util.Set;

/**
 * Centralized theming engine for the Cybersecurity SOC Desktop Application.
 * Provides a modern, flat, dark-mode color palette with anti-aliased rendering support.
 * All colors, fonts, and rendering hints are defined here for consistent UI.
 */
public final class AppTheme {

    // ============================================================
    // COLOR PALETTE - Dark Mode Cybersecurity SOC Theme
    // ============================================================
    
    // Background colors - Exact SOC Dark Theme as specified
    public static final Color BG_PRIMARY      = new Color(0x0F, 0x17, 0x2A);   // #0F172A - Main window background
    public static final Color BG_SECONDARY    = new Color(0x1E, 0x29, 0x3B);   // #1E293B - Panels, cards, enabled buttons
    public static final Color BG_TERTIARY     = new Color(0x2C, 0x31, 0x3A);   // Elevated surfaces, headers
    public static final Color BG_HOVER        = new Color(0x36, 0x3C, 0x48);   // Hover states
    public static final Color BG_SELECTED     = new Color(0x0D, 0x6E, 0xF7, 0x33); // Selection highlight (blue 20%)
    
    // Border & Divider colors
    public static final Color BORDER_SUBTLE   = new Color(0x3A, 0x3F, 0x4A);   // Subtle borders
    public static final Color BORDER_DEFAULT  = new Color(0x4A, 0x50, 0x5D);   // Default borders
    public static final Color BORDER_FOCUS    = new Color(0x0D, 0x6E, 0xF7);   // Focus rings
    
    // Text colors - Exact as specified
    public static final Color TEXT_PRIMARY    = new Color(0xF8, 0xFA, 0xFC);   // #F8FAFC - Enabled button text, primary
    public static final Color TEXT_SECONDARY  = new Color(0xA0, 0xA8, 0xB8);   // Secondary text
    public static final Color TEXT_MUTED      = new Color(0x64, 0x74, 0x8B);   // #64748B - Disabled button text, unselected tabs
    public static final Color TEXT_ON_ACCENT  = Color.WHITE;                   // Text on accent backgrounds
    
    // Accent / Semantic colors
    public static final Color ACCENT_BLUE     = new Color(0x38, 0xBD, 0xF8);   // #38BDF8 - Selected tab text, primary accent
    public static final Color ACCENT_GREEN    = new Color(0x10, 0xB9, 0x81);   // Success, safe
    public static final Color ACCENT_AMBER    = new Color(0xF5, 0x9E, 0x0B);   // Warning, caution
    public static final Color ACCENT_ORANGE   = new Color(0xF9, 0x73, 0x16);   // Orange (alias for SEVERITY_HIGH)
    public static final Color ACCENT_RED      = new Color(0xEF, 0x44, 0x44);   // Critical, danger, alerts
    public static final Color ACCENT_PURPLE   = new Color(0xA8, 0x55, 0xF7);   // Info, special highlights
    public static final Color ACCENT_CYAN     = new Color(0x06, 0xB6, 0xD4);   // Network, connections
    
    // Severity-specific colors (for threat levels)
    public static final Color SEVERITY_CRITICAL = ACCENT_RED;
    public static final Color SEVERITY_HIGH     = new Color(0xF9, 0x73, 0x16); // Orange
    public static final Color SEVERITY_MEDIUM   = ACCENT_AMBER;
    public static final Color SEVERITY_LOW      = ACCENT_BLUE;
    public static final Color SEVERITY_INFO     = ACCENT_CYAN;
    public static final Color SEVERITY_SAFE     = ACCENT_GREEN;
    
    // Table/Grid colors
    public static final Color TABLE_HEADER_BG = BG_TERTIARY;
    public static final Color TABLE_ROW_ALT   = new Color(0x24, 0x28, 0x32);
    public static final Color TABLE_GRID      = BORDER_SUBTLE;
    public static final Color TABLE_SELECTION = BG_SELECTED;
    
    // Scrollbar colors
    public static final Color SCROLLBAR_TRACK = BG_PRIMARY;
    public static final Color SCROLLBAR_THUMB = new Color(0x4A, 0x50, 0x5D);
    public static final Color SCROLLBAR_THUMB_HOVER = new Color(0x5A, 0x60, 0x70);
    
    // Aliases for backward compatibility
    public static final Color BORDER_COLOR     = BORDER_DEFAULT;
    public static final Color BG_CARD          = BG_SECONDARY;
    public static final Color BG_PANEL         = BG_SECONDARY;

    // ============================================================
    // FONTS
    // ============================================================
    
    // Use system UI font with fallbacks for cross-platform consistency
    private static final String[] FONT_FAMILY_UI = {
        "Segoe UI", "Ubuntu", "Cantarell", "Noto Sans", "Helvetica Neue", "Arial", "SansSerif"
    };
    private static final String[] FONT_FAMILY_MONO = {
        "JetBrains Mono", "Fira Code", "Consolas", "Monospaced", "Monospace"
    };
    
    public static final Font FONT_UI_SMALL      = resolveFont(FONT_FAMILY_UI, Font.PLAIN, 11);
    public static final Font FONT_UI_NORMAL     = resolveFont(FONT_FAMILY_UI, Font.PLAIN, 13);
    public static final Font FONT_UI_MEDIUM     = resolveFont(FONT_FAMILY_UI, Font.PLAIN, 14);
    public static final Font FONT_UI_LARGE      = resolveFont(FONT_FAMILY_UI, Font.PLAIN, 16);
    public static final Font FONT_UI_TITLE      = resolveFont(FONT_FAMILY_UI, Font.BOLD, 20);
    public static final Font FONT_UI_HEADING    = resolveFont(FONT_FAMILY_UI, Font.BOLD, 14);
    public static final Font FONT_UI_BOLD       = resolveFont(FONT_FAMILY_UI, Font.BOLD, 13);
    
    public static final Font FONT_MONO_SMALL    = resolveFont(FONT_FAMILY_MONO, Font.PLAIN, 11);
    public static final Font FONT_MONO_NORMAL   = resolveFont(FONT_FAMILY_MONO, Font.PLAIN, 12);
    public static final Font FONT_MONO_MEDIUM   = resolveFont(FONT_FAMILY_MONO, Font.PLAIN, 13);
    public static final Font FONT_MONO_LARGE    = resolveFont(FONT_FAMILY_MONO, Font.PLAIN, 14);
    public static final Font FONT_MONO_XLARGE   = resolveFont(FONT_FAMILY_MONO, Font.BOLD, 28);
    public static final Font FONT_MONOLARGE     = FONT_MONO_XLARGE;
    
    // Aliases for backward compatibility
    public static final Font FONT_SMALL         = FONT_UI_SMALL;
    public static final Font FONT_MEDIUM        = FONT_UI_MEDIUM;
    public static final Font FONT_TITLE         = FONT_UI_TITLE;
    public static final Font FONT_MONOSMALL     = FONT_MONO_SMALL;
    public static final Font FONT_UI            = FONT_UI_NORMAL;
    public static final Font FONT_MONO          = FONT_MONO_NORMAL;
    
    // ============================================================
    // RENDERING HINTS (for Graphics2D anti-aliasing)
    // ============================================================
    
    public static final RenderingHints RENDERING_HINTS = new RenderingHints(Map.of(
        RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON,
        RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_LCD_HRGB,
        RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY,
        RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE,
        RenderingHints.KEY_FRACTIONALMETRICS, RenderingHints.VALUE_FRACTIONALMETRICS_ON,
        RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR
    ));
    
    // ============================================================
    // DIMENSIONS & SPACING
    // ============================================================
    
    public static final int SPACING_XS   = 4;
    public static final int SPACING_SM   = 8;
    public static final int SPACING_MD   = 12;
    public static final int SPACING_LG   = 16;
    public static final int SPACING_XL   = 24;
    public static final int SPACING_2XL  = 32;
    
    public static final int BORDER_RADIUS_SM = 4;
    public static final int BORDER_RADIUS_MD = 8;
    public static final int BORDER_RADIUS_LG = 12;
    public static final int BORDER_RADIUS_FULL = 999;
    
    public static final int BORDER_WIDTH_THIN = 1;
    public static final int BORDER_WIDTH_MEDIUM = 2;
    
    public static final int ICON_SIZE_SM = 14;
    public static final int ICON_SIZE_MD = 18;
    public static final int ICON_SIZE_LG = 24;
    
    public static final int SIDEBAR_WIDTH_COLLAPSED = 56;
    public static final int SIDEBAR_WIDTH_EXPANDED  = 240;
    public static final int TOPBAR_HEIGHT = 48;
    public static final int STATUSBAR_HEIGHT = 28;
    
    // ============================================================
    // SHADOWS & EFFECTS
    // ============================================================
    
    public static final Color SHADOW_COLOR = new Color(0, 0, 0, 80);
    public static final int SHADOW_OFFSET = 2;
    public static final int SHADOW_BLUR = 8;
    
    // ============================================================
    // UTILITY METHODS
    // ============================================================
    
    private AppTheme() {}
    
    private static Font resolveFont(String[] families, int style, int size) {
        GraphicsEnvironment ge = GraphicsEnvironment.getLocalGraphicsEnvironment();
        String[] available = ge.getAvailableFontFamilyNames();
        Set<String> availableSet = new java.util.HashSet<>(java.util.Arrays.asList(available));
        
        for (String family : families) {
            if (availableSet.contains(family)) {
                return new Font(family, style, size);
            }
        }
        // Fallback to logical font
        return new Font(Font.SANS_SERIF, style, size);
    }
    
    /**
     * Apply rendering hints to a Graphics2D context for high-quality rendering.
     */
    public static void applyRenderingHints(Graphics2D g2d) {
        g2d.setRenderingHints(RENDERING_HINTS);
    }
    
    /**
     * Create a rounded rectangle path for custom painting.
     */
    public static java.awt.geom.RoundRectangle2D createRoundRect(float x, float y, float w, float h, float radius) {
        return new java.awt.geom.RoundRectangle2D.Float(x, y, w, h, radius, radius);
    }
    
    /**
     * Get severity color by level name.
     */
    public static Color getSeverityColor(String level) {
        if (level == null) return TEXT_SECONDARY;
        return switch (level.toUpperCase()) {
            case "CRITICAL", "FATAL" -> SEVERITY_CRITICAL;
            case "HIGH", "ERROR" -> SEVERITY_HIGH;
            case "MEDIUM", "WARN", "WARNING" -> SEVERITY_MEDIUM;
            case "LOW" -> SEVERITY_LOW;
            case "INFO", "INFORMATION" -> SEVERITY_INFO;
            case "SAFE", "OK" -> SEVERITY_SAFE;
            default -> TEXT_SECONDARY;
        };
    }
    
    /**
     * Darken a color by a factor (0.0 to 1.0).
     */
    public static Color darken(Color color, double factor) {
        int r = (int) Math.max(0, color.getRed() * (1 - factor));
        int g = (int) Math.max(0, color.getGreen() * (1 - factor));
        int b = (int) Math.max(0, color.getBlue() * (1 - factor));
        return new Color(r, g, b, color.getAlpha());
    }
    
    /**
     * Lighten a color by a factor (0.0 to 1.0).
     */
    public static Color lighten(Color color, double factor) {
        int r = (int) Math.min(255, color.getRed() + (255 - color.getRed()) * factor);
        int g = (int) Math.min(255, color.getGreen() + (255 - color.getGreen()) * factor);
        int b = (int) Math.min(255, color.getBlue() + (255 - color.getBlue()) * factor);
        return new Color(r, g, b, color.getAlpha());
    }
    
    /**
     * Create a color with alpha transparency.
     */
    public static Color withAlpha(Color color, int alpha) {
        return new Color(color.getRed(), color.getGreen(), color.getBlue(), Math.max(0, Math.min(255, alpha)));
    }
}