package com.security.analyzer.service;

import com.security.analyzer.config.AppConfig;
import com.security.analyzer.model.FileHashRecord;
import com.security.analyzer.model.IntegrityChange;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Real-time file system watcher using WatchService.
 * Monitors directories for changes with debouncing to avoid duplicate events.
 */
public final class RealTimeWatcherService {

    private final AppConfig config;
    private final FileIntegrityService fimService;
    private final WatchService watchService;
    private final Map<WatchKey, Path> registeredKeys = new ConcurrentHashMap<>();
    private final ExecutorService executor;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final Map<String, Long> lastEventTime = new ConcurrentHashMap<>();
    private final long debounceMs = 500; // Debounce window in milliseconds

    private Consumer<IntegrityChange> changeCallback;
    private Consumer<String> errorCallback;

    public RealTimeWatcherService(AppConfig config, FileIntegrityService fimService) throws IOException {
        this.config = config != null ? config : AppConfig.getInstance();
        this.fimService = fimService != null ? fimService : new FileIntegrityService(this.config);
        this.watchService = FileSystems.getDefault().newWatchService();
        this.executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "FIM-Watcher");
            t.setDaemon(true);
            return t;
        });
    }

    /**
     * Set callback for detected changes.
     */
    public void setChangeCallback(Consumer<IntegrityChange> callback) {
        this.changeCallback = callback;
    }

    /**
     * Set callback for errors.
     */
    public void setErrorCallback(Consumer<String> callback) {
        this.errorCallback = callback;
    }

    /**
     * Start watching a directory.
     */
    public void watchDirectory(Path dir) throws IOException {
        if (!Files.isDirectory(dir)) {
            throw new IllegalArgumentException("Not a directory: " + dir);
        }
        registerDirectory(dir);
        if (config.isFimRecursive()) {
            registerSubdirectories(dir);
        }
        if (!running.getAndSet(true)) {
            startWatcherLoop();
        }
    }

    /**
     * Stop watching all directories.
     */
    public void stop() {
        running.set(false);
        for (WatchKey key : registeredKeys.keySet()) {
            key.cancel();
        }
        registeredKeys.clear();
        executor.shutdown();
        try {
            if (!executor.awaitTermination(2, TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
        try {
            watchService.close();
        } catch (IOException ignored) {}
    }

    /**
     * Check if watcher is running.
     */
    public boolean isRunning() {
        return running.get();
    }

    /**
     * Get watched directories.
     */
    public Set<Path> getWatchedDirectories() {
        return new HashSet<>(registeredKeys.values());
    }

    // ============================================================
    // PRIVATE METHODS
    // ============================================================

    private void registerDirectory(Path dir) throws IOException {
        WatchKey key = dir.register(watchService,
            StandardWatchEventKinds.ENTRY_CREATE,
            StandardWatchEventKinds.ENTRY_DELETE,
            StandardWatchEventKinds.ENTRY_MODIFY);
        registeredKeys.put(key, dir);
    }

    private void registerSubdirectories(Path dir) throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path entry : stream) {
                if (Files.isDirectory(entry) && !shouldExclude(entry)) {
                    registerDirectory(entry);
                    if (config.isFimRecursive()) {
                        registerSubdirectories(entry);
                    }
                }
            }
        }
    }

    private boolean shouldExclude(Path file) {
        String name = file.getFileName().toString();
        for (String pattern : config.getFimExcludePatterns()) {
            String regex = pattern.replace(".", "\\.").replace("*", ".*").replace("?", ".");
            if (name.matches(regex)) return true;
        }
        return false;
    }

    private void startWatcherLoop() {
        executor.submit(() -> {
            while (running.get()) {
                WatchKey key;
                try {
                    key = watchService.take();
                } catch (InterruptedException e) {
                    if (running.get()) {
                        notifyError("Watcher interrupted: " + e.getMessage());
                    }
                    break;
                } catch (ClosedWatchServiceException e) {
                    break;
                }

                Path dir = registeredKeys.get(key);
                if (dir == null) continue;

                for (WatchEvent<?> event : key.pollEvents()) {
                    WatchEvent.Kind<?> kind = event.kind();

                    if (kind == StandardWatchEventKinds.OVERFLOW) {
                        notifyError("Event overflow in directory: " + dir);
                        continue;
                    }

                    @SuppressWarnings("unchecked")
                    WatchEvent<Path> pathEvent = (WatchEvent<Path>) event;
                    Path child = pathEvent.context();
                    Path fullPath = dir.resolve(child);

                    // Debounce events
                    String eventKey = kind + ":" + fullPath.toString();
                    long now = System.currentTimeMillis();
                    Long lastTime = lastEventTime.get(eventKey);
                    if (lastTime != null && (now - lastTime) < debounceMs) {
                        continue; // Skip duplicate within debounce window
                    }
                    lastEventTime.put(eventKey, now);

                    // Process event asynchronously
                    executor.submit(() -> processEvent(kind, fullPath));
                }

                boolean valid = key.reset();
                if (!valid) {
                    registeredKeys.remove(key);
                    if (registeredKeys.isEmpty()) {
                        break; // No more directories watched
                    }
                }
            }
        });
    }

    private void processEvent(WatchEvent.Kind<?> kind, Path file) {
        try {
            if (!Files.exists(file)) {
                // DELETED
                handleDelete(file);
            } else if (Files.isDirectory(file)) {
                // New directory created - register it if recursive
                if (kind == StandardWatchEventKinds.ENTRY_CREATE && config.isFimRecursive()) {
                    registerDirectory(file);
                    registerSubdirectories(file);
                }
            } else if (Files.isRegularFile(file)) {
                if (kind == StandardWatchEventKinds.ENTRY_CREATE) {
                    handleCreate(file);
                } else if (kind == StandardWatchEventKinds.ENTRY_MODIFY) {
                    handleModify(file);
                }
            }
        } catch (IOException e) {
            notifyError("Error processing event for " + file + ": " + e.getMessage());
        }
    }

    private void handleCreate(Path file) throws IOException {
        String relativePath = getRelativePath(file);
        String hash;
        try {
            hash = fimService.computeHash(file);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException("Hash algorithm not available: " + e.getMessage(), e);
        }
        long size = Files.size(file);
        FileTime lastModified = Files.getLastModifiedTime(file);

        IntegrityChange change = new IntegrityChange.Builder(IntegrityChange.Type.CREATED, relativePath)
            .currentHash(hash)
            .currentSize(size)
            .currentModified(lastModified.toInstant())
            .build();

        notifyChange(change);
    }

    private void handleModify(Path file) throws IOException {
        String relativePath = getRelativePath(file);
        String newHash;
        try {
            newHash = fimService.computeHash(file);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException("Hash algorithm not available: " + e.getMessage(), e);
        }
        long size = Files.size(file);
        FileTime lastModified = Files.getLastModifiedTime(file);

        // We need baseline to compare — in real-time mode, we maintain in-memory baseline
        // For now, report as MODIFIED
        IntegrityChange change = new IntegrityChange.Builder(IntegrityChange.Type.MODIFIED, relativePath)
            .currentHash(newHash)
            .currentSize(size)
            .currentModified(lastModified.toInstant())
            .build();

        notifyChange(change);
    }

    private void handleDelete(Path file) {
        String relativePath = getRelativePath(file);
        IntegrityChange change = new IntegrityChange.Builder(IntegrityChange.Type.DELETED, relativePath)
            .build();

        notifyChange(change);
    }

    private String getRelativePath(Path file) {
        Path targetDir = config.getLastTargetDir();
        try {
            return targetDir.relativize(file.toAbsolutePath()).toString().replace('\\', '/');
        } catch (Exception e) {
            return file.getFileName().toString();
        }
    }

    private void notifyChange(IntegrityChange change) {
        if (changeCallback != null) {
            changeCallback.accept(change);
        }
    }

    private void notifyError(String message) {
        if (errorCallback != null) {
            errorCallback.accept(message);
        } else {
            System.err.println("[FIM Watcher] " + message);
        }
    }
}