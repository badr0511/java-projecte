package com.security.analyzer.service;

import com.security.analyzer.config.AppConfig;
import com.security.analyzer.model.IntegrityChange;

import java.io.IOException;
import java.nio.file.*;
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
    private WatchService watchService;
    private final Map<WatchKey, Path> registeredKeys = new ConcurrentHashMap<>();
    private ExecutorService executor;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final Map<String, Long> lastEventTime = new ConcurrentHashMap<>();
    private final long debounceMs = 500;

    private Consumer<IntegrityChange> changeCallback;
    private Consumer<String> errorCallback;

    public RealTimeWatcherService(AppConfig config, FileIntegrityService fimService) throws IOException {
        this.config = config != null ? config : AppConfig.getInstance();
        this.fimService = fimService != null ? fimService : new FileIntegrityService(this.config);
        initResources();
    }

    private synchronized void initResources() throws IOException {
        if (this.watchService == null) {
            this.watchService = FileSystems.getDefault().newWatchService();
        }
        if (this.executor == null || this.executor.isShutdown() || this.executor.isTerminated()) {
            this.executor = Executors.newCachedThreadPool(r -> {
                Thread t = new Thread(r, "FIM-Watcher");
                t.setDaemon(true);
                return t;
            });
        }
    }

    public void setChangeCallback(Consumer<IntegrityChange> callback) {
        this.changeCallback = callback;
    }

    public void setErrorCallback(Consumer<String> callback) {
        this.errorCallback = callback;
    }

    public synchronized void watchDirectory(Path dir) throws IOException {
        if (dir == null || !Files.isDirectory(dir)) {
            throw new IllegalArgumentException("Not a directory: " + dir);
        }
        initResources();
        registerDirectory(dir);
        if (config.isFimRecursive()) {
            registerSubdirectories(dir);
        }
        if (!running.getAndSet(true)) {
            startWatcherLoop();
        }
    }

    public synchronized void stop() {
        running.set(false);
        for (WatchKey key : registeredKeys.keySet()) {
            key.cancel();
        }
        registeredKeys.clear();
        lastEventTime.clear();

        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
        if (watchService != null) {
            try {
                watchService.close();
            } catch (IOException ignored) {}
            watchService = null;
        }
    }

    public boolean isRunning() {
        return running.get();
    }

    public Set<Path> getWatchedDirectories() {
        return new HashSet<>(registeredKeys.values());
    }

    // ============================================================
    // PRIVATE METHODS
    // ============================================================

    private void registerDirectory(Path dir) throws IOException {
        if (registeredKeys.containsValue(dir)) {
            return;
        }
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
        if (file == null || file.getFileName() == null) return false;

        String name = file.getFileName().toString();
        if (name.startsWith("Nouveau Document texte") || name.startsWith("New Text Document")) {
            return true;
        }

        List<String> patterns = config.getFimExcludePatterns();
        if (patterns == null || patterns.isEmpty()) return false;

        for (String pattern : patterns) {
            if (pattern == null || pattern.isEmpty()) continue;
            String regex = pattern.replace(".", "\\.").replace("*", ".*").replace("?", ".");
            if (name.matches(regex)) return true;
        }
        return false;
    }

    private void startWatcherLoop() {
        final WatchService currentWs = this.watchService;
        final ExecutorService currentExec = this.executor;
        if (currentWs == null || currentExec == null) return;

        currentExec.submit(() -> {
            while (running.get()) {
                WatchKey key;
                try {
                    key = currentWs.take();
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

                    String eventKey = kind + ":" + fullPath.toString();
                    long now = System.currentTimeMillis();
                    Long lastTime = lastEventTime.get(eventKey);
                    if (lastTime != null && (now - lastTime) < debounceMs) {
                        continue;
                    }
                    lastEventTime.put(eventKey, now);

                    if (!currentExec.isShutdown()) {
                        currentExec.submit(() -> processEvent(kind, fullPath));
                    }
                }

                boolean valid = key.reset();
                if (!valid) {
                    registeredKeys.remove(key);
                    if (registeredKeys.isEmpty()) {
                        break;
                    }
                }
            }
        });
    }

    private void processEvent(WatchEvent.Kind<?> kind, Path file) {
        if (shouldExclude(file)) {
            return;
        }

        // Wait briefly so Windows/editor releases file lock after save
        try {
            Thread.sleep(150);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }

        int maxRetries = 3;
        for (int attempt = 1; attempt <= maxRetries; attempt++) {
            try {
                if (!Files.exists(file)) {
                    handleDelete(file);
                } else if (Files.isDirectory(file)) {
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
                return; // Success
            } catch (IOException e) {
                if (attempt == maxRetries) {
                    notifyError("Error processing event for " + file + ": " + e.getMessage());
                } else {
                    try {
                        Thread.sleep(150);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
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
            if (targetDir != null) {
                return targetDir.relativize(file.toAbsolutePath()).toString().replace('\\', '/');
            }
        } catch (Exception ignored) {}
        return file.getFileName() != null ? file.getFileName().toString() : file.toString();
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