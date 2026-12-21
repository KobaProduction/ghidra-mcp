package com.xebyte.headless;

import generic.util.FileLocker;
import generic.util.LockFactory;
import ghidra.framework.model.ProjectLocator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** Rename a closed local project in place. Never force a Ghidra lock or replace a target. */
final class ProjectRename {
    private ProjectRename() {}

    private static ProjectLocator locator(Path parent, String name) throws IOException {
        if (HeadlessPaths.validateFilename(name) != null || name.startsWith(".")
                || !name.equals(name.strip()) || name.contains(":")
                || name.codePoints().anyMatch(Character::isISOControl)
                || name.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 200
                || name.toLowerCase(Locale.ROOT).contains(".gpr")
                || name.toLowerCase(Locale.ROOT).contains(".rep")) {
            throw new IOException("Invalid project name");
        }
        ProjectLocator result = new ProjectLocator(parent.toString(), name);
        if (!result.getMarkerFile().toPath().equals(parent.resolve(name + ".gpr"))
                || !result.getProjectDir().toPath().equals(parent.resolve(name + ".rep"))) {
            throw new IOException("Invalid project locator");
        }
        return result;
    }

    private static void check(ProjectLocator from, ProjectLocator to) throws IOException {
        if (!Files.isRegularFile(from.getMarkerFile().toPath(), NOFOLLOW_LINKS)
                || !Files.isDirectory(from.getProjectDir().toPath(), NOFOLLOW_LINKS)) {
            throw new IOException("Incomplete or unsafe source project");
        }
        if (!Files.notExists(to.getMarkerFile().toPath(), NOFOLLOW_LINKS)
                || !Files.notExists(to.getProjectDir().toPath(), NOFOLLOW_LINKS)) {
            throw new IOException("Destination project already exists");
        }
    }

    private static FileLocker acquire(ProjectLocator loc) throws IOException {
        Path path = loc.getProjectLockFile().toPath();
        if (Files.isSymbolicLink(path) || Files.isSymbolicLink(Path.of(path + "~"))) {
            throw new IOException("Unsafe project lock");
        }
        FileLocker lock = LockFactory.createFileLocker(loc.getProjectLockFile());
        if (!lock.lock()) throw new IOException("Project is locked");
        return lock;
    }

    static synchronized Path rename(Path root, Path marker, String newName) throws IOException {
        Path parent = marker.getParent();
        if (parent == null || !marker.isAbsolute() || !parent.equals(parent.toRealPath())
                || !parent.startsWith(root.toRealPath()) || !marker.toString().endsWith(".gpr")) {
            throw new IOException("Expected an absolute project marker under the project root");
        }
        String filename = marker.getFileName().toString();
        ProjectLocator from = locator(parent, filename.substring(0, filename.length() - 4));
        ProjectLocator to = locator(parent, newName);
        check(from, to);
        FileLocker source = acquire(from);
        try {
            FileLocker destination = acquire(to);
            try {
                check(from, to);
                movePair(from, to);
                return to.getMarkerFile().toPath();
            } finally {
                destination.release();
            }
        } finally {
            source.release();
        }
    }

    // Publish the marker last. If it cannot be moved, restore the original repository.
    static void movePair(ProjectLocator from, ProjectLocator to) throws IOException {
        Path oldDir = from.getProjectDir().toPath();
        Path newDir = to.getProjectDir().toPath();
        Files.move(oldDir, newDir);
        try {
            Files.move(from.getMarkerFile().toPath(), to.getMarkerFile().toPath());
        } catch (IOException | RuntimeException failure) {
            try {
                Files.move(newDir, oldDir);
            } catch (IOException | RuntimeException rollback) {
                failure.addSuppressed(rollback);
                throw new IOException("Incomplete rename, inspect both project paths before retrying", failure);
            }
            throw failure;
        }
    }
}
