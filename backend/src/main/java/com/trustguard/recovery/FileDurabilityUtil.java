package com.trustguard.recovery;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;

/**
 * Shared atomic-write, 0600 POSIX permission, file force, and directory fsync utilities.
 */
public final class FileDurabilityUtil {

    private static final HexFormat HEX = HexFormat.of();

    private FileDurabilityUtil() {
    }

    public static void enforceOwnerOnlyPermissions(Path path) throws IOException {
        try {
            Set<PosixFilePermission> ownerOnly = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            );
            Files.setPosixFilePermissions(path, ownerOnly);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystems
        }
    }

    public static void writeBytesAtomicallyDurable(Path target, byte[] bytes) throws IOException {
        Path normalized = target.toAbsolutePath().normalize();
        Path parent = normalized.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path temp = Files.createTempFile(
                parent != null ? parent : Path.of("."),
                "." + normalized.getFileName().toString() + "-",
                ".tmp"
        );
        try {
            enforceOwnerOnlyPermissions(temp);
            try (FileChannel ch = FileChannel.open(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            enforceOwnerOnlyPermissions(temp);
            try {
                Files.move(temp, normalized, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(temp, normalized, StandardCopyOption.REPLACE_EXISTING);
            }
            enforceOwnerOnlyPermissions(normalized);
            fsyncDirectory(parent);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    public static void copyFileViaTempDurable(Path source, Path target) throws IOException {
        byte[] data = Files.readAllBytes(source);
        writeBytesAtomicallyDurable(target, data);
    }

    public static void fsyncDirectory(Path directory) {
        if (directory == null || !Files.isDirectory(directory)) {
            return;
        }
        try (FileChannel dirChannel = FileChannel.open(directory, StandardOpenOption.READ)) {
            dirChannel.force(true);
        } catch (IOException | UnsupportedOperationException ignored) {
            // Directory fsync via read-only FileChannel is unavailable on some OS/FS combinations (e.g., APFS/non-POSIX)
        }
    }

    public static String sha256Hex(Path file) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            try (InputStream in = Files.newInputStream(file)) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    digest.update(buf, 0, read);
                }
            }
            return HEX.formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
