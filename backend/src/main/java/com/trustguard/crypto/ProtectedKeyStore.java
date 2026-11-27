package com.trustguard.crypto;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.exception.IntegrityViolationException;
import com.trustguard.exception.ResourceNotFoundException;
import com.trustguard.recovery.FileDurabilityUtil;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;

/**
 * Isolated protected key store keeping private key material and symmetric wrapping keys
 * outside ordinary database columns. Database rows store only opaque key references.
 * <p>
 * Entries are always AES-256-GCM encrypted at rest (no plaintext fallback):
 * - Outside local/test profiles (e.g. prod), TRUSTGUARD_KEYSTORE_MASTER_KEY (>= 32 bytes) is strictly required.
 * - In local/test profiles without TRUSTGUARD_KEYSTORE_MASTER_KEY, a dedicated 0600 local KEK file
 *   ({@code <keystore>.kek}) is atomically initialized once and loaded strictly on restart (failing closed if
 *   missing for an existing keystore, corrupted, or unusable).
 * <p>
 * Limitation: When relying on the local KEK file, both the keystore and {@code .kek} file reside in the same
 * host directory under OS {@code 0600} isolation; an adversary who compromises the entire local directory or
 * runs as the same OS user can read both files. Production deployments must supply {@code TRUSTGUARD_KEYSTORE_MASTER_KEY}
 * from an external secret manager or HSM.
 */
@Component
public class ProtectedKeyStore {

    private static final String PREFIX = "keystore://";
    private static final String GCM_PREFIX = "gcm-v1:";
    private static final String SESSION_HMAC_KEY_ID = "session-binding-hmac-key";
    private static final String EPHEMERAL_PREFIX = "eph-";
    private static final String EPHEMERAL_SUFFIX = "-priv";
    private static final String JWT_HMAC_KEY_ID = "jwt-hmac-signing-key";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int MIN_MASTER_KEY_BYTES = 32;
    private static final int LOCAL_KEK_BYTES = 32;
    private static final ConcurrentHashMap<Path, ReentrantLock> KEK_PATH_LOCKS = new ConcurrentHashMap<>();

    private final Path keystorePath;
    private final Path localKekPath;
    private final Environment environment;
    private final String configuredMasterKey;
    private final ObjectMapper mapper = new ObjectMapper();
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, String> entries = new ConcurrentHashMap<>();
    private byte[] masterKey32;
    private byte[] rootMaterial;

    public ProtectedKeyStore(String path) {
        this(path, null, "");
    }

    @Autowired
    public ProtectedKeyStore(
            @Value("${trustguard.keystore.path:./data/trustguard-keystore.json}") String path,
            Environment environment,
            @Value("${trustguard.keystore.master-key:${TRUSTGUARD_KEYSTORE_MASTER_KEY:}}") String configuredMasterKey
    ) {
        this.keystorePath = Path.of(path).toAbsolutePath().normalize();
        this.localKekPath = this.keystorePath.resolveSibling(this.keystorePath.getFileName().toString() + ".kek");
        this.environment = environment;
        this.configuredMasterKey = configuredMasterKey;
    }

    @PostConstruct
    public synchronized void init() {
        clearSensitiveKeyMaterial();
        boolean devOrTest = isDevOrTestProfile();
        if (configuredMasterKey != null && !configuredMasterKey.isBlank()) {
            byte[] raw = parseConfiguredMasterKeyMaterial(configuredMasterKey, true);
            this.rootMaterial = raw;
            this.masterKey32 = deriveKeyFromMaterial(raw);
        } else if (!devOrTest) {
            throw new IllegalStateException(
                    "TRUSTGUARD_KEYSTORE_MASTER_KEY (trustguard.keystore.master-key) must be configured "
                            + "with at least " + MIN_MASTER_KEY_BYTES + " bytes outside local/test profiles"
            );
        } else {
            byte[] raw = loadOrInitializeLocalKekRaw();
            this.rootMaterial = raw;
            this.masterKey32 = deriveKeyFromMaterial(raw);
        }

        try {
            if (keystorePath.getParent() != null) {
                Files.createDirectories(keystorePath.getParent());
            }
            if (Files.exists(keystorePath)) {
                try {
                    loadEntriesFromDiskUnlocked();
                } catch (RuntimeException ex) {
                    if (hasPendingRestoreJournals()) {
                        // Defer loading broken keystore file until pre-HTTP StartupRecoveryLifecycle reconciles journal
                        entries.clear();
                    } else {
                        throw ex;
                    }
                }
            } else if (hasPendingRestoreJournals()) {
                // Defer creating an empty keystore file until StartupRecoveryLifecycle reconciles pending restore journals
                entries.clear();
            } else {
                persist();
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize protected key store", e);
        }
    }

    @PreDestroy
    public synchronized void destroy() {
        clearSensitiveKeyMaterial();
    }

    private void clearSensitiveKeyMaterial() {
        if (masterKey32 != null) {
            Arrays.fill(masterKey32, (byte) 0);
            masterKey32 = null;
        }
        if (rootMaterial != null) {
            Arrays.fill(rootMaterial, (byte) 0);
            rootMaterial = null;
        }
    }

    public Path getKeystorePath() {
        return keystorePath;
    }

    public Path getLocalKekPath() {
        return localKekPath;
    }

    public Path getBackupsDirectory() {
        Path parent = keystorePath.getParent() != null ? keystorePath.getParent() : Path.of(".");
        return parent.resolve("backups").toAbsolutePath().normalize();
    }

    public Path getRecoveryDirectory() {
        Path parent = keystorePath.getParent() != null ? keystorePath.getParent() : Path.of(".");
        return parent.resolve("recovery").toAbsolutePath().normalize();
    }

    private byte[] loadOrInitializeLocalKekRaw() {
        ReentrantLock jvmLock = KEK_PATH_LOCKS.computeIfAbsent(localKekPath, k -> new ReentrantLock());
        jvmLock.lock();
        try {
            Path parent = localKekPath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Path lockPath = localKekPath.resolveSibling(localKekPath.getFileName().toString() + ".lock");
            try (FileChannel lockChannel = FileChannel.open(
                    lockPath,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE
            ); FileLock ignored = lockChannel.lock()) {
                enforceOwnerOnlyPermissions(lockPath);

                if (Files.isSymbolicLink(localKekPath) || Files.exists(localKekPath)) {
                    return loadExistingLocalKekRaw();
                }

                // Never silently generate a replacement KEK if the keystore already exists!
                if (Files.isSymbolicLink(keystorePath) || Files.exists(keystorePath)) {
                    throw new IllegalStateException(
                            "Local keystore KEK file is missing for existing keystore: " + localKekPath
                                    + " (failing closed without generating replacement)"
                    );
                }

                byte[] rawKek = new byte[LOCAL_KEK_BYTES];
                secureRandom.nextBytes(rawKek);
                writeLocalKekAtomicallyExclusive(rawKek);
                return rawKek;
            }
        } catch (IllegalStateException e) {
            throw e;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize local keystore KEK", e);
        } finally {
            jvmLock.unlock();
        }
    }

    private byte[] loadExistingLocalKekRaw() throws IOException {
        if (Files.isSymbolicLink(localKekPath) || !Files.isRegularFile(localKekPath)) {
            throw new IllegalStateException("Local keystore KEK path is invalid or a symlink: " + localKekPath);
        }
        byte[] rawKek = Files.readAllBytes(localKekPath);
        if (rawKek.length != LOCAL_KEK_BYTES) {
            Arrays.fill(rawKek, (byte) 0);
            throw new IllegalStateException(
                    "Corrupted local keystore KEK length (" + rawKek.length + " bytes, expected " + LOCAL_KEK_BYTES + ")"
            );
        }
        boolean allZero = true;
        for (byte b : rawKek) {
            if (b != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            Arrays.fill(rawKek, (byte) 0);
            throw new IllegalStateException("Corrupted all-zero local keystore KEK: " + localKekPath);
        }
        return rawKek;
    }

    private void writeLocalKekAtomicallyExclusive(byte[] rawKek) throws IOException {
        Path parent = localKekPath.getParent();
        Path temp = Files.createTempFile(parent, ".tg-kek-", ".tmp");
        try {
            enforceOwnerOnlyPermissions(temp);
            try (FileChannel ch = FileChannel.open(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.wrap(rawKek);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            try {
                // Atomic exclusive link creation ensures an existing KEK can never be overwritten
                Files.createLink(localKekPath, temp);
            } catch (FileAlreadyExistsException ex) {
                throw new IllegalStateException("Concurrent local KEK already exists; refusing overwrite", ex);
            } catch (UnsupportedOperationException ex) {
                try (FileChannel ch = FileChannel.open(localKekPath, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                    ByteBuffer buf = ByteBuffer.wrap(rawKek);
                    while (buf.hasRemaining()) {
                        ch.write(buf);
                    }
                    ch.force(true);
                }
            }
            enforceOwnerOnlyPermissions(localKekPath);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    public synchronized boolean isMasterKeyEncryptionActive() {
        return masterKey32 != null;
    }

    public synchronized String storeSecret(String keyId, byte[] rawBytes) {
        entries.put(keyId, encodeEntry(keyId, rawBytes));
        persist();
        return PREFIX + keyId;
    }

    public synchronized byte[] loadSecret(String keyReference) {
        String keyId = stripPrefix(keyReference);
        String encoded = entries.get(keyId);
        if (encoded == null) {
            throw new ResourceNotFoundException("Key material not found in protected keystore for reference");
        }
        return decodeEntry(keyId, encoded);
    }

    public synchronized byte[] consumeAndErase(String keyReference) {
        String keyId = stripPrefix(keyReference);
        String encoded = entries.remove(keyId);
        if (encoded == null) {
            throw new ResourceNotFoundException("Ephemeral key already erased or missing");
        }
        persist();
        return decodeEntry(keyId, encoded);
    }

    public synchronized boolean eraseIfPresent(String keyReference) {
        String keyId = stripPrefix(keyReference);
        String removed = entries.remove(keyId);
        if (removed == null) {
            return false;
        }
        persist();
        return true;
    }

    public synchronized java.util.List<String> listKeyIdsWithPrefix(String prefix) {
        return entries.keySet().stream()
                .filter(k -> prefix == null || k.startsWith(prefix))
                .sorted()
                .toList();
    }

    public synchronized boolean contains(String keyReference) {
        return entries.containsKey(stripPrefix(keyReference));
    }

    public synchronized byte[] getOrCreateJwtSigningSecret(String configuredSecret) {
        if (configuredSecret != null && !configuredSecret.isBlank()) {
            byte[] raw = configuredSecret.getBytes(StandardCharsets.UTF_8);
            if (raw.length >= 32) {
                return raw;
            }
        }
        String keyId = "jwt-hmac-signing-key";
        if (!entries.containsKey(keyId)) {
            byte[] randomKey = new byte[48];
            secureRandom.nextBytes(randomKey);
            try {
                entries.put(keyId, encodeEntry(keyId, randomKey));
                persist();
            } finally {
                Arrays.fill(randomKey, (byte) 0);
            }
        }
        return decodeEntry(keyId, entries.get(keyId));
    }

    public synchronized Optional<byte[]> loadJwtSigningSecretIfPresent() {
        return loadKeyIfPresent(JWT_HMAC_KEY_ID);
    }

    public synchronized byte[] getOrCreateSessionBindingHmacKey() {
        return getOrCreateRandomHmacKey(SESSION_HMAC_KEY_ID, 32);
    }

    public synchronized Optional<byte[]> loadSessionBindingHmacKeyIfPresent() {
        return loadKeyIfPresent(SESSION_HMAC_KEY_ID);
    }

    private Optional<byte[]> loadKeyIfPresent(String keyId) {
        String encoded = entries.get(keyId);
        if (encoded == null || encoded.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(decodeEntry(keyId, encoded));
    }

    private byte[] getOrCreateRandomHmacKey(String keyId, int numBytes) {
        if (!entries.containsKey(keyId)) {
            byte[] randomKey = new byte[numBytes];
            secureRandom.nextBytes(randomKey);
            try {
                entries.put(keyId, encodeEntry(keyId, randomKey));
                persist();
            } finally {
                Arrays.fill(randomKey, (byte) 0);
            }
        }
        return decodeEntry(keyId, entries.get(keyId));
    }

    public synchronized void clearForTest() {
        entries.clear();
        persist();
    }

    private boolean isDevOrTestProfile() {
        if (environment == null) {
            return false;
        }
        return Arrays.stream(environment.getActiveProfiles())
                .anyMatch(p -> "local".equalsIgnoreCase(p) || "test".equalsIgnoreCase(p));
    }

    /**
     * Derives an independent HKDF-SHA-256 domain-separated key from the keystore root secret material
     * ({@code TRUSTGUARD_KEYSTORE_MASTER_KEY} or local {@code .kek}), without exposing either the raw root
     * secret or the AES-256-GCM keystore wrapping key.
     */
    public synchronized Optional<byte[]> deriveRootDomainKey(byte[] salt, byte[] info, int outLengthBytes) {
        if (rootMaterial == null || rootMaterial.length < MIN_MASTER_KEY_BYTES) {
            return Optional.empty();
        }
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(rootMaterial, salt, info));
        byte[] okm = new byte[outLengthBytes];
        hkdf.generateBytes(okm, 0, outLengthBytes);
        return Optional.of(okm);
    }

    public synchronized byte[] exportEncryptedSnapshotBytes(boolean excludeEphemeralKeys) {
        return exportEncryptedSnapshotBytes(excludeEphemeralKeys, null);
    }

    public synchronized byte[] exportEncryptedSnapshotBytes(
            boolean excludeEphemeralKeys,
            java.util.function.Predicate<String> keyIdFilter
    ) {
        TreeMap<String, String> snapshot = new TreeMap<>();
        for (Map.Entry<String, String> e : entries.entrySet()) {
            String keyId = e.getKey();
            if (excludeEphemeralKeys && keyId.startsWith(EPHEMERAL_PREFIX)) {
                continue;
            }
            if (keyIdFilter != null && !keyIdFilter.test(keyId)) {
                continue;
            }
            String value = e.getValue();
            if (value == null || !value.startsWith(GCM_PREFIX)) {
                throw new IllegalStateException("Refusing to export unencrypted keystore entry: " + keyId);
            }
            snapshot.put(keyId, value);
        }
        try {
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(snapshot);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to serialize encrypted keystore snapshot", ex);
        }
    }

    public synchronized void validateEncryptedSnapshotBytes(byte[] rawKeystoreBytes) {
        parseAndValidateEncryptedMap(rawKeystoreBytes, true);
    }

    /**
     * Decrypts all encrypted snapshot entries into temporary buffers, invokes {@code consumer}
     * strictly for validation without mutating live keystore state, and zeroizes all plaintext
     * byte arrays before returning.
     */
    public synchronized void withDecryptedSnapshotEntries(
            byte[] rawKeystoreBytes,
            java.util.function.Consumer<Map<String, byte[]>> consumer
    ) {
        Map<String, String> loaded;
        try {
            loaded = mapper.readValue(rawKeystoreBytes, new TypeReference<>() {});
        } catch (IOException ex) {
            throw new IntegrityViolationException("BACKUP_KEYSTORE_CORRUPT", "Protected keystore JSON is unreadable or malformed");
        }
        if (loaded == null) {
            throw new IntegrityViolationException("BACKUP_KEYSTORE_CORRUPT", "Protected keystore payload is empty");
        }
        TreeMap<String, byte[]> decrypted = new TreeMap<>();
        try {
            for (Map.Entry<String, String> entry : loaded.entrySet()) {
                String keyId = entry.getKey();
                if (keyId == null || keyId.isBlank()) {
                    throw new IntegrityViolationException("BACKUP_KEYSTORE_CORRUPT", "Protected keystore contains blank key identifier");
                }
                decrypted.put(keyId, decodeEntry(keyId, entry.getValue()));
            }
            consumer.accept(java.util.Collections.unmodifiableMap(decrypted));
        } finally {
            for (byte[] plain : decrypted.values()) {
                if (plain != null) {
                    Arrays.fill(plain, (byte) 0);
                }
            }
            decrypted.clear();
        }
    }

    public synchronized byte[] buildMergedKeystoreBytesForRestore(
            byte[] backupRawKeystoreBytes,
            Set<String> activePendingMessageIds
    ) {
        return buildMergedKeystoreBytesForRestore(backupRawKeystoreBytes, activePendingMessageIds, Set.of());
    }

    public synchronized byte[] buildMergedKeystoreBytesForRestore(
            byte[] backupRawKeystoreBytes,
            Set<String> activePendingMessageIds,
            Set<String> preserveNewerLiveKeyIds
    ) {
        Map<String, String> backupEntries = parseAndValidateEncryptedMap(backupRawKeystoreBytes, true);
        TreeMap<String, String> merged = new TreeMap<>();

        // Start from live entries if readable/valid so newer keys, newer devices, JWT/session HMAC secrets,
        // and valid active pending-message ephemeral keys are retained.
        for (Map.Entry<String, String> live : entries.entrySet()) {
            String keyId = live.getKey();
            String val = live.getValue();
            if (val == null || !val.startsWith(GCM_PREFIX)) {
                continue;
            }
            if (keyId.startsWith(EPHEMERAL_PREFIX)) {
                if (isActiveEphemeralKey(keyId, activePendingMessageIds)) {
                    merged.put(keyId, val);
                }
                continue;
            }
            merged.put(keyId, val);
        }

        // Apply verified backup entries for backed-up key material, never re-introducing consumed ephemeral keys
        // or overwriting protected newer live keys.
        for (Map.Entry<String, String> bak : backupEntries.entrySet()) {
            String keyId = bak.getKey();
            if (keyId.startsWith(EPHEMERAL_PREFIX)) {
                continue;
            }
            if (preserveNewerLiveKeyIds != null && preserveNewerLiveKeyIds.contains(keyId) && merged.containsKey(keyId)) {
                continue;
            }
            if ((JWT_HMAC_KEY_ID.equals(keyId) || SESSION_HMAC_KEY_ID.equals(keyId)) && merged.containsKey(keyId)) {
                continue;
            }
            merged.put(keyId, bak.getValue());
        }

        try {
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(merged);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to serialize staged keystore restore snapshot", ex);
        }
    }

    public synchronized void reloadFromDisk() {
        try {
            if (!Files.isRegularFile(keystorePath)) {
                throw new IllegalStateException("Cannot reload keystore: file does not exist at " + keystorePath);
            }
            loadEntriesFromDiskUnlocked();
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to reload protected key store from disk", ex);
        }
    }

    /**
     * Clears in-memory keystore entries strictly when the live keystore file is verified absent
     * on disk (e.g., rolling back a restore whose pre-restore keystore did not exist).
     */
    public synchronized void clearEntriesWithoutLiveFile() {
        if (Files.exists(keystorePath)) {
            throw new IllegalStateException("Refusing to clear in-memory keystore while live file exists at " + keystorePath);
        }
        entries.clear();
    }

    public synchronized Optional<byte[]> readLiveKeystoreRawBytesIfPresent() {
        try {
            if (Files.isRegularFile(keystorePath)) {
                return Optional.of(Files.readAllBytes(keystorePath));
            }
            return Optional.empty();
        } catch (IOException ex) {
            throw new IllegalStateException("Failed reading live keystore bytes", ex);
        }
    }

    private void loadEntriesFromDiskUnlocked() throws IOException {
        byte[] raw = Files.readAllBytes(keystorePath);
        Map<String, String> parsed = parseAndValidateEncryptedMap(raw, false);
        entries.clear();
        entries.putAll(parsed);
    }

    private Map<String, String> parseAndValidateEncryptedMap(byte[] rawBytes, boolean verifyDecrypt) {
        Map<String, String> loaded;
        try {
            loaded = mapper.readValue(rawBytes, new TypeReference<>() {});
        } catch (IOException ex) {
            throw new IntegrityViolationException("BACKUP_KEYSTORE_CORRUPT", "Protected keystore JSON is unreadable or malformed");
        }
        if (loaded == null) {
            throw new IntegrityViolationException("BACKUP_KEYSTORE_CORRUPT", "Protected keystore payload is empty");
        }
        TreeMap<String, String> validated = new TreeMap<>();
        for (Map.Entry<String, String> entry : loaded.entrySet()) {
            String keyId = entry.getKey();
            String value = entry.getValue();
            if (verifyDecrypt) {
                byte[] plain = decodeEntry(keyId, value);
                Arrays.fill(plain, (byte) 0);
            }
            validated.put(keyId, value);
        }
        return validated;
    }

    private boolean isActiveEphemeralKey(String keyId, Set<String> activePendingMessageIds) {
        if (activePendingMessageIds == null || !keyId.startsWith(EPHEMERAL_PREFIX)) {
            return false;
        }
        String messageId = keyId.endsWith(EPHEMERAL_SUFFIX)
                ? keyId.substring(EPHEMERAL_PREFIX.length(), keyId.length() - EPHEMERAL_SUFFIX.length())
                : keyId.substring(EPHEMERAL_PREFIX.length());
        return activePendingMessageIds.contains(messageId);
    }

    private boolean hasPendingRestoreJournals() throws IOException {
        Path recoveryDir = getRecoveryDirectory();
        if (Files.notExists(recoveryDir)) {
            return false;
        }
        if (Files.isSymbolicLink(recoveryDir) || !Files.isDirectory(recoveryDir)) {
            throw new IOException("Recovery directory path is invalid, inaccessible, or not a directory: " + recoveryDir);
        }
        try (Stream<Path> files = Files.list(recoveryDir)) {
            return files.anyMatch(p -> p.getFileName().toString().endsWith(".journal.json"));
        }
    }

    private byte[] parseConfiguredMasterKeyMaterial(String secret, boolean required) {
        if (secret == null || secret.isBlank()) {
            if (required) {
                throw new IllegalStateException(
                        "TRUSTGUARD_KEYSTORE_MASTER_KEY (trustguard.keystore.master-key) must be configured "
                                + "with at least 32 bytes outside local/test profiles"
                );
            }
            return null;
        }
        String trimmed = secret.trim();
        byte[] utf8 = trimmed.getBytes(StandardCharsets.UTF_8);
        byte[] material = null;
        try {
            byte[] decoded = Base64.getDecoder().decode(trimmed);
            if (decoded.length >= MIN_MASTER_KEY_BYTES) {
                material = decoded;
            }
        } catch (IllegalArgumentException ignored) {
            // Treat as UTF-8 passphrase when not Base64
        }
        if (material == null) {
            if (utf8.length < MIN_MASTER_KEY_BYTES) {
                Arrays.fill(utf8, (byte) 0);
                throw new IllegalStateException(
                        "TRUSTGUARD_KEYSTORE_MASTER_KEY must provide at least " + MIN_MASTER_KEY_BYTES + " bytes"
                );
            }
            material = utf8;
        } else {
            Arrays.fill(utf8, (byte) 0);
        }
        return material;
    }

    private byte[] deriveKeyFromMaterial(byte[] material) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update("trustguard-keystore-kek-v1|".getBytes(StandardCharsets.UTF_8));
            return sha256.digest(material);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to derive keystore master encryption key", e);
        }
    }

    private String encodeEntry(String keyId, byte[] rawBytes) {
        if (masterKey32 == null) {
            throw new IllegalStateException("Keystore encryption key is not initialized; plaintext storage is disabled");
        }
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(masterKey32, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(("tg-ks-v1|" + keyId).getBytes(StandardCharsets.UTF_8));
            byte[] ct = cipher.doFinal(rawBytes);
            return GCM_PREFIX + Base64.getEncoder().encodeToString(iv) + ":" + Base64.getEncoder().encodeToString(ct);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to encrypt keystore entry", e);
        }
    }

    private byte[] decodeEntry(String keyId, String stored) {
        if (masterKey32 == null) {
            throw new IllegalStateException("Keystore encryption key is not initialized");
        }
        if (stored == null || !stored.startsWith(GCM_PREFIX)) {
            throw new IllegalStateException("Plaintext keystore entry rejected: AES-256-GCM encryption is required");
        }
        String[] parts = stored.substring(GCM_PREFIX.length()).split(":", 2);
        if (parts.length != 2) {
            throw new IllegalStateException("Corrupt encrypted keystore entry format");
        }
        try {
            byte[] iv = Base64.getDecoder().decode(parts[0]);
            byte[] ct = Base64.getDecoder().decode(parts[1]);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(masterKey32, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(("tg-ks-v1|" + keyId).getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(ct);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to decrypt keystore entry (invalid master key, KEK, or tampered entry)", e);
        }
    }

    private String stripPrefix(String keyReference) {
        if (keyReference != null && keyReference.startsWith(PREFIX)) {
            return keyReference.substring(PREFIX.length());
        }
        return keyReference;
    }

    private void enforceOwnerOnlyPermissions(Path path) throws IOException {
        FileDurabilityUtil.enforceOwnerOnlyPermissions(path);
    }

    private void persist() {
        try {
            byte[] serialized = mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(entries);
            FileDurabilityUtil.writeBytesAtomicallyDurable(keystorePath, serialized);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to persist protected key store", e);
        }
    }
}
