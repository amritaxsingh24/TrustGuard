package com.trustguard.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.crypto.ProtectedKeyStore;
import com.trustguard.recovery.FileDurabilityUtil;
import com.trustguard.util.CanonicalJsonUtil;
import com.trustguard.util.HashUtil;
import jakarta.annotation.PostConstruct;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Persists and verifies HMAC-SHA-256 authenticated audit chain-head checkpoints and
 * write-ahead pending intents strictly outside the primary SQL database.
 */
@Service
public class AuditCheckpointService {

    private static final Logger log = LoggerFactory.getLogger(AuditCheckpointService.class);

    public static final String CHECKPOINT_FORMAT_V1 = "tg-audit-chk-v1";
    public static final String PENDING_FORMAT_V1 = "tg-audit-pending-v1";
    public static final String CHECKPOINT_FILE_NAME = "audit-checkpoint.json";
    public static final String PENDING_FILE_NAME = "audit-checkpoint.pending.json";
    public static final String AUTH_MODE_ROOT_V1 = "hkdf-audit-root-v1";
    public static final String AUTH_MODE_EXTERNAL_V1 = "hkdf-audit-external-v1";

    private static final int MIN_SECRET_BYTES = 32;
    private static final byte[] HKDF_SALT_V1 = "trustguard-audit-checkpoint-salt-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] HKDF_INFO_ROOT_V1 = "trustguard-audit-checkpoint-hmac-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] HKDF_INFO_EXTERNAL_V1 = "trustguard-audit-checkpoint-external-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] KEY_ID_LABEL_V1 = "trustguard-audit-checkpoint-key-id-v1".getBytes(StandardCharsets.UTF_8);
    private static final HexFormat HEX = HexFormat.of();

    public record FinalizedCheckpoint(
            String formatVersion,
            long checkpointSeq,
            String checkpointEventId,
            String checkpointHash,
            String authMode,
            String authKeyId,
            String updatedAt,
            String hmacSha256
    ) {
    }

    public record PendingIntent(
            String formatVersion,
            long baseSeq,
            String baseHash,
            long pendingSeq,
            String pendingEventId,
            String pendingHash,
            String authMode,
            String authKeyId,
            String updatedAt,
            String hmacSha256
    ) {
    }

    public record DerivedAuditKey(String authMode, String authKeyId, byte[] key32) implements AutoCloseable {
        @Override
        public void close() {
            if (key32 != null) {
                Arrays.fill(key32, (byte) 0);
            }
        }
    }

    private final ProtectedKeyStore keyStore;
    private final ObjectMapper objectMapper;
    private final Path checkpointDirectory;
    private final String configuredAnchorKey;

    @Autowired
    public AuditCheckpointService(
            ProtectedKeyStore keyStore,
            ObjectMapper objectMapper,
            @Value("${trustguard.audit.checkpoint-dir:${TRUSTGUARD_AUDIT_CHECKPOINT_DIR:}}") String configuredCheckpointDir,
            @Value("${trustguard.audit.anchor-key:${TRUSTGUARD_AUDIT_ANCHOR_KEY:}}") String configuredAnchorKey
    ) {
        this.keyStore = keyStore;
        this.objectMapper = objectMapper;
        this.checkpointDirectory = resolveCheckpointDirectory(keyStore, configuredCheckpointDir);
        this.configuredAnchorKey = configuredAnchorKey != null ? configuredAnchorKey.trim() : "";
    }

    private static Path resolveCheckpointDirectory(ProtectedKeyStore keyStore, String configuredDir) {
        if (configuredDir != null && !configuredDir.isBlank()) {
            return Path.of(configuredDir.trim()).toAbsolutePath().normalize();
        }
        Path ksPath = keyStore.getKeystorePath();
        Path parent = ksPath != null && ksPath.getParent() != null ? ksPath.getParent() : Path.of("./data");
        String ksName = ksPath != null && ksPath.getFileName() != null ? ksPath.getFileName().toString() : "trustguard";
        return parent.resolve("audit-" + ksName).toAbsolutePath().normalize();
    }

    @PostConstruct
    public void validateConfiguration() {
        if (!configuredAnchorKey.isBlank()) {
            byte[] raw = decodeEncodedSecret(configuredAnchorKey);
            Arrays.fill(raw, (byte) 0);
        }
    }

    public Path getCheckpointPath() {
        return checkpointDirectory.resolve(CHECKPOINT_FILE_NAME);
    }

    public Path getPendingIntentPath() {
        return checkpointDirectory.resolve(PENDING_FILE_NAME);
    }

    public PendingIntent writePendingIntent(
            long baseSeq,
            String baseHash,
            long pendingSeq,
            String pendingEventId,
            String pendingHash
    ) throws IOException {
        try (DerivedAuditKey key = activeSigningKey()) {
            String updatedAt = Instant.now().toString();
            String payloadJson = canonicalPendingPayload(
                    PENDING_FORMAT_V1,
                    baseSeq,
                    baseHash,
                    pendingSeq,
                    pendingEventId,
                    pendingHash,
                    key.authMode(),
                    key.authKeyId(),
                    updatedAt
            );
            String hmac = HashUtil.hmacSha256Hex(key.key32(), payloadJson.getBytes(StandardCharsets.UTF_8));
            PendingIntent pending = new PendingIntent(
                    PENDING_FORMAT_V1,
                    baseSeq,
                    baseHash,
                    pendingSeq,
                    pendingEventId,
                    pendingHash,
                    key.authMode(),
                    key.authKeyId(),
                    updatedAt,
                    hmac
            );
            byte[] bytes = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(pending);
            FileDurabilityUtil.writeBytesAtomicallyDurable(getPendingIntentPath(), bytes);
            return pending;
        }
    }

    public FinalizedCheckpoint writeFinalizedCheckpoint(
            long checkpointSeq,
            String checkpointEventId,
            String checkpointHash
    ) throws IOException {
        try (DerivedAuditKey key = activeSigningKey()) {
            String updatedAt = Instant.now().toString();
            String payloadJson = canonicalCheckpointPayload(
                    CHECKPOINT_FORMAT_V1,
                    checkpointSeq,
                    checkpointEventId,
                    checkpointHash,
                    key.authMode(),
                    key.authKeyId(),
                    updatedAt
            );
            String hmac = HashUtil.hmacSha256Hex(key.key32(), payloadJson.getBytes(StandardCharsets.UTF_8));
            FinalizedCheckpoint checkpoint = new FinalizedCheckpoint(
                    CHECKPOINT_FORMAT_V1,
                    checkpointSeq,
                    checkpointEventId,
                    checkpointHash,
                    key.authMode(),
                    key.authKeyId(),
                    updatedAt,
                    hmac
            );
            byte[] bytes = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(checkpoint);
            FileDurabilityUtil.writeBytesAtomicallyDurable(getCheckpointPath(), bytes);
            return checkpoint;
        }
    }

    public void deletePendingIntentIfPresent() {
        try {
            Path pendingPath = getPendingIntentPath();
            if (Files.deleteIfExists(pendingPath)) {
                FileDurabilityUtil.fsyncDirectory(pendingPath.getParent());
            }
        } catch (IOException ex) {
            log.warn("Unable to remove finalized audit pending intent artifact", ex);
        }
    }

    public Optional<FinalizedCheckpoint> readVerifiedCheckpoint() {
        Path path = getCheckpointPath();
        if (Files.isSymbolicLink(path)) {
            throw new AuditArtifactTamperedException("Audit checkpoint artifact is invalid");
        }
        if (!Files.exists(path)) {
            return Optional.empty();
        }
        if (!Files.isRegularFile(path)) {
            throw new AuditArtifactTamperedException("Audit checkpoint artifact is invalid");
        }
        FinalizedCheckpoint parsed;
        try {
            parsed = objectMapper.readValue(Files.readAllBytes(path), FinalizedCheckpoint.class);
        } catch (IOException ex) {
            throw new AuditArtifactTamperedException("Audit checkpoint artifact could not be parsed");
        }
        if (parsed == null
                || !CHECKPOINT_FORMAT_V1.equals(parsed.formatVersion())
                || parsed.checkpointSeq() < 1L
                || isBlank(parsed.checkpointEventId())
                || isBlank(parsed.checkpointHash())
                || isBlank(parsed.authMode())
                || isBlank(parsed.authKeyId())
                || isBlank(parsed.updatedAt())
                || isBlank(parsed.hmacSha256())) {
            throw new AuditArtifactTamperedException("Audit checkpoint artifact is incomplete or malformed");
        }
        try (DerivedAuditKey key = activeSigningKey()) {
            if (!HashUtil.constantTimeEquals(key.authMode(), parsed.authMode())
                    || !HashUtil.constantTimeEquals(key.authKeyId(), parsed.authKeyId())) {
                throw new AuditArtifactTamperedException("Audit checkpoint key identity mismatch");
            }
            String payloadJson = canonicalCheckpointPayload(
                    parsed.formatVersion(),
                    parsed.checkpointSeq(),
                    parsed.checkpointEventId(),
                    parsed.checkpointHash(),
                    parsed.authMode(),
                    parsed.authKeyId(),
                    parsed.updatedAt()
            );
            String expectedHmac = HashUtil.hmacSha256Hex(key.key32(), payloadJson.getBytes(StandardCharsets.UTF_8));
            if (!HashUtil.constantTimeEquals(expectedHmac, parsed.hmacSha256())) {
                throw new AuditArtifactTamperedException("Audit checkpoint HMAC verification failed");
            }
        }
        return Optional.of(parsed);
    }

    public Optional<PendingIntent> readVerifiedPendingIntent() {
        Path path = getPendingIntentPath();
        if (Files.isSymbolicLink(path)) {
            throw new AuditArtifactTamperedException("Audit pending intent artifact is invalid");
        }
        if (!Files.exists(path)) {
            return Optional.empty();
        }
        if (!Files.isRegularFile(path)) {
            throw new AuditArtifactTamperedException("Audit pending intent artifact is invalid");
        }
        PendingIntent parsed;
        try {
            parsed = objectMapper.readValue(Files.readAllBytes(path), PendingIntent.class);
        } catch (IOException ex) {
            throw new AuditArtifactTamperedException("Audit pending intent artifact could not be parsed");
        }
        if (parsed == null
                || !PENDING_FORMAT_V1.equals(parsed.formatVersion())
                || parsed.baseSeq() < 0L
                || parsed.pendingSeq() != parsed.baseSeq() + 1L
                || isBlank(parsed.baseHash())
                || isBlank(parsed.pendingEventId())
                || isBlank(parsed.pendingHash())
                || isBlank(parsed.authMode())
                || isBlank(parsed.authKeyId())
                || isBlank(parsed.updatedAt())
                || isBlank(parsed.hmacSha256())) {
            throw new AuditArtifactTamperedException("Audit pending intent artifact is incomplete or malformed");
        }
        try (DerivedAuditKey key = activeSigningKey()) {
            if (!HashUtil.constantTimeEquals(key.authMode(), parsed.authMode())
                    || !HashUtil.constantTimeEquals(key.authKeyId(), parsed.authKeyId())) {
                throw new AuditArtifactTamperedException("Audit pending intent key identity mismatch");
            }
            String payloadJson = canonicalPendingPayload(
                    parsed.formatVersion(),
                    parsed.baseSeq(),
                    parsed.baseHash(),
                    parsed.pendingSeq(),
                    parsed.pendingEventId(),
                    parsed.pendingHash(),
                    parsed.authMode(),
                    parsed.authKeyId(),
                    parsed.updatedAt()
            );
            String expectedHmac = HashUtil.hmacSha256Hex(key.key32(), payloadJson.getBytes(StandardCharsets.UTF_8));
            if (!HashUtil.constantTimeEquals(expectedHmac, parsed.hmacSha256())) {
                throw new AuditArtifactTamperedException("Audit pending intent HMAC verification failed");
            }
        }
        return Optional.of(parsed);
    }

    private DerivedAuditKey activeSigningKey() {
        if (!configuredAnchorKey.isBlank()) {
            byte[] ikm = decodeEncodedSecret(configuredAnchorKey);
            try {
                HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
                hkdf.init(new HKDFParameters(ikm, HKDF_SALT_V1, HKDF_INFO_EXTERNAL_V1));
                byte[] key32 = new byte[32];
                hkdf.generateBytes(key32, 0, 32);
                return new DerivedAuditKey(AUTH_MODE_EXTERNAL_V1, compute128BitKeyId(key32), key32);
            } finally {
                Arrays.fill(ikm, (byte) 0);
            }
        }
        Optional<byte[]> derived = keyStore.deriveRootDomainKey(HKDF_SALT_V1, HKDF_INFO_ROOT_V1, 32);
        if (derived.isEmpty()) {
            throw new IllegalStateException("Audit checkpoint HMAC root key material is not initialized");
        }
        byte[] key32 = derived.get();
        return new DerivedAuditKey(AUTH_MODE_ROOT_V1, compute128BitKeyId(key32), key32);
    }

    private static String compute128BitKeyId(byte[] key32) {
        String full = HashUtil.hmacSha256Hex(key32, KEY_ID_LABEL_V1);
        return full.substring(0, 32);
    }

    private static byte[] decodeEncodedSecret(String rawSpec) {
        int colon = rawSpec.indexOf(':');
        if (colon <= 0) {
            throw new IllegalStateException(
                    "trustguard.audit.anchor-key must use explicit encoding prefix b64:<...>, hex:<...>, or utf8:<...>"
            );
        }
        String enc = rawSpec.substring(0, colon).trim().toLowerCase();
        String val = rawSpec.substring(colon + 1);
        byte[] decoded = switch (enc) {
            case "b64" -> Base64.getDecoder().decode(val.trim());
            case "hex" -> HEX.parseHex(val.trim());
            case "utf8" -> val.getBytes(StandardCharsets.UTF_8);
            default -> throw new IllegalStateException("Unsupported trustguard.audit.anchor-key encoding: " + enc);
        };
        if (decoded.length < MIN_SECRET_BYTES) {
            Arrays.fill(decoded, (byte) 0);
            throw new IllegalStateException("trustguard.audit.anchor-key must decode to at least " + MIN_SECRET_BYTES + " bytes");
        }
        return decoded;
    }

    private static String canonicalCheckpointPayload(
            String formatVersion,
            long checkpointSeq,
            String checkpointEventId,
            String checkpointHash,
            String authMode,
            String authKeyId,
            String updatedAt
    ) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("authKeyId", authKeyId);
        m.put("authMode", authMode);
        m.put("checkpointEventId", checkpointEventId);
        m.put("checkpointHash", checkpointHash);
        m.put("checkpointSeq", checkpointSeq);
        m.put("formatVersion", formatVersion);
        m.put("updatedAt", updatedAt);
        return CanonicalJsonUtil.toCanonicalJson(m);
    }

    private static String canonicalPendingPayload(
            String formatVersion,
            long baseSeq,
            String baseHash,
            long pendingSeq,
            String pendingEventId,
            String pendingHash,
            String authMode,
            String authKeyId,
            String updatedAt
    ) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("authKeyId", authKeyId);
        m.put("authMode", authMode);
        m.put("baseHash", baseHash);
        m.put("baseSeq", baseSeq);
        m.put("formatVersion", formatVersion);
        m.put("pendingEventId", pendingEventId);
        m.put("pendingHash", pendingHash);
        m.put("pendingSeq", pendingSeq);
        m.put("updatedAt", updatedAt);
        return CanonicalJsonUtil.toCanonicalJson(m);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public static class AuditArtifactTamperedException extends RuntimeException {
        public AuditArtifactTamperedException(String message) {
            super(message);
        }
    }
}
