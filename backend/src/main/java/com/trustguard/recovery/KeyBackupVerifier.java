package com.trustguard.recovery;

import com.trustguard.crypto.PostQuantumCryptoService;
import com.trustguard.crypto.ProtectedKeyStore;
import com.trustguard.util.HashUtil;
import jakarta.annotation.PostConstruct;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Cryptographically separated HKDF-SHA-256 backup authentication and verification key manager.
 * <p>
 * Key derivation operates strictly outside {@code keystore.json} so backup verification and restoration
 * remain possible even when the live keystore file is corrupted or lost.
 * <p>
 * Documented secret encodings:
 * <ul>
 *   <li><b>Active external backup key</b> ({@code trustguard.backup.auth-key} / {@code TRUSTGUARD_BACKUP_AUTH_KEY}):
 *       must use {@code &lt;encoding&gt;:&lt;value&gt;} where encoding is {@code b64}, {@code hex}, or {@code utf8},
 *       decoding to at least 32 bytes. Produces {@code authMode = "hkdf-external-v2"}. When unset, derives
 *       {@code authMode = "hkdf-root-v2"} from the keystore root secret ({@code TRUSTGUARD_KEYSTORE_MASTER_KEY} or
 *       {@code .kek}) with dedicated HKDF salt/info domain separation.</li>
 *   <li><b>Retired verification keys</b> ({@code trustguard.backup.verify-keys} / {@code TRUSTGUARD_BACKUP_VERIFY_KEYS}):
 *       comma-separated list where every entry strictly specifies {@code &lt;mode&gt;:&lt;encoding&gt;:&lt;value&gt;},
 *       with {@code mode} in {@code {root, external}} and {@code encoding} in {@code {b64, hex, utf8}} (>= 32 bytes).
 *       Strictly read-only for verification/restoration; never used to sign new backups.</li>
 * </ul>
 * Each derived backup authentication key is identified by a 128-bit {@code authKeyId} (32 lowercase hex chars
 * computed from the first 16 bytes of {@code HMAC-SHA-256(key, "trustguard-backup-key-id-v2")}).
 */
@Component
public class KeyBackupVerifier {

    public static final String AUTH_MODE_EXTERNAL_V2 = "hkdf-external-v2";
    public static final String AUTH_MODE_ROOT_V2 = "hkdf-root-v2";
    public static final String KEYSTORE_BACKUP_FORMAT_V2 = "tg-ks-bak-v2";
    public static final int MIN_SECRET_BYTES = 32;
    public static final int AUTH_KEY_ID_HEX_LENGTH = 32;

    private static final byte[] HKDF_SALT_V2 = "trustguard-backup-auth-salt-v2".getBytes(StandardCharsets.UTF_8);
    private static final byte[] HKDF_INFO_EXTERNAL_V2 = "trustguard-backup-auth-external-v2".getBytes(StandardCharsets.UTF_8);
    private static final byte[] HKDF_INFO_ROOT_V2 = "trustguard-backup-auth-hkdf-v2".getBytes(StandardCharsets.UTF_8);
    private static final byte[] KEY_ID_LABEL_V2 = "trustguard-backup-key-id-v2".getBytes(StandardCharsets.UTF_8);
    private static final HexFormat HEX = HexFormat.of();

    public record DerivedBackupKey(String authMode, String authKeyId, byte[] key32) implements AutoCloseable {
        @Override
        public void close() {
            if (key32 != null) {
                Arrays.fill(key32, (byte) 0);
            }
        }
    }

    private record ParsedVerifyKeySpec(String authMode, byte[] ikm) {
        void zeroize() {
            if (ikm != null) {
                Arrays.fill(ikm, (byte) 0);
            }
        }
    }

    private final ProtectedKeyStore keyStore;
    private final String configuredExternalAuthKey;
    private final String configuredVerifyKeys;

    @Autowired
    public KeyBackupVerifier(
            ProtectedKeyStore keyStore,
            @Value("${trustguard.backup.auth-key:${TRUSTGUARD_BACKUP_AUTH_KEY:}}") String configuredExternalAuthKey,
            @Value("${trustguard.backup.verify-keys:${TRUSTGUARD_BACKUP_VERIFY_KEYS:}}") String configuredVerifyKeys
    ) {
        this.keyStore = keyStore;
        this.configuredExternalAuthKey = configuredExternalAuthKey;
        this.configuredVerifyKeys = configuredVerifyKeys;
    }

    @PostConstruct
    public void validateConfiguration() {
        if (configuredExternalAuthKey != null && !configuredExternalAuthKey.isBlank()) {
            byte[] parsed = decodeEncodedSecret(configuredExternalAuthKey, "trustguard.backup.auth-key");
            Arrays.fill(parsed, (byte) 0);
        }
        for (ParsedVerifyKeySpec spec : parseVerifyKeySpecs()) {
            spec.zeroize();
        }
    }

    public DerivedBackupKey activeSigningKey() {
        if (configuredExternalAuthKey != null && !configuredExternalAuthKey.isBlank()) {
            byte[] ikm = decodeEncodedSecret(configuredExternalAuthKey, "trustguard.backup.auth-key");
            try {
                return deriveBackupKey(AUTH_MODE_EXTERNAL_V2, ikm);
            } finally {
                Arrays.fill(ikm, (byte) 0);
            }
        }
        Optional<byte[]> derivedFromRoot = keyStore.deriveRootDomainKey(HKDF_SALT_V2, HKDF_INFO_ROOT_V2, 32);
        if (derivedFromRoot.isEmpty()) {
            throw new IllegalStateException("No root secret or external backup authentication key is initialized");
        }
        byte[] key32 = derivedFromRoot.get();
        String keyId = compute128BitAuthKeyId(key32);
        return new DerivedBackupKey(AUTH_MODE_ROOT_V2, keyId, key32);
    }

    public Optional<DerivedBackupKey> resolveVerificationKey(String expectedAuthMode, String expectedAuthKeyId) {
        if (!isSupportedAuthMode(expectedAuthMode) || !isValidAuthKeyId(expectedAuthKeyId)) {
            return Optional.empty();
        }

        // 1. Check the active key ONLY if its mode exactly matches expectedAuthMode
        try (DerivedBackupKey active = tryActiveSigningKey().orElse(null)) {
            if (active != null
                    && expectedAuthMode.equals(active.authMode())
                    && HashUtil.constantTimeEquals(active.authKeyId(), expectedAuthKeyId)) {
                return Optional.of(new DerivedBackupKey(
                        active.authMode(),
                        active.authKeyId(),
                        Arrays.copyOf(active.key32(), active.key32().length)
                ));
            }
        }

        // 2. Check configured retired verify keys ONLY matching BOTH exact authMode and 128-bit authKeyId
        List<ParsedVerifyKeySpec> retiredSpecs = parseVerifyKeySpecs();
        try {
            for (ParsedVerifyKeySpec spec : retiredSpecs) {
                if (!expectedAuthMode.equals(spec.authMode())) {
                    continue;
                }
                DerivedBackupKey derived = deriveBackupKey(spec.authMode(), spec.ikm());
                if (HashUtil.constantTimeEquals(derived.authKeyId(), expectedAuthKeyId)) {
                    return Optional.of(derived);
                }
                derived.close();
            }
        } finally {
            for (ParsedVerifyKeySpec spec : retiredSpecs) {
                spec.zeroize();
            }
        }
        return Optional.empty();
    }

    public String computeSnapshotHmac(
            DerivedBackupKey key,
            String backupId,
            int keyVersionNumber,
            long revocationVersion,
            String payloadChecksumSha256,
            String keystoreBackupFile,
            String keystoreSha256,
            String canonicalSnapshotJson
    ) {
        String binding = KEYSTORE_BACKUP_FORMAT_V2
                + "|" + backupId
                + "|" + key.authMode()
                + "|" + key.authKeyId()
                + "|" + keyVersionNumber
                + "|" + revocationVersion
                + "|" + payloadChecksumSha256
                + "|" + keystoreBackupFile
                + "|" + keystoreSha256
                + "|" + canonicalSnapshotJson;
        return HashUtil.hmacSha256Hex(key.key32(), binding.getBytes(StandardCharsets.UTF_8));
    }

    public String computeKeystoreEnvelopeHmac(
            DerivedBackupKey key,
            String backupId,
            String payloadChecksumSha256,
            String keystoreSha256,
            String keystoreContentB64
    ) {
        String binding = KEYSTORE_BACKUP_FORMAT_V2
                + "|ks|" + backupId
                + "|" + key.authMode()
                + "|" + key.authKeyId()
                + "|" + payloadChecksumSha256
                + "|" + keystoreSha256
                + "|" + keystoreContentB64;
        return HashUtil.hmacSha256Hex(key.key32(), binding.getBytes(StandardCharsets.UTF_8));
    }

    public static boolean isSupportedAuthMode(String authMode) {
        return AUTH_MODE_EXTERNAL_V2.equals(authMode) || AUTH_MODE_ROOT_V2.equals(authMode);
    }

    public static boolean isValidAuthKeyId(String authKeyId) {
        if (authKeyId == null || authKeyId.length() != AUTH_KEY_ID_HEX_LENGTH) {
            return false;
        }
        for (int i = 0; i < authKeyId.length(); i++) {
            char c = authKeyId.charAt(i);
            boolean hexDigit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hexDigit) {
                return false;
            }
        }
        return true;
    }

    private Optional<DerivedBackupKey> tryActiveSigningKey() {
        try {
            return Optional.of(activeSigningKey());
        } catch (IllegalStateException ex) {
            return Optional.empty();
        }
    }

    private DerivedBackupKey deriveBackupKey(String authMode, byte[] ikm) {
        byte[] info = AUTH_MODE_EXTERNAL_V2.equals(authMode) ? HKDF_INFO_EXTERNAL_V2 : HKDF_INFO_ROOT_V2;
        byte[] key32 = hkdfSha256(ikm, HKDF_SALT_V2, info, 32);
        String keyId = compute128BitAuthKeyId(key32);
        return new DerivedBackupKey(authMode, keyId, key32);
    }

    private static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outLengthBytes) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(ikm, salt, info));
        byte[] okm = new byte[outLengthBytes];
        hkdf.generateBytes(okm, 0, outLengthBytes);
        return okm;
    }

    public static String compute128BitAuthKeyId(byte[] derivedKey32) {
        String fullHex = HashUtil.hmacSha256Hex(derivedKey32, KEY_ID_LABEL_V2);
        return fullHex.substring(0, AUTH_KEY_ID_HEX_LENGTH).toLowerCase(Locale.ROOT);
    }

    private List<ParsedVerifyKeySpec> parseVerifyKeySpecs() {
        List<ParsedVerifyKeySpec> list = new ArrayList<>();
        if (configuredVerifyKeys == null || configuredVerifyKeys.isBlank()) {
            return list;
        }
        String[] entries = configuredVerifyKeys.split(",", -1);
        for (int i = 0; i < entries.length; i++) {
            String rawEntry = entries[i].trim();
            if (rawEntry.isEmpty()) {
                throw new IllegalStateException("Blank entry in trustguard.backup.verify-keys at index " + i);
            }
            int firstColon = rawEntry.indexOf(':');
            if (firstColon <= 0 || firstColon == rawEntry.length() - 1) {
                throw new IllegalStateException(
                        "Invalid trustguard.backup.verify-keys entry at index " + i
                                + "; expected <root|external>:<b64|hex|utf8>:<secret>"
                );
            }
            String modeToken = rawEntry.substring(0, firstColon).trim().toLowerCase(Locale.ROOT);
            String authMode;
            if ("root".equals(modeToken)) {
                authMode = AUTH_MODE_ROOT_V2;
            } else if ("external".equals(modeToken)) {
                authMode = AUTH_MODE_EXTERNAL_V2;
            } else {
                throw new IllegalStateException(
                        "Unsupported verify key mode '" + modeToken + "' in trustguard.backup.verify-keys; expected 'root' or 'external'"
                );
            }
            String encodedSecret = rawEntry.substring(firstColon + 1);
            byte[] ikm = decodeEncodedSecret(encodedSecret, "trustguard.backup.verify-keys[" + i + "]");
            list.add(new ParsedVerifyKeySpec(authMode, ikm));
        }
        return list;
    }

    public static byte[] decodeEncodedSecret(String spec, String sourceLabel) {
        if (spec == null || spec.isBlank()) {
            throw new IllegalStateException(sourceLabel + " must not be blank");
        }
        String trimmed = spec.trim();
        int colon = trimmed.indexOf(':');
        if (colon <= 0 || colon == trimmed.length() - 1) {
            throw new IllegalStateException(
                    sourceLabel + " must use explicit encoding prefix 'b64:', 'hex:', or 'utf8:'"
            );
        }
        String encoding = trimmed.substring(0, colon).trim().toLowerCase(Locale.ROOT);
        String value = trimmed.substring(colon + 1);
        byte[] raw;
        switch (encoding) {
            case "b64" -> {
                try {
                    raw = Base64.getDecoder().decode(value.trim());
                } catch (IllegalArgumentException ex) {
                    throw new IllegalStateException(sourceLabel + " contains invalid Base64 secret", ex);
                }
            }
            case "hex" -> {
                try {
                    raw = HEX.parseHex(value.trim());
                } catch (IllegalArgumentException ex) {
                    throw new IllegalStateException(sourceLabel + " contains invalid hex secret", ex);
                }
            }
            case "utf8" -> raw = value.getBytes(StandardCharsets.UTF_8);
            default -> throw new IllegalStateException(
                    sourceLabel + " uses unsupported encoding '" + encoding + "'; expected b64, hex, or utf8"
            );
        }
        if (raw.length < MIN_SECRET_BYTES) {
            Arrays.fill(raw, (byte) 0);
            throw new IllegalStateException(sourceLabel + " decoded secret must be at least " + MIN_SECRET_BYTES + " bytes");
        }
        return raw;
    }
}
