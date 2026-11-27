package com.trustguard.messaging;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustguard.audit.AuditLogService;
import com.trustguard.crypto.PostQuantumCryptoService;
import com.trustguard.crypto.ProtectedKeyStore;
import com.trustguard.dto.ReceiveMessageRequest;
import com.trustguard.dto.SecureMessageResponse;
import com.trustguard.dto.SendMessageRequest;
import com.trustguard.entity.ConsumedMessageEntity;
import com.trustguard.entity.DeviceEntity;
import com.trustguard.entity.SecureMessageEntity;
import com.trustguard.exception.AccessDeniedBusinessException;
import com.trustguard.exception.ConflictException;
import com.trustguard.exception.IntegrityViolationException;
import com.trustguard.exception.ResourceNotFoundException;
import com.trustguard.recovery.SecurityStateCoordinator;
import com.trustguard.repository.ConsumedMessageRepository;
import com.trustguard.repository.DeviceRepository;
import com.trustguard.repository.SecureMessageRepository;
import com.trustguard.security.SecurityUtils;
import com.trustguard.service.SecurityPersistenceService;
import com.trustguard.util.CanonicalJsonUtil;
import com.trustguard.util.HashUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;

@Service
public class SecureMessagingService {

    public static final String KEM_ENVELOPE_V2_PREFIX = "v2:";
    public static final long DEFAULT_PENDING_MESSAGE_TTL_SECONDS = 86_400L;
    private static final String HKDF_CONTEXT_V2_PREFIX = "trustguard-msg-v2|";
    private static final String EPHEMERAL_KEY_PREFIX = "eph-";
    private static final String EPHEMERAL_KEY_SUFFIX = "-priv";
    private static final int LOCK_STRIPES = 512;

    private final SecureMessageRepository messageRepository;
    private final ConsumedMessageRepository consumedRepository;
    private final DeviceRepository deviceRepository;
    private final PostQuantumCryptoService cryptoService;
    private final ProtectedKeyStore keyStore;
    private final AuditLogService auditLogService;
    private final SecurityPersistenceService persistenceService;
    private final ObjectMapper objectMapper;
    private final SecurityStateCoordinator coordinator;
    private final long pendingMessageTtlSeconds;
    private final ReentrantLock[] messageLocks = new ReentrantLock[LOCK_STRIPES];

    public SecureMessagingService(
            SecureMessageRepository messageRepository,
            ConsumedMessageRepository consumedRepository,
            DeviceRepository deviceRepository,
            PostQuantumCryptoService cryptoService,
            ProtectedKeyStore keyStore,
            AuditLogService auditLogService,
            SecurityPersistenceService persistenceService,
            ObjectMapper objectMapper
    ) {
        this(
                messageRepository,
                consumedRepository,
                deviceRepository,
                cryptoService,
                keyStore,
                auditLogService,
                persistenceService,
                objectMapper,
                null,
                DEFAULT_PENDING_MESSAGE_TTL_SECONDS
        );
    }

    @Autowired
    public SecureMessagingService(
            SecureMessageRepository messageRepository,
            ConsumedMessageRepository consumedRepository,
            DeviceRepository deviceRepository,
            PostQuantumCryptoService cryptoService,
            ProtectedKeyStore keyStore,
            AuditLogService auditLogService,
            SecurityPersistenceService persistenceService,
            ObjectMapper objectMapper,
            SecurityStateCoordinator coordinator,
            @Value("${trustguard.messaging.pending-ttl-seconds:86400}") long pendingMessageTtlSeconds
    ) {
        if (pendingMessageTtlSeconds <= 0) {
            throw new IllegalStateException("trustguard.messaging.pending-ttl-seconds must be positive");
        }
        this.messageRepository = messageRepository;
        this.consumedRepository = consumedRepository;
        this.deviceRepository = deviceRepository;
        this.cryptoService = cryptoService;
        this.keyStore = keyStore;
        this.auditLogService = auditLogService;
        this.persistenceService = persistenceService;
        this.objectMapper = objectMapper;
        this.coordinator = coordinator;
        this.pendingMessageTtlSeconds = pendingMessageTtlSeconds;
        for (int i = 0; i < LOCK_STRIPES; i++) {
            this.messageLocks[i] = new ReentrantLock();
        }
    }

    public long getPendingMessageTtlSeconds() {
        return pendingMessageTtlSeconds;
    }

    /**
     * Deterministically reconciles orphaned ephemeral keys at startup (before HTTP traffic opens via
     * {@link com.trustguard.recovery.StartupRecoveryLifecycle}) and on manual invocation:
     * removes {@code eph-*} keys whose message record is missing or terminal (DELIVERED/REJECTED/EXPIRED/consumed),
     * expires stale SENT messages past TTL, and preserves valid active unexpired SENT messages.
     */
    public void reconcileOrphanedEphemeralKeys() {
        Runnable task = () -> {
            Instant now = Instant.now();
            Instant cutoff = now.minusSeconds(pendingMessageTtlSeconds);
            for (SecureMessageEntity stale : messageRepository.findByStatusAndCreatedAtLessThanEqual("SENT", cutoff)) {
                if (markTerminalAndEraseEphemeralKey(
                        stale.getMessageId(), "EXPIRED", "MESSAGE_TTL_EXPIRED", stale.getEphemeralKeyId())) {
                    auditLogService.appendEvent(
                            "system",
                            "SECURE_MESSAGE_EXPIRED",
                            stale.getMessageId(),
                            "Expired stale pending message past TTL (" + pendingMessageTtlSeconds + "s) and erased ephemeral key"
                    );
                }
            }

            for (String keyId : keyStore.listKeyIdsWithPrefix(EPHEMERAL_KEY_PREFIX)) {
                String messageId = keyId.endsWith(EPHEMERAL_KEY_SUFFIX)
                        ? keyId.substring(EPHEMERAL_KEY_PREFIX.length(), keyId.length() - EPHEMERAL_KEY_SUFFIX.length())
                        : keyId.substring(EPHEMERAL_KEY_PREFIX.length());

                Optional<SecureMessageEntity> msgOpt = messageRepository.findByMessageId(messageId);
                boolean missingMessageInDb = msgOpt.isEmpty();
                boolean terminalInDb = consumedRepository.existsByMessageId(messageId)
                        || msgOpt.map(m -> "DELIVERED".equals(m.getStatus())
                                || "REJECTED".equals(m.getStatus())
                                || "EXPIRED".equals(m.getStatus()))
                                .orElse(false);

                if (!missingMessageInDb && !terminalInDb) {
                    SecureMessageEntity msg = msgOpt.get();
                    if ("SENT".equals(msg.getStatus()) && isPendingExpired(msg, now)) {
                        if (markTerminalAndEraseEphemeralKey(
                                messageId, "EXPIRED", "MESSAGE_TTL_EXPIRED", msg.getEphemeralKeyId())) {
                            auditLogService.appendEvent(
                                    "system",
                                    "SECURE_MESSAGE_EXPIRED",
                                    messageId,
                                    "Expired pending message during startup reconciliation and erased ephemeral key"
                            );
                        }
                    }
                    // Active unexpired SENT message retains its ephemeral private key
                    continue;
                }

                if (keyStore.eraseIfPresent(keyId)) {
                    String detail = missingMessageInDb
                            ? "Erased orphaned ephemeral key " + keyId + " with no persisted message record"
                            : "Erased orphaned ephemeral key " + keyId + " for terminal message during startup reconciliation";
                    auditLogService.appendEvent(
                            "system",
                            "ORPHANED_EPHEMERAL_KEY_RECONCILED",
                            messageId,
                            detail
                    );
                }
            }
        };
        if (coordinator != null) {
            coordinator.runWithRecoveryWriteLock(task);
        } else {
            task.run();
        }
    }

    public List<SecureMessageResponse> listMessages() {
        List<SecureMessageEntity> list;
        if (SecurityUtils.isAdmin()) {
            list = messageRepository.findAllByOrderByCreatedAtDesc();
        } else {
            String caller = SecurityUtils.currentUsername();
            list = messageRepository.findBySenderUsernameOrRecipientUsernameOrderByCreatedAtDesc(caller, caller);
        }
        return list.stream()
                .map(m -> toDto(m, null))
                .toList();
    }

    public SecureMessageResponse sendMessage(SendMessageRequest req) {
        auditLogService.ensureIntegrityHealthy();
        String senderUsername = SecurityUtils.currentUsername();
        String targetRecipientUsername = req.recipientUsername().trim();
        String messageId = (req.customMessageId() != null && !req.customMessageId().isBlank())
                ? req.customMessageId().trim()
                : "msg-" + UUID.randomUUID().toString().substring(0, 12);

        java.util.function.Supplier<SecureMessageResponse> action = () -> {
            ReentrantLock lock = messageLocks[Math.floorMod(messageId.hashCode(), LOCK_STRIPES)];
            lock.lock();
            final String[] storedEphemeralKeyId = new String[1];
            try {
                return persistenceService.inTransaction(() -> {
                    DeviceEntity senderDevice = resolveActiveDevice(req.senderDeviceId(), senderUsername, "sender");
                    DeviceEntity recipientDevice = resolveActiveDevice(req.recipientDeviceId(), targetRecipientUsername, "recipient");

                    if (!"ACTIVE".equals(senderDevice.getStatus())
                            || !"ACTIVE".equals(recipientDevice.getStatus())
                            || recipientDevice.getOwner() == null
                            || !recipientDevice.getOwner().isActive()) {
                        throw new AccessDeniedBusinessException(
                                "DEVICE_REVOKED",
                                "Cannot establish secure messaging channel with a revoked or inactive device"
                        );
                    }

                    if (messageRepository.findByMessageId(messageId).isPresent() || consumedRepository.existsByMessageId(messageId)) {
                        persistenceService.recordLiveAlertInNewTx(
                                "alt-replay",
                                "duplicate_replayed_message_id",
                                "HIGH",
                                "DENIED_ATTEMPT",
                                senderUsername,
                                "messaging -> send",
                                messageId,
                                "Attempted duplicate messageId during send"
                        );
                        auditLogService.appendEvent(
                                senderUsername,
                                "SECURE_MESSAGE_REJECTED",
                                messageId,
                                "Attempted duplicate messageId during send: " + messageId
                        );
                        throw new ConflictException("DUPLICATE_MESSAGE_ID", "Message ID already exists: " + messageId);
                    }

                    byte[] recipientKemPub = decodeBase64Strict(recipientDevice.getPublicKeyB64(), "recipient ML-KEM-768 public key");
                    cryptoService.validateMlKem768PublicKey(recipientKemPub);

                    Instant createdAt = Instant.now();
                    String ephemeralKeyId = EPHEMERAL_KEY_PREFIX + messageId;
                    PostQuantumCryptoService.RawKeyPair ephemeralKem = cryptoService.generateMlKem768KeyPair();
                    String boundRecipient = req.simulateTamperedRecipient()
                            ? "tampered-wrong-recipient"
                            : recipientDevice.getOwner().getUsername();

                    Map<String, Object> aadMap = new LinkedHashMap<>();
                    aadMap.put("messageId", messageId);
                    aadMap.put("sender", senderUsername);
                    aadMap.put("senderDeviceUid", senderDevice.getDeviceUid());
                    aadMap.put("recipient", boundRecipient);
                    aadMap.put("recipientDeviceUid", recipientDevice.getDeviceUid());
                    aadMap.put("timestampUtc", createdAt.toString());
                    String aadJson = CanonicalJsonUtil.toCanonicalJson(aadMap);

                    PostQuantumCryptoService.KemEncapsulation encapRecipient = cryptoService.encapsulateMlKem768(recipientKemPub);
                    PostQuantumCryptoService.KemEncapsulation encapEphemeral = cryptoService.encapsulateMlKem768(ephemeralKem.publicKey());
                    byte[] combinedIkm = null;
                    byte[] aesKey = null;
                    byte[] senderSigningPriv = keyStore.loadSecret(senderDevice.getDeviceUid() + "-dsa-priv");
                    try {
                        combinedIkm = combineSecrets(encapRecipient.sharedSecret(), encapEphemeral.sharedSecret());
                        aesKey = deriveMessageAesKey(
                                combinedIkm,
                                messageId,
                                senderUsername,
                                senderDevice.getDeviceUid(),
                                boundRecipient,
                                recipientDevice.getDeviceUid()
                        );
                        PostQuantumCryptoService.AesGcmPayload encrypted = cryptoService.encryptAes256Gcm(
                                aesKey,
                                req.plaintext(),
                                aadJson
                        );
                        String kemCtB64 = KEM_ENVELOPE_V2_PREFIX
                                + Base64.getEncoder().encodeToString(encapRecipient.ciphertext())
                                + ":"
                                + Base64.getEncoder().encodeToString(encapEphemeral.ciphertext());
                        String payloadCiphertextB64 = encrypted.ciphertextB64();
                        if (req.simulateTamperedCiphertext()) {
                            byte[] ctBytes = Base64.getDecoder().decode(payloadCiphertextB64);
                            ctBytes[0] = (byte) (ctBytes[0] ^ 0xFF);
                            payloadCiphertextB64 = Base64.getEncoder().encodeToString(ctBytes);
                        }

                        String signatureInput = buildSignatureInput(
                                messageId, kemCtB64, encrypted.ivB64(), payloadCiphertextB64, aadJson
                        );
                        byte[] sigBytes = cryptoService.signMlDsa65(senderSigningPriv, signatureInput.getBytes(StandardCharsets.UTF_8));

                        SecureMessageEntity entity = new SecureMessageEntity();
                        entity.setMessageId(messageId);
                        entity.setSenderUsername(senderUsername);
                        entity.setSenderDevice(senderDevice);
                        entity.setRecipientUsername(recipientDevice.getOwner().getUsername());
                        entity.setRecipientDevice(recipientDevice);
                        entity.setAlgorithm("ML-KEM-768(Recipient+Ephemeral) + HKDF-SHA-256 + AES-256-GCM");
                        entity.setSignatureAlgorithm("ML-DSA-65");
                        entity.setKemCiphertextB64(kemCtB64);
                        entity.setIvB64(encrypted.ivB64());
                        entity.setCiphertextB64(payloadCiphertextB64);
                        entity.setAadJson(aadJson);
                        entity.setSignatureB64(Base64.getEncoder().encodeToString(sigBytes));
                        entity.setEphemeralKeyId(ephemeralKeyId);
                        entity.setForwardSecrecyErased(false);
                        entity.setStatus("SENT");
                        entity.setVerificationOutcome("PENDING_DELIVERY");
                        entity.setCreatedAt(createdAt);
                        try {
                            messageRepository.saveAndFlush(entity);
                        } catch (DataIntegrityViolationException ex) {
                            throw new ConflictException("DUPLICATE_MESSAGE_ID", "Message ID already exists: " + messageId);
                        }

                        keyStore.storeSecret(ephemeralKeyId + EPHEMERAL_KEY_SUFFIX, ephemeralKem.privateKey());
                        storedEphemeralKeyId[0] = ephemeralKeyId + EPHEMERAL_KEY_SUFFIX;

                        auditLogService.appendEvent(
                                senderUsername,
                                "SECURE_MESSAGE_SENT",
                                messageId,
                                "Encrypted with recipient-bound + ephemeral ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM and signed with ML-DSA-65 for "
                                        + recipientDevice.getOwner().getUsername() + " (" + recipientDevice.getDeviceUid() + ")"
                        );
                        return toDto(entity, null);
                    } finally {
                        cryptoService.zeroize(
                                ephemeralKem.privateKey(),
                                encapRecipient.sharedSecret(),
                                encapEphemeral.sharedSecret(),
                                combinedIkm,
                                aesKey,
                                senderSigningPriv
                        );
                    }
                });
            } catch (RuntimeException ex) {
                if (storedEphemeralKeyId[0] != null && messageRepository.findByMessageId(messageId).isEmpty()) {
                    keyStore.eraseIfPresent(storedEphemeralKeyId[0]);
                }
                throw ex;
            } finally {
                lock.unlock();
            }
        };
        return coordinator != null ? coordinator.withReadLock(action) : action.get();
    }

    public SecureMessageResponse receiveMessage(String messageId, ReceiveMessageRequest req) {
        auditLogService.ensureIntegrityHealthy();
        String caller = SecurityUtils.currentUsername();
        java.util.function.Supplier<SecureMessageResponse> action = () -> {
            ReentrantLock lock = messageLocks[Math.floorMod(messageId.hashCode(), LOCK_STRIPES)];
            lock.lock();
            try {
                return receiveMessageLocked(messageId, req, caller);
            } finally {
                lock.unlock();
            }
        };
        return coordinator != null ? coordinator.withReadLock(action) : action.get();
    }

    private SecureMessageResponse receiveMessageLocked(String messageId, ReceiveMessageRequest req, String caller) {
        SecureMessageEntity msg = messageRepository.findByMessageId(messageId)
                .orElseThrow(() -> new ResourceNotFoundException("Secure message not found: " + messageId));

        String claimedRecipient = (req != null && req.claimedRecipientUsername() != null && !req.claimedRecipientUsername().isBlank())
                ? req.claimedRecipientUsername().trim()
                : caller;

        // 1. Strict recipient-only authorization (NO ADMIN bypass): unauthorized callers MUST NOT mutate state or erase keys
        if (!claimedRecipient.equals(caller)) {
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_UNAUTHORIZED",
                    messageId,
                    "Blocked recipient impersonation attempt: caller=" + caller + ", claimed=" + claimedRecipient
            );
            throw new AccessDeniedBusinessException("RECIPIENT_IMPERSONATION", "Authenticated identity mismatch");
        }

        if (!msg.getRecipientUsername().equals(caller)) {
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_UNAUTHORIZED",
                    messageId,
                    "Blocked unauthorized receive attempt by caller=" + caller + " on message for " + msg.getRecipientUsername()
            );
            throw new AccessDeniedBusinessException(
                    "RECIPIENT_MISMATCH",
                    "Caller " + caller + " is not authorized to receive messages for " + msg.getRecipientUsername()
            );
        }

        // 2. Replay protection (with defensive cleanup of any post-commit orphaned ephemeral key)
        if (consumedRepository.existsByMessageId(messageId)) {
            keyStore.eraseIfPresent(msg.getEphemeralKeyId() + EPHEMERAL_KEY_SUFFIX);
            recordReplayRejection(caller, messageId);
            throw new ConflictException("REPLAY_DETECTED", "Duplicate messageId rejected: " + messageId);
        }

        // 2b. Terminal status & pending-message TTL enforcement (must never decrypt rejected or expired messages)
        if ("REJECTED".equals(msg.getStatus())) {
            keyStore.eraseIfPresent(msg.getEphemeralKeyId() + EPHEMERAL_KEY_SUFFIX);
            throw new IntegrityViolationException(
                    "MESSAGE_REJECTED",
                    "Message was permanently rejected (" + msg.getVerificationOutcome() + ")"
            );
        }
        if ("EXPIRED".equals(msg.getStatus())) {
            keyStore.eraseIfPresent(msg.getEphemeralKeyId() + EPHEMERAL_KEY_SUFFIX);
            throw new IntegrityViolationException("MESSAGE_EXPIRED", "Pending message TTL expired before delivery");
        }
        if ("SENT".equals(msg.getStatus()) && isPendingExpired(msg, Instant.now())) {
            markTerminalAndEraseEphemeralKey(messageId, "EXPIRED", "MESSAGE_TTL_EXPIRED", msg.getEphemeralKeyId());
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_EXPIRED",
                    messageId,
                    "Rejected late receive on expired pending message (TTL=" + pendingMessageTtlSeconds + "s)"
            );
            throw new IntegrityViolationException("MESSAGE_EXPIRED", "Pending message TTL expired before delivery");
        }

        // 3. Device and account status enforcement for sender and recipient
        if (msg.getRecipientDevice().getOwner() == null || !msg.getRecipientDevice().getOwner().isActive()) {
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_REJECTED",
                    messageId,
                    "Rejected delivery: recipient account is inactive"
            );
            throw new AccessDeniedBusinessException("RECIPIENT_INACTIVE", "Recipient account is disabled");
        }
        if (!"ACTIVE".equals(msg.getRecipientDevice().getStatus())) {
            markTerminalAndEraseEphemeralKey(messageId, "REJECTED", "RECIPIENT_DEVICE_REVOKED", msg.getEphemeralKeyId());
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_REJECTED",
                    messageId,
                    "Rejected delivery: recipient device " + msg.getRecipientDevice().getDeviceUid() + " is " + msg.getRecipientDevice().getStatus()
            );
            throw new AccessDeniedBusinessException("RECIPIENT_REVOKED", "Recipient device is revoked");
        }
        if (msg.getSenderDevice() == null || !"ACTIVE".equals(msg.getSenderDevice().getStatus())) {
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_REJECTED",
                    messageId,
                    "Rejected delivery: sender device is inactive or revoked"
            );
            throw new AccessDeniedBusinessException("SENDER_DEVICE_INACTIVE", "Sender device is no longer active");
        }

        // 4. Verify AAD metadata binding inside envelope
        Map<String, Object> aadMap;
        try {
            aadMap = objectMapper.readValue(msg.getAadJson(), new TypeReference<>() {});
        } catch (Exception e) {
            markTerminalAndEraseEphemeralKey(messageId, "REJECTED", "INVALID_AAD", msg.getEphemeralKeyId());
            auditLogService.appendEvent(caller, "SECURE_MESSAGE_REJECTED", messageId, "Malformed message AAD");
            throw new IntegrityViolationException("INVALID_AAD", "Malformed message AAD");
        }

        String aadMessageId = String.valueOf(aadMap.get("messageId"));
        String aadSender = String.valueOf(aadMap.get("sender"));
        String aadSenderDeviceUid = String.valueOf(aadMap.get("senderDeviceUid"));
        String aadRecipient = String.valueOf(aadMap.get("recipient"));
        String aadRecipientDeviceUid = String.valueOf(aadMap.get("recipientDeviceUid"));

        if (!aadRecipient.equals(caller)) {
            markTerminalAndEraseEphemeralKey(messageId, "REJECTED", "RECIPIENT_MISMATCH_REJECTED", msg.getEphemeralKeyId());
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_REJECTED",
                    messageId,
                    "Rejected message due to recipient mismatch: caller=" + caller + ", aadRecipient=" + aadRecipient
            );
            throw new AccessDeniedBusinessException(
                    "RECIPIENT_MISMATCH",
                    "Recipient binding failed: intended recipient in AAD is " + aadRecipient + ", caller is " + caller
            );
        }
        if (!msg.getMessageId().equals(aadMessageId)
                || !msg.getSenderUsername().equals(aadSender)
                || !msg.getSenderDevice().getDeviceUid().equals(aadSenderDeviceUid)
                || !msg.getRecipientDevice().getDeviceUid().equals(aadRecipientDeviceUid)) {
            markTerminalAndEraseEphemeralKey(messageId, "REJECTED", "AAD_METADATA_MISMATCH", msg.getEphemeralKeyId());
            auditLogService.appendEvent(
                    caller,
                    "SECURE_MESSAGE_REJECTED",
                    messageId,
                    "Rejected message due to AAD metadata mismatch"
            );
            throw new IntegrityViolationException("AAD_METADATA_MISMATCH", "Authenticated envelope metadata mismatch");
        }

        boolean hasOverrideCt = req != null && req.overrideCiphertextB64() != null && !req.overrideCiphertextB64().isBlank();
        String effectiveCiphertextB64 = hasOverrideCt
                ? req.overrideCiphertextB64().trim()
                : msg.getCiphertextB64();

        // 5. Verify ML-DSA-65 signature BEFORE touching protected keyStore; do not destroy pending message on caller override
        byte[] senderSigPub = Base64.getDecoder().decode(msg.getSenderDevice().getSigningPublicKeyB64());
        byte[] signatureBytes = Base64.getDecoder().decode(msg.getSignatureB64());
        String sigInput = buildSignatureInput(
                msg.getMessageId(), msg.getKemCiphertextB64(), msg.getIvB64(), effectiveCiphertextB64, msg.getAadJson()
        );

        if (!cryptoService.verifyMlDsa65(senderSigPub, sigInput.getBytes(StandardCharsets.UTF_8), signatureBytes)) {
            if (!hasOverrideCt) {
                markTerminalAndEraseEphemeralKey(messageId, "REJECTED", "ML_DSA_SIGNATURE_INVALID", msg.getEphemeralKeyId());
            }
            auditLogService.appendEvent(caller, "SECURE_MESSAGE_REJECTED", messageId, "ML-DSA-65 signature verification failed");
            throw new IntegrityViolationException("SIGNATURE_INVALID", "ML-DSA-65 signature verification failed");
        }

        // 6. Reject legacy/unprefixed or malformed KEM envelopes without insecure fallback
        byte[][] kemCiphertexts;
        try {
            kemCiphertexts = parseAndValidateV2KemEnvelope(msg.getKemCiphertextB64());
        } catch (IllegalArgumentException ex) {
            markTerminalAndEraseEphemeralKey(
                    messageId, "REJECTED", "UNSUPPORTED_OR_MALFORMED_KEM_FORMAT", msg.getEphemeralKeyId());
            auditLogService.appendEvent(caller, "SECURE_MESSAGE_REJECTED", messageId, ex.getMessage());
            throw new IntegrityViolationException("UNSUPPORTED_OR_MALFORMED_KEM_FORMAT", ex.getMessage());
        }

        // 7. Load recipient device KEM key + ephemeral KEM key, decapsulate both, derive AES key, decrypt AES-256-GCM
        byte[] recipientDevicePriv = keyStore.loadSecret(msg.getRecipientDevice().getDeviceUid() + "-kem-priv");
        byte[] ephPriv;
        try {
            ephPriv = keyStore.loadSecret(msg.getEphemeralKeyId() + EPHEMERAL_KEY_SUFFIX);
        } catch (ResourceNotFoundException ex) {
            cryptoService.zeroize(recipientDevicePriv);
            if (consumedRepository.existsByMessageId(messageId)) {
                throw new ConflictException("REPLAY_DETECTED", "Duplicate messageId rejected: " + messageId);
            }
            throw ex;
        }
        byte[] ssRecipient = null;
        byte[] ssEphemeral = null;
        byte[] combinedIkm = null;
        byte[] aesKey = null;
        String plaintext;
        try {
            ssRecipient = cryptoService.decapsulateMlKem768(recipientDevicePriv, kemCiphertexts[0]);
            ssEphemeral = cryptoService.decapsulateMlKem768(ephPriv, kemCiphertexts[1]);
            combinedIkm = combineSecrets(ssRecipient, ssEphemeral);
            aesKey = deriveMessageAesKey(
                    combinedIkm,
                    msg.getMessageId(),
                    msg.getSenderUsername(),
                    msg.getSenderDevice().getDeviceUid(),
                    aadRecipient,
                    msg.getRecipientDevice().getDeviceUid()
            );
            plaintext = cryptoService.decryptAes256Gcm(aesKey, msg.getIvB64(), effectiveCiphertextB64, msg.getAadJson());
        } catch (IllegalArgumentException ex) {
            if (!hasOverrideCt) {
                markTerminalAndEraseEphemeralKey(messageId, "REJECTED", "AES_GCM_AUTH_FAILED", msg.getEphemeralKeyId());
            }
            auditLogService.appendEvent(caller, "SECURE_MESSAGE_REJECTED", messageId, "AES-256-GCM authentication tag failure");
            throw new IntegrityViolationException("CIPHERTEXT_INVALID", "AES-256-GCM authenticated decryption failed");
        } finally {
            cryptoService.zeroize(recipientDevicePriv, ephPriv, ssRecipient, ssEphemeral, combinedIkm, aesKey);
        }

        // 8. Commit delivery + atomic replay guard FIRST, then erase ephemeral private key for forward secrecy
        SecureMessageEntity delivered;
        try {
            delivered = persistenceService.inTransaction(() -> {
                if (consumedRepository.existsByMessageId(messageId)) {
                    throw new ConflictException("REPLAY_DETECTED", "Duplicate messageId rejected: " + messageId);
                }
                SecureMessageEntity latestMsg = messageRepository.findByMessageId(messageId)
                        .orElseThrow(() -> new ResourceNotFoundException("Secure message not found: " + messageId));

                ConsumedMessageEntity consumed = new ConsumedMessageEntity();
                consumed.setMessageId(messageId);
                consumed.setRecipientUsername(caller);
                consumed.setSenderUsername(latestMsg.getSenderUsername());
                consumed.setAadHash(HashUtil.sha256Hex(latestMsg.getAadJson()));
                consumed.setConsumedAt(Instant.now());
                try {
                    consumedRepository.saveAndFlush(consumed);
                } catch (DataIntegrityViolationException ex) {
                    throw new ConflictException("REPLAY_DETECTED", "Duplicate messageId rejected: " + messageId);
                }

                Instant deliveredAt = Instant.now();
                int updatedRows = messageRepository.markDeliveredIfPending(
                        messageId, "VERIFIED_ML_DSA_AND_GCM", deliveredAt
                );
                if (updatedRows != 1) {
                    throw new ConflictException("REPLAY_DETECTED", "Duplicate messageId rejected: " + messageId);
                }
                return messageRepository.findByMessageId(messageId)
                        .orElseThrow(() -> new ResourceNotFoundException("Secure message not found: " + messageId));
            });
        } catch (ConflictException ex) {
            if ("REPLAY_DETECTED".equals(ex.getCode())) {
                recordReplayRejection(caller, messageId);
            }
            throw ex;
        }

        if (keyStore.contains(msg.getEphemeralKeyId() + EPHEMERAL_KEY_SUFFIX)) {
            byte[] erasedPriv = keyStore.consumeAndErase(msg.getEphemeralKeyId() + EPHEMERAL_KEY_SUFFIX);
            cryptoService.zeroize(erasedPriv);
        }

        auditLogService.appendEvent(
                caller,
                "SECURE_MESSAGE_DELIVERED",
                messageId,
                "Verified ML-DSA-65 + recipient/ephemeral ML-KEM-768 + AES-256-GCM; recorded atomic replay protection & erased ephemeral KEM key"
        );
        return toDto(delivered, plaintext);
    }

    private void recordReplayRejection(String caller, String messageId) {
        persistenceService.recordLiveAlertInNewTx(
                "alt-replay",
                "duplicate_replayed_message_id",
                "HIGH",
                "DENIED_ATTEMPT",
                caller,
                "messaging -> receive",
                messageId,
                "Duplicate/replayed message receive blocked for messageId=" + messageId
        );
        auditLogService.appendEvent(
                caller,
                "SECURE_MESSAGE_REPLAY_BLOCKED",
                messageId,
                "Duplicate/replayed message receive blocked for messageId=" + messageId
        );
    }

    private byte[] combineSecrets(byte[] ssRecipient, byte[] ssEphemeral) {
        byte[] combined = new byte[ssRecipient.length + ssEphemeral.length];
        System.arraycopy(ssRecipient, 0, combined, 0, ssRecipient.length);
        System.arraycopy(ssEphemeral, 0, combined, ssRecipient.length, ssEphemeral.length);
        return combined;
    }

    private byte[] deriveMessageAesKey(
            byte[] combinedIkm,
            String messageId,
            String senderUsername,
            String senderDeviceUid,
            String recipientUsername,
            String recipientDeviceUid
    ) {
        byte[] info = (HKDF_CONTEXT_V2_PREFIX
                + messageId + "|" + senderUsername + "|" + senderDeviceUid + "|"
                + recipientUsername + "|" + recipientDeviceUid).getBytes(StandardCharsets.UTF_8);
        return cryptoService.hkdfSha256(combinedIkm, messageId.getBytes(StandardCharsets.UTF_8), info, 32);
    }

    private String buildSignatureInput(
            String messageId,
            String kemCiphertextB64,
            String ivB64,
            String ciphertextB64,
            String aadJson
    ) {
        return messageId + "|" + kemCiphertextB64 + "|" + ivB64 + "|" + ciphertextB64 + "|" + aadJson;
    }

    private byte[][] parseAndValidateV2KemEnvelope(String kemEnvelope) {
        if (kemEnvelope == null || !kemEnvelope.startsWith(KEM_ENVELOPE_V2_PREFIX)) {
            throw new IllegalArgumentException("Unsupported legacy or unprefixed KEM envelope format; v2 recipient-bound envelope required");
        }
        String rest = kemEnvelope.substring(KEM_ENVELOPE_V2_PREFIX.length());
        String[] parts = rest.split(":", -1);
        if (parts.length != 2 || parts[0].isBlank() || parts[1].isBlank()) {
            throw new IllegalArgumentException("Malformed v2 KEM envelope structure");
        }
        byte[] ctRecipient = decodeBase64Strict(parts[0], "recipient ML-KEM-768 ciphertext");
        byte[] ctEphemeral = decodeBase64Strict(parts[1], "ephemeral ML-KEM-768 ciphertext");
        if (ctRecipient.length != PostQuantumCryptoService.ML_KEM_768_CIPHERTEXT_BYTES
                || ctEphemeral.length != PostQuantumCryptoService.ML_KEM_768_CIPHERTEXT_BYTES) {
            throw new IllegalArgumentException("Invalid ML-KEM-768 ciphertext length in v2 KEM envelope");
        }
        return new byte[][]{ctRecipient, ctEphemeral};
    }

    private byte[] decodeBase64Strict(String b64, String label) {
        if (b64 == null || b64.isBlank()) {
            throw new IllegalArgumentException("Missing " + label);
        }
        try {
            return Base64.getDecoder().decode(b64.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Malformed Base64 for " + label, ex);
        }
    }

    private boolean isPendingExpired(SecureMessageEntity msg, Instant now) {
        return msg.getCreatedAt() == null || !now.isBefore(msg.getCreatedAt().plusSeconds(pendingMessageTtlSeconds));
    }

    /**
     * Atomically commits permanent terminal status (REJECTED/EXPIRED) first,
     * and erases the ephemeral key only after that DB transaction commits cleanly.
     * If the transaction throws or rolls back while still SENT, the key is preserved.
     */
    private boolean markTerminalAndEraseEphemeralKey(
            String messageId,
            String targetStatus,
            String outcome,
            String ephemeralKeyId
    ) {
        Integer updatedRows = persistenceService.inRequiresNew(() ->
                messageRepository.markTerminalIfPending(messageId, targetStatus, outcome)
        );
        if (updatedRows != null && updatedRows == 1) {
            keyStore.eraseIfPresent(ephemeralKeyId + EPHEMERAL_KEY_SUFFIX);
            return true;
        }
        return false;
    }

    private DeviceEntity resolveActiveDevice(Long deviceId, String expectedOwnerUsername, String roleLabel) {
        if (deviceId != null) {
            DeviceEntity device = deviceRepository.findById(deviceId)
                    .orElseThrow(() -> new ResourceNotFoundException("Device not found: " + deviceId));
            if (device.getOwner() == null || !device.getOwner().getUsername().equals(expectedOwnerUsername)) {
                throw new AccessDeniedBusinessException(
                        "DEVICE_OWNER_MISMATCH",
                        "Specified " + roleLabel + " device " + device.getDeviceUid()
                                + " does not belong to " + expectedOwnerUsername
                );
            }
            return device;
        }
        return deviceRepository.findFirstByOwnerUsernameAndStatusOrderByEnrolledAtDesc(expectedOwnerUsername, "ACTIVE")
                .orElseThrow(() -> new AccessDeniedBusinessException(
                        "NO_ACTIVE_DEVICE",
                        "No active device found for user " + expectedOwnerUsername
                ));
    }

    private SecureMessageResponse toDto(SecureMessageEntity m, String decryptedPlaintext) {
        return new SecureMessageResponse(
                m.getMessageId(),
                m.getSenderUsername(),
                m.getSenderDevice().getDeviceUid(),
                m.getRecipientUsername(),
                m.getRecipientDevice().getDeviceUid(),
                m.getAlgorithm(),
                m.getSignatureAlgorithm(),
                m.getStatus(),
                m.getVerificationOutcome(),
                m.isForwardSecrecyErased(),
                m.getEphemeralKeyId(),
                m.getAadJson(),
                decryptedPlaintext,
                m.getCreatedAt(),
                m.getDeliveredAt()
        );
    }
}
