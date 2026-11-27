package com.trustguard.repository;

import com.trustguard.entity.SecureMessageEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface SecureMessageRepository extends JpaRepository<SecureMessageEntity, Long> {
    Optional<SecureMessageEntity> findByMessageId(String messageId);
    List<SecureMessageEntity> findAllByOrderByCreatedAtDesc();
    List<SecureMessageEntity> findBySenderUsernameOrRecipientUsernameOrderByCreatedAtDesc(String senderUsername, String recipientUsername);
    List<SecureMessageEntity> findByStatusAndCreatedAtLessThanEqual(String status, Instant cutoff);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("UPDATE SecureMessageEntity m SET m.status = 'DELIVERED', m.verificationOutcome = :outcome, "
            + "m.forwardSecrecyErased = true, m.deliveredAt = :deliveredAt "
            + "WHERE m.messageId = :messageId AND m.status = 'SENT'")
    int markDeliveredIfPending(
            @Param("messageId") String messageId,
            @Param("outcome") String outcome,
            @Param("deliveredAt") Instant deliveredAt
    );

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("UPDATE SecureMessageEntity m SET m.status = :targetStatus, m.verificationOutcome = :outcome, "
            + "m.forwardSecrecyErased = true "
            + "WHERE m.messageId = :messageId AND m.status = 'SENT'")
    int markTerminalIfPending(
            @Param("messageId") String messageId,
            @Param("targetStatus") String targetStatus,
            @Param("outcome") String outcome
    );
}
