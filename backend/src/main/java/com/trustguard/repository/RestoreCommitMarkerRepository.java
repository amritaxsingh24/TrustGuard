package com.trustguard.repository;

import com.trustguard.entity.RestoreCommitMarkerEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface RestoreCommitMarkerRepository extends JpaRepository<RestoreCommitMarkerEntity, Long> {
    Optional<RestoreCommitMarkerEntity> findByRestoreId(String restoreId);
    Optional<RestoreCommitMarkerEntity> findByRestoreIdAndStagedSha256(String restoreId, String stagedSha256);
}
