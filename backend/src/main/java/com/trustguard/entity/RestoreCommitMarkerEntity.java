package com.trustguard.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(
        name = "restore_commit_markers",
        uniqueConstraints = @UniqueConstraint(name = "uk_restore_commit_restore_id", columnNames = {"restore_id"})
)
public class RestoreCommitMarkerEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "restore_id", nullable = false, unique = true, length = 80)
    private String restoreId;

    @Column(name = "backup_id", nullable = false, length = 80)
    private String backupId;

    @Column(name = "staged_sha256", nullable = false, length = 64)
    private String stagedSha256;

    @Column(name = "committed_at", nullable = false)
    private Instant committedAt;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getRestoreId() { return restoreId; }
    public void setRestoreId(String restoreId) { this.restoreId = restoreId; }
    public String getBackupId() { return backupId; }
    public void setBackupId(String backupId) { this.backupId = backupId; }
    public String getStagedSha256() { return stagedSha256; }
    public void setStagedSha256(String stagedSha256) { this.stagedSha256 = stagedSha256; }
    public Instant getCommittedAt() { return committedAt; }
    public void setCommittedAt(Instant committedAt) { this.committedAt = committedAt; }
}
