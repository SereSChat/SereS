-- SereS schema for MariaDB (10.6 or newer). Same tables and columns as the
-- SQLite database (migrations/0001_existing_schema.sql plus the columns and
-- tables db.rs adds), so data can be copied 1:1.
--
-- Statements are separated by a line with only "$$" (triggers contain ";").
-- Columns used in keys are VARCHAR (MariaDB can't index long TEXT), the rest
-- LONGTEXT. The binary collation compares like SQLite (case-sensitive, no
-- trailing-space padding); "COLLATE NOCASE" in queries becomes
-- utf8mb4_unicode_nopad_ci.

CREATE TABLE IF NOT EXISTS seres_write_lock (
    id INT PRIMARY KEY
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
INSERT IGNORE INTO seres_write_lock(id) VALUES (1)
$$
CREATE TABLE IF NOT EXISTS blocks (
    blocker_id VARCHAR(191) NOT NULL,
    blocked_id VARCHAR(191) NOT NULL,
    created_at LONGTEXT NOT NULL,
    was_friend BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (blocker_id, blocked_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS call_participants (
    call_id VARCHAR(191) NOT NULL,
    user_id VARCHAR(191) NOT NULL,
    state VARCHAR(16) NOT NULL CHECK (state IN ('ringing', 'joined', 'left', 'declined', 'missed')),
    updated_at LONGTEXT NOT NULL,
    seen_at LONGTEXT NOT NULL,
    PRIMARY KEY (call_id, user_id),
    INDEX idx_call_participants_user (user_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS call_signals (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    call_id VARCHAR(191) NOT NULL,
    from_id VARCHAR(191) NOT NULL,
    to_id VARCHAR(191) NOT NULL,
    kind VARCHAR(16) NOT NULL CHECK (kind IN ('offer', 'answer')),
    data LONGTEXT NOT NULL,
    created_at LONGTEXT NOT NULL,
    INDEX idx_call_signals_to (to_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS calls (
    id VARCHAR(191) PRIMARY KEY,
    chat_id VARCHAR(191) NOT NULL,
    started_by VARCHAR(191) NOT NULL,
    started_at LONGTEXT NOT NULL,
    answered_at LONGTEXT,
    ended_at VARCHAR(64),
    INDEX idx_calls_chat (chat_id, ended_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS chat_members (
    chat_id VARCHAR(191) NOT NULL,
    user_id VARCHAR(191) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'member',
    joined_at LONGTEXT NOT NULL,
    joined_seq BIGINT NOT NULL DEFAULT 0,
    cleared_seq BIGINT NOT NULL DEFAULT 0,
    last_read_seq BIGINT NOT NULL DEFAULT 0,
    hidden BIGINT NOT NULL DEFAULT 0,
    delivered_seq BIGINT NOT NULL DEFAULT 0,
    pinned BIGINT NOT NULL DEFAULT 0,
    archived BIGINT NOT NULL DEFAULT 0,
    reset_seq BIGINT NOT NULL DEFAULT 0,
    reset_cleared_seq BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (chat_id, user_id),
    INDEX idx_members_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS chats (
    id VARCHAR(191) PRIMARY KEY,
    type VARCHAR(16) NOT NULL CHECK (type IN ('dm', 'group')),
    name LONGTEXT,
    owner_id VARCHAR(191),
    dm_key VARCHAR(400) UNIQUE,
    created_at LONGTEXT NOT NULL,
    last_activity LONGTEXT NOT NULL,
    disappear_seconds BIGINT NOT NULL DEFAULT 0,
    avatar_updated_at LONGTEXT,
    invite_token VARCHAR(191),
    INDEX idx_chats_invite (invite_token)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS files (
    id VARCHAR(191) PRIMARY KEY,
    chat_id VARCHAR(191) NOT NULL,
    uploader_id VARCHAR(191) NOT NULL,
    message_id VARCHAR(191),
    size BIGINT NOT NULL,
    created_at LONGTEXT NOT NULL,
    INDEX idx_files_message (message_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS friend_invites (
    token VARCHAR(191) PRIMARY KEY,
    user_id VARCHAR(191) NOT NULL UNIQUE,
    created_at LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS friend_requests (
    from_id VARCHAR(191) NOT NULL,
    to_id VARCHAR(191) NOT NULL,
    created_at LONGTEXT NOT NULL,
    PRIMARY KEY (from_id, to_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS friendships (
    user_a VARCHAR(191) NOT NULL,
    user_b VARCHAR(191) NOT NULL,
    created_at LONGTEXT NOT NULL,
    PRIMARY KEY (user_a, user_b)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS message_key_shares (
    message_id VARCHAR(191) NOT NULL,
    recipient_id VARCHAR(191) NOT NULL,
    sharer_id VARCHAR(191) NOT NULL DEFAULT '',
    sharer_pub_ecdh LONGTEXT NOT NULL,
    iv LONGTEXT NOT NULL,
    k LONGTEXT NOT NULL,
    created_at LONGTEXT NOT NULL,
    PRIMARY KEY (message_id, recipient_id, sharer_id),
    INDEX idx_key_shares_recipient (recipient_id),
    INDEX idx_key_shares_message (message_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS messages (
    seq BIGINT PRIMARY KEY AUTO_INCREMENT,
    id VARCHAR(191) NOT NULL UNIQUE,
    chat_id VARCHAR(191) NOT NULL,
    sender_id VARCHAR(191),
    kind VARCHAR(16) NOT NULL CHECK (kind IN ('e2e', 'legacy', 'system')),
    payload LONGTEXT,
    created_at LONGTEXT NOT NULL,
    deleted BIGINT NOT NULL DEFAULT 0,
    rev BIGINT NOT NULL DEFAULT 0,
    edited_at LONGTEXT,
    silent BIGINT NOT NULL DEFAULT 0,
    expires_at VARCHAR(64),
    INDEX idx_messages_chat_rev (chat_id, rev),
    INDEX idx_messages_chat_seq (chat_id, seq),
    INDEX idx_messages_expires (expires_at),
    INDEX idx_messages_rev (rev),
    INDEX idx_messages_chat_sender (chat_id, sender_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS meta (
    `key` VARCHAR(191) PRIMARY KEY,
    value LONGTEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS muted_users (
    user_id VARCHAR(191) NOT NULL,
    muted_id VARCHAR(191) NOT NULL,
    created_at LONGTEXT NOT NULL,
    PRIMARY KEY (user_id, muted_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS passkeys (
    id VARCHAR(768) PRIMARY KEY,
    user_id VARCHAR(191) NOT NULL,
    public_key LONGTEXT NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    transports LONGTEXT,
    name LONGTEXT NOT NULL,
    created_at LONGTEXT NOT NULL,
    last_used_at LONGTEXT,
    INDEX idx_passkeys_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS password_resets (
    token_hash VARCHAR(191) PRIMARY KEY,
    user_id VARCHAR(191) NOT NULL,
    created_at LONGTEXT NOT NULL,
    expires_at LONGTEXT NOT NULL,
    used_at LONGTEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS pinned_messages (
    chat_id VARCHAR(191) NOT NULL,
    message_id VARCHAR(191) NOT NULL,
    pinned_by VARCHAR(191) NOT NULL,
    pinned_at LONGTEXT NOT NULL,
    PRIMARY KEY (chat_id, message_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS receipts (
    chat_id VARCHAR(191) NOT NULL,
    user_id VARCHAR(191) NOT NULL,
    kind VARCHAR(16) NOT NULL CHECK (kind IN ('delivered', 'read')),
    seq BIGINT NOT NULL,
    at LONGTEXT NOT NULL,
    INDEX idx_receipts (chat_id, user_id, kind, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id VARCHAR(191) NOT NULL,
    slot VARCHAR(191) NOT NULL,
    kdf_salt LONGTEXT NOT NULL,
    auth_hash LONGTEXT NOT NULL,
    enc_private LONGTEXT NOT NULL,
    created_at LONGTEXT NOT NULL,
    used_at LONGTEXT,
    PRIMARY KEY (user_id, slot)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS scheduled_messages (
    id VARCHAR(191) PRIMARY KEY,
    chat_id VARCHAR(191) NOT NULL,
    sender_id VARCHAR(191) NOT NULL,
    payload LONGTEXT NOT NULL,
    member_ids LONGTEXT NOT NULL,
    sender_sign_key LONGTEXT NOT NULL,
    send_at VARCHAR(64) NOT NULL,
    created_at LONGTEXT NOT NULL,
    member_keys LONGTEXT,
    INDEX idx_scheduled_due (send_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS twofa_challenges (
    token_hash VARCHAR(191) PRIMARY KEY,
    user_id VARCHAR(191) NOT NULL,
    purpose LONGTEXT NOT NULL,
    challenge LONGTEXT,
    attempts BIGINT NOT NULL DEFAULT 0,
    expires_at LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS user_key_history (
    user_id VARCHAR(191) NOT NULL,
    pub_ecdh LONGTEXT NOT NULL,
    pub_sign LONGTEXT NOT NULL,
    replaced_at LONGTEXT NOT NULL,
    INDEX idx_key_history_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash VARCHAR(191) PRIMARY KEY,
    user_id VARCHAR(191) NOT NULL,
    expires_at LONGTEXT NOT NULL,
    created_at LONGTEXT NOT NULL,
    last_seen LONGTEXT,
    user_agent LONGTEXT,
    approved BIGINT NOT NULL DEFAULT 1,
    INDEX idx_sessions_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(191) PRIMARY KEY,
    email VARCHAR(255),
    username VARCHAR(255),
    passwd LONGTEXT,
    auth_version BIGINT NOT NULL DEFAULT 0,
    kdf_salt LONGTEXT,
    kdf_iterations BIGINT,
    pub_ecdh LONGTEXT,
    pub_sign LONGTEXT,
    enc_private LONGTEXT,
    created_at LONGTEXT,
    display_name LONGTEXT,
    last_seen LONGTEXT,
    show_last_seen BIGINT NOT NULL DEFAULT 1,
    totp_secret LONGTEXT,
    totp_pending LONGTEXT,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    main_session VARCHAR(191),
    status_text LONGTEXT,
    INDEX idx_users_email (email),
    INDEX idx_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS user_avatars (
    user_id VARCHAR(191) PRIMARY KEY,
    image LONGBLOB NOT NULL,
    updated_at LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS group_avatars (
    chat_id VARCHAR(191) PRIMARY KEY,
    image LONGBLOB NOT NULL,
    updated_at LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS file_blobs (
    id VARCHAR(191) PRIMARY KEY,
    data LONGBLOB NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS group_bans (
    chat_id VARCHAR(191) NOT NULL,
    user_id VARCHAR(191) NOT NULL,
    banned_at LONGTEXT NOT NULL,
    PRIMARY KEY (chat_id, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS device_links (
    token_hash VARCHAR(191) PRIMARY KEY,
    code VARCHAR(191) NOT NULL UNIQUE,
    pub LONGTEXT NOT NULL,
    user_agent LONGTEXT,
    created_at LONGTEXT NOT NULL,
    expires_at LONGTEXT NOT NULL,
    user_id VARCHAR(191),
    sealed LONGTEXT,
    state VARCHAR(32) NOT NULL DEFAULT 'waiting',
    sas_commit LONGTEXT,
    main_nonce LONGTEXT,
    main_pub LONGTEXT,
    device_nonce LONGTEXT,
    claim_mac LONGTEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint VARCHAR(768) PRIMARY KEY,
    user_id VARCHAR(191) NOT NULL,
    session_hash VARCHAR(191) NOT NULL,
    p256dh LONGTEXT NOT NULL,
    auth LONGTEXT NOT NULL,
    created_at LONGTEXT NOT NULL,
    INDEX idx_push_subscriptions_user (user_id),
    INDEX idx_push_subscriptions_session (session_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS apns_tokens (
    token VARCHAR(191) PRIMARY KEY,
    user_id VARCHAR(191) NOT NULL,
    session_hash VARCHAR(191) NOT NULL,
    kind VARCHAR(32) NOT NULL,
    environment LONGTEXT NOT NULL,
    topic LONGTEXT,
    created_at LONGTEXT NOT NULL,
    last_used_at LONGTEXT,
    INDEX idx_apns_tokens_user (user_id, kind),
    INDEX idx_apns_tokens_session (session_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS apns_call_ends (
    call_id VARCHAR(191) NOT NULL,
    user_id VARCHAR(191) NOT NULL,
    created_at LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS user_settings (
    user_id VARCHAR(191) PRIMARY KEY,
    show_last_seen BIGINT NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS email_codes (
    email VARCHAR(191) PRIMARY KEY,
    code_hash LONGTEXT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    created_at LONGTEXT NOT NULL,
    expires_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS admin_login_states (
    state_hash VARCHAR(191) PRIMARY KEY,
    nonce LONGTEXT NOT NULL,
    verifier LONGTEXT NOT NULL,
    created_at LONGTEXT NOT NULL,
    expires_at LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash VARCHAR(191) PRIMARY KEY,
    csrf LONGTEXT NOT NULL,
    oid LONGTEXT NOT NULL,
    name LONGTEXT,
    upn LONGTEXT,
    ip LONGTEXT,
    user_agent LONGTEXT,
    created_at LONGTEXT NOT NULL,
    expires_at LONGTEXT NOT NULL,
    last_seen LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS admin_audit (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    at VARCHAR(64) NOT NULL,
    admin_oid LONGTEXT,
    admin_name LONGTEXT,
    action LONGTEXT NOT NULL,
    target LONGTEXT,
    detail LONGTEXT,
    ip LONGTEXT,
    INDEX idx_admin_audit_at (at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
$$
CREATE TABLE IF NOT EXISTS reports (
    id VARCHAR(191) PRIMARY KEY,
    reporter_id LONGTEXT NOT NULL,
    reported_id LONGTEXT NOT NULL,
    reason LONGTEXT NOT NULL,
    details LONGTEXT,
    chat_id LONGTEXT,
    message_id LONGTEXT,
    message_text LONGTEXT,
    message_sent_at LONGTEXT,
    status VARCHAR(16) NOT NULL DEFAULT 'open',
    note LONGTEXT,
    handled_by LONGTEXT,
    handled_at LONGTEXT,
    created_at VARCHAR(64) NOT NULL,
    INDEX idx_reports_status (status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin
