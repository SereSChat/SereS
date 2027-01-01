use crate::database::Db;
use anyhow::{Context, Result};
use sqlx::{
    sqlite::SqliteConnectOptions, sqlite::SqliteJournalMode, sqlite::SqlitePoolOptions,
    sqlite::SqliteSynchronous,
};
use std::{collections::HashSet, fs, path::Path, str::FromStr, time::Duration};
use uuid::Uuid;

/// Columns added after the first schema, per table (SQLite types). New
/// columns go here: SQLite and MariaDB both get them on start (MariaDB with
/// INTEGER -> BIGINT, TEXT -> LONGTEXT).
const COLUMN_UPGRADES: &[(&str, &[(&str, &str)])] = &[
    (
        "users",
        &[
            ("auth_version", "INTEGER NOT NULL DEFAULT 0"),
            ("kdf_salt", "TEXT"),
            ("kdf_iterations", "INTEGER"),
            ("pub_ecdh", "TEXT"),
            ("pub_sign", "TEXT"),
            ("enc_private", "TEXT"),
            ("created_at", "TEXT"),
            ("display_name", "TEXT"),
            ("last_seen", "TEXT"),
            ("show_last_seen", "INTEGER NOT NULL DEFAULT 1"),
            ("totp_secret", "TEXT"),
            ("totp_pending", "TEXT"),
            ("totp_last_step", "INTEGER NOT NULL DEFAULT 0"),
            // Session (token hash) of the device that allows new devices.
            ("main_session", "TEXT"),
            // Short text shown under the profile, like WhatsApp's "About".
            ("status_text", "TEXT"),
            // Set by an administrator: the account can't log in.
            ("banned_at", "TEXT"),
            ("ban_reason", "TEXT"),
            // Created by an administrator with a temporary password: until this
            // time the owner can sign in once to choose their own password
            // (and create their keys). NULL for every normal account.
            ("password_setup_until", "TEXT"),
            // When the e-mail address was confirmed with a code (registration).
            ("email_verified_at", "TEXT"),
            // Post-quantum (ML-KEM-768) public key and its signature by the
            // account's signing key. The seed is inside enc_private.
            ("pub_kem", "TEXT"),
            ("kem_sig", "TEXT"),
            // Who may send this account a friend request:
            // 0 = everyone, 1 = only friends of friends, 2 = nobody.
            ("friend_requests_from", "INTEGER NOT NULL DEFAULT 0"),
        ],
    ),
    // Per device: when it was last used and which browser / system it is.
    (
        "user_sessions",
        &[
            ("last_seen", "TEXT"),
            ("user_agent", "TEXT"),
            // 0 while a new device waits for the main device to allow it.
            ("approved", "INTEGER NOT NULL DEFAULT 1"),
            // 1 once the device holds the account's ML-KEM key (see keys.rs).
            ("kem_ready", "INTEGER NOT NULL DEFAULT 0"),
        ],
    ),
    // Invite link of a group (only the owner sees and changes it).
    ("chats", &[("invite_token", "TEXT")]),
    ("blocks", &[("was_friend", "INTEGER NOT NULL DEFAULT 0")]),
    (
        "chat_members",
        &[
            ("delivered_seq", "INTEGER NOT NULL DEFAULT 0"),
            ("pinned", "INTEGER NOT NULL DEFAULT 0"),
            ("archived", "INTEGER NOT NULL DEFAULT 0"),
            ("reset_seq", "INTEGER NOT NULL DEFAULT 0"),
            ("reset_cleared_seq", "INTEGER NOT NULL DEFAULT 0"),
        ],
    ),
    (
        "messages",
        &[
            ("edited_at", "TEXT"),
            ("silent", "INTEGER NOT NULL DEFAULT 0"),
            ("expires_at", "TEXT"),
        ],
    ),
    (
        "chats",
        &[
            ("disappear_seconds", "INTEGER NOT NULL DEFAULT 0"),
            ("avatar_updated_at", "TEXT"),
        ],
    ),
    // Servers that ran #63 created group_bans without banned_at.
    ("group_bans", &[("banned_at", "TEXT")]),
    ("scheduled_messages", &[("member_keys", "TEXT")]),
    // ML-KEM ciphertext of a key shared post-quantum.
    ("message_key_shares", &[("kem", "TEXT")]),
    // Commit-then-reveal SAS handshake fields for device linking (#65).
    (
        "device_links",
        &[
            ("sas_commit", "TEXT"),
            ("main_nonce", "TEXT"),
            ("main_pub", "TEXT"),
            ("device_nonce", "TEXT"),
            ("claim_mac", "TEXT"),
        ],
    ),
];

/// Statements of a MariaDB migration file (separated by "$$" lines).
fn mariadb_statements(file: &str) -> impl Iterator<Item = &str> {
    file.split("\n$$\n").map(str::trim).filter(|statement| {
        statement
            .lines()
            .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with("--"))
    })
}

const MARIADB_SCHEMA: &str = include_str!("../migrations/mariadb/0001_schema.sql");
const MARIADB_TRIGGERS: &str = include_str!("../migrations/mariadb/0002_triggers.sql");

/// Accepts mysql://, mariadb:// (the same protocol) as the database address.
pub fn mariadb_url(url: &str) -> String {
    match url.strip_prefix("mariadb://") {
        Some(rest) => format!("mysql://{rest}"),
        None => url.to_owned(),
    }
}

/// Connects to MariaDB (or MySQL) and creates or updates the schema.
pub async fn connect_mariadb(url: &str) -> Result<Db> {
    let db = open_mariadb(url).await?;
    create_mariadb_schema(&db).await?;
    create_mariadb_triggers(&db).await?;
    crate::database::query("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1')")
        .execute(&db)
        .await?;
    Ok(db)
}

/// Opens the pool only (no schema changes).
pub async fn open_mariadb(url: &str) -> Result<Db> {
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
    let options = MySqlConnectOptions::from_str(&mariadb_url(url))
        .context("SERES_DATABASE_URL is not a valid mysql:// or mariadb:// address")?
        .charset("utf8mb4");
    let pool = MySqlPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(30))
        .after_connect(|conn, _| {
            Box::pin(async move {
                use sqlx::Executor;
                // Backslashes in literals mean the same as in SQLite; reads
                // in a transaction see what others committed (like SQLite).
                // Text and parameters compare like SQLite (case-sensitive).
                conn.execute("SET NAMES utf8mb4 COLLATE utf8mb4_nopad_bin")
                    .await?;
                conn.execute(
                    "SET SESSION sql_mode = CONCAT(@@sql_mode, ',NO_BACKSLASH_ESCAPES,STRICT_ALL_TABLES')",
                )
                .await?;
                conn.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .context("connect to MariaDB")?;
    Ok(Db::from(pool))
}

pub async fn create_mariadb_schema(db: &Db) -> Result<()> {
    for statement in mariadb_statements(MARIADB_SCHEMA) {
        crate::database::raw_sql(statement)
            .execute(db)
            .await
            .with_context(|| format!("create MariaDB schema: {}", first_line(statement)))?;
    }
    for (table, columns) in COLUMN_UPGRADES {
        ensure_columns(db, table, columns).await?;
    }
    Ok(())
}

pub async fn create_mariadb_triggers(db: &Db) -> Result<()> {
    for statement in mariadb_statements(MARIADB_TRIGGERS) {
        crate::database::raw_sql(statement)
            .execute(db)
            .await
            .with_context(|| format!("create MariaDB trigger: {}", first_line(statement)))?;
    }
    ensure_mariadb_unique_names(db).await;
    Ok(())
}

/// Unique indexes (case-insensitive) on usernames and e-mail addresses.
/// The triggers alone can't stop two sign-ups at the same moment: each one
/// checks before the other has committed, so both get in. A unique index is
/// checked by the database itself. It needs a generated column with a
/// case-insensitive collation, because the table compares case-sensitively.
/// An old installation that already has duplicates keeps only the triggers
/// (a warning is logged); nothing else changes for it.
const UNIQUE_NAME_INDEXES: &[(&str, &str)] = &[
    ("uq_users_username_ci", "username_ci"),
    ("uq_users_email_ci", "email_ci"),
];

async fn ensure_mariadb_unique_names(db: &Db) {
    let columns = crate::database::raw_sql(
        "ALTER TABLE users
           ADD COLUMN IF NOT EXISTS username_ci VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_nopad_ci AS (username) VIRTUAL,
           ADD COLUMN IF NOT EXISTS email_ci VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_nopad_ci AS (email) VIRTUAL",
    )
    .execute(db)
    .await;
    if let Err(error) = columns {
        tracing::warn!(%error, "could not add the columns for unique usernames/e-mails; the triggers still check them");
        return;
    }
    for (index, column) in UNIQUE_NAME_INDEXES {
        if let Err(error) = crate::database::raw_sql(&format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS {index} ON users({column})"
        ))
        .execute(db)
        .await
        {
            tracing::warn!(%error, index, "unique index not created (existing duplicates?); the triggers still refuse new ones");
        }
    }
}

pub async fn drop_mariadb_triggers(db: &Db) -> Result<()> {
    // Copying old data may bring duplicates the indexes would refuse; they
    // come back with the triggers afterwards.
    for (index, _) in UNIQUE_NAME_INDEXES {
        crate::database::raw_sql(&format!("DROP INDEX IF EXISTS {index} ON users"))
            .execute(db)
            .await?;
    }
    for statement in mariadb_statements(MARIADB_TRIGGERS) {
        if let Some(name) = statement
            .split_whitespace()
            .skip_while(|word| *word != "EXISTS")
            .nth(1)
        {
            crate::database::raw_sql(&format!("DROP TRIGGER IF EXISTS {name}"))
                .execute(db)
                .await?;
        }
    }
    Ok(())
}

fn first_line(statement: &str) -> &str {
    statement
        .lines()
        .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with("--"))
        .unwrap_or("")
}

pub async fn connect(path: &Path) -> Result<Db> {
    // Tests run against MariaDB too: SERES_TEST_MARIADB_URL=mysql://root:pw@host:3306
    // gives every test its own new database.
    #[cfg(test)]
    if let Ok(url) = std::env::var("SERES_TEST_MARIADB_URL") {
        let name = format!("seres_test_{}", Uuid::new_v4().simple());
        let admin = open_mariadb(&url).await?;
        crate::database::raw_sql(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await?;
        admin.close().await;
        return connect_mariadb(&format!("{}/{name}", url.trim_end_matches('/'))).await;
    }
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    ensure_private_db_permissions(path, true)?;
    let options = SqliteConnectOptions::from_str(&format!("sqlite:{}", path.display()))?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        // Safe with WAL (no corruption risk) and avoids an fsync per commit.
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(15));
    let pool = SqlitePoolOptions::new()
        .max_connections(16)
        .connect_with(options)
        .await
        .context("connect to SQLite database")?;
    let pool = Db::from(pool);
    ensure_private_db_permissions(path, false)?;

    crate::database::raw_sql(include_str!("../migrations/0001_existing_schema.sql"))
        .execute(&pool)
        .await
        .context("create base schema")?;
    // Servers that ran #63 created group_bans without banned_at.
    crate::database::query(
        "CREATE TABLE IF NOT EXISTS group_bans (chat_id TEXT NOT NULL, user_id TEXT NOT NULL, banned_at TEXT NOT NULL, PRIMARY KEY(chat_id, user_id))",
    )
    .execute(&pool)
    .await?;
    // Linking a new device by QR code, link or code (see api/devices.rs).
    // Created before COLUMN_UPGRADES so fresh SQLite databases don't fail on ALTER TABLE.
    crate::database::query("CREATE TABLE IF NOT EXISTS device_links (token_hash TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, pub TEXT NOT NULL, user_agent TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, user_id TEXT, sealed TEXT, state TEXT NOT NULL DEFAULT 'waiting', sas_commit TEXT, main_nonce TEXT, main_pub TEXT, device_nonce TEXT, claim_mac TEXT)")
        .execute(&pool).await?;
    for (table, columns) in COLUMN_UPGRADES {
        ensure_columns(&pool, table, columns).await?;
    }

    crate::database::raw_sql(include_str!("../migrations/0002_indexes.sql"))
        .execute(&pool)
        .await
        .context("create indexes")?;
    crate::database::raw_sql(include_str!("../migrations/0003_email_uniqueness.sql"))
        .execute(&pool)
        .await
        .context("enforce email uniqueness")?;
    // Older installations can contain names that differ only by case. Keep
    // their data intact and enforce case-insensitive uniqueness on new users.
    let _ = crate::database::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase ON users(username COLLATE NOCASE)",
    )
    .execute(&pool)
    .await;
    crate::database::raw_sql(
        "CREATE TRIGGER IF NOT EXISTS users_username_unique_insert
         BEFORE INSERT ON users
         WHEN NEW.username IS NOT NULL AND EXISTS (
             SELECT 1 FROM users WHERE username = NEW.username COLLATE NOCASE
         )
         BEGIN
             SELECT RAISE(ABORT, 'Username already in use');
         END;
         CREATE TRIGGER IF NOT EXISTS users_username_unique_update
         BEFORE UPDATE OF username ON users
         WHEN NEW.username IS NOT OLD.username AND NEW.username IS NOT NULL AND EXISTS (
             SELECT 1 FROM users WHERE username = NEW.username COLLATE NOCASE AND rowid != OLD.rowid
         )
         BEGIN
             SELECT RAISE(ABORT, 'Username already in use');
         END;",
    )
    .execute(&pool)
    .await
    .context("enforce username uniqueness")?;
    crate::database::query("CREATE INDEX IF NOT EXISTS idx_messages_rev ON messages(rev)")
        .execute(&pool)
        .await?;
    // For "did this person write in one of my chats" (keys of former members).
    crate::database::query(
        "CREATE INDEX IF NOT EXISTS idx_messages_chat_sender ON messages(chat_id, sender_id)",
    )
    .execute(&pool)
    .await?;
    migrate_message_key_shares(&pool).await?;
    crate::database::query(
        "CREATE INDEX IF NOT EXISTS idx_key_shares_message ON message_key_shares(message_id)",
    )
    .execute(&pool)
    .await?;
    crate::database::query("CREATE TABLE IF NOT EXISTS user_avatars (user_id TEXT PRIMARY KEY, image BLOB NOT NULL, updated_at TEXT NOT NULL)")
        .execute(&pool).await?;
    crate::database::query("CREATE TABLE IF NOT EXISTS group_avatars (chat_id TEXT PRIMARY KEY, image BLOB NOT NULL, updated_at TEXT NOT NULL)")
        .execute(&pool).await?;
    crate::database::query(
        "CREATE TABLE IF NOT EXISTS file_blobs (id TEXT PRIMARY KEY, data BLOB NOT NULL)",
    )
    .execute(&pool)
    .await?;
    // Web push: one subscription per device, tied to the device's session.
    crate::database::query("CREATE TABLE IF NOT EXISTS push_subscriptions (endpoint TEXT PRIMARY KEY, user_id TEXT NOT NULL, session_hash TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at TEXT NOT NULL)")
        .execute(&pool).await?;
    crate::database::query(
        "CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user ON push_subscriptions(user_id)",
    )
    .execute(&pool)
    .await?;
    crate::database::query(
        "CREATE INDEX IF NOT EXISTS idx_push_subscriptions_session ON push_subscriptions(session_hash)",
    )
    .execute(&pool)
    .await?;
    crate::database::query("CREATE TRIGGER IF NOT EXISTS push_subscriptions_logout AFTER DELETE ON user_sessions BEGIN DELETE FROM push_subscriptions WHERE session_hash=OLD.token_hash; END")
        .execute(&pool).await?;
    // APNs (iOS app): device tokens for alerts and VoIP calls, also tied to
    // the device's session (see api/apns.rs). They go when the device logs out.
    crate::database::query("CREATE TABLE IF NOT EXISTS apns_tokens (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, session_hash TEXT NOT NULL, kind TEXT NOT NULL, environment TEXT NOT NULL, topic TEXT, created_at TEXT NOT NULL, last_used_at TEXT)")
        .execute(&pool).await?;
    crate::database::query(
        "CREATE INDEX IF NOT EXISTS idx_apns_tokens_user ON apns_tokens(user_id, kind)",
    )
    .execute(&pool)
    .await?;
    crate::database::query(
        "CREATE INDEX IF NOT EXISTS idx_apns_tokens_session ON apns_tokens(session_hash)",
    )
    .execute(&pool)
    .await?;
    crate::database::query("CREATE TRIGGER IF NOT EXISTS apns_tokens_logout AFTER DELETE ON user_sessions BEGIN DELETE FROM apns_tokens WHERE session_hash=OLD.token_hash; END")
        .execute(&pool).await?;
    // A call stopped ringing for someone with an iOS device: noted in the same
    // transaction, sent afterwards as a silent push so CallKit stops ringing.
    crate::database::query("CREATE TABLE IF NOT EXISTS apns_call_ends (call_id TEXT NOT NULL, user_id TEXT NOT NULL, created_at TEXT NOT NULL)")
        .execute(&pool).await?;
    crate::database::query("CREATE TRIGGER IF NOT EXISTS apns_call_stopped_ringing AFTER UPDATE OF state ON call_participants WHEN OLD.state='ringing' AND NEW.state!='ringing' AND EXISTS (SELECT 1 FROM apns_tokens WHERE user_id=NEW.user_id AND kind='voip') BEGIN INSERT INTO apns_call_ends(call_id,user_id,created_at) VALUES(NEW.call_id,NEW.user_id,strftime('%Y-%m-%dT%H:%M:%SZ','now')); END")
        .execute(&pool).await?;
    // Admin panel (Microsoft sign-in): pending sign-ins, sessions, audit log.
    crate::database::raw_sql(
        "CREATE TABLE IF NOT EXISTS admin_login_states (state_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS admin_sessions (token_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, oid TEXT NOT NULL, name TEXT, upn TEXT, ip TEXT, user_agent TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, last_seen TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS admin_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, admin_oid TEXT, admin_name TEXT, action TEXT NOT NULL, target TEXT, detail TEXT, ip TEXT);
         CREATE INDEX IF NOT EXISTS idx_admin_audit_at ON admin_audit(at);
         CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, reporter_id TEXT NOT NULL, reported_id TEXT NOT NULL, reason TEXT NOT NULL, details TEXT, chat_id TEXT, message_id TEXT, message_text TEXT, message_sent_at TEXT, status TEXT NOT NULL DEFAULT 'open', note TEXT, handled_by TEXT, handled_at TEXT, created_at TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status, created_at);",
    )
    .execute(&pool)
    .await
    .context("create admin tables")?;
    // Codes that confirm the e-mail address before an account is created.
    crate::database::query("CREATE TABLE IF NOT EXISTS email_codes (email TEXT PRIMARY KEY, code_hash TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, expires_at TEXT NOT NULL)")
        .execute(&pool).await?;
    crate::database::query("CREATE TABLE IF NOT EXISTS user_settings (user_id TEXT PRIMARY KEY, show_last_seen INTEGER NOT NULL DEFAULT 1)")
        .execute(&pool).await?;
    crate::database::query("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1')")
        .execute(&pool)
        .await?;
    ensure_private_db_permissions(path, false)?;
    Ok(pool)
}

fn ensure_private_db_permissions(path: &Path, create_if_missing: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if path != Path::new(":memory:") {
            if create_if_missing && !path.exists() {
                fs::OpenOptions::new()
                    .create(true)
                    // Never empty a database that appeared in the meantime.
                    .truncate(false)
                    .write(true)
                    .mode(0o600)
                    .open(path)?;
            }
            if path.exists() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
            for suffix in ["-wal", "-shm"] {
                let sidecar = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
                if sidecar.exists() {
                    let _ = fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, create_if_missing);
    }
    Ok(())
}

async fn migrate_message_key_shares(pool: &Db) -> Result<()> {
    let cols = crate::database::query("PRAGMA table_info(message_key_shares)")
        .fetch_all(pool)
        .await?;
    let sharer_is_pk = cols.iter().any(|row| {
        row.try_get::<String, _>("name").ok().as_deref() == Some("sharer_id")
            && row.try_get::<i64, _>("pk").unwrap_or(0) > 0
    });
    if sharer_is_pk {
        return Ok(());
    }
    let mut tx = pool.begin_write().await?;
    crate::database::raw_sql(
        "CREATE TABLE message_key_shares_new (
            message_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            sharer_id TEXT NOT NULL DEFAULT '',
            sharer_pub_ecdh TEXT NOT NULL,
            iv TEXT NOT NULL,
            k TEXT NOT NULL,
            created_at TEXT NOT NULL,
            kem TEXT,
            PRIMARY KEY (message_id, recipient_id, sharer_id)
        );
        INSERT OR IGNORE INTO message_key_shares_new (message_id, recipient_id, sharer_id, sharer_pub_ecdh, iv, k, created_at)
        SELECT message_id, recipient_id, COALESCE(sharer_id, ''), sharer_pub_ecdh, iv, k, created_at FROM message_key_shares;
        DROP TABLE message_key_shares;
        ALTER TABLE message_key_shares_new RENAME TO message_key_shares;
        CREATE INDEX IF NOT EXISTS idx_key_shares_recipient ON message_key_shares(recipient_id);",
    )
    .execute(&mut *tx)
    .await
    .context("migrate message_key_shares primary key")?;
    tx.commit().await?;
    Ok(())
}

async fn ensure_columns(pool: &Db, table: &str, columns: &[(&str, &str)]) -> Result<()> {
    // Table names and definitions come only from the static migration list above.
    let existing: std::collections::HashSet<String> = if pool.is_mysql() {
        crate::database::query_scalar::<String>(
            "SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=?",
        )
        .bind(table)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect()
    } else {
        crate::database::query(&format!("PRAGMA table_info({table})"))
            .fetch_all(pool)
            .await?
            .iter()
            .filter_map(|row| row.try_get::<String, _>("name").ok())
            .collect()
    };
    for (name, definition) in columns {
        if !existing.contains(*name) {
            let definition = if pool.is_mysql() {
                definition
                    .replace("INTEGER", "BIGINT")
                    .replace("TEXT", "LONGTEXT")
            } else {
                (*definition).to_owned()
            };
            let added = crate::database::query(&format!(
                "ALTER TABLE {table} ADD COLUMN {name} {definition}"
            ))
            .execute(pool)
            .await;
            // The admin container may start at the same time on the same
            // database and add the column first: that is fine.
            if let Err(err) = added
                // SQLite: "duplicate column name", MariaDB: "Duplicate column name".
                && !err.to_string().to_ascii_lowercase().contains("duplicate column name")
            {
                return Err(err).with_context(|| format!("add {table}.{name}"));
            }
        }
    }
    Ok(())
}

pub async fn ensure_server_secret(pool: &Db) -> Result<()> {
    let secret =
        crate::database::query_scalar::<String>("SELECT value FROM meta WHERE key='server_secret'")
            .fetch_optional(pool)
            .await?;
    if secret.is_none() {
        let secret = rand::random::<[u8; 32]>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        crate::database::query("INSERT OR IGNORE INTO meta(key,value) VALUES('server_secret',?)")
            .bind(secret)
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// Sessions used to expire 90 days after login. Approved sessions that are
/// still valid get the new sliding expiry (`SESSION_DAYS` from now) once;
/// after that only using a device moves its expiry forward.
pub async fn extend_valid_sessions(pool: &Db) -> Result<()> {
    let now = crate::api::auth::now_iso();
    let expiry = crate::api::auth::session_expiry();
    let mut tx = pool.begin_write().await?;
    let claimed = crate::database::query(
        "INSERT OR IGNORE INTO meta(key,value) VALUES('sessions_sliding_400d_migrated',?)",
    )
    .bind(&now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if claimed == 1 {
        crate::database::query(
            "UPDATE user_sessions SET expires_at=? WHERE approved=1 AND expires_at>? AND expires_at<?",
        )
        .bind(&expiry)
        .bind(&now)
        .bind(&expiry)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Imports the previous JSON/per-chat SQLite format once, without deleting the
/// original files. Data remains end-to-end encrypted exactly as before.
pub async fn import_legacy(pool: &Db, data_dir: &Path) -> Result<()> {
    let done = crate::database::query_scalar::<String>(
        "SELECT value FROM meta WHERE key='legacy_files_migrated'",
    )
    .fetch_optional(pool)
    .await?;
    if done.is_some() {
        return Ok(());
    }
    let user_ids: HashSet<String> = crate::database::query_scalar("SELECT id FROM users")
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
    let now = now_iso();
    let mut tx = pool.begin().await?;
    let user_root = data_dir.join("user_data");
    {
        for entry in legacy_entries(&user_root)? {
            let user_id = entry.file_name().to_string_lossy().into_owned();
            if !user_ids.contains(&user_id) {
                continue;
            }
            if let Some(value) = read_json(&entry.path().join("friends.json"))?
                && let Some(friends) = value.get("friends").and_then(serde_json::Value::as_array)
            {
                for friend in friends.iter().filter_map(serde_json::Value::as_str) {
                    if user_ids.contains(friend) && friend != user_id {
                        let (a, b) = if user_id.as_str() < friend {
                            (user_id.as_str(), friend)
                        } else {
                            (friend, user_id.as_str())
                        };
                        crate::database::query("INSERT OR IGNORE INTO friendships(user_a,user_b,created_at) VALUES(?,?,?)")
                                .bind(a).bind(b).bind(&now).execute(&mut *tx).await?;
                    }
                }
            }
            if let Some(value) = read_json(&entry.path().join("pending_friends.json"))?
                && let Some(pending) = value.get("pending").and_then(serde_json::Value::as_array)
            {
                for from_id in pending.iter().filter_map(serde_json::Value::as_str) {
                    if user_ids.contains(from_id) && from_id != user_id {
                        crate::database::query("INSERT OR IGNORE INTO friend_requests(from_id,to_id,created_at) VALUES(?,?,?)")
                                .bind(from_id).bind(&user_id).bind(&now).execute(&mut *tx).await?;
                    }
                }
            }
        }
    }

    let chats_root = data_dir.join("chats");
    {
        for entry in legacy_entries(&chats_root)? {
            let old_chat_id = entry.file_name().to_string_lossy().into_owned();
            let Some(users) = read_json(&entry.path().join("users.json"))?.and_then(|v| {
                v.get("users")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
            }) else {
                continue;
            };
            if users.len() != 2 {
                continue;
            }
            let Some(first) = users[0].as_str() else {
                continue;
            };
            let Some(second) = users[1].as_str() else {
                continue;
            };
            if first == second || !user_ids.contains(first) || !user_ids.contains(second) {
                continue;
            }
            let (a, b) = if first < second {
                (first, second)
            } else {
                (second, first)
            };
            let dm_key = format!("{a}:{b}");
            let found = crate::database::query("SELECT 1 FROM chats WHERE dm_key=?")
                .bind(&dm_key)
                .fetch_optional(&mut *tx)
                .await?;
            if found.is_some() {
                continue;
            }
            let chat_id = Uuid::parse_str(&old_chat_id)
                .map(|_| old_chat_id.clone())
                .unwrap_or_else(|_| Uuid::new_v4().to_string());
            let messages = legacy_messages(&entry.path().join("history.db")).await?;
            let last_activity = messages
                .last()
                .map(|m| legacy_timestamp(&m.timestamp))
                .unwrap_or_else(|| now.clone());
            crate::database::query("INSERT INTO chats(id,type,name,owner_id,dm_key,created_at,last_activity) VALUES(?,'dm',NULL,NULL,?,?,?)")
                .bind(&chat_id).bind(&dm_key).bind(&now).bind(&last_activity).execute(&mut *tx).await?;
            for user_id in [a, b] {
                crate::database::query("INSERT INTO chat_members(chat_id,user_id,role,joined_at) VALUES(?,?,'member',?)")
                    .bind(&chat_id).bind(user_id).bind(&now).execute(&mut *tx).await?;
            }
            for message in messages {
                if message
                    .sender_id
                    .as_deref()
                    .is_none_or(|sender| sender != a && sender != b)
                {
                    continue;
                }
                let id = message
                    .id
                    .filter(|id| !id.is_empty())
                    .unwrap_or_else(|| Uuid::new_v4().to_string());
                let payload =
                    serde_json::json!({"text":message.content.unwrap_or_default()}).to_string();
                let inserted=crate::database::query("INSERT OR IGNORE INTO messages(id,chat_id,sender_id,kind,payload,created_at) VALUES(?,?,?,'legacy',?,?)")
                    .bind(id).bind(&chat_id).bind(message.sender_id).bind(payload).bind(legacy_timestamp(&message.timestamp)).execute(&mut *tx).await?;
                if inserted.rows_affected() > 0 {
                    let seq = inserted.last_insert_rowid();
                    crate::database::query("UPDATE messages SET rev=seq WHERE seq=?")
                        .bind(seq)
                        .execute(&mut *tx)
                        .await?;
                }
            }
        }
    }
    crate::database::query("INSERT INTO meta(key,value) VALUES('legacy_files_migrated',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(now).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct LegacyMessage {
    id: Option<String>,
    sender_id: Option<String>,
    content: Option<String>,
    timestamp: String,
}

async fn legacy_messages(path: &Path) -> Result<Vec<LegacyMessage>> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    if metadata.len() == 0 {
        return Ok(Vec::new());
    }
    let options = SqliteConnectOptions::new().filename(path).read_only(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .with_context(|| format!("open legacy history {}", path.display()))?;
    let rows = crate::database::query(
        "SELECT id,sender_id,content,timestamp FROM messages ORDER BY timestamp ASC",
    )
    .fetch_all(&Db::from(pool.clone()))
    .await;
    pool.close().await;
    let rows = rows.with_context(|| format!("read legacy history {}", path.display()))?;
    rows.into_iter()
        .map(|row| {
            Ok(LegacyMessage {
                id: row.try_get("id")?,
                sender_id: row.try_get("sender_id")?,
                content: row.try_get("content")?,
                timestamp: row.try_get("timestamp")?,
            })
        })
        .collect::<Result<Vec<_>>>()
}

fn legacy_entries(path: &Path) -> Result<Vec<fs::DirEntry>> {
    match fs::read_dir(path) {
        Ok(entries) => entries
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("read legacy directory {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => {
            Err(error).with_context(|| format!("read legacy directory {}", path.display()))
        }
    }
}

fn optional_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read legacy file {}", path.display())),
    }
}

fn read_json(path: &Path) -> Result<Option<serde_json::Value>> {
    optional_file(path)?
        .map(|raw| {
            serde_json::from_slice(&raw)
                .with_context(|| format!("parse legacy JSON {}", path.display()))
        })
        .transpose()
}

fn legacy_timestamp(value: &str) -> String {
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S")
        .map(|dt| dt.and_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|_| now_iso())
}

/// Moves legacy avatar and attachment bytes into SQLite BLOB tables. Files are
/// retained as a backup; new uploads never touch the filesystem.
pub async fn migrate_binary_files(pool: &Db, data_dir: &Path) -> Result<()> {
    if crate::database::query("SELECT 1 FROM meta WHERE key='legacy_binary_files_migrated'")
        .fetch_optional(pool)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    let users = crate::database::query_scalar::<String>("SELECT id FROM users")
        .fetch_all(&mut *tx)
        .await?;
    for user_id in users {
        let path = data_dir.join("user_data").join(&user_id).join("avatar.png");
        if let Some(bytes) = optional_file(&path)? {
            crate::database::query(
                "INSERT OR IGNORE INTO user_avatars(user_id,image,updated_at) VALUES(?,?,?)",
            )
            .bind(user_id)
            .bind(bytes)
            .bind(now_iso())
            .execute(&mut *tx)
            .await?;
        }
    }
    let groups =
        crate::database::query("SELECT id,avatar_updated_at FROM chats WHERE type='group'")
            .fetch_all(&mut *tx)
            .await?;
    for row in groups {
        let chat_id: String = row.try_get("id")?;
        let path = data_dir
            .join("group_avatars")
            .join(format!("{chat_id}.png"));
        if let Some(bytes) = optional_file(&path)? {
            let updated: Option<String> = row.try_get("avatar_updated_at").ok().flatten();
            crate::database::query(
                "INSERT OR IGNORE INTO group_avatars(chat_id,image,updated_at) VALUES(?,?,?)",
            )
            .bind(chat_id)
            .bind(bytes)
            .bind(updated.unwrap_or_else(now_iso))
            .execute(&mut *tx)
            .await?;
        }
    }
    let ids = crate::database::query_scalar::<String>("SELECT id FROM files")
        .fetch_all(&mut *tx)
        .await?;
    for id in ids {
        let path = data_dir.join("files").join(&id);
        if let Some(bytes) = optional_file(&path)? {
            crate::database::query("INSERT OR IGNORE INTO file_blobs(id,data) VALUES(?,?)")
                .bind(id)
                .bind(bytes)
                .execute(&mut *tx)
                .await?;
        }
    }
    crate::database::query("INSERT INTO meta(key,value) VALUES('legacy_binary_files_migrated',?)")
        .bind(now_iso())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("seres-regression-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // The fixture owns this unique, absolute directory beneath the OS temp directory.
            if self.0.is_absolute() && self.0.parent() == Some(std::env::temp_dir().as_path()) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[tokio::test]
    async fn failed_history_import_rolls_back_and_can_be_retried() {
        let fixture = Fixture::new();
        let pool = connect(&fixture.0.join("users.db")).await.unwrap();
        for id in ["alice", "bob"] {
            crate::database::query("INSERT INTO users(id,username) VALUES(?,?)")
                .bind(id)
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
        let chat = fixture.0.join("chats").join(Uuid::new_v4().to_string());
        fs::create_dir_all(&chat).unwrap();
        fs::write(chat.join("users.json"), r#"{"users":["alice","bob"]}"#).unwrap();
        fs::write(chat.join("history.db"), b"corrupt sqlite history").unwrap();
        assert!(import_legacy(&pool, &fixture.0).await.is_err());
        assert_eq!(
            crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM chats")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );
        assert!(
            crate::database::query("SELECT 1 FROM meta WHERE key='legacy_files_migrated'")
                .fetch_optional(&pool)
                .await
                .unwrap()
                .is_none()
        );
        fs::remove_file(chat.join("history.db")).unwrap();
        let old = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(chat.join("history.db"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::raw_sql("CREATE TABLE messages(id TEXT, sender_id TEXT, content TEXT, timestamp TEXT); INSERT INTO messages VALUES('old-message','alice','hello','2025-01-01 12:00:00');")
            .execute(&old).await.unwrap();
        old.close().await;
        import_legacy(&pool, &fixture.0).await.unwrap();
        import_legacy(&pool, &fixture.0).await.unwrap();
        assert_eq!(
            crate::database::query_scalar::<i64>(
                "SELECT COUNT(*) FROM messages WHERE id='old-message'"
            )
            .fetch_one(&pool)
            .await
            .unwrap(),
            1
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn deleted_imported_group_avatar_stays_deleted_after_reconnect() {
        let fixture = Fixture::new();
        let database = fixture.0.join("users.db");
        let pool = connect(&database).await.unwrap();
        crate::database::query("INSERT INTO chats(id,type,created_at,last_activity) VALUES('group','group','now','now')")
            .execute(&pool).await.unwrap();
        fs::create_dir(fixture.0.join("group_avatars")).unwrap();
        fs::write(fixture.0.join("group_avatars/group.png"), b"legacy picture").unwrap();
        migrate_binary_files(&pool, &fixture.0).await.unwrap();
        assert_eq!(
            crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM group_avatars")
                .fetch_one(&pool)
                .await
                .unwrap(),
            1
        );
        crate::database::query("DELETE FROM group_avatars WHERE chat_id='group'")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let pool = connect(&database).await.unwrap();
        migrate_binary_files(&pool, &fixture.0).await.unwrap();
        assert_eq!(
            crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM group_avatars")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );
        assert!(fixture.0.join("group_avatars/group.png").exists());
        pool.close().await;
    }

    #[tokio::test]
    async fn concurrent_case_insensitive_email_claims_allow_only_one_account() {
        let fixture = Fixture::new();
        let pool = connect(&fixture.0.join("users.db")).await.unwrap();
        let (a, b) = tokio::join!(
            crate::database::query(
                "INSERT INTO users(id,username,email) VALUES('alice','alice','Shared@example.com')"
            )
            .execute(&pool),
            crate::database::query(
                "INSERT INTO users(id,username,email) VALUES('bob','bob','shared@example.com')"
            )
            .execute(&pool)
        );
        assert_ne!(a.is_ok(), b.is_ok());
        assert_eq!(
            crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM users")
                .fetch_one(&pool)
                .await
                .unwrap(),
            1
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn email_constraints_preserve_existing_duplicates_but_block_new_claims() {
        // Tests SQLite files and locks; MariaDB has its own tests.
        if std::env::var_os("SERES_TEST_MARIADB_URL").is_some() {
            return;
        }
        let fixture = Fixture::new();
        let database = fixture.0.join("users.db");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&database)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0001_existing_schema.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::raw_sql("INSERT INTO users(id,username,email) VALUES('a','aaa','same@example.com'),('b','bbb','SAME@example.com');")
            .execute(&pool).await.unwrap();
        pool.close().await;
        let pool = connect(&database).await.unwrap();
        assert_eq!(
            crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM users")
                .fetch_one(&pool)
                .await
                .unwrap(),
            2
        );
        assert!(
            crate::database::query("INSERT INTO users(id,email) VALUES('c','same@example.com')")
                .execute(&pool)
                .await
                .is_err()
        );
        crate::database::query("INSERT INTO users(id,email) VALUES('c','other@example.com')")
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            crate::database::query("UPDATE users SET email='same@example.com' WHERE id='c'")
                .execute(&pool)
                .await
                .is_err()
        );
        crate::database::query("UPDATE users SET email=email WHERE id='a'")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[tokio::test]
    async fn valid_approved_sessions_get_the_sliding_expiry() {
        let fixture = Fixture::new();
        let pool = connect(&fixture.0.join("users.db")).await.unwrap();
        crate::database::query("INSERT INTO users(id,username) VALUES('u1','alice')")
            .execute(&pool)
            .await
            .unwrap();
        crate::database::query(
            "INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES
             ('valid','u1','2001-01-01T00:00:00Z','now',1),
             ('expired','u1','2000-01-01T00:00:00Z','now',1),
             ('pending','u1','2999-01-01T00:00:00Z','now',0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Still valid, but would end in 10 days under the old 90-day rule.
        crate::database::query("UPDATE user_sessions SET expires_at=? WHERE token_hash='valid'")
            .bind(crate::api::auth::iso_after(10 * 24 * 60 * 60))
            .execute(&pool)
            .await
            .unwrap();

        extend_valid_sessions(&pool).await.unwrap();
        // Only once: a restart must not extend sessions that are not used.
        let short = crate::api::auth::iso_after(5 * 24 * 60 * 60);
        crate::database::query("UPDATE user_sessions SET expires_at=? WHERE token_hash='valid'")
            .bind(&short)
            .execute(&pool)
            .await
            .unwrap();
        extend_valid_sessions(&pool).await.unwrap();
        let after_restart: String = crate::database::query_scalar(
            "SELECT expires_at FROM user_sessions WHERE token_hash='valid'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(after_restart, short);
        crate::database::query("UPDATE user_sessions SET expires_at=? WHERE token_hash='valid'")
            .bind(crate::api::auth::session_expiry())
            .execute(&pool)
            .await
            .unwrap();

        let rows: Vec<(String, String)> = crate::database::query(
            "SELECT token_hash,expires_at FROM user_sessions ORDER BY token_hash",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
        .iter()
        .map(|row| {
            (
                row.try_get("token_hash").unwrap(),
                row.try_get("expires_at").unwrap(),
            )
        })
        .collect();
        assert_eq!(
            rows[0],
            ("expired".to_owned(), "2000-01-01T00:00:00Z".to_owned())
        );
        assert_eq!(
            rows[1],
            ("pending".to_owned(), "2999-01-01T00:00:00Z".to_owned())
        );
        assert_eq!(rows[2].0, "valid");
        assert!(
            rows[2].1
                > crate::api::auth::iso_after((crate::api::auth::SESSION_DAYS - 1) * 24 * 60 * 60)
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn deleting_session_removes_its_push_subscriptions() {
        let fixture = Fixture::new();
        let pool = connect(&fixture.0.join("users.db")).await.unwrap();
        crate::database::query("INSERT INTO users(id,username) VALUES('u1','alice')")
            .execute(&pool)
            .await
            .unwrap();
        crate::database::query(
            "INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at) VALUES
             ('s1','u1','2999-01-01T00:00:00Z','now'),
             ('s2','u1','2999-01-01T00:00:00Z','now')",
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::database::query(
            "INSERT INTO push_subscriptions(endpoint,user_id,session_hash,p256dh,auth,created_at) VALUES
             ('https://fcm.googleapis.com/1','u1','s1','k','a','now'),
             ('https://fcm.googleapis.com/2','u1','s2','k','a','now')",
        )
        .execute(&pool)
        .await
        .unwrap();

        crate::database::query("DELETE FROM user_sessions WHERE token_hash='s1'")
            .execute(&pool)
            .await
            .unwrap();

        let remaining: Vec<String> = crate::database::query_scalar(
            "SELECT endpoint FROM push_subscriptions ORDER BY endpoint",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(remaining, vec!["https://fcm.googleapis.com/2"]);
        pool.close().await;
    }

    #[tokio::test]
    async fn username_constraints_preserve_existing_duplicates_but_block_new_claims() {
        // Tests SQLite files and locks; MariaDB has its own tests.
        if std::env::var_os("SERES_TEST_MARIADB_URL").is_some() {
            return;
        }
        let fixture = Fixture::new();
        let database = fixture.0.join("users.db");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&database)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0001_existing_schema.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::raw_sql("INSERT INTO users(id,username) VALUES('a','Alice'),('b','ALICE');")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let pool = connect(&database).await.unwrap();
        assert_eq!(
            crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM users")
                .fetch_one(&pool)
                .await
                .unwrap(),
            2
        );
        assert!(
            crate::database::query("INSERT INTO users(id,username) VALUES('c','aLiCe')")
                .execute(&pool)
                .await
                .is_err()
        );
        crate::database::query("INSERT INTO users(id,username) VALUES('c','charlie')")
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            crate::database::query("UPDATE users SET username='alice' WHERE id='c'")
                .execute(&pool)
                .await
                .is_err()
        );
        crate::database::query("UPDATE users SET username=username WHERE id='a'")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[tokio::test]
    async fn connect_creates_rev_index_group_bans_multi_sharer_pk_and_private_permissions() {
        // Tests SQLite files and locks; MariaDB has its own tests.
        if std::env::var_os("SERES_TEST_MARIADB_URL").is_some() {
            return;
        }
        let fixture = Fixture::new();
        let database = fixture.0.join("users.db");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&database, b"").unwrap();
            fs::set_permissions(&database, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let pool = connect(&database).await.unwrap();

        let rev_idx: Option<String> = crate::database::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_messages_rev'",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(rev_idx.as_deref(), Some("idx_messages_rev"));

        crate::database::query(
            "INSERT INTO group_bans(chat_id,user_id,banned_at) VALUES('g1','u1','now')",
        )
        .execute(&pool)
        .await
        .unwrap();

        // Two distinct sharers must be able to store shares for the same (message_id, recipient_id).
        crate::database::query("INSERT INTO message_key_shares(message_id,recipient_id,sharer_id,sharer_pub_ecdh,iv,k,created_at) VALUES('m1','u1','s1','p1','iv1','k1','now')")
            .execute(&pool)
            .await
            .unwrap();
        crate::database::query("INSERT INTO message_key_shares(message_id,recipient_id,sharer_id,sharer_pub_ecdh,iv,k,created_at) VALUES('m1','u1','s2','p2','iv2','k2','now')")
            .execute(&pool)
            .await
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&database).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        pool.close().await;
    }
}
