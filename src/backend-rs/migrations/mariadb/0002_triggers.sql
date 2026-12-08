-- Triggers for MariaDB, the same rules as the SQLite triggers in db.rs and
-- migrations/0003_email_uniqueness.sql. Separated by "$$" lines. Created
-- after copying data (see `seres-backend migrate-to-mariadb`), so duplicates
-- from older installations are kept, but new ones are refused.
-- Error 1062 makes sqlx report a unique violation, like SQLite's RAISE.

CREATE TRIGGER IF NOT EXISTS users_username_unique_insert
BEFORE INSERT ON users FOR EACH ROW
BEGIN
    IF NEW.username IS NOT NULL AND EXISTS (
        SELECT 1 FROM users WHERE username = NEW.username COLLATE utf8mb4_unicode_nopad_ci
    ) THEN
        SIGNAL SQLSTATE '23000' SET MESSAGE_TEXT = 'Username already in use', MYSQL_ERRNO = 1062;
    END IF;
END
$$
CREATE TRIGGER IF NOT EXISTS users_username_unique_update
BEFORE UPDATE ON users FOR EACH ROW
BEGIN
    IF NOT (NEW.username <=> OLD.username) AND NEW.username IS NOT NULL AND EXISTS (
        SELECT 1 FROM users WHERE username = NEW.username COLLATE utf8mb4_unicode_nopad_ci AND id <> OLD.id
    ) THEN
        SIGNAL SQLSTATE '23000' SET MESSAGE_TEXT = 'Username already in use', MYSQL_ERRNO = 1062;
    END IF;
END
$$
CREATE TRIGGER IF NOT EXISTS users_email_unique_insert
BEFORE INSERT ON users FOR EACH ROW FOLLOWS users_username_unique_insert
BEGIN
    IF NEW.email IS NOT NULL AND EXISTS (
        SELECT 1 FROM users WHERE email = NEW.email COLLATE utf8mb4_unicode_nopad_ci
    ) THEN
        SIGNAL SQLSTATE '23000' SET MESSAGE_TEXT = 'Email already in use', MYSQL_ERRNO = 1062;
    END IF;
END
$$
CREATE TRIGGER IF NOT EXISTS users_email_unique_update
BEFORE UPDATE ON users FOR EACH ROW FOLLOWS users_username_unique_update
BEGIN
    IF NOT (NEW.email <=> OLD.email) AND NEW.email IS NOT NULL AND EXISTS (
        SELECT 1 FROM users WHERE email = NEW.email COLLATE utf8mb4_unicode_nopad_ci AND id <> OLD.id
    ) THEN
        SIGNAL SQLSTATE '23000' SET MESSAGE_TEXT = 'Email already in use', MYSQL_ERRNO = 1062;
    END IF;
END
$$
CREATE TRIGGER IF NOT EXISTS user_sessions_logout
AFTER DELETE ON user_sessions FOR EACH ROW
BEGIN
    DELETE FROM push_subscriptions WHERE session_hash = OLD.token_hash;
    DELETE FROM apns_tokens WHERE session_hash = OLD.token_hash;
END
$$
CREATE TRIGGER IF NOT EXISTS apns_call_stopped_ringing
AFTER UPDATE ON call_participants FOR EACH ROW
BEGIN
    IF OLD.state = 'ringing' AND NEW.state <> 'ringing' AND EXISTS (
        SELECT 1 FROM apns_tokens WHERE user_id = NEW.user_id AND kind = 'voip'
    ) THEN
        INSERT INTO apns_call_ends(call_id, user_id, created_at)
        VALUES (NEW.call_id, NEW.user_id, DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ'));
    END IF;
END
