use super::{ApiError, ApiResult, error, json_ok};
use crate::{api::auth::require_user, state::AppState};
use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use image::{ImageFormat, imageops::FilterType};
use std::io::Cursor;

const MAX_AVATAR_BYTES: usize = 2 * 1024 * 1024;
const MAX_AVATAR_PIXELS: u64 = 16_000_000;
const MAX_AVATAR_DIMENSION: u32 = 16_384;
const MAX_AVATAR_DECODE_ALLOC: u64 = 200 * 1024 * 1024;
static AVATAR_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/get_avatar", get(get_own_avatar))
        .route("/api/users/{username}/avatar", get(get_user_avatar))
        .route(
            "/api/chats/{chat_id}/avatar",
            get(get_group_avatar)
                .post(upload_group_avatar)
                .delete(delete_group_avatar),
        )
        .route("/api/upload_avatar", post(upload_avatar))
        .layer(DefaultBodyLimit::max(MAX_AVATAR_BYTES + 128 * 1024))
}

async fn get_own_avatar(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let id: String = user.try_get("id").unwrap_or_default();
    avatar_response(&state, "user_avatars", "user_id", &id).await
}

async fn get_user_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Response {
    let viewer = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let viewer_id: String = viewer.try_get("id").unwrap_or_default();
    let other = crate::database::query("SELECT id FROM users WHERE username=? COLLATE NOCASE")
        .bind(username.trim())
        .fetch_optional(&state.db)
        .await;
    let other_id = match other {
        Ok(Some(row)) => row.try_get::<String, _>("id").unwrap_or_default(),
        Ok(None) => return error("No avatar uploaded", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    if viewer_id != other_id {
        match is_blocked(&state.db, &viewer_id, &other_id).await {
            Ok(true) => return error("No avatar uploaded", StatusCode::NOT_FOUND),
            Ok(false) => {}
            Err(_) => return db_error(),
        }
    }
    let allowed = if viewer_id == other_id {
        true
    } else {
        match crate::database::query(
            "SELECT 1 FROM friendships WHERE user_a=MIN(?,?) AND user_b=MAX(?,?)
             UNION
             SELECT 1 FROM chat_members a JOIN chat_members b ON a.chat_id=b.chat_id
             WHERE a.user_id=? AND b.user_id=? AND a.hidden=0
             LIMIT 1",
        )
        .bind(&viewer_id)
        .bind(&other_id)
        .bind(&viewer_id)
        .bind(&other_id)
        .bind(&viewer_id)
        .bind(&other_id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(row) => row.is_some(),
            Err(_) => return db_error(),
        }
    };
    if !allowed {
        return error("No avatar uploaded", StatusCode::NOT_FOUND);
    }
    avatar_response(&state, "user_avatars", "user_id", &other_id).await
}

async fn get_group_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(chat_id): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let user_id: String = user.try_get("id").unwrap_or_default();
    let chat=crate::database::query("SELECT c.type FROM chats c JOIN chat_members m ON m.chat_id=c.id WHERE c.id=? AND m.user_id=?").bind(&chat_id).bind(&user_id).fetch_optional(&state.db).await;
    match chat {
        Ok(Some(row)) if row.try_get::<String, _>("type").ok().as_deref() == Some("group") => {
            avatar_response(&state, "group_avatars", "chat_id", &chat_id).await
        }
        Ok(Some(_)) => error("Only groups have group pictures", StatusCode::NOT_FOUND),
        Ok(None) => error("Chat not found", StatusCode::NOT_FOUND),
        Err(_) => db_error(),
    }
}

async fn upload_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    let user = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let user_id: String = user.try_get("id").unwrap_or_default();
    if state.rate_limited(format!("avatar-upload:{user_id}"), 10, 600) {
        return error(
            "Too many avatar uploads, please wait",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let image = match parse_upload(multipart).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    match crate::database::query("INSERT INTO user_avatars(user_id,image,updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET image=excluded.image,updated_at=excluded.updated_at").bind(user_id).bind(image).bind(now()).execute(&state.db).await{
        Ok(_)=>json_ok(serde_json::json!({"message":"Image uploaded successfully"})).into_response(),Err(_)=>db_error()
    }
}

async fn upload_group_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(chat_id): Path<String>,
    multipart: Multipart,
) -> Response {
    let user = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let user_id: String = user.try_get("id").unwrap_or_default();
    let chat=crate::database::query("SELECT c.type,m.role FROM chats c JOIN chat_members m ON m.chat_id=c.id WHERE c.id=? AND m.user_id=?").bind(&chat_id).bind(&user_id).fetch_optional(&state.db).await;
    match chat {
        Ok(Some(row))
            if row.try_get::<String, _>("type").ok().as_deref() == Some("group")
                && row.try_get::<String, _>("role").ok().as_deref() == Some("owner") => {}
        Ok(Some(_)) => return error("Only the group owner can do this", StatusCode::FORBIDDEN),
        Ok(None) => return error("Chat not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    }
    if state.rate_limited(format!("avatar-upload:{user_id}"), 10, 600) {
        return error(
            "Too many avatar uploads, please wait",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let image = match parse_upload(multipart).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let updated = uuid::Uuid::new_v4().simple().to_string();
    let mut tx = match state.db.begin_write().await {
        Ok(v) => v,
        Err(_) => return db_error(),
    };
    if crate::database::query("INSERT INTO group_avatars(chat_id,image,updated_at) VALUES(?,?,?) ON CONFLICT(chat_id) DO UPDATE SET image=excluded.image,updated_at=excluded.updated_at").bind(&chat_id).bind(image).bind(now()).execute(&mut *tx).await.is_err()||crate::database::query("UPDATE chats SET avatar_updated_at=? WHERE id=?").bind(updated).bind(&chat_id).execute(&mut *tx).await.is_err()||tx.commit().await.is_err(){return db_error()}
    json_ok(serde_json::json!({"message":"Group picture uploaded"})).into_response()
}

async fn delete_group_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(chat_id): Path<String>,
) -> Response {
    let user = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let user_id: String = user.try_get("id").unwrap_or_default();
    let chat=crate::database::query("SELECT c.type,m.role FROM chats c JOIN chat_members m ON m.chat_id=c.id WHERE c.id=? AND m.user_id=?").bind(&chat_id).bind(&user_id).fetch_optional(&state.db).await;
    match chat {
        Ok(Some(row))
            if row.try_get::<String, _>("type").ok().as_deref() == Some("group")
                && row.try_get::<String, _>("role").ok().as_deref() == Some("owner") => {}
        Ok(Some(_)) => return error("Only the group owner can do this", StatusCode::FORBIDDEN),
        Ok(None) => return error("Chat not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    }
    let mut tx = match state.db.begin_write().await {
        Ok(v) => v,
        Err(_) => return db_error(),
    };
    if crate::database::query("DELETE FROM group_avatars WHERE chat_id=?")
        .bind(&chat_id)
        .execute(&mut *tx)
        .await
        .is_err()
        || crate::database::query("UPDATE chats SET avatar_updated_at=NULL WHERE id=?")
            .bind(&chat_id)
            .execute(&mut *tx)
            .await
            .is_err()
        || tx.commit().await.is_err()
    {
        return db_error();
    }
    json_ok(serde_json::json!({"message":"Group picture removed"})).into_response()
}

async fn parse_upload(mut multipart: Multipart) -> ApiResult<Vec<u8>> {
    let mut raw = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| ApiError::new("Wrong filetype (png, jpg or webp)", StatusCode::BAD_REQUEST))?
    {
        if field.name() == Some("avatar_img") {
            if field.file_name().is_none_or(str::is_empty) {
                return Err(ApiError::new("No selected file", StatusCode::BAD_REQUEST));
            }
            let bytes = field.bytes().await.map_err(|_| {
                ApiError::new("File size exceeds 2MB limit", StatusCode::BAD_REQUEST)
            })?;
            if bytes.len() > MAX_AVATAR_BYTES {
                return Err(ApiError::new(
                    "File size exceeds 2MB limit",
                    StatusCode::BAD_REQUEST,
                ));
            }
            raw = Some(bytes.to_vec());
            break;
        }
    }
    let raw = raw.ok_or_else(|| ApiError::new("No selected file", StatusCode::BAD_REQUEST))?;
    let _permit = AVATAR_SEMAPHORE
        .acquire()
        .await
        .map_err(|_| ApiError::new("Image processing failed", StatusCode::INTERNAL_SERVER_ERROR))?;
    tokio::task::spawn_blocking(move || process_avatar_bytes(&raw))
        .await
        .map_err(|_| ApiError::new("Image processing failed", StatusCode::INTERNAL_SERVER_ERROR))?
}

fn process_avatar_bytes(raw: &[u8]) -> ApiResult<Vec<u8>> {
    let bad_type = || ApiError::new("Wrong filetype (png, jpg or webp)", StatusCode::BAD_REQUEST);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_AVATAR_DIMENSION);
    limits.max_image_height = Some(MAX_AVATAR_DIMENSION);
    limits.max_alloc = Some(MAX_AVATAR_DECODE_ALLOC);

    let mut reader = image::ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| bad_type())?;
    reader.limits(limits.clone());
    let (width, height) = reader.into_dimensions().map_err(|err| match err {
        image::ImageError::Limits(_) => {
            ApiError::new("Image is too large", StatusCode::BAD_REQUEST)
        }
        _ => bad_type(),
    })?;
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_AVATAR_PIXELS {
        return Err(ApiError::new("Image is too large", StatusCode::BAD_REQUEST));
    }

    let mut reader = image::ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| bad_type())?;
    reader.limits(limits);
    let image = reader.decode().map_err(|err| match err {
        image::ImageError::Limits(_) => {
            ApiError::new("Image is too large", StatusCode::BAD_REQUEST)
        }
        _ => bad_type(),
    })?;
    let image = image.resize(512, 512, FilterType::Lanczos3).to_rgba8();
    let mut png = Cursor::new(Vec::new());
    image
        .write_to(&mut png, ImageFormat::Png)
        .map_err(|_| bad_type())?;
    Ok(png.into_inner())
}

async fn avatar_response(state: &AppState, table: &str, key: &str, id: &str) -> Response {
    // Table and column identifiers are selected from the fixed endpoint definitions above.
    let sql = format!("SELECT image FROM {table} WHERE {key}=?");
    match crate::database::query_scalar::<Vec<u8>>(&sql)
        .bind(id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(image)) => {
            let mut response = Body::from(image).into_response();
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=300"),
            );
            response
        }
        Ok(None) => error("No avatar uploaded", StatusCode::NOT_FOUND),
        Err(_) => db_error(),
    }
}
fn now() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}
fn db_error() -> Response {
    error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR)
}
async fn is_blocked(pool: &crate::database::Db, a: &str, b: &str) -> Result<bool, sqlx::Error> {
    Ok(crate::database::query(
        "SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)",
    )
    .bind(a)
    .bind(b)
    .bind(b)
    .bind(a)
    .fetch_optional(pool)
    .await?
    .is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::FromRequest;
    use axum::http::Request;

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        async fn new() -> (Self, AppState) {
            let dir = std::env::temp_dir().join(format!("seres-avatars-{}", uuid::Uuid::new_v4()));
            let pool = crate::db::connect(&dir.join("users.db")).await.unwrap();
            (Self(dir), AppState::new(pool))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn auth_headers(pool: &crate::database::Db, user_id: &str) -> HeaderMap {
        let token = format!("tok-{user_id}");
        let hash = crate::api::auth::hash_token(&token);
        crate::database::query(
            "INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,'2999-01-01T00:00:00Z','now',1)",
        )
        .bind(hash)
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("sessioncookie={token}")).unwrap(),
        );
        headers
    }

    fn patch_png_dimensions(mut png: Vec<u8>, width: u32, height: u32) -> Vec<u8> {
        png[16..20].copy_from_slice(&width.to_be_bytes());
        png[20..24].copy_from_slice(&height.to_be_bytes());
        let mut crc = 0xffff_ffffu32;
        for &b in &png[12..29] {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        png[29..33].copy_from_slice(&(!crc).to_be_bytes());
        png
    }

    #[tokio::test]
    async fn process_avatar_bytes_resizes_valid_png_and_rejects_oversized_dimensions() {
        let img = image::RgbaImage::new(4, 4);
        let mut valid_png = Cursor::new(Vec::new());
        img.write_to(&mut valid_png, ImageFormat::Png).unwrap();
        let valid_bytes = valid_png.into_inner();
        let out = process_avatar_bytes(&valid_bytes).unwrap();
        assert!(out.starts_with(b"\x89PNG\r\n\x1a\n"));

        // 7000x7000 (49M > 40M pixels) rejected before decoding
        let big_pixels = patch_png_dimensions(valid_bytes.clone(), 7000, 7000);
        let resp = process_avatar_bytes(&big_pixels)
            .unwrap_err()
            .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["message"], "Image is too large");

        // 20000x20000 (exceeds image::Limits max_image_width/height) rejected before decoding
        let bomb = patch_png_dimensions(valid_bytes, 20_000, 20_000);
        let resp = process_avatar_bytes(&bomb).unwrap_err().into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["message"], "Image is too large");

        let bad = process_avatar_bytes(b"not an image").unwrap_err();
        assert_eq!(bad.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn blocked_users_cannot_fetch_avatar_and_uploads_are_rate_limited() {
        let (_fix, state) = Fixture::new().await;
        for id in ["alice", "bob"] {
            crate::database::query("INSERT INTO users(id,username) VALUES(?,?)")
                .bind(id)
                .bind(id)
                .execute(&state.db)
                .await
                .unwrap();
        }
        crate::database::query(
            "INSERT INTO friendships(user_a,user_b,created_at) VALUES('alice','bob','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        crate::database::query(
            "INSERT INTO user_avatars(user_id,image,updated_at) VALUES('bob',X'89504E47','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let alice_headers = auth_headers(&state.db, "alice").await;
        let bob_headers = auth_headers(&state.db, "bob").await;

        let ok = get_user_avatar(
            State(state.clone()),
            alice_headers.clone(),
            Path("bob".into()),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);

        // Bob blocks Alice -> Alice cannot fetch Bob's avatar
        crate::database::query(
            "INSERT INTO blocks(blocker_id,blocked_id,created_at) VALUES('bob','alice','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let denied = get_user_avatar(
            State(state.clone()),
            alice_headers.clone(),
            Path("bob".into()),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
        // Bob also cannot fetch Alice's avatar if Alice had one, and cannot if blocked either way
        crate::database::query(
            "INSERT INTO user_avatars(user_id,image,updated_at) VALUES('alice',X'89504E47','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let denied_reverse =
            get_user_avatar(State(state.clone()), bob_headers, Path("alice".into())).await;
        assert_eq!(denied_reverse.status(), StatusCode::NOT_FOUND);

        // Rate limit on upload_avatar (10 per 600s)
        for i in 0..11 {
            let req = Request::builder()
                .method("POST")
                .header(header::CONTENT_TYPE, "multipart/form-data; boundary=b")
                .body(Body::from("--b--\r\n"))
                .unwrap();
            let mp = Multipart::from_request(req, &state).await.unwrap();
            let resp = upload_avatar(State(state.clone()), alice_headers.clone(), mp).await;
            if i < 10 {
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            } else {
                assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            }
        }
    }

    #[tokio::test]
    async fn group_avatar_uses_role_owner_and_user_avatar_requires_non_hidden_chat() {
        let (_fix, state) = Fixture::new().await;
        for id in ["alice", "bob"] {
            crate::database::query("INSERT INTO users(id,username) VALUES(?,?)")
                .bind(id)
                .bind(id)
                .execute(&state.db)
                .await
                .unwrap();
        }
        // Stale chats.owner_id='alice' while chat_members.role='member' for alice and 'owner' for bob.
        crate::database::query(
            "INSERT INTO chats(id,type,name,owner_id,created_at,last_activity) VALUES('g1','group','Team','alice','now','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        crate::database::query(
            "INSERT INTO chat_members(chat_id,user_id,role,joined_at,hidden) VALUES('g1','alice','member','now',0),('g1','bob','owner','now',0)",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let alice_headers = auth_headers(&state.db, "alice").await;

        let req = Request::builder()
            .method("POST")
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=b")
            .body(Body::from("--b--\r\n"))
            .unwrap();
        let mp = Multipart::from_request(req, &state).await.unwrap();
        let up = upload_group_avatar(
            State(state.clone()),
            alice_headers.clone(),
            Path("g1".into()),
            mp,
        )
        .await;
        assert_eq!(up.status(), StatusCode::FORBIDDEN);

        let del = delete_group_avatar(
            State(state.clone()),
            alice_headers.clone(),
            Path("g1".into()),
        )
        .await;
        assert_eq!(del.status(), StatusCode::FORBIDDEN);

        // Hidden DM does not allow get_user_avatar.
        crate::database::query(
            "INSERT INTO user_avatars(user_id,image,updated_at) VALUES('bob',X'89504E47','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        crate::database::query(
            "INSERT INTO chats(id,type,dm_key,created_at,last_activity) VALUES('dm1','dm','alice:bob','now','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        crate::database::query(
            "INSERT INTO chat_members(chat_id,user_id,role,joined_at,hidden) VALUES('dm1','alice','member','now',1),('dm1','bob','member','now',0)",
        )
        .execute(&state.db)
        .await
        .unwrap();
        // Remove g1 so only hidden dm1 connects them.
        crate::database::query("DELETE FROM chat_members WHERE chat_id='g1'")
            .execute(&state.db)
            .await
            .unwrap();
        let av = get_user_avatar(State(state), alice_headers, Path("bob".into())).await;
        assert_eq!(av.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn avatar_error_message_does_not_advertise_gif() {
        let resp = process_avatar_bytes(b"not an image")
            .unwrap_err()
            .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let msg = body["message"].as_str().unwrap().to_ascii_lowercase();
        assert!(!msg.contains("gif"), "unexpected gif mention in: {msg}");
    }
}
