//! `seres-backend migrate-to-mariadb`: copies every table of the SQLite
//! database into MariaDB. The SQLite file is only read, never changed.

use crate::database::{self, Db, Value};
use anyhow::{Context, Result, bail};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::path::Path;

/// Rows per batch; fewer for tables with pictures and attachments (up to 16 MB each).
const BATCH_ROWS: i64 = 1000;
const BATCH_ROWS_BLOBS: i64 = 20;
const BLOB_TABLES: &[&str] = &["file_blobs", "user_avatars", "group_avatars"];

pub async fn migrate_to_mariadb(sqlite_path: &Path, url: &str, force: bool) -> Result<()> {
    if !sqlite_path.is_file() {
        bail!("SQLite database not found: {}", sqlite_path.display());
    }
    let source = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(sqlite_path)
                .read_only(true)
                // Only read, also from a read-only folder (no -wal/-shm files).
                .immutable(true),
        )
        .await
        .with_context(|| format!("open {}", sqlite_path.display()))?;
    let source = Db::from(source);
    // The file stays as it is: columns an old file lacks get their default.

    let target = crate::db::open_mariadb(url).await?;
    crate::db::create_mariadb_schema(&target).await?;

    let existing_users = database::query_scalar::<i64>("SELECT COUNT(*) FROM users")
        .fetch_one(&target)
        .await?;
    let target_tables = table_names_mariadb(&target).await?;
    if existing_users > 0 {
        if !force {
            bail!(
                "MariaDB already holds {existing_users} accounts. Nothing was copied. \
                 Use --force to empty MariaDB and copy again."
            );
        }
        println!("MariaDB is not empty, emptying it first (--force).");
        for table in &target_tables {
            if table != "seres_write_lock" {
                database::raw_sql(&format!("DELETE FROM `{table}`"))
                    .execute(&target)
                    .await?;
            }
        }
    }
    // The uniqueness triggers would refuse duplicates older installations may
    // hold; they come back after the copy.
    crate::db::drop_mariadb_triggers(&target).await?;

    let tables = database::query_scalar::<String>(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&source)
    .await?;
    let mut summary = Vec::new();
    for table in &tables {
        if !target_tables.contains(table) {
            bail!(
                "Table {table} exists in SQLite but not in the MariaDB schema; nothing more was copied."
            );
        }
        let copied = copy_table(&source, &target, table).await?;
        let expected = database::query_scalar::<i64>(&format!("SELECT COUNT(*) FROM \"{table}\""))
            .fetch_one(&source)
            .await?;
        let found = database::query_scalar::<i64>(&format!("SELECT COUNT(*) FROM `{table}`"))
            .fetch_one(&target)
            .await?;
        if found != expected || copied != expected {
            bail!("Table {table}: SQLite has {expected} rows, MariaDB {found} after copying.");
        }
        summary.push((table.clone(), found));
    }

    // Keep counting message and signal numbers where SQLite stopped, so no
    // number of a deleted message is used again.
    let sequences = database::query("SELECT name, seq FROM sqlite_sequence")
        .fetch_all(&source)
        .await
        .unwrap_or_default();
    for row in sequences {
        let name: String = row.try_get("name")?;
        let seq: i64 = row.try_get("seq").unwrap_or(0);
        if target_tables.contains(&name) && seq > 0 {
            database::raw_sql(&format!(
                "ALTER TABLE `{name}` AUTO_INCREMENT = {}",
                seq + 1
            ))
            .execute(&target)
            .await?;
        }
    }

    crate::db::create_mariadb_triggers(&target).await?;
    source.close().await;
    target.close().await;

    println!("Copied to MariaDB:");
    for (table, rows) in summary {
        println!("  {table:<24} {rows:>9} rows");
    }
    println!(
        "Done. The SQLite file was not changed: {}",
        sqlite_path.display()
    );
    Ok(())
}

async fn table_names_mariadb(target: &Db) -> Result<Vec<String>> {
    Ok(database::query_scalar::<String>(
        "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE()",
    )
    .fetch_all(target)
    .await?)
}

async fn copy_table(source: &Db, target: &Db, table: &str) -> Result<i64> {
    let source_columns: Vec<String> = database::query(&format!("PRAGMA table_info(\"{table}\")"))
        .fetch_all(source)
        .await?
        .iter()
        .map(|row| row.try_get::<String, _>("name"))
        .collect::<Result<_, _>>()?;
    let target_columns: Vec<String> = database::query_scalar::<String>(
        "SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=?",
    )
    .bind(table)
    .fetch_all(target)
    .await?;
    if let Some(missing) = source_columns.iter().find(|c| !target_columns.contains(c)) {
        bail!(
            "Column {table}.{missing} exists in SQLite but not in MariaDB; nothing more was copied."
        );
    }
    let column_list = source_columns
        .iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(",");
    let select_list = source_columns
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(",");
    let placeholders = vec!["?"; source_columns.len()].join(",");
    let insert = format!("INSERT INTO `{table}` ({column_list}) VALUES ({placeholders})");
    let batch = if BLOB_TABLES.contains(&table) {
        BATCH_ROWS_BLOBS
    } else {
        BATCH_ROWS
    };
    let select = format!(
        "SELECT rowid AS seres_copy_rowid, {select_list} FROM \"{table}\" WHERE rowid > ? ORDER BY rowid LIMIT {batch}"
    );

    let mut last_rowid = i64::MIN;
    let mut copied = 0i64;
    loop {
        let rows = database::query(&select)
            .bind(last_rowid)
            .fetch_all(source)
            .await
            .with_context(|| format!("read {table}"))?;
        if rows.is_empty() {
            break;
        }
        let mut tx = target.begin().await?;
        for row in &rows {
            last_rowid = row.try_get("seres_copy_rowid")?;
            let mut q = database::query(&insert);
            for value in &row.values()[1..] {
                q = q.bind(value.clone());
            }
            q.execute(&mut tx).await.with_context(|| {
                format!(
                    "copy row {last_rowid} of {table}: {}",
                    describe(row.values())
                )
            })?;
        }
        tx.commit().await?;
        copied += rows.len() as i64;
    }
    Ok(copied)
}

/// Short description of a row for error messages (no contents, only types and sizes).
fn describe(values: &[Value]) -> String {
    values
        .iter()
        .skip(1)
        .map(|v| match v {
            Value::Null => "NULL".to_owned(),
            Value::Int(_) => "int".to_owned(),
            Value::Real(_) => "real".to_owned(),
            Value::Text(t) => format!("text({})", t.chars().count()),
            Value::Blob(b) => format!("blob({})", b.len()),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
