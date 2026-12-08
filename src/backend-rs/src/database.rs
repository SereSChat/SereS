//! One small database layer for SQLite (default) and MariaDB/MySQL.
//!
//! The rest of the backend writes SQLite-style SQL with `?` placeholders. For
//! MariaDB the few SQLite-only spellings are rewritten here (`INSERT OR
//! IGNORE`, `ON CONFLICT ... DO UPDATE`, `COLLATE NOCASE`, two-argument
//! `MAX`/`MIN`, ...). Rows are read into plain values, so handlers decode them
//! the same way whichever database is behind them.

use sqlx::{
    Column, MySql, MySqlPool, Row as _, Sqlite, SqlitePool, TypeInfo, ValueRef, mysql::MySqlRow,
    sqlite::SqliteRow,
};
use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

pub type Error = sqlx::Error;

/// Which database a connection talks to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Sqlite,
    MySql,
}

/// A connection pool: SQLite or MariaDB/MySQL.
#[derive(Clone, Debug)]
pub enum Db {
    Sqlite(SqlitePool),
    MySql(MySqlPool),
}

impl From<SqlitePool> for Db {
    fn from(pool: SqlitePool) -> Self {
        Db::Sqlite(pool)
    }
}

impl From<MySqlPool> for Db {
    fn from(pool: MySqlPool) -> Self {
        Db::MySql(pool)
    }
}

/// Row taken as a lock by every write transaction on MariaDB, so they run one
/// after another like SQLite's `BEGIN IMMEDIATE`.
const MYSQL_LOCK: &str = "SELECT id FROM seres_write_lock WHERE id=1 FOR UPDATE";

impl Db {
    pub fn kind(&self) -> Kind {
        match self {
            Db::Sqlite(_) => Kind::Sqlite,
            Db::MySql(_) => Kind::MySql,
        }
    }

    pub fn is_mysql(&self) -> bool {
        self.kind() == Kind::MySql
    }

    /// A transaction. On MariaDB it waits for the write lock right away, as
    /// the code was written for SQLite, where only one writer runs at a time.
    pub async fn begin(&self) -> Result<Tx, Error> {
        match self {
            Db::Sqlite(pool) => Ok(Tx(TxInner::Sqlite(pool.begin().await?))),
            Db::MySql(pool) => {
                let mut tx = pool.begin().await?;
                sqlx::query(MYSQL_LOCK).fetch_optional(&mut *tx).await?;
                Ok(Tx(TxInner::MySql(tx)))
            }
        }
    }

    /// A transaction that holds the write lock from the start (SQLite:
    /// `BEGIN IMMEDIATE`).
    pub async fn begin_write(&self) -> Result<Tx, Error> {
        match self {
            Db::Sqlite(pool) => Ok(Tx(TxInner::Sqlite(
                pool.begin_with("BEGIN IMMEDIATE").await?,
            ))),
            Db::MySql(_) => self.begin().await,
        }
    }

    pub async fn close(&self) {
        match self {
            Db::Sqlite(pool) => pool.close().await,
            Db::MySql(pool) => pool.close().await,
        }
    }
}

/// An open transaction. Dropped without `commit`, it is rolled back.
///
/// `&mut *tx` gives the inner transaction, so code written for sqlx
/// (`.execute(&mut *tx)`) works with an owned `Tx` and with `&mut Tx`.
#[derive(Debug)]
pub struct Tx(TxInner);

#[derive(Debug)]
pub enum TxInner {
    Sqlite(sqlx::Transaction<'static, Sqlite>),
    MySql(sqlx::Transaction<'static, MySql>),
}

impl std::ops::Deref for Tx {
    type Target = TxInner;
    fn deref(&self) -> &TxInner {
        &self.0
    }
}

impl std::ops::DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut TxInner {
        &mut self.0
    }
}

impl Tx {
    pub async fn commit(self) -> Result<(), Error> {
        match self.0 {
            TxInner::Sqlite(tx) => tx.commit().await,
            TxInner::MySql(tx) => tx.commit().await,
        }
    }

    pub async fn rollback(self) -> Result<(), Error> {
        match self.0 {
            TxInner::Sqlite(tx) => tx.rollback().await,
            TxInner::MySql(tx) => tx.rollback().await,
        }
    }
}

/// Where a query runs: the pool, a transaction or a single connection.
pub enum Ex<'e> {
    Pool(&'e Db),
    Tx(&'e mut TxInner),
}

impl<'e> From<&'e Db> for Ex<'e> {
    fn from(db: &'e Db) -> Self {
        Ex::Pool(db)
    }
}

impl<'e> From<&'e mut Tx> for Ex<'e> {
    fn from(tx: &'e mut Tx) -> Self {
        Ex::Tx(&mut tx.0)
    }
}

impl<'e> From<&'e mut TxInner> for Ex<'e> {
    fn from(tx: &'e mut TxInner) -> Self {
        Ex::Tx(tx)
    }
}

/// A value sent to or read from the database.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

/// Types that can be bound to a `?` placeholder.
pub trait Bind {
    fn into_value(self) -> Value;
}

macro_rules! bind_int {
    ($($t:ty),*) => {$(
        impl Bind for $t {
            fn into_value(self) -> Value {
                Value::Int(self as i64)
            }
        }
    )*};
}
bind_int!(i8, i16, i32, i64, u8, u16, u32, u64, usize, isize);

impl Bind for bool {
    fn into_value(self) -> Value {
        Value::Int(self as i64)
    }
}
impl Bind for f64 {
    fn into_value(self) -> Value {
        Value::Real(self)
    }
}
impl Bind for f32 {
    fn into_value(self) -> Value {
        Value::Real(self as f64)
    }
}
impl Bind for String {
    fn into_value(self) -> Value {
        Value::Text(self)
    }
}
impl Bind for &str {
    fn into_value(self) -> Value {
        Value::Text(self.to_owned())
    }
}
impl Bind for Box<str> {
    fn into_value(self) -> Value {
        Value::Text(self.into())
    }
}
impl Bind for Arc<str> {
    fn into_value(self) -> Value {
        Value::Text(self.as_ref().to_owned())
    }
}
impl Bind for Cow<'_, str> {
    fn into_value(self) -> Value {
        Value::Text(self.into_owned())
    }
}
impl Bind for Vec<u8> {
    fn into_value(self) -> Value {
        Value::Blob(self)
    }
}
impl Bind for &[u8] {
    fn into_value(self) -> Value {
        Value::Blob(self.to_vec())
    }
}
impl Bind for Value {
    fn into_value(self) -> Value {
        self
    }
}
impl<T: Bind> Bind for Option<T> {
    fn into_value(self) -> Value {
        self.map_or(Value::Null, Bind::into_value)
    }
}
impl<T: Bind + Clone> Bind for &T {
    fn into_value(self) -> Value {
        self.clone().into_value()
    }
}

/// Types a column can be read as.
pub trait Decode: Sized {
    fn decode(value: &Value) -> Result<Self, String>;
}

fn unexpected<T>(value: &Value, wanted: &str) -> Result<T, String> {
    Err(match value {
        Value::Null => format!("unexpected NULL, expected {wanted}"),
        other => format!("cannot read {other:?} as {wanted}"),
    })
}

impl Decode for i64 {
    fn decode(value: &Value) -> Result<Self, String> {
        match value {
            Value::Int(i) => Ok(*i),
            // MariaDB returns SUM() and some arithmetic as DECIMAL text.
            Value::Text(text) => text
                .parse::<i64>()
                .ok()
                .or_else(|| {
                    text.parse::<f64>()
                        .ok()
                        .filter(|f| f.fract() == 0.0)
                        .map(|f| f as i64)
                })
                .map_or_else(|| unexpected(value, "integer"), Ok),
            Value::Real(f) if f.fract() == 0.0 => Ok(*f as i64),
            other => unexpected(other, "integer"),
        }
    }
}

macro_rules! decode_int {
    ($($t:ty),*) => {$(
        impl Decode for $t {
            fn decode(value: &Value) -> Result<Self, String> {
                let i = i64::decode(value)?;
                <$t>::try_from(i).map_err(|_| format!("integer {i} out of range"))
            }
        }
    )*};
}
decode_int!(i32, i16, u32, u64, usize);

impl Decode for bool {
    fn decode(value: &Value) -> Result<Self, String> {
        Ok(i64::decode(value)? != 0)
    }
}

impl Decode for f64 {
    fn decode(value: &Value) -> Result<Self, String> {
        match value {
            Value::Real(f) => Ok(*f),
            Value::Int(i) => Ok(*i as f64),
            Value::Text(text) => text
                .parse::<f64>()
                .map_or_else(|_| unexpected(value, "number"), Ok),
            other => unexpected(other, "number"),
        }
    }
}

impl Decode for String {
    fn decode(value: &Value) -> Result<Self, String> {
        match value {
            Value::Text(text) => Ok(text.clone()),
            // MariaDB sends TEXT columns with a binary collation as bytes.
            Value::Blob(bytes) => String::from_utf8(bytes.clone())
                .map_err(|_| "column is not valid UTF-8 text".to_owned()),
            other => unexpected(other, "text"),
        }
    }
}

impl Decode for Vec<u8> {
    fn decode(value: &Value) -> Result<Self, String> {
        match value {
            Value::Blob(bytes) => Ok(bytes.clone()),
            Value::Text(text) => Ok(text.clone().into_bytes()),
            other => unexpected(other, "bytes"),
        }
    }
}

impl Decode for Value {
    fn decode(value: &Value) -> Result<Self, String> {
        Ok(value.clone())
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode(value: &Value) -> Result<Self, String> {
        match value {
            Value::Null => Ok(None),
            other => T::decode(other).map(Some),
        }
    }
}

/// Column given by name or by position.
pub trait ColumnIndex {
    fn position(&self, row: &Row) -> Result<usize, Error>;
}

impl ColumnIndex for &str {
    fn position(&self, row: &Row) -> Result<usize, Error> {
        row.columns
            .iter()
            .position(|name| name == self)
            .ok_or_else(|| Error::ColumnNotFound((*self).to_owned()))
    }
}

impl ColumnIndex for usize {
    fn position(&self, row: &Row) -> Result<usize, Error> {
        if *self < row.values.len() {
            Ok(*self)
        } else {
            Err(Error::ColumnIndexOutOfBounds {
                index: *self,
                len: row.values.len(),
            })
        }
    }
}

/// One result row.
#[derive(Clone, Debug)]
pub struct Row {
    columns: Arc<Vec<String>>,
    values: Vec<Value>,
}

impl Row {
    pub fn try_get<T: Decode, I: ColumnIndex>(&self, index: I) -> Result<T, Error> {
        let at = index.position(self)?;
        T::decode(&self.values[at]).map_err(|message| Error::ColumnDecode {
            index: self.columns[at].clone(),
            source: message.into(),
        })
    }

    /// Like `try_get`, but panics when the column is missing or has another type.
    #[allow(dead_code)] // used by tests
    pub fn get<T: Decode, I: ColumnIndex>(&self, index: I) -> T {
        match self.try_get(index) {
            Ok(value) => value,
            Err(error) => panic!("{error}"),
        }
    }

    pub fn values(&self) -> &[Value] {
        &self.values
    }
}

/// Result of a statement that returns no rows.
#[derive(Clone, Copy, Debug, Default)]
pub struct Done {
    rows_affected: u64,
    last_insert_id: i64,
}

impl Done {
    pub fn rows_affected(&self) -> u64 {
        self.rows_affected
    }

    /// Row id of the last inserted row (SQLite rowid, MariaDB AUTO_INCREMENT).
    pub fn last_insert_rowid(&self) -> i64 {
        self.last_insert_id
    }
}

/// A query with its bound values.
#[must_use]
pub struct Query {
    sql: String,
    args: Vec<Value>,
}

pub fn query(sql: &str) -> Query {
    Query {
        sql: sql.to_owned(),
        args: Vec::new(),
    }
}

/// A query whose first column is read as `T`.
#[must_use]
pub struct QueryScalar<T> {
    inner: Query,
    _type: std::marker::PhantomData<fn() -> T>,
}

pub fn query_scalar<T: Decode>(sql: &str) -> QueryScalar<T> {
    QueryScalar {
        inner: query(sql),
        _type: std::marker::PhantomData,
    }
}

/// Several statements without placeholders, sent exactly as written to
/// either database (no rewriting).
#[must_use]
pub struct RawSql {
    sql: String,
}

pub fn raw_sql(sql: &str) -> RawSql {
    RawSql {
        sql: sql.to_owned(),
    }
}

impl RawSql {
    pub async fn execute<'e>(self, ex: impl Into<Ex<'e>>) -> Result<Done, Error> {
        // Sent exactly as written (no SQLite -> MariaDB rewriting).
        let sql = self.sql;
        match ex.into() {
            Ex::Pool(Db::Sqlite(pool)) => sqlx::raw_sql(&sql).execute(pool).await.map(sqlite_done),
            Ex::Pool(Db::MySql(pool)) => sqlx::raw_sql(&sql).execute(pool).await.map(mysql_done),
            Ex::Tx(TxInner::Sqlite(tx)) => sqlx::raw_sql(&sql)
                .execute(&mut **tx)
                .await
                .map(sqlite_done),
            Ex::Tx(TxInner::MySql(tx)) => {
                sqlx::raw_sql(&sql).execute(&mut **tx).await.map(mysql_done)
            }
        }
    }
}

fn sqlite_done(result: sqlx::sqlite::SqliteQueryResult) -> Done {
    Done {
        rows_affected: result.rows_affected(),
        last_insert_id: result.last_insert_rowid(),
    }
}

fn mysql_done(result: sqlx::mysql::MySqlQueryResult) -> Done {
    Done {
        rows_affected: result.rows_affected(),
        last_insert_id: result.last_insert_id() as i64,
    }
}

fn bind_sqlite<'q>(
    mut q: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    args: Vec<Value>,
) -> sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    for arg in args {
        q = match arg {
            Value::Null => q.bind(None::<String>),
            Value::Int(i) => q.bind(i),
            Value::Real(f) => q.bind(f),
            Value::Text(s) => q.bind(s),
            Value::Blob(b) => q.bind(b),
        };
    }
    q
}

fn bind_mysql(
    mut q: sqlx::query::Query<'_, MySql, sqlx::mysql::MySqlArguments>,
    args: Vec<Value>,
) -> sqlx::query::Query<'_, MySql, sqlx::mysql::MySqlArguments> {
    for arg in args {
        q = match arg {
            Value::Null => q.bind(None::<String>),
            Value::Int(i) => q.bind(i),
            Value::Real(f) => q.bind(f),
            Value::Text(s) => q.bind(s),
            Value::Blob(b) => q.bind(b),
        };
    }
    q
}

fn column_names<R: sqlx::Row>(row: &R) -> Arc<Vec<String>> {
    Arc::new(row.columns().iter().map(|c| c.name().to_owned()).collect())
}

fn sqlite_row(row: &SqliteRow, columns: &Arc<Vec<String>>) -> Result<Row, Error> {
    let mut values = Vec::with_capacity(columns.len());
    for i in 0..columns.len() {
        let raw = row.try_get_raw(i)?;
        let value = if raw.is_null() {
            Value::Null
        } else {
            match raw.type_info().name() {
                "INTEGER" | "BOOLEAN" => Value::Int(row.try_get_unchecked::<i64, _>(i)?),
                "REAL" => Value::Real(row.try_get_unchecked::<f64, _>(i)?),
                "BLOB" => Value::Blob(row.try_get_unchecked::<Vec<u8>, _>(i)?),
                _ => Value::Text(row.try_get_unchecked::<String, _>(i)?),
            }
        };
        values.push(value);
    }
    Ok(Row {
        columns: columns.clone(),
        values,
    })
}

fn mysql_row(row: &MySqlRow, columns: &Arc<Vec<String>>) -> Result<Row, Error> {
    let mut values = Vec::with_capacity(columns.len());
    for i in 0..columns.len() {
        let raw = row.try_get_raw(i)?;
        let value = if raw.is_null() {
            Value::Null
        } else {
            let name = raw.type_info().name().to_ascii_uppercase();
            if name == "BOOLEAN" {
                Value::Int(row.try_get_unchecked::<bool, _>(i)? as i64)
            } else if name.contains("INT") && name.contains("UNSIGNED") {
                Value::Int(row.try_get_unchecked::<u64, _>(i)? as i64)
            } else if name.contains("INT") || name == "YEAR" {
                Value::Int(row.try_get_unchecked::<i64, _>(i)?)
            } else if name == "FLOAT" {
                Value::Real(row.try_get_unchecked::<f32, _>(i)? as f64)
            } else if name == "DOUBLE" {
                Value::Real(row.try_get_unchecked::<f64, _>(i)?)
            } else if name.contains("BLOB") || name.contains("BINARY") || name == "BIT" {
                Value::Blob(row.try_get_unchecked::<Vec<u8>, _>(i)?)
            } else {
                // TEXT, VARCHAR, CHAR, DECIMAL, JSON, ...: sent as text.
                match row.try_get_unchecked::<String, _>(i) {
                    Ok(text) => Value::Text(text),
                    Err(_) => Value::Blob(row.try_get_unchecked::<Vec<u8>, _>(i)?),
                }
            }
        };
        values.push(value);
    }
    Ok(Row {
        columns: columns.clone(),
        values,
    })
}

fn sqlite_rows(rows: Vec<SqliteRow>) -> Result<Vec<Row>, Error> {
    let Some(first) = rows.first() else {
        return Ok(Vec::new());
    };
    let columns = column_names(first);
    rows.iter().map(|row| sqlite_row(row, &columns)).collect()
}

fn mysql_rows(rows: Vec<MySqlRow>) -> Result<Vec<Row>, Error> {
    let Some(first) = rows.first() else {
        return Ok(Vec::new());
    };
    let columns = column_names(first);
    rows.iter().map(|row| mysql_row(row, &columns)).collect()
}

/// Runs `$q` (an sqlx query builder) on the executor, `$method` being
/// `execute`, `fetch_all` or `fetch_optional`.
macro_rules! run {
    ($self:ident, $ex:ident, $method:ident, $sqlite:expr, $mysql:expr) => {{
        let ex: Ex<'_> = $ex.into();
        let args = $self.args;
        match ex {
            Ex::Pool(Db::Sqlite(pool)) => {
                let r = bind_sqlite(sqlx::query(&$self.sql), args)
                    .$method(pool)
                    .await?;
                $sqlite(r)
            }
            Ex::Tx(TxInner::Sqlite(tx)) => {
                let r = bind_sqlite(sqlx::query(&$self.sql), args)
                    .$method(&mut **tx)
                    .await?;
                $sqlite(r)
            }
            Ex::Pool(Db::MySql(pool)) => {
                let (sql, args) = for_mysql(&$self.sql, args);
                let r = bind_mysql(sqlx::query(&sql), args).$method(pool).await?;
                $mysql(r)
            }
            Ex::Tx(TxInner::MySql(tx)) => {
                let (sql, args) = for_mysql(&$self.sql, args);
                let r = bind_mysql(sqlx::query(&sql), args)
                    .$method(&mut **tx)
                    .await?;
                $mysql(r)
            }
        }
    }};
}

impl Query {
    pub fn bind<T: Bind>(mut self, value: T) -> Self {
        self.args.push(value.into_value());
        self
    }

    pub async fn execute<'e>(self, ex: impl Into<Ex<'e>>) -> Result<Done, Error> {
        run!(self, ex, execute, |r| Ok(sqlite_done(r)), |r| Ok(
            mysql_done(r)
        ))
    }

    pub async fn fetch_all<'e>(self, ex: impl Into<Ex<'e>>) -> Result<Vec<Row>, Error> {
        run!(self, ex, fetch_all, sqlite_rows, mysql_rows)
    }

    pub async fn fetch_optional<'e>(self, ex: impl Into<Ex<'e>>) -> Result<Option<Row>, Error> {
        run!(
            self,
            ex,
            fetch_optional,
            |r: Option<SqliteRow>| r
                .map(|row| sqlite_row(&row, &column_names(&row)))
                .transpose(),
            |r: Option<MySqlRow>| r
                .map(|row| mysql_row(&row, &column_names(&row)))
                .transpose()
        )
    }

    pub async fn fetch_one<'e>(self, ex: impl Into<Ex<'e>>) -> Result<Row, Error> {
        self.fetch_optional(ex).await?.ok_or(Error::RowNotFound)
    }
}

impl<T: Decode> QueryScalar<T> {
    pub fn bind<B: Bind>(mut self, value: B) -> Self {
        self.inner = self.inner.bind(value);
        self
    }

    fn first(row: &Row) -> Result<T, Error> {
        row.try_get::<T, _>(0usize)
    }

    pub async fn fetch_one<'e>(self, ex: impl Into<Ex<'e>>) -> Result<T, Error> {
        Self::first(&self.inner.fetch_one(ex).await?)
    }

    pub async fn fetch_optional<'e>(self, ex: impl Into<Ex<'e>>) -> Result<Option<T>, Error> {
        self.inner
            .fetch_optional(ex)
            .await?
            .map(|row| Self::first(&row))
            .transpose()
    }

    pub async fn fetch_all<'e>(self, ex: impl Into<Ex<'e>>) -> Result<Vec<T>, Error> {
        self.inner
            .fetch_all(ex)
            .await?
            .iter()
            .map(Self::first)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// SQLite -> MariaDB spelling
// ---------------------------------------------------------------------------

/// Case-insensitive comparison like SQLite's NOCASE (no trailing-space padding).
pub const MYSQL_NOCASE: &str = "utf8mb4_unicode_nopad_ci";

/// SQL and values for MariaDB: rewritten spellings, and numbered
/// placeholders (`?1`, `?2`, which MariaDB lacks) turned into plain `?` with
/// the values repeated in the order they are used.
fn for_mysql(sql: &str, args: Vec<Value>) -> (Arc<str>, Vec<Value>) {
    let translated = translate(sql);
    match numbered_placeholders(&translated) {
        None => (translated, args),
        Some((plain, order)) => {
            let args = order
                .into_iter()
                .map(|i| args.get(i).cloned().unwrap_or(Value::Null))
                .collect();
            (plain.into(), args)
        }
    }
}

/// `?N` -> `?` plus the 0-based value index of every placeholder, or None
/// when the SQL has no numbered placeholders.
fn numbered_placeholders(sql: &str) -> Option<(String, Vec<usize>)> {
    let mut out = String::with_capacity(sql.len());
    let mut order = Vec::new();
    let mut numbered = false;
    let mut highest = 0usize;
    for (is_code, part) in segments(sql) {
        if !is_code {
            out.push_str(part);
            continue;
        }
        let bytes = part.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'?' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let index = if end > start {
                    numbered = true;
                    part[start..end].parse::<usize>().unwrap_or(1)
                } else {
                    highest + 1
                };
                highest = highest.max(index);
                order.push(index.saturating_sub(1));
                out.push('?');
                i = end;
            } else {
                let ch = part[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    numbered.then_some((out, order))
}

/// Rewrites the SQLite-only parts of `sql` for MariaDB. Results are cached,
/// as nearly all queries are fixed strings.
pub fn translate(sql: &str) -> Arc<str> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<str>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(found) = cache
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(sql)
        .cloned()
    {
        return found;
    }
    let out: Arc<str> = translate_uncached(sql).into();
    let mut map = cache.lock().unwrap_or_else(|p| p.into_inner());
    if map.len() > 4096 {
        map.clear();
    }
    map.insert(sql.to_owned(), out.clone());
    out
}

/// Splits `sql` into code and quoted parts, so that rewrites never touch
/// string literals or quoted names.
fn segments(sql: &str) -> Vec<(bool, &str)> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\'' || c == b'"' || c == b'`' {
            if start < i {
                out.push((true, &sql[start..i]));
            }
            let quote = c;
            let begin = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i = (i + 1).min(bytes.len());
            out.push((false, &sql[begin..i]));
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        out.push((true, &sql[start..]));
    }
    out
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replaces whole-word, case-insensitive `from` (may contain spaces, matched
/// as any run of whitespace) with `to`.
fn replace_words(code: &str, from: &[&str], to: &str) -> String {
    let lower = code.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    'outer: while i < bytes.len() {
        if (i == 0 || !is_word(bytes[i - 1])) && bytes[i..].starts_with(from[0].as_bytes()) {
            let mut j = i + from[0].len();
            for word in &from[1..] {
                let ws = j;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j == ws || !bytes[j..].starts_with(word.as_bytes()) {
                    out.push(code[i..].chars().next().unwrap_or(' '));
                    i += code[i..].chars().next().map_or(1, char::len_utf8);
                    continue 'outer;
                }
                j += word.len();
            }
            if j >= bytes.len() || !is_word(bytes[j]) {
                out.push_str(to);
                i = j;
                continue;
            }
        }
        let ch = code[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Quotes the column name `key`, but not the keyword in PRIMARY / UNIQUE /
/// FOREIGN / DUPLICATE KEY.
fn quote_key(code: &str) -> String {
    let quoted = replace_words(code, &["key"], "`key`");
    let mut out = quoted;
    for keyword in ["primary", "unique", "foreign", "duplicate"] {
        let lower = out.to_ascii_lowercase();
        let mut fixed = String::with_capacity(out.len());
        let mut i = 0;
        while let Some(at) = lower[i..].find(keyword).map(|at| at + i) {
            let end = at + keyword.len();
            let rest = &lower[end..];
            let ws = rest.len() - rest.trim_start().len();
            if ws > 0
                && rest[ws..].starts_with("`key`")
                && (at == 0 || !is_word(lower.as_bytes()[at - 1]))
            {
                fixed.push_str(&out[i..end + ws]);
                fixed.push_str("KEY");
                i = end + ws + "`key`".len();
            } else {
                fixed.push_str(&out[i..end]);
                i = end;
            }
        }
        fixed.push_str(&out[i..]);
        out = fixed;
    }
    out
}

/// `MAX(a,b)` / `MIN(a,b)` with two or more arguments are SQLite's scalar
/// functions; MariaDB calls them GREATEST / LEAST.
fn scalar_max_min(sql: &str) -> String {
    let lower = sql.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let name = if rest.starts_with(b"max(") {
            Some("GREATEST")
        } else if rest.starts_with(b"min(") {
            Some("LEAST")
        } else {
            None
        };
        if let Some(name) = name
            && (i == 0 || !is_word(bytes[i - 1]))
        {
            // Find a comma at depth 1 before the matching parenthesis.
            let mut depth = 0;
            let mut j = i + 3;
            let mut comma = false;
            let mut quote: Option<u8> = None;
            while j < bytes.len() {
                let c = bytes[j];
                if let Some(q) = quote {
                    if c == q {
                        quote = None;
                    }
                } else if c == b'\'' || c == b'"' || c == b'`' {
                    quote = Some(c);
                } else if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if c == b',' && depth == 1 {
                    comma = true;
                }
                j += 1;
            }
            if comma {
                out.push_str(name);
                i += 3;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn translate_uncached(sql: &str) -> String {
    let mut code = String::with_capacity(sql.len() + 16);
    for (is_code, part) in segments(sql) {
        if !is_code {
            code.push_str(part);
            continue;
        }
        let mut p = part.to_owned();
        p = replace_words(&p, &["insert", "or", "ignore"], "INSERT IGNORE");
        p = replace_words(&p, &["insert", "or", "replace"], "REPLACE");
        p = replace_words(
            &p,
            &["collate", "nocase"],
            &format!("COLLATE {MYSQL_NOCASE}"),
        );
        p = replace_words(&p, &["autoincrement"], "AUTO_INCREMENT");
        // SQLite's LIKE ignores case (ASCII); the binary collation would not.
        p = replace_words(&p, &["not", "like"], "\u{1}");
        p = replace_words(&p, &["like"], &format!("COLLATE {MYSQL_NOCASE} LIKE"));
        p = p.replace('\u{1}', &format!("COLLATE {MYSQL_NOCASE} NOT LIKE"));
        // `key` (column of meta) is a reserved word in MariaDB.
        p = quote_key(&p);
        code.push_str(&p);
    }
    let code = upsert(&code);
    scalar_max_min(&code)
}

/// `ON CONFLICT(cols) DO UPDATE SET a=excluded.a` ->
/// `ON DUPLICATE KEY UPDATE a=VALUES(a)`; `ON CONFLICT DO NOTHING` -> `INSERT IGNORE`.
fn upsert(sql: &str) -> String {
    let lower = sql.to_ascii_lowercase();
    let Some(at) = lower.find("on conflict") else {
        return sql.to_owned();
    };
    let after = &lower[at..];
    let Some(close) = after.find(')').or(Some("on conflict".len() - 1)) else {
        return sql.to_owned();
    };
    let tail_start = if after["on conflict".len()..].trim_start().starts_with('(') {
        at + close + 1
    } else {
        at + "on conflict".len()
    };
    let tail = sql[tail_start..].trim_start();
    let tail_lower = tail.to_ascii_lowercase();
    if tail_lower.starts_with("do nothing") {
        let head = replace_words(&sql[..at], &["insert"], "INSERT IGNORE");
        let rest = &tail["do nothing".len()..];
        return format!("{}{}", head.trim_end(), rest);
    }
    if let Some(set) = tail_lower.strip_prefix("do update set") {
        let set_start = tail.len() - set.len();
        let mut body = String::new();
        let rest = &tail[set_start..];
        // excluded.col -> VALUES(col)
        let rl = rest.to_ascii_lowercase();
        let mut i = 0;
        while i < rest.len() {
            if rl[i..].starts_with("excluded.") && (i == 0 || !is_word(rl.as_bytes()[i - 1])) {
                let s = i + "excluded.".len();
                let mut e = s;
                while e < rest.len() && is_word(rest.as_bytes()[e]) {
                    e += 1;
                }
                body.push_str(&format!("VALUES({})", &rest[s..e]));
                i = e;
            } else {
                let ch = rest[i..].chars().next().unwrap_or(' ');
                body.push(ch);
                i += ch.len_utf8();
            }
        }
        return format!("{}ON DUPLICATE KEY UPDATE{}", &sql[..at], body);
    }
    sql.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_sqlite_only_spellings() {
        assert_eq!(
            translate_uncached("INSERT OR IGNORE INTO t(a) VALUES(?)"),
            "INSERT IGNORE INTO t(a) VALUES(?)"
        );
        assert_eq!(
            translate_uncached("insert  or replace into t(a) values(?)"),
            "REPLACE into t(a) values(?)"
        );
        assert_eq!(
            translate_uncached("SELECT id FROM users WHERE username=? COLLATE NOCASE"),
            format!("SELECT id FROM users WHERE username=? COLLATE {MYSQL_NOCASE}")
        );
        assert_eq!(
            translate_uncached(
                "INSERT INTO meta(key,value) VALUES('x',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
            ),
            "INSERT INTO meta(`key`,value) VALUES('x',?) ON DUPLICATE KEY UPDATE value=VALUES(value)"
        );
        assert_eq!(
            translate_uncached("INSERT INTO t(a) VALUES(?) ON CONFLICT(a) DO NOTHING"),
            "INSERT IGNORE INTO t(a) VALUES(?)"
        );
        assert_eq!(
            translate_uncached("SELECT MAX(a,b), MIN(x, (y)), MAX(seq), min(c) FROM t"),
            "SELECT GREATEST(a,b), LEAST(x, (y)), MAX(seq), min(c) FROM t"
        );
        // Text inside quotes is left alone.
        assert_eq!(
            translate_uncached("SELECT 'insert or ignore', MAX(a,b) FROM t"),
            "SELECT 'insert or ignore', GREATEST(a,b) FROM t"
        );
        assert_eq!(
            translate_uncached("SELECT value FROM meta WHERE key=? -- primary key"),
            "SELECT value FROM meta WHERE `key`=? -- primary KEY"
        );
        assert_eq!(
            translate_uncached("SELECT nocase_x FROM collate_t"),
            "SELECT nocase_x FROM collate_t"
        );
    }

    /// Prepares every SQL text written as a string in the backend on a
    /// real MariaDB (syntax, tables, columns), after rewriting it. Runs only
    /// with SERES_TEST_MARIADB_URL=mysql://root:pw@host:3306 set.
    #[tokio::test]
    async fn every_query_in_the_code_prepares_on_mariadb() {
        use sqlx::Executor;
        if std::env::var_os("SERES_TEST_MARIADB_URL").is_none() {
            return;
        }
        let Db::MySql(pool) = crate::db::connect(std::path::Path::new("unused"))
            .await
            .unwrap()
        else {
            panic!("expected MariaDB");
        };
        let literal =
            regex::Regex::new(r#""((?:SELECT|INSERT|UPDATE|DELETE|WITH)\b(?:[^"\\]|\\.)*)""#)
                .unwrap();
        let continuation = regex::Regex::new(r"\\\n\s*").unwrap();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![];
        for entry in std::fs::read_dir(&dir)
            .unwrap()
            .chain(std::fs::read_dir(dir.join("api")).unwrap())
        {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("database.rs") {
                files.push(path);
            }
        }
        let mut checked = 0;
        let mut failures = vec![];
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            for cap in literal.captures_iter(&source) {
                let raw = continuation.replace_all(&cap[1], "");
                let sql = raw
                    .replace("\\\"", "\"")
                    .replace("\\n", "\n")
                    .replace("\\\\", "\\");
                let upper = sql.to_ascii_uppercase();
                // SQLite-only: its own files, locks and the old per-chat history.
                if ["PRAGMA", "SQLITE_", "ROWID", "BEGIN", "ROLLBACK", "CREATE ", "CONTENT,TIMESTAMP"]
                    .iter()
                    .any(|skip| upper.contains(skip))
                    || sql.trim().is_empty()
                    // Pieces of format!() queries, checked in their tests.
                    || sql.contains('{')
                {
                    continue;
                }
                let (translated, _) = for_mysql(&sql, Vec::new());
                checked += 1;
                if let Err(error) = (&pool).prepare(translated.as_ref()).await {
                    failures.push(format!("{}: {translated}\n  -> {error}", path.display()));
                }
            }
        }
        pool.close().await;
        assert!(checked > 300, "found only {checked} queries");
        assert!(
            failures.is_empty(),
            "{} of {checked} queries fail on MariaDB:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn numbered_placeholders_become_plain_ones_in_order() {
        let (sql, args) = for_mysql(
            "SELECT * FROM users WHERE (username LIKE ?1 OR email LIKE ?1 OR id=?2) AND name NOT LIKE '?3' LIMIT ?3",
            vec![
                Value::Text("%a%".into()),
                Value::Text("id".into()),
                Value::Int(5),
            ],
        );
        assert_eq!(
            sql.as_ref(),
            format!(
                "SELECT * FROM users WHERE (username COLLATE {MYSQL_NOCASE} LIKE ? OR email COLLATE {MYSQL_NOCASE} LIKE ? OR id=?) AND name COLLATE {MYSQL_NOCASE} NOT LIKE '?3' LIMIT ?"
            )
        );
        assert_eq!(
            args,
            vec![
                Value::Text("%a%".into()),
                Value::Text("%a%".into()),
                Value::Text("id".into()),
                Value::Int(5)
            ]
        );
        let (sql, args) = for_mysql("SELECT ? , ?", vec![Value::Int(1), Value::Int(2)]);
        assert_eq!((sql.as_ref(), args.len()), ("SELECT ? , ?", 2));
    }

    #[test]
    fn decodes_values_leniently_but_not_null() {
        assert_eq!(i64::decode(&Value::Text("42".into())).unwrap(), 42);
        assert_eq!(i64::decode(&Value::Text("7.0000".into())).unwrap(), 7);
        assert!(i64::decode(&Value::Null).is_err());
        assert_eq!(
            String::decode(&Value::Blob(b"hi".to_vec())).unwrap(),
            "hi".to_owned()
        );
        assert_eq!(Option::<String>::decode(&Value::Null).unwrap(), None);
        assert!(bool::decode(&Value::Int(1)).unwrap());
    }
}
