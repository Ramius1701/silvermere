//! Accounts: `accounts` and `account_roles`. These writes are awaited by the engine, never queued.
//!
//! `accounts.email` is sealed to this computer where `silvermere-seal` can (Windows): a copied
//! database shows `dpapi:...` instead of the address, and on another computer the address
//! reads as absent. Elsewhere it is stored as written. Nothing looks an account up by its
//! address, so the column need not be searchable.

use jiff::Timestamp;
use silvermere_types::ids::AccountId;

use crate::dialect::Dialect;
use crate::pool::Db;
use crate::repo::{Args, Conn, Get, delete_children, insert_many, insert_sql, select_sql};
use crate::{DbError, Result};

/// The `door` bit of `accounts.flags`: the rlogin door (a BBS that has already logged its
/// caller in) may log in to this account on the BBS's word. Here rather than in
/// silvermere-auth, which names the flags, because the import sets it too
/// (`--door-users`).
pub const FLAG_DOOR: u32 = 1 << 4;

/// An account's columns, without its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Login name, unique case-insensitive.
    pub username: String,
    /// argon2id PHC string, empty until set.
    pub password_hash: String,
    /// Optional contact address (sealed in the database where possible; `None` when it was
    /// sealed on another computer).
    pub email: Option<String>,
    /// When the account was created.
    pub created: Timestamp,
    /// The last successful login, if any.
    pub last_login: Option<Timestamp>,
    /// Account flags (locked, must change password; defined by T-013).
    pub flags: u32,
    /// Roles: `player`, `sysop`, `gameop`, ...
    pub roles: Vec<String>,
}

impl Account {
    /// A plain player account created at `created`.
    pub fn new(username: &str, password_hash: &str, created: Timestamp) -> Self {
        Self {
            username: username.to_string(),
            password_hash: password_hash.to_string(),
            email: None,
            created,
            last_login: None,
            flags: 0,
            roles: vec!["player".to_string()],
        }
    }
}

/// A stored account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRow {
    /// The primary key.
    pub id: AccountId,
    /// The columns.
    pub account: Account,
}

const COLS: &[&str] = &[
    "username",
    "password_hash",
    "email",
    "created",
    "last_login",
    "flags",
];

/// What `accounts.email` is sealed as (`silvermere-seal`).
const EMAIL_PURPOSE: &str = "accounts.email";

/// The stored form of an address: sealed where possible. If sealing fails the address is kept
/// as written, and the next start seals it ([`Accounts::seal_emails`]).
fn seal_email(email: &str) -> String {
    silvermere_seal::seal_text(email, EMAIL_PURPOSE).unwrap_or_else(|e| {
        tracing::warn!(%e, "an account's email address cannot be sealed; it is kept as written until the next start");
        email.to_string()
    })
}

/// The address a stored `accounts.email` holds; `None` when it was sealed on another
/// computer (said once per run, not once per account).
fn open_email(stored: &str) -> Option<String> {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    match silvermere_seal::open_text(stored, EMAIL_PURPOSE) {
        silvermere_seal::Stored::Unreadable(e) => {
            if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(%e, "account email addresses sealed on another computer read as blank");
            }
            None
        }
        other => other.value(),
    }
}

fn args(a: &Account) -> Args {
    let mut args = Args::new();
    args.add(&a.username)
        .add(&a.password_hash)
        .add(a.email.as_deref().map(seal_email))
        .add(a.created.to_string())
        .add(a.last_login.map(|t| t.to_string()))
        .add(a.flags);
    args
}

fn parse_ts(table: &'static str, column: &str, text: &str) -> Result<Timestamp> {
    text.parse().map_err(|e: jiff::Error| DbError::Decode {
        table,
        column: column.to_string(),
        reason: e.to_string(),
    })
}

async fn write_roles(conn: &mut Conn, id: i64, roles: &[String]) -> Result<()> {
    delete_children(conn, "account_roles", "account_id", id).await?;
    let mut seen: Vec<&String> = Vec::new();
    let rows: Vec<Args> = roles
        .iter()
        .filter(|r| {
            if seen.contains(r) {
                false
            } else {
                seen.push(r);
                true
            }
        })
        .map(|r| {
            let mut a = Args::new();
            a.add(id).add(r);
            a
        })
        .collect();
    insert_many(conn, "account_roles", &["account_id", "role"], rows).await
}

async fn load(conn: &mut Conn, where_: &str, args: Args) -> Result<Option<AccountRow>> {
    let mut cols = vec!["id"];
    cols.extend_from_slice(COLS);
    let row = args
        .query(select_sql("accounts", &cols, where_))
        .fetch_optional(&mut *conn)
        .await?;
    let Some(row) = row else { return Ok(None) };
    let g = Get::new(&row, "accounts");
    let id = g.i64("id")?;
    let mut account = Account {
        username: g.text("username")?,
        password_hash: g.text("password_hash")?,
        email: g.opt_text("email")?.and_then(|e| open_email(&e)),
        created: parse_ts("accounts", "created", &g.text("created")?)?,
        last_login: g
            .opt_text("last_login")?
            .map(|t| parse_ts("accounts", "last_login", &t))
            .transpose()?,
        flags: g.int("flags")?,
        roles: Vec::new(),
    };
    let mut a = Args::new();
    a.add(id);
    for row in a
        .query("SELECT role FROM account_roles WHERE account_id = $1 ORDER BY role".to_string())
        .fetch_all(&mut *conn)
        .await?
    {
        account
            .roles
            .push(Get::new(&row, "account_roles").text("role")?);
    }
    Ok(Some(AccountRow {
        id: AccountId(id),
        account,
    }))
}

/// Accounts.
#[derive(Debug, Clone, Copy)]
pub struct Accounts<'a> {
    db: &'a Db,
}

impl<'a> Accounts<'a> {
    pub(crate) fn new(db: &'a Db) -> Self {
        Self { db }
    }

    /// The account named `username`, case-insensitive.
    pub async fn by_username(&self, username: &str) -> Result<Option<AccountRow>> {
        let mut conn = self.db.pool().acquire().await?;
        by_username(&mut conn, self.db.dialect(), username).await
    }

    /// The account with `id`.
    pub async fn get(&self, id: AccountId) -> Result<Option<AccountRow>> {
        let mut conn = self.db.pool().acquire().await?;
        let mut a = Args::new();
        a.add(id.0);
        load(&mut conn, "WHERE id = $1", a).await
    }

    /// Every account, by id (`silvermere account list`).
    pub async fn all(&self) -> Result<Vec<AccountRow>> {
        let mut conn = self.db.pool().acquire().await?;
        let ids = Args::new()
            .query("SELECT id FROM accounts ORDER BY id".to_string())
            .fetch_all(&mut *conn)
            .await?
            .iter()
            .map(|row| Get::new(row, "accounts").i64("id"))
            .collect::<Result<Vec<i64>>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let mut a = Args::new();
            a.add(id);
            if let Some(row) = load(&mut conn, "WHERE id = $1", a).await? {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Whether an account named `username` exists, case-insensitive (`accbb` cross-reference).
    pub async fn exists(&self, username: &str) -> Result<bool> {
        let mut a = Args::new();
        a.add(username);
        let row = a
            .query(format!(
                "SELECT id FROM accounts WHERE {}",
                self.db.dialect().ci_eq("username", "$1")
            ))
            .fetch_optional(&self.db.pool())
            .await?;
        Ok(row.is_some())
    }

    /// Inserts `account`; `DbError::Duplicate` when the username exists in any case.
    pub async fn insert(&self, account: &Account) -> Result<AccountId> {
        let mut tx = self.db.pool().begin().await?;
        let id = insert(&mut tx, account).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Rewrites the account `id`; `false` when there is no such account.
    pub async fn update(&self, id: AccountId, account: &Account) -> Result<bool> {
        let mut tx = self.db.pool().begin().await?;
        let done = update(&mut tx, id, account).await?;
        tx.commit().await?;
        Ok(done)
    }

    /// Seals every address still stored as written (from before sealing, or one that could
    /// not be sealed when saved); the number sealed. Nothing to do where sealing is not
    /// available.
    pub async fn seal_emails(&self) -> Result<u64> {
        if !silvermere_seal::available() {
            return Ok(0);
        }
        let mut conn = self.db.pool().acquire().await?;
        let rows = Args::new()
            .query(format!(
                "SELECT id, email FROM accounts WHERE email IS NOT NULL AND email <> '' AND email NOT LIKE '{}%'",
                silvermere_seal::PREFIX
            ))
            .fetch_all(&mut *conn)
            .await?;
        let mut sealed = 0;
        for row in rows {
            let g = Get::new(&row, "accounts");
            let (id, email) = (g.i64("id")?, g.text("email")?);
            let Ok(stored) = silvermere_seal::seal_text(&email, EMAIL_PURPOSE) else {
                continue;
            };
            let mut a = Args::new();
            a.add(stored).add(id).add(email);
            // only if it is still the address read, so a save in between is not undone
            let done = a
                .query("UPDATE accounts SET email = $1 WHERE id = $2 AND email = $3".to_string())
                .execute(&mut *conn)
                .await?;
            sealed += done.rows_affected();
        }
        drop(conn);
        if sealed > 0 && self.db.dialect() == Dialect::Sqlite {
            self.rebuild_sqlite_file().await;
        }
        Ok(sealed)
    }

    /// Rewrites the SQLite file after addresses were sealed, so no plain copy is left in
    /// pages written before `secure_delete` was on (a database from an earlier version),
    /// nor in the write-ahead log. A failure is logged, not returned: the addresses are
    /// sealed either way, and `VACUUM` run by hand finishes the job.
    async fn rebuild_sqlite_file(&self) {
        let pool = self.db.pool();
        for sql in ["VACUUM", "PRAGMA wal_checkpoint(TRUNCATE)"] {
            if let Err(e) = sqlx::query(sql).execute(&pool).await {
                tracing::warn!(%e, statement = sql, "the database file could not be rewritten after sealing email addresses; plain copies may remain in its free space until VACUUM is run on it");
                return;
            }
        }
    }

    /// Deletes account `id` and everything keyed to it (its character, profile, evil
    /// points and bank books, as the game cleared them when a BBS account went).
    pub async fn delete(&self, id: AccountId) -> Result<bool> {
        let mut a = Args::new();
        a.add(id.0);
        let done = a
            .query("DELETE FROM accounts WHERE id = $1".to_string())
            .execute(&self.db.pool())
            .await?;
        Ok(done.rows_affected() > 0)
    }
}

/// The account named `username`, case-insensitive, on `conn`.
pub(crate) async fn by_username(
    conn: &mut Conn,
    dialect: Dialect,
    username: &str,
) -> Result<Option<AccountRow>> {
    let mut a = Args::new();
    a.add(username);
    let where_ = format!("WHERE {}", dialect.ci_eq("username", "$1"));
    load(conn, &where_, a).await
}

/// Inserts `account` on `conn`; `DbError::Duplicate` when the username exists in any case.
pub(crate) async fn insert(conn: &mut Conn, account: &Account) -> Result<AccountId> {
    let row = args(account)
        .query(format!("{} RETURNING id", insert_sql("accounts", COLS)))
        .fetch_one(&mut *conn)
        .await?;
    let id = Get::new(&row, "accounts").i64("id")?;
    write_roles(conn, id, &account.roles).await?;
    Ok(AccountId(id))
}

/// Rewrites the account `id` on `conn`; `false` when there is no such account.
pub(crate) async fn update(conn: &mut Conn, id: AccountId, account: &Account) -> Result<bool> {
    let sets: Vec<String> = COLS
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{c} = ${}", i + 1))
        .collect();
    let mut a = args(account);
    a.add(id.0);
    let done = a
        .query(format!(
            "UPDATE accounts SET {} WHERE id = ${}",
            sets.join(", "),
            COLS.len() + 1
        ))
        .execute(&mut *conn)
        .await?;
    if done.rows_affected() == 0 {
        return Ok(false);
    }
    write_roles(conn, id.0, &account.roles).await?;
    Ok(true)
}
