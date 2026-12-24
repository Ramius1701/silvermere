//! `accounts.email` sealed to this computer where it can be (Windows), read back, and
//! addresses stored before sealing sealed in place.

use crate::common;

use common::*;
use silvermere_db::Db;
use silvermere_types::ids::AccountId;

async fn raw_email(db: &Db, id: AccountId) -> Option<String> {
    sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(id.0)
        .fetch_one(&db.pool())
        .await
        .unwrap()
}

async fn set_raw_email(db: &Db, id: AccountId, email: &str) {
    sqlx::query("UPDATE accounts SET email = $1 WHERE id = $2")
        .bind(email.to_string())
        .bind(id.0)
        .execute(&db.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn an_address_is_sealed_in_the_database_and_reads_back() {
    let db = db().await;
    let mut seq = Seq::new(1);
    let mut acc = account(&mut seq, "Lars");
    acc.email = Some("lars@example.com".into());
    let id = db.accounts().insert(&acc).await.unwrap();
    let raw = raw_email(&db, id).await.unwrap();
    if silvermere_seal::available() {
        assert!(silvermere_seal::is_sealed(&raw), "{raw}");
        assert!(
            !raw.contains("lars"),
            "a copied database does not show the address"
        );
    } else {
        assert_eq!(
            raw, "lars@example.com",
            "kept as written where nothing seals"
        );
    }
    let back = db.accounts().get(id).await.unwrap().unwrap();
    assert_eq!(back.account, acc);
    // and through an update
    acc.email = Some("lars@example.org".into());
    db.accounts().update(id, &acc).await.unwrap();
    let back = db.accounts().by_username("lars").await.unwrap().unwrap();
    assert_eq!(back.account.email.as_deref(), Some("lars@example.org"));
}

#[tokio::test]
async fn addresses_from_before_are_sealed_in_place() {
    let db = db().await;
    let mut seq = Seq::new(2);
    let mia = new_account(&db, &mut seq, "Mia").await;
    let ned = new_account(&db, &mut seq, "Ned").await;
    set_raw_email(&db, mia, "mia@example.com").await;
    let sealed = db.accounts().seal_emails().await.unwrap();
    let raw = raw_email(&db, mia).await.unwrap();
    if silvermere_seal::available() {
        assert_eq!(sealed, 1, "Ned's address was sealed when saved");
        assert!(silvermere_seal::is_sealed(&raw));
        assert!(silvermere_seal::is_sealed(
            &raw_email(&db, ned).await.unwrap()
        ));
    } else {
        assert_eq!(sealed, 0);
        assert_eq!(raw, "mia@example.com");
    }
    let back = db.accounts().get(mia).await.unwrap().unwrap();
    assert_eq!(back.account.email.as_deref(), Some("mia@example.com"));
    // a second start has nothing left to do
    assert_eq!(db.accounts().seal_emails().await.unwrap(), 0);
}

/// The SQLite file of `db` and its write-ahead log, as bytes; `None` for PostgreSQL.
/// (`sqlite://path`, or `sqlite:G:\path` as a Windows path is normalised.)
fn sqlite_bytes(db: &Db) -> Option<Vec<u8>> {
    if db.dialect() != silvermere_db::Dialect::Sqlite {
        return None;
    }
    let url = db.url();
    let path = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .expect("a sqlite URL");
    let path = path.split('?').next().expect("a path");
    let mut bytes = std::fs::read(path).expect("the test database file");
    if let Ok(wal) = std::fs::read(format!("{path}-wal")) {
        bytes.extend(wal);
    }
    Some(bytes)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[tokio::test]
async fn sealing_leaves_no_plain_copy_in_the_sqlite_file() {
    let db = db().await;
    let mut seq = Seq::new(4);
    if !silvermere_seal::available() || sqlite_bytes(&db).is_none() {
        return; // nothing seals here, or PostgreSQL, whose files are the server's
    }
    // Accounts with addresses that were deleted by an earlier version (secure_delete off):
    // enough of them to fill pages that then sit on the free list, which sealing the
    // remaining address never touches.
    let gone: Vec<AccountId> = {
        let mut ids = Vec::new();
        for n in 0..40 {
            ids.push(new_account(&db, &mut seq, &format!("Gone{n}")).await);
        }
        ids
    };
    let pia = new_account(&db, &mut seq, "Pia").await;
    {
        let mut conn = db.pool().acquire().await.unwrap();
        let run = |sql: &'static str| sqlx::query(sql);
        run("PRAGMA secure_delete = OFF")
            .execute(&mut *conn)
            .await
            .unwrap();
        for (n, id) in gone.iter().enumerate() {
            sqlx::query("UPDATE accounts SET email = $1 WHERE id = $2")
                .bind(format!(
                    "deleted.account.{n}.{}@example.com",
                    "x".repeat(120)
                ))
                .bind(id.0)
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        sqlx::query("UPDATE accounts SET email = $1 WHERE id = $2")
            .bind("pia.plain@example.com")
            .bind(pia.0)
            .execute(&mut *conn)
            .await
            .unwrap();
        for id in &gone {
            sqlx::query("DELETE FROM accounts WHERE id = $1")
                .bind(id.0)
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        run("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut *conn)
            .await
            .unwrap();
        // back as the pool opens it, for the connection's next user
        run("PRAGMA secure_delete = ON")
            .execute(&mut *conn)
            .await
            .unwrap();
    }
    assert!(
        contains(&sqlite_bytes(&db).unwrap(), "deleted.account."),
        "the setup leaves deleted addresses in the file"
    );
    assert_eq!(db.accounts().seal_emails().await.unwrap(), 1);
    let bytes = sqlite_bytes(&db).unwrap();
    for plain in ["deleted.account.", "pia.plain"] {
        assert!(
            !contains(&bytes, plain),
            "{plain}: gone from the file, not only from the column"
        );
    }
}

#[tokio::test]
async fn an_address_sealed_on_another_computer_reads_as_blank() {
    let db = db().await;
    let mut seq = Seq::new(3);
    let id = new_account(&db, &mut seq, "Olga").await;
    let foreign = format!(
        "{}{}",
        silvermere_seal::PREFIX,
        silvermere_seal::hex(&[1u8; 200])
    );
    set_raw_email(&db, id, &foreign).await;
    let back = db.accounts().get(id).await.unwrap().unwrap();
    assert_eq!(
        back.account.email, None,
        "the address is lost, the account is not"
    );
    assert_eq!(back.account.username, "Olga");
    // and the seal-in-place pass leaves it alone
    db.accounts().seal_emails().await.unwrap();
    assert_eq!(raw_email(&db, id).await.unwrap(), foreign);
}
