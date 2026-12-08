//! Sealing and opening values, on Windows (DPAPI) and elsewhere (a no-op).

use silvermere_seal::{
    PREFIX, SealError, Stored, available, hex, is_sealed, open_text, seal_text, unhex,
};

#[test]
fn hex_round_trips() {
    let bytes: Vec<u8> = (0..=255).collect();
    assert_eq!(unhex(&hex(&bytes)), Some(bytes));
    assert_eq!(unhex("ABcd"), Some(vec![0xab, 0xcd]));
    assert_eq!(unhex("abc"), None);
    assert_eq!(unhex("zz"), None);
}

#[test]
fn a_plain_value_reads_as_plain() {
    assert_eq!(
        open_text("aldric@example.com", "test"),
        Stored::Plain("aldric@example.com".into())
    );
}

#[test]
fn a_sealed_value_opens_for_its_purpose_only() {
    let stored = seal_text("aldric@example.com", "test").unwrap();
    if !available() {
        // nothing to seal with: the value is kept as written
        assert_eq!(stored, "aldric@example.com");
        return;
    }
    assert!(is_sealed(&stored));
    assert!(!stored.contains("aldric"));
    assert_eq!(
        open_text(&stored, "test"),
        Stored::Opened("aldric@example.com".into())
    );
    assert!(matches!(
        open_text(&stored, "another purpose"),
        Stored::Unreadable(SealError::Refused(_))
    ));
}

#[test]
fn sealing_twice_gives_different_text() {
    if !available() {
        return;
    }
    // DPAPI salts each value, so equal values do not show as equal in the database
    assert_ne!(
        seal_text("same", "test").unwrap(),
        seal_text("same", "test").unwrap()
    );
}

#[test]
fn a_damaged_or_foreign_value_is_unreadable() {
    assert_eq!(
        open_text(&format!("{PREFIX}not hex"), "test"),
        Stored::Unreadable(SealError::Malformed)
    );
    // what another computer sealed looks to this one like any blob it cannot open
    let foreign = format!("{PREFIX}{}", hex(&[1u8; 64]));
    assert!(open_text(&foreign, "test").value().is_none());
}
