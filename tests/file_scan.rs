mod common;

use certwatch::certinfo::{now_unix, Level, Thresholds};
use certwatch::filescan::scan;
use common::*;
use std::fs;

#[test]
fn scans_folder_for_expiry_and_key_match() {
    let ca1 = ca("Scan CA");
    let dir = temp_dir("scan");
    let sub = dir.join("gateway");
    fs::create_dir_all(&sub).unwrap();

    let (good, good_key) = leaf(&ca1, &["bms.local"], -1, 300);
    fs::write(dir.join("server.crt"), good.pem()).unwrap();
    fs::write(dir.join("server.key"), good_key.serialize_pem()).unwrap();

    let (bad, _) = leaf(&ca1, &["hmi.local"], -1, 300);
    let (_, other_key) = leaf(&ca1, &["x.local"], -1, 300);
    fs::write(sub.join("hmi.pem"), bad.pem()).unwrap();
    fs::write(sub.join("hmi.key"), other_key.serialize_pem()).unwrap();

    let (exp, exp_key) = leaf(&ca1, &["old.local"], -400, -5);
    fs::write(sub.join("old.der"), exp.der().as_ref()).unwrap();
    // Combined PEM (cert + key) with a soon-expiring certificate.
    let (soon, soon_key) = leaf(&ca1, &["soon.local"], -1, 20);
    fs::write(dir.join("bundle.pem"), format!("{}{}", soon.pem(), soon_key.serialize_pem())).unwrap();
    // Binary PKCS#8 key matching the expired cert, and a file that is ignored.
    fs::write(sub.join("old.key"), exp_key.serialize_der()).unwrap();
    fs::write(dir.join("notes.txt"), "not a cert").unwrap();

    let res = scan(&[dir.clone()], Thresholds { warn_days: 30, crit_days: 7 }, now_unix());
    assert_eq!(res.certificates.len(), 4, "{res:#?}");
    assert_eq!(res.keys.len(), 4);
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    let by = |n: &str| res.certificates.iter().find(|c| c.path.ends_with(n)).unwrap();
    let srv = by("server.crt");
    assert_eq!(srv.level, Level::Ok);
    assert!(srv.matching_key.as_ref().unwrap().ends_with("server.key"));

    let hmi = by("hmi.pem");
    assert_eq!(hmi.level, Level::Crit);
    assert!(hmi.reasons.iter().any(|r| r.contains("does not match")), "{:?}", hmi.reasons);

    let old = by("old.der");
    assert_eq!(old.level, Level::Crit);
    assert!(old.info.days_left < 0);
    assert!(old.matching_key.as_ref().unwrap().ends_with("old.key"));

    let b = by("bundle.pem");
    assert_eq!(b.level, Level::Warn);
    assert!(b.matching_key.as_ref().unwrap().ends_with("bundle.pem"));

    let orphan = res.keys.iter().find(|k| k.path.ends_with("hmi.key")).unwrap();
    assert!(orphan.matching_cert.is_none());

    // Explicit file of unknown type and a missing path are reported, not fatal.
    let r2 = scan(&[dir.join("notes.txt"), dir.join("missing.pem")], Thresholds::default(), now_unix());
    assert_eq!(r2.errors.len(), 2);
    let _ = fs::remove_dir_all(&dir);
}
