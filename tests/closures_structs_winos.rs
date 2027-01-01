use ward::{eval_with_policy, Policy};

#[test]
fn closures_capture_locals_and_work_with_filter_map() {
    let src = r#"
let base = 10
let add_base = |x| x + base
let zero = || 42
let nums = [1, 2, 3, 4, 5]
let big = nums.filter(|x| x > 2).map(|x| x * 10)
if add_base(5) != 15 { exit(1) }
if zero() != 42 { exit(2) }
if big.len() != 3 { exit(3) }
if big[0] != 30 { exit(4) }
if big[2] != 50 { exit(5) }
"#;
    let rep = eval_with_policy(src, &Policy::deny_all(), &[]).unwrap();
    assert_eq!(rep.exit_code, 0);
}

#[test]
fn typed_structs_validate_fields_and_types() {
    let ok_src = r#"
struct Config { host: str, port: int }
let c = Config { host: "localhost", port: 8080 }
if c.host != "localhost" { exit(1) }
if c.port != 8080 { exit(2) }
if c.__type__ != "Config" { exit(3) }
"#;
    let rep = eval_with_policy(ok_src, &Policy::deny_all(), &[]).unwrap();
    assert_eq!(rep.exit_code, 0);

    let bad_type = r#"
struct Config { host: str, port: int }
let c = Config { host: "localhost", port: "not_an_int" }
"#;
    let err = eval_with_policy(bad_type, &Policy::deny_all(), &[]).unwrap_err();
    assert_eq!(err.kind, "type", "expected type error, got: {err}");

    let bad_field = r#"
struct Config { host: str, port: int }
let c = Config { host: "localhost", nope: 1 }
"#;
    let err2 = eval_with_policy(bad_field, &Policy::deny_all(), &[]).unwrap_err();
    assert_eq!(err2.kind, "type", "expected field error, got: {err2}");
}

#[cfg(windows)]
#[test]
fn native_win32_services_and_registry_roundtrip() {
    use ward::win_os;

    let services = win_os::list_services().expect("OpenSCManagerW failed");
    assert!(
        services.len() > 10,
        "expected >10 Windows services, got {}",
        services.len()
    );

    let key = format!("HKCU\\Software\\WardTest_{}", std::process::id());
    win_os::reg_set_string(&key, "TestVal", "hello_ward").expect("reg_set_string failed");
    let got = win_os::reg_get(&key, "TestVal").expect("reg_get failed");
    assert_eq!(got, win_os::RegValue::Str("hello_ward".into()));
    win_os::reg_delete_value(&key, "TestVal").expect("reg_delete_value failed");
    win_os::reg_delete_key(&key).expect("reg_delete_key failed");
}
