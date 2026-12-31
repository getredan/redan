/// Integration tests that boot real libkrun VMs.
///
/// Require KVM (`/dev/kvm`) and a redan image named "test".
/// Create it with: `redan image create test`
use std::io::Read as _;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use redan::ca::MitmCa;
use redan::fake_upstream::FakeUpstream;
use redan::proxy;
use redan::secret::SecretBinding;
use redan::vm;

/// Tests share a mutable rootfs (CA cert install), so serialize access
/// even without `--test-threads=1`.
static VM_LOCK: Mutex<()> = Mutex::new(());

#[expect(
    clippy::expect_used,
    reason = "test helper outside a #[test] fn: a bad image name must fail the test with a message"
)]
fn test_rootfs() -> String {
    let dirs = redan::dirs::Dirs::current().expect("redan needs $HOME");
    let path = redan::image::image_path("test", &dirs).expect("invalid test image name");
    assert!(
        path.join("bin").is_dir(),
        "test image not found: run `redan image create test` first"
    );
    path.to_string_lossy().into_owned()
}

/// Boot a VM whose guest sends a placeholder to two hosts and reports back
/// what it got. The real value only reaches the host the secret is bound to,
/// and the guest never sees it.
#[test]
fn end_to_end_secret_injection() {
    redan::check_kvm().expect("KVM required: /dev/kvm not accessible");
    let _lock = VM_LOCK.lock().unwrap();
    let rootfs = test_rootfs();
    let upstream = FakeUpstream::start(&["api.fake.test", "other.fake.test"]).unwrap();

    let ca = MitmCa::generate().expect("generate CA");
    vm::install_ca_cert(rootfs.as_ref(), ca.ca_cert_pem()).expect("install CA cert");

    let placeholder = "redan_ph_test_e2e_abcd1234";
    let real_value = "ghp_FAKE_E2E_TOKEN_99999";

    let secrets = vec![SecretBinding::new_unchecked(
        placeholder.into(),
        real_value.into(),
        vec!["api.fake.test".into()],
    )];

    let net_setup = vm::net_setup_commands(&proxy::GATEWAY_IP.to_string(), proxy::GUEST_IP);

    // The fake server answers with the request it got, so the guest's copy of
    // the first answer shows what scrubbing left of the injected header.
    let command = format!(
        "{net_setup}; \
         wget -q -O /tmp/answer --header X-Auth-Token:$SECRET_TOKEN https://api.fake.test/inject; \
         wget -q -O /dev/null --header X-Auth-Token:$SECRET_TOKEN https://other.fake.test/unbound; \
         wget -q -O /dev/null --post-file=/tmp/answer https://api.fake.test/report; \
         rm -f /tmp/answer"
    );

    let config = vm::VmConfig {
        rootfs,
        vcpus: 1,
        ram_mib: 256,
        command,
        env: vec![
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            "TERM=xterm".into(),
            "SSL_CERT_FILE=/etc/ssl/certs/redan-ca.pem".into(),
            format!("SECRET_TOKEN={placeholder}"),
        ],
        virtiofs_mounts: vec![],
        interactive: false,
        read_only_root: false,
    };

    let vm_handle = vm::Vm::boot(&config, &AtomicBool::new(false)).expect("boot VM");
    let net_sock = vm_handle.net_sock.try_clone().expect("clone net_sock");

    let _ = proxy::run(proxy::ProxyConfig {
        host_sock: net_sock,
        ca: std::sync::Arc::new(std::sync::Mutex::new(ca)),
        secrets: &secrets,
        timeout: Duration::from_secs(45),
        stop: &AtomicBool::new(false),
        allowlist: redan::host::Allowlist::new(
            Some(vec!["api.fake.test".into(), "other.fake.test".into()]),
            &["api.fake.test".into(), "other.fake.test".into()],
        ),
        audit_log: None,
        discover: false,
        forwards: &[],
        upstream: upstream.upstream().unwrap(),
        ssh: false,
        deny_git_push: false,
    });

    let api = upstream.requests_for("api.fake.test");
    let [inject, report] = api.as_slice() else {
        panic!("expected two requests to api.fake.test, got {api:#?}");
    };
    assert!(inject.head.starts_with("GET /inject "), "{inject:#?}");
    assert!(
        inject.head.contains(&format!("X-Auth-Token: {real_value}")),
        "the bound host gets the real value: {inject:#?}"
    );

    let other = upstream.requests_for("other.fake.test");
    let [unbound] = other.as_slice() else {
        panic!("expected one request to other.fake.test, got {other:#?}");
    };
    assert!(
        unbound
            .head
            .contains(&format!("X-Auth-Token: {placeholder}")),
        "a host the secret isn't bound to gets the placeholder: {unbound:#?}"
    );

    let seen = String::from_utf8_lossy(&report.body);
    assert!(
        seen.contains(placeholder),
        "the guest sees its placeholder in the echo: {seen}"
    );
    assert!(
        !seen.contains(real_value),
        "scrubbing keeps the real value from the guest: {seen}"
    );
}

/// Every name the guest looks up resolves to the gateway, and the proxy
/// logs the lookup.
#[test]
fn synthetic_dns_resolution() {
    redan::check_kvm().expect("KVM required: /dev/kvm not accessible");
    let _lock = VM_LOCK.lock().unwrap();
    let rootfs = test_rootfs();
    let upstream = FakeUpstream::start(&["api.fake.test"]).unwrap();
    let audit_dir = tempfile::tempdir().unwrap();
    let audit_path = audit_dir.path().join("audit.jsonl");

    let ca = MitmCa::generate().expect("generate CA");
    vm::install_ca_cert(rootfs.as_ref(), ca.ca_cert_pem()).expect("install CA cert");

    let net_setup = vm::net_setup_commands(&proxy::GATEWAY_IP.to_string(), proxy::GUEST_IP);

    let command = format!(
        "{net_setup}; \
         nslookup any-name.example 2>&1; \
         wget -q -O /dev/null https://api.fake.test/resolved"
    );

    let config = vm::VmConfig {
        rootfs,
        vcpus: 1,
        ram_mib: 256,
        command,
        env: vec![
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            "TERM=xterm".into(),
            "SSL_CERT_FILE=/etc/ssl/certs/redan-ca.pem".into(),
        ],
        virtiofs_mounts: vec![],
        interactive: false,
        read_only_root: false,
    };

    let vm_handle = vm::Vm::boot(&config, &AtomicBool::new(false)).expect("boot VM");
    let net_sock = vm_handle.net_sock.try_clone().expect("clone net_sock");

    let _ = proxy::run(proxy::ProxyConfig {
        host_sock: net_sock,
        ca: std::sync::Arc::new(std::sync::Mutex::new(ca)),
        secrets: &[],
        timeout: Duration::from_secs(20),
        stop: &AtomicBool::new(false),
        allowlist: redan::host::Allowlist::new(
            Some(vec!["api.fake.test".into()]),
            &["api.fake.test".into()],
        ),
        audit_log: Some(redan::audit::open(&audit_path).unwrap()),
        discover: false,
        forwards: &[],
        upstream: upstream.upstream().unwrap(),
        ssh: false,
        deny_git_push: false,
    });

    let audit = std::fs::read_to_string(&audit_path).unwrap();
    let looked_up: Vec<String> = audit
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|event| event["event"] == "dns")
        .map(|event| event["hostname"].as_str().unwrap().to_string())
        .collect();
    assert!(
        looked_up.iter().any(|name| name == "any-name.example"),
        "{audit}"
    );
    assert_eq!(upstream.requests_for("api.fake.test").len(), 1, "{audit}");
}

/// The stop request can arrive in the new VM process, before libkrun or
/// anything else there reacts to signals.
#[test]
fn a_guest_does_not_boot_after_a_stop_request() {
    redan::check_kvm().expect("KVM required: /dev/kvm not accessible");
    let _lock = VM_LOCK.lock().unwrap();
    let config = vm::VmConfig {
        rootfs: test_rootfs(),
        vcpus: 1,
        ram_mib: 256,
        command: "exit 7".into(),
        env: vec![],
        virtiofs_mounts: vec![],
        interactive: false,
        read_only_root: true,
    };

    let mut vm_handle = vm::Vm::boot(&config, &AtomicBool::new(true)).expect("boot VM");
    // The VM process holds the other end, so this returns once it's gone.
    vm_handle.net_sock.read_to_end(&mut Vec::new()).unwrap();

    assert_eq!(vm_handle.shutdown(), 130);
}
