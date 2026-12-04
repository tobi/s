mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{Fixture, BIN, PW};
use secretspec_ipc::deadline_unix_ms_after;
use secretspec_ipc::error::{ErrorKind, RpcError};
use secretspec_ipc::lifecycle::{CredentialResponder, Environment, LaunchOptions, ProviderSession};
use secretspec_ipc::protocol::callback::{CredentialParams, CredentialResult};
use secretspec_ipc::protocol::provider::{
    Address, AddressParams, ApplicationContext, Coordinates, GetManyParams, GetResult,
    InitializeApplication, NamedRequest, ReflectParams, SetParams,
};
use secretspec_ipc::protocol::{Limits, Product};

fn deadline() -> u64 {
    deadline_unix_ms_after(Duration::from_secs(10))
}

fn client_product() -> Product {
    Product {
        name: "s-provider-tests".into(),
        version: "0.1.0".into(),
    }
}

fn default_limits() -> Limits {
    Limits {
        max_frame_bytes: 1_048_576,
        max_in_flight: 8,
    }
}

fn launch_options(env: &[(&str, &str)]) -> LaunchOptions {
    let mut map = BTreeMap::new();
    if let Ok(path) = std::env::var("PATH") {
        map.insert(OsString::from("PATH"), OsString::from(path));
    }
    for (k, v) in env {
        map.insert(OsString::from(k), OsString::from(v));
    }
    LaunchOptions {
        executable: PathBuf::from(BIN),
        arguments: vec![OsString::from("provider")],
        environment: Environment::Replace(map),
        allow_path_discovery: false,
        max_stderr_bytes: 4096,
    }
}

fn init_app(scheme: &str, uri: &str, base_dir: Option<&str>) -> InitializeApplication {
    InitializeApplication {
        scheme: scheme.into(),
        uri: uri.into(),
        context: ApplicationContext {
            project: Some("demo".into()),
            profile: Some("default".into()),
            base_dir: base_dir.map(str::to_string),
            reason: Some("integration test".into()),
            requested_authorization_duration_ms: None,
        },
    }
}

fn conv_addr(key: &str) -> Address {
    Address::Convention {
        project: "demo".into(),
        profile: "default".into(),
        key: key.into(),
    }
}

fn native_addr(item: &str) -> Address {
    Address::Native {
        coordinates: Coordinates {
            item: item.into(),
            field: None,
            vault: None,
            section: None,
            version: None,
        },
    }
}

struct StaticBroker {
    password: Option<String>,
}

#[async_trait::async_trait]
impl CredentialResponder for StaticBroker {
    async fn credential(&self, params: CredentialParams) -> Result<CredentialResult, RpcError> {
        assert_eq!(params.name, "password");
        Ok(match &self.password {
            Some(pw) => CredentialResult::Found { value: pw.clone() },
            None => CredentialResult::Missing,
        })
    }
}

#[tokio::test]
async fn crud_batch_reflect_and_interoperability() {
    let f = Fixture::new();
    let base = f.dir().to_str().unwrap();

    let session = ProviderSession::launch(
        launch_options(&[("S_KEY", PW)]),
        client_product(),
        default_limits(),
        init_app("s", "s://", Some(base)),
        deadline(),
    )
    .await
    .expect("launch provider session");

    let expected_store = f.store().to_str().unwrap().to_string();
    assert_eq!(session.metadata().name, "s");
    assert_eq!(
        session.metadata().physical_store_path.as_deref(),
        Some(expected_store.as_str())
    );
    assert!(session.metadata().supported_coordinates.is_empty());

    // Store doesn't exist yet: missing/exists/delete/reflect all succeed cleanly.
    let missing = session
        .get(&AddressParams { address: conv_addr("API_KEY") }, deadline())
        .await
        .unwrap();
    assert_eq!(missing, GetResult::Missing);
    assert!(
        !session
            .exists(&AddressParams { address: conv_addr("API_KEY") }, deadline())
            .await
            .unwrap()
            .exists
    );
    assert!(
        !session
            .delete(&AddressParams { address: conv_addr("API_KEY") }, deadline())
            .await
            .unwrap()
            .deleted
    );
    let reflected = session
        .reflect(
            &ReflectParams {
                project: "demo".into(),
                profile: "default".into(),
            },
            deadline(),
        )
        .await
        .unwrap();
    assert!(reflected.declarations.is_empty());

    // resolve_address maps convention & native identically.
    let resolved = session
        .resolve_address(&AddressParams { address: conv_addr("API_KEY") }, deadline())
        .await
        .unwrap();
    assert_eq!(resolved.coordinates.item, "API_KEY");

    // describe_write_target is non-secret.
    let desc = session
        .describe_write_target(&AddressParams { address: conv_addr("API_KEY") }, deadline())
        .await
        .unwrap();
    assert!(desc.description.contains("API_KEY"));
    assert!(!desc.description.contains(PW));

    // Set two secrets (creates .senv with 0600).
    session
        .set(
            &SetParams {
                address: conv_addr("API_KEY"),
                value: "secret-one".into(),
            },
            deadline(),
        )
        .await
        .unwrap();
    session
        .set(
            &SetParams {
                address: native_addr("DB_URL"),
                value: "postgres://localhost/app".into(),
            },
            deadline(),
        )
        .await
        .unwrap();

    // Update API_KEY to ensure s history still works.
    session
        .set(
            &SetParams {
                address: conv_addr("API_KEY"),
                value: "secret-two".into(),
            },
            deadline(),
        )
        .await
        .unwrap();

    // get + get_many (with duplicate address + missing key).
    let got = session
        .get(&AddressParams { address: conv_addr("API_KEY") }, deadline())
        .await
        .unwrap();
    assert_eq!(
        got,
        GetResult::Found {
            value: "secret-two".into(),
            expires_at_unix_ms: None,
            revision: None,
        }
    );

    let batch = session
        .get_many(
            &GetManyParams {
                requests: vec![
                    NamedRequest {
                        name: "first".into(),
                        address: conv_addr("API_KEY"),
                    },
                    NamedRequest {
                        name: "dup".into(),
                        address: native_addr("API_KEY"),
                    },
                    NamedRequest {
                        name: "missing".into(),
                        address: conv_addr("NOT_THERE"),
                    },
                    NamedRequest {
                        name: "db".into(),
                        address: conv_addr("DB_URL"),
                    },
                ],
            },
            deadline(),
        )
        .await
        .unwrap();
    assert_eq!(batch.results.len(), 4);
    assert_eq!(batch.results[0].name, "first");
    assert_eq!(
        batch.results[0].outcome,
        GetResult::Found {
            value: "secret-two".into(),
            expires_at_unix_ms: None,
            revision: None,
        }
    );
    assert_eq!(batch.results[1].name, "dup");
    assert_eq!(batch.results[1].outcome, batch.results[0].outcome);
    assert_eq!(batch.results[2].name, "missing");
    assert_eq!(batch.results[2].outcome, GetResult::Missing);
    assert_eq!(batch.results[3].name, "db");
    assert_eq!(
        batch.results[3].outcome,
        GetResult::Found {
            value: "postgres://localhost/app".into(),
            expires_at_unix_ms: None,
            revision: None,
        }
    );

    // reflect lists both keys without returning values.
    let reflected = session
        .reflect(
            &ReflectParams {
                project: "demo".into(),
                profile: "default".into(),
            },
            deadline(),
        )
        .await
        .unwrap();
    assert_eq!(reflected.schema_version, 1);
    assert!(reflected.declarations.contains_key("API_KEY"));
    assert!(reflected.declarations.contains_key("DB_URL"));

    // Interop: the regular `s` CLI reads the store written by provider mode,
    // including version history from the update above.
    let list_out = f.s(&["list"]).ok().out().to_string();
    assert!(list_out.contains("API_KEY"));
    assert!(list_out.contains("DB_URL"));
    let hist_out = f.s(&["history", "API_KEY"]).ok().out().to_string();
    assert!(hist_out.contains("v1"));

    // delete is idempotent.
    assert!(
        session
            .delete(&AddressParams { address: conv_addr("API_KEY") }, deadline())
            .await
            .unwrap()
            .deleted
    );
    assert!(
        !session
            .delete(&AddressParams { address: conv_addr("API_KEY") }, deadline())
            .await
            .unwrap()
            .deleted
    );

    session.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn s_file_is_ignored_in_provider_mode() {
    let project = Fixture::inited();
    project.set("API_KEY", "project-value");

    let other = Fixture::inited();
    other.set("API_KEY", "other-s-file-value");
    other.set("ONLY_IN_OTHER", "should-not-be-visible");

    let base = project.dir().to_str().unwrap();
    let other_file = other.store().to_str().unwrap().to_string();

    let session = ProviderSession::launch(
        launch_options(&[("S_KEY", PW), ("S_FILE", &other_file)]),
        client_product(),
        default_limits(),
        init_app("s", "s://", Some(base)),
        deadline(),
    )
    .await
    .unwrap();

    // Must read from project/.senv, NOT S_FILE.
    assert_eq!(
        session.metadata().physical_store_path.as_deref(),
        Some(project.store().to_str().unwrap())
    );
    let got = session
        .get(&AddressParams { address: conv_addr("API_KEY") }, deadline())
        .await
        .unwrap();
    assert_eq!(
        got,
        GetResult::Found {
            value: "project-value".into(),
            expires_at_unix_ms: None,
            revision: None,
        }
    );
    assert_eq!(
        session
            .get(
                &AddressParams {
                    address: conv_addr("ONLY_IN_OTHER"),
                },
                deadline()
            )
            .await
            .unwrap(),
        GetResult::Missing
    );

    // Writes must also target project/.senv, leaving S_FILE untouched.
    session
        .set(
            &SetParams {
                address: conv_addr("NEW_KEY"),
                value: "written-to-project".into(),
            },
            deadline(),
        )
        .await
        .unwrap();
    assert!(project.s(&["list"]).ok().out().contains("NEW_KEY"));
    assert!(!other.s(&["list"]).ok().out().contains("NEW_KEY"));

    session.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn custom_relative_absolute_and_custom_scheme_uris() {
    let f = Fixture::new();
    let base = f.dir().to_str().unwrap();

    // Relative URI + custom scheme `senv`.
    let rel = ProviderSession::launch(
        launch_options(&[("S_KEY", PW)]),
        client_product(),
        default_limits(),
        init_app("senv", "senv://.senv.prod", Some(base)),
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(rel.metadata().name, "senv");
    rel.set(
        &SetParams {
            address: conv_addr("PROD_KEY"),
            value: "prod-val".into(),
        },
        deadline(),
    )
    .await
    .unwrap();
    assert!(f.path(".senv.prod").exists());
    rel.close(deadline()).await.unwrap();

    // Absolute URI pointing at that same file from a different base_dir.
    let other_base = Fixture::new();
    let abs_uri = format!("s://{}", f.path(".senv.prod").display());
    let abs = ProviderSession::launch(
        launch_options(&[("S_KEY", PW)]),
        client_product(),
        default_limits(),
        init_app("s", &abs_uri, Some(other_base.dir().to_str().unwrap())),
        deadline(),
    )
    .await
    .unwrap();
    let got = abs
        .get(
            &AddressParams {
                address: conv_addr("PROD_KEY"),
            },
            deadline(),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        GetResult::Found {
            value: "prod-val".into(),
            expires_at_unix_ms: None,
            revision: None,
        }
    );
    abs.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn credential_broker_and_passwordless_operations() {
    let f = Fixture::inited();
    f.set("API_KEY", "brokered-value");
    let base = f.dir().to_str().unwrap();

    // 1. Broker supplies password (no S_KEY / S_KEY_COMMAND in env).
    let session = ProviderSession::launch_with_credential_broker(
        launch_options(&[]),
        client_product(),
        default_limits(),
        init_app("s", "s://", Some(base)),
        deadline(),
        Some(Arc::new(StaticBroker {
            password: Some(PW.into()),
        })),
    )
    .await
    .unwrap();
    let got = session
        .get(&AddressParams { address: conv_addr("API_KEY") }, deadline())
        .await
        .unwrap();
    assert_eq!(
        got,
        GetResult::Found {
            value: "brokered-value".into(),
            expires_at_unix_ms: None,
            revision: None,
        }
    );
    session.close(deadline()).await.unwrap();

    // 2. No password anywhere: exists/reflect/delete still succeed, while get
    //    returns interaction_required.
    let no_pw = ProviderSession::launch_with_credential_broker(
        launch_options(&[]),
        client_product(),
        default_limits(),
        init_app("s", "s://", Some(base)),
        deadline(),
        Some(Arc::new(StaticBroker { password: None })),
    )
    .await
    .unwrap();
    assert!(
        no_pw
            .exists(&AddressParams { address: conv_addr("API_KEY") }, deadline())
            .await
            .unwrap()
            .exists
    );
    assert!(
        no_pw
            .reflect(
                &ReflectParams {
                    project: "demo".into(),
                    profile: "default".into(),
                },
                deadline()
            )
            .await
            .unwrap()
            .declarations
            .contains_key("API_KEY")
    );
    let err = no_pw
        .get(&AddressParams { address: conv_addr("API_KEY") }, deadline())
        .await
        .unwrap_err();
    assert_eq!(err.rpc_kind(), Some(ErrorKind::InteractionRequired));

    assert!(
        no_pw
            .delete(&AddressParams { address: conv_addr("API_KEY") }, deadline())
            .await
            .unwrap()
            .deleted
    );
    no_pw.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn s_key_command_works_in_provider_mode() {
    let f = Fixture::inited();
    f.set("TOKEN", "from-cmd-pw");
    let base = f.dir().to_str().unwrap();

    let session = ProviderSession::launch(
        launch_options(&[("S_KEY_COMMAND", &format!("printf '{PW}'"))]),
        client_product(),
        default_limits(),
        init_app("s", "s://", Some(base)),
        deadline(),
    )
    .await
    .unwrap();
    let got = session
        .get(&AddressParams { address: conv_addr("TOKEN") }, deadline())
        .await
        .unwrap();
    assert_eq!(
        got,
        GetResult::Found {
            value: "from-cmd-pw".into(),
            expires_at_unix_ms: None,
            revision: None,
        }
    );
    session.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn safety_checks_wrong_password_and_corrupt_store() {
    let f = Fixture::inited();
    f.set("EXISTING", "keep-me");
    let base = f.dir().to_str().unwrap();

    let wrong = ProviderSession::launch(
        launch_options(&[("S_KEY", "wrong-password")]),
        client_product(),
        default_limits(),
        init_app("s", "s://", Some(base)),
        deadline(),
    )
    .await
    .unwrap();

    // Wrong password on get -> PermissionDenied.
    let err = wrong
        .get(&AddressParams { address: conv_addr("EXISTING") }, deadline())
        .await
        .unwrap_err();
    assert_eq!(err.rpc_kind(), Some(ErrorKind::PermissionDenied));

    // Wrong password on set of another key -> PermissionDenied (preserves store consistency).
    let err = wrong
        .set(
            &SetParams {
                address: conv_addr("OTHER"),
                value: "bad".into(),
            },
            deadline(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.rpc_kind(), Some(ErrorKind::PermissionDenied));

    // Unsafe env names -> PermissionDenied on check_writable and set.
    for unsafe_name in ["PATH", "LD_PRELOAD", "S_KEY", "S_FILE"] {
        let err = wrong
            .check_writable(
                &AddressParams {
                    address: conv_addr(unsafe_name),
                },
                deadline(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.rpc_kind(), Some(ErrorKind::PermissionDenied));

        let err = wrong
            .set(
                &SetParams {
                    address: conv_addr(unsafe_name),
                    value: "nope".into(),
                },
                deadline(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.rpc_kind(), Some(ErrorKind::PermissionDenied));
    }

    // Invalid key name & unsupported coordinate -> InvalidParams.
    let err = wrong
        .resolve_address(&AddressParams { address: conv_addr("BAD-KEY") }, deadline())
        .await
        .unwrap_err();
    assert_eq!(err.rpc_kind(), Some(ErrorKind::InvalidParams));

    let err = wrong
        .get(
            &AddressParams {
                address: Address::Native {
                    coordinates: Coordinates {
                        item: "EXISTING".into(),
                        field: Some("password".into()),
                        vault: None,
                        section: None,
                        version: None,
                    },
                },
            },
            deadline(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.rpc_kind(), Some(ErrorKind::InvalidParams));

    wrong.close(deadline()).await.unwrap();

    // Corrupt store -> OperationFailed (never Missing).
    f.write(".senv", "keys: [not a map\n");
    let corrupt = ProviderSession::launch(
        launch_options(&[("S_KEY", PW)]),
        client_product(),
        default_limits(),
        init_app("s", "s://", Some(base)),
        deadline(),
    )
    .await
    .unwrap();
    let err = corrupt
        .get(&AddressParams { address: conv_addr("EXISTING") }, deadline())
        .await
        .unwrap_err();
    assert_eq!(err.rpc_kind(), Some(ErrorKind::OperationFailed));
    corrupt.close(deadline()).await.unwrap();
}

#[test]
fn provider_register_and_unregister_claim_file() {
    let f = Fixture::new();
    let claim_path = f.path("providers.d/s.secretspec.json");
    let claim_str = claim_path.to_str().unwrap();

    f.s(&["provider", "register", "--path", claim_str]).ok();

    let raw = std::fs::read_to_string(&claim_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();

    let exe = parsed["executable"].as_str().unwrap();
    assert!(PathBuf::from(exe).is_absolute());
    assert_eq!(
        PathBuf::from(exe),
        std::fs::canonicalize(BIN).unwrap()
    );

    let env_list: Vec<&str> = parsed["environment"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(env_list, vec!["S_KEY", "S_KEY_COMMAND"]);
    assert!(!env_list.contains(&"S_FILE"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&claim_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    f.s(&["provider", "unregister", "--path", claim_str]).ok();
    assert!(!claim_path.exists());
}
