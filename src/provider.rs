// SecretSpec external provider (`secretspec.provider/1`).
//
// Invoked by SecretSpec as `<executable> provider` over private stdin/stdout
// NDJSON pipes. Store paths come strictly from the configured provider URI and
// `context.base_dir` — `S_FILE` is intentionally ignored in provider mode.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use secretspec_ipc::error::{ErrorKind, RpcError};
use secretspec_ipc::protocol::callback::CredentialParams;
use secretspec_ipc::protocol::provider::{
    method, Address, Coordinates, GetManyParams, GetManyResult, GetResult, InitializeApplication,
    Metadata, NamedGetResult, Persistence, ReflectParams, ReflectResult, ReflectedDeclaration,
    ResolveAddressResult,
};
use secretspec_ipc::protocol::{Limits, Product};
use secretspec_ipc::provider::{request_credential, serve_provider, ProvidedSecret, ProviderHandler, SecretValue};
use secretspec_ipc::server::{RequestContext, RpcResult, ServerConfig};
use secretspec_ipc::ABSOLUTE_MAX_FRAME_BYTES;
use tokio::sync::{Mutex, OnceCell, RwLock};
use zeroize::Zeroizing;

use crate::store;

const CREDENTIAL_NAME_PASSWORD: &str = "password";

struct SessionState {
    store_path: PathBuf,
    display_uri: String,
    storage_identity: String,
    password: RwLock<Option<Zeroizing<String>>>,
    write_lock: Mutex<()>,
}

struct SProviderHandler {
    state: OnceCell<Arc<SessionState>>,
}

impl SProviderHandler {
    fn new() -> Self {
        Self {
            state: OnceCell::new(),
        }
    }

    fn session(&self) -> RpcResult<Arc<SessionState>> {
        self.state
            .get()
            .cloned()
            .ok_or_else(|| RpcError::new(ErrorKind::InvalidRequest))
    }

    async fn require_password(
        &self,
        session: &SessionState,
        context: &RequestContext,
    ) -> RpcResult<Zeroizing<String>> {
        if let Some(pw) = session.password.read().await.as_ref() {
            return Ok(pw.clone());
        }

        // Fall back to `S_KEY_COMMAND` / `S_KEY` in the endpoint environment.
        // Run on the blocking pool because `S_KEY_COMMAND` / `S_KEY=!cmd` may
        // spawn a child command.
        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }
        let env_pw = tokio::task::spawn_blocking(crate::resolve_env_password)
            .await
            .map_err(|_| RpcError::new(ErrorKind::Internal))?
            .map_err(|_| RpcError::new(ErrorKind::OperationFailed))?;
        if let Some(pw) = env_pw {
            *session.password.write().await = Some(pw.clone());
            return Ok(pw);
        }

        // Ask the client credential broker with `required: true` so interactive
        // flows like `secretspec set` can prompt and store the password.
        let brokered = request_credential(
            context,
            CredentialParams {
                name: CREDENTIAL_NAME_PASSWORD.to_string(),
                scope: session.storage_identity.clone(),
                required: true,
            },
        )
        .await?;
        if let Some(secret) = brokered {
            let pw = Zeroizing::new(secret.expose().to_owned());
            *session.password.write().await = Some(pw.clone());
            return Ok(pw);
        }

        Err(RpcError::interaction_required(None))
    }
}

#[async_trait]
impl ProviderHandler for SProviderHandler {
    fn capabilities(&self) -> Vec<String> {
        vec![
            method::RESOLVE_ADDRESS.to_string(),
            method::GET.to_string(),
            method::GET_MANY.to_string(),
            method::EXISTS.to_string(),
            method::SET.to_string(),
            method::DELETE.to_string(),
            method::CHECK_WRITABLE.to_string(),
            method::CHECK_DELETABLE.to_string(),
            method::DESCRIBE_WRITE_TARGET.to_string(),
            method::REFLECT.to_string(),
        ]
    }

    async fn initialize(
        &self,
        context: &RequestContext,
        application: InitializeApplication,
    ) -> RpcResult<Metadata> {
        let store_path = parse_provider_uri(
            &application.scheme,
            &application.uri,
            application.context.base_dir.as_deref(),
        )?;

        let store_path_str = store_path
            .to_str()
            .ok_or_else(|| RpcError::new(ErrorKind::InvalidParams))?
            .to_string();

        let display_uri = format!("{}://{}", application.scheme, store_path_str);
        let storage_identity = display_uri.clone();

        // Query the credential broker during initialize so `secretspec config
        // provider login` and explicit alias credentials work out of the box.
        // Use `required: false` when env credentials are already configured so
        // non-login operations don't unnecessarily prompt; use `required: false`
        // in general when read-only/metadata operations (exists, reflect) may
        // run without a password — except `request_credential` still lets
        // `login` discover and store the `password` credential.
        let brokered = request_credential(
            context,
            CredentialParams {
                name: CREDENTIAL_NAME_PASSWORD.to_string(),
                scope: storage_identity.clone(),
                required: false,
            },
        )
        .await?;
        let initial_password = brokered.map(|secret| Zeroizing::new(secret.expose().to_owned()));

        let metadata = Metadata {
            name: application.scheme.clone(),
            display_uri: display_uri.clone(),
            supported_coordinates: Vec::new(),
            generated_value_persistence: Persistence::Persist,
            prompted_value_persistence: Persistence::Persist,
            storage_identity: storage_identity.clone(),
            entry_container_identity: storage_identity.clone(),
            physical_store_path: Some(store_path_str),
        };

        let session = Arc::new(SessionState {
            store_path,
            display_uri,
            storage_identity,
            password: RwLock::new(initial_password),
            write_lock: Mutex::new(()),
        });
        self.state
            .set(session)
            .map_err(|_| RpcError::new(ErrorKind::Conflict))?;

        Ok(metadata)
    }

    async fn resolve_address(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<ResolveAddressResult> {
        let _ = self.session()?;
        let key = resolve_key(&address)?;
        Ok(ResolveAddressResult {
            coordinates: Coordinates {
                item: key,
                field: None,
                vault: None,
                section: None,
                version: None,
            },
        })
    }

    async fn get(
        &self,
        context: RequestContext,
        address: Address,
    ) -> RpcResult<Option<ProvidedSecret>> {
        let session = self.session()?;
        let key = resolve_key(&address)?;

        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let path = session.store_path.clone();
        let entry_blob = tokio::task::spawn_blocking(move || -> RpcResult<Option<String>> {
            let Some(senv) = load_store_if_exists(&path)? else {
                return Ok(None);
            };
            Ok(senv.keys.get(&key).map(|e| e.value().to_string()))
        })
        .await
        .map_err(|_| RpcError::new(ErrorKind::Internal))??;

        let Some(blob) = entry_blob else {
            return Ok(None);
        };

        let password = self.require_password(&session, &context).await?;
        let key_for_decrypt = resolve_key(&address)?;
        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let plaintext = tokio::task::spawn_blocking(move || {
            store::decrypt_value(&blob, &password, &key_for_decrypt)
        })
        .await
        .map_err(|_| RpcError::new(ErrorKind::Internal))?
        .map_err(|_| RpcError::new(ErrorKind::PermissionDenied))?;

        Ok(Some(ProvidedSecret::new(plaintext, None)))
    }

    async fn get_many(
        &self,
        context: RequestContext,
        params: GetManyParams,
    ) -> RpcResult<GetManyResult> {
        let session = self.session()?;
        let mut resolved_requests = Vec::with_capacity(params.requests.len());
        for req in &params.requests {
            let key = resolve_key(&req.address)?;
            resolved_requests.push((req.name.clone(), key));
        }

        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let path = session.store_path.clone();
        let unique_keys: Vec<String> = {
            let mut seen = std::collections::BTreeSet::new();
            resolved_requests
                .iter()
                .filter(|(_, k)| seen.insert(k.clone()))
                .map(|(_, k)| k.clone())
                .collect()
        };

        let found_blobs = tokio::task::spawn_blocking(move || -> RpcResult<HashMap<String, String>> {
            let Some(senv) = load_store_if_exists(&path)? else {
                return Ok(HashMap::new());
            };
            let mut out = HashMap::new();
            for key in unique_keys {
                if let Some(entry) = senv.keys.get(&key) {
                    out.insert(key, entry.value().to_string());
                }
            }
            Ok(out)
        })
        .await
        .map_err(|_| RpcError::new(ErrorKind::Internal))??;

        let decrypted: HashMap<String, Zeroizing<String>> = if found_blobs.is_empty() {
            HashMap::new()
        } else {
            let password = self.require_password(&session, &context).await?;
            let cancel = context.cancellation.clone();
            tokio::task::spawn_blocking(move || -> RpcResult<HashMap<String, Zeroizing<String>>> {
                let mut out = HashMap::with_capacity(found_blobs.len());
                for (key, blob) in found_blobs {
                    if cancel.is_cancelled() {
                        return Err(RpcError::new(ErrorKind::Cancelled));
                    }
                    let pt = store::decrypt_value(&blob, &password, &key)
                        .map_err(|_| RpcError::new(ErrorKind::PermissionDenied))?;
                    out.insert(key, Zeroizing::new(pt));
                }
                Ok(out)
            })
            .await
            .map_err(|_| RpcError::new(ErrorKind::Internal))??
        };

        let results = resolved_requests
            .into_iter()
            .map(|(name, key)| {
                let outcome = match decrypted.get(&key) {
                    Some(pt) => GetResult::Found {
                        value: pt.as_str().to_owned(),
                        expires_at_unix_ms: None,
                        revision: None,
                    },
                    None => GetResult::Missing,
                };
                NamedGetResult { name, outcome }
            })
            .collect();

        Ok(GetManyResult { results })
    }

    async fn exists(&self, context: RequestContext, address: Address) -> RpcResult<bool> {
        let session = self.session()?;
        let key = resolve_key(&address)?;

        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let path = session.store_path.clone();
        tokio::task::spawn_blocking(move || -> RpcResult<bool> {
            let Some(senv) = load_store_if_exists(&path)? else {
                return Ok(false);
            };
            Ok(senv.keys.contains_key(&key))
        })
        .await
        .map_err(|_| RpcError::new(ErrorKind::Internal))?
    }

    async fn check_writable(&self, _context: RequestContext, address: Address) -> RpcResult<()> {
        let _ = self.session()?;
        let key = resolve_key(&address)?;
        if crate::is_unsafe_env_name(&key) {
            return Err(RpcError::new(ErrorKind::PermissionDenied));
        }
        Ok(())
    }

    async fn check_deletable(&self, _context: RequestContext, address: Address) -> RpcResult<()> {
        let _ = self.session()?;
        let _ = resolve_key(&address)?;
        Ok(())
    }

    async fn set(
        &self,
        context: RequestContext,
        address: Address,
        value: SecretValue,
    ) -> RpcResult<()> {
        let session = self.session()?;
        let key = resolve_key(&address)?;
        if crate::is_unsafe_env_name(&key) {
            return Err(RpcError::new(ErrorKind::PermissionDenied));
        }

        let password = self.require_password(&session, &context).await?;
        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let _guard = session.write_lock.lock().await;
        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let path = session.store_path.clone();
        tokio::task::spawn_blocking(move || -> RpcResult<()> {
            let mut senv = load_store_if_exists(&path)?.unwrap_or_default();

            // Enforce s's single-password-per-store invariant: if other keys
            // exist, the supplied password must decrypt at least one of them.
            let mut others = senv.keys.iter().filter(|(k, _)| k.as_str() != key).peekable();
            if others.peek().is_some()
                && !others.any(|(k, e)| store::decrypt_value(e.value(), &password, k).is_ok())
            {
                return Err(RpcError::new(ErrorKind::PermissionDenied));
            }

            let blob = store::encrypt_value(value.expose(), &password, &key)
                .map_err(|_| RpcError::new(ErrorKind::OperationFailed))?;
            senv.set_key(&key, blob, &password)
                .map_err(|_| RpcError::new(ErrorKind::OperationFailed))?;

            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if !parent.exists() {
                    std::fs::create_dir_all(parent)
                        .map_err(|_| RpcError::new(ErrorKind::OperationFailed))?;
                }
            }
            senv.save(&path)
                .map_err(|_| RpcError::new(ErrorKind::OperationFailed))?;
            Ok(())
        })
        .await
        .map_err(|_| RpcError::new(ErrorKind::Internal))?
    }

    async fn delete(&self, context: RequestContext, address: Address) -> RpcResult<bool> {
        let session = self.session()?;
        let key = resolve_key(&address)?;

        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let _guard = session.write_lock.lock().await;
        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let path = session.store_path.clone();
        tokio::task::spawn_blocking(move || -> RpcResult<bool> {
            let Some(mut senv) = load_store_if_exists(&path)? else {
                return Ok(false);
            };
            if senv.keys.remove(&key).is_none() {
                return Ok(false);
            }
            senv.save(&path)
                .map_err(|_| RpcError::new(ErrorKind::OperationFailed))?;
            Ok(true)
        })
        .await
        .map_err(|_| RpcError::new(ErrorKind::Internal))?
    }

    async fn describe_write_target(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<String> {
        let session = self.session()?;
        let key = resolve_key(&address)?;
        Ok(format!("{} (key {})", session.display_uri, key))
    }

    async fn reflect(
        &self,
        context: RequestContext,
        _params: ReflectParams,
    ) -> RpcResult<ReflectResult> {
        let session = self.session()?;

        if context.cancellation.is_cancelled() {
            return Err(RpcError::new(ErrorKind::Cancelled));
        }

        let path = session.store_path.clone();
        let declarations =
            tokio::task::spawn_blocking(move || -> RpcResult<BTreeMap<String, ReflectedDeclaration>> {
                let Some(senv) = load_store_if_exists(&path)? else {
                    return Ok(BTreeMap::new());
                };
                let mut decls = BTreeMap::new();
                for key in senv.keys.keys() {
                    if !store::valid_key_name(key) {
                        continue;
                    }
                    decls.insert(
                        key.clone(),
                        ReflectedDeclaration {
                            description: "Stored in .senv".to_string(),
                            required: true,
                            reference: Coordinates {
                                item: key.clone(),
                                field: None,
                                vault: None,
                                section: None,
                                version: None,
                            },
                        },
                    );
                }
                Ok(decls)
            })
            .await
            .map_err(|_| RpcError::new(ErrorKind::Internal))??;

        Ok(ReflectResult {
            schema_version: 1,
            declarations,
        })
    }

    async fn shutdown(&self) {
        if let Some(session) = self.state.get() {
            *session.password.write().await = None;
        }
    }
}

/// Resolve a SecretSpec address (convention or native) to an `s` key name.
///
/// Used uniformly across `resolve_address`, `get`, `get_many`, `exists`,
/// `set`, `delete`, preflight checks, and `describe_write_target`.
fn resolve_key(address: &Address) -> RpcResult<String> {
    let key = match address {
        Address::Convention { key, .. } => key.as_str(),
        Address::Native { coordinates } => {
            if coordinates.unsupported(&[]).is_some() {
                return Err(RpcError::new(ErrorKind::InvalidParams));
            }
            coordinates.item.as_str()
        }
    };
    if !store::valid_key_name(key) {
        return Err(RpcError::new(ErrorKind::InvalidParams));
    }
    Ok(key.to_string())
}

/// Parse `<scheme>://[path]` or `<scheme>:[path]` into an absolute store path.
///
/// Relative paths are resolved against `base_dir` (from SecretSpec's session
/// context) or the current working directory if `base_dir` is absent.
/// `S_FILE` is intentionally NOT consulted.
fn parse_provider_uri(scheme: &str, uri: &str, base_dir: Option<&str>) -> RpcResult<PathBuf> {
    let Some(rest) = uri
        .strip_prefix(scheme)
        .and_then(|s| s.strip_prefix(':'))
    else {
        return Err(RpcError::new(ErrorKind::InvalidParams));
    };

    if rest.contains('?') || rest.contains('#') || rest.contains('\0') {
        return Err(RpcError::new(ErrorKind::InvalidParams));
    }

    let raw_path = match rest.strip_prefix("//") {
        Some("") => crate::STORE_FILE,
        Some(after) => after,
        None if rest.is_empty() => crate::STORE_FILE,
        None => rest,
    };

    if raw_path.ends_with('/') {
        return Err(RpcError::new(ErrorKind::InvalidParams));
    }

    let expanded = expand_tilde(raw_path)?;
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        let base = match base_dir {
            Some(dir) => PathBuf::from(dir),
            None => std::env::current_dir()
                .map_err(|_| RpcError::new(ErrorKind::OperationFailed))?,
        };
        base.join(expanded)
    };

    let normalized = normalize_lexical(&abs);
    if !normalized.is_absolute() || normalized.file_name().is_none() {
        return Err(RpcError::new(ErrorKind::InvalidParams));
    }

    Ok(normalized)
}

fn expand_tilde(raw: &str) -> RpcResult<PathBuf> {
    if raw == "~" {
        return Err(RpcError::new(ErrorKind::InvalidParams));
    }
    if let Some(sub) = raw.strip_prefix("~/") {
        if sub.is_empty() {
            return Err(RpcError::new(ErrorKind::InvalidParams));
        }
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| RpcError::new(ErrorKind::OperationFailed))?;
        return Ok(PathBuf::from(home).join(sub));
    }
    if raw.starts_with('~') {
        // `~otheruser/...` is not supported.
        return Err(RpcError::new(ErrorKind::InvalidParams));
    }
    Ok(PathBuf::from(raw))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn load_store_if_exists(path: &Path) -> RpcResult<Option<store::SenvFile>> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RpcError::new(ErrorKind::OperationFailed)),
    };
    let parsed: store::SenvFile =
        serde_yaml::from_str(&raw).map_err(|_| RpcError::new(ErrorKind::OperationFailed))?;
    Ok(Some(parsed))
}

/// Entrypoint for `s provider` (stdio `secretspec.provider/1` IPC server).
pub fn run_server() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building async runtime for provider server")?;

    let config = ServerConfig {
        product: Product {
            name: "s".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
        limits: Limits {
            max_frame_bytes: ABSOLUTE_MAX_FRAME_BYTES,
            max_in_flight: 8,
        },
        ..ServerConfig::default()
    };

    runtime.block_on(async move {
        serve_provider(
            tokio::io::stdin(),
            tokio::io::stdout(),
            SProviderHandler::new(),
            config,
        )
        .await
    })?;

    Ok(())
}

// --- Registration helper (`s provider register` / `unregister`) -----------

pub fn cmd_provider_manage(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return run_server();
    }
    match args[0].as_str() {
        "register" => cmd_register(&args[1..]),
        "unregister" => cmd_unregister(&args[1..]),
        "help" | "-h" | "--help" => {
            eprintln!(
                "Usage:\n  \
                 s provider                                  run SecretSpec IPC provider (stdio)\n  \
                 s provider register [--scheme NAME] [--system] [--path FILE]\n                                              register `s` with SecretSpec\n  \
                 s provider unregister [--scheme NAME] [--system] [--path FILE]\n                                              remove SecretSpec registration"
            );
            Ok(())
        }
        other => bail!("unknown provider subcommand: {other} (expected `register` or `unregister`)"),
    }
}

fn validate_scheme(scheme: &str) -> Result<()> {
    let mut chars = scheme.chars();
    let ok = matches!(chars.next(), Some('a'..='z'))
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'));
    if !ok {
        bail!("invalid provider scheme {scheme:?}: must match ^[a-z][a-z0-9-]*$");
    }
    Ok(())
}

fn default_providers_dir(system: bool) -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if system {
            Ok(PathBuf::from(
                "/Library/Application Support/SecretSpec/providers.d",
            ))
        } else {
            let home = std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .context("HOME is not set")?;
            Ok(PathBuf::from(home).join("Library/Application Support/SecretSpec/providers.d"))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if system {
            Ok(PathBuf::from("/etc/secretspec/providers.d"))
        } else {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .filter(|h| !h.is_empty())
                        .map(|h| PathBuf::from(h).join(".config"))
                })
                .context("neither XDG_CONFIG_HOME nor HOME is set")?;
            Ok(base.join("secretspec/providers.d"))
        }
    }
}

struct RegistrationTarget {
    scheme: String,
    system: bool,
    path: PathBuf,
}

fn parse_registration_args(args: &[String]) -> Result<RegistrationTarget> {
    let mut scheme = "s".to_string();
    let mut system = false;
    let mut explicit_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scheme" => {
                i += 1;
                let value = args.get(i).context("--scheme requires a value")?;
                scheme = value.clone();
            }
            "--system" => system = true,
            "--path" => {
                i += 1;
                let value = args.get(i).context("--path requires a value")?;
                explicit_path = Some(PathBuf::from(value));
            }
            other => bail!("unknown flag: {other}"),
        }
        i += 1;
    }

    validate_scheme(&scheme)?;
    let path = match explicit_path {
        Some(p) => p,
        None => default_providers_dir(system)?.join(format!("{scheme}.secretspec.json")),
    };

    Ok(RegistrationTarget {
        scheme,
        system,
        path,
    })
}

fn cmd_register(args: &[String]) -> Result<()> {
    let target = parse_registration_args(args)?;
    let exe = std::env::current_exe().context("locating current executable")?;
    let exe = std::fs::canonicalize(&exe)
        .with_context(|| format!("canonicalizing {}", exe.display()))?;

    let claim = serde_json::json!({
        "executable": exe.to_string_lossy(),
        "environment": ["S_KEY", "S_KEY_COMMAND"],
    });
    let mut body = serde_json::to_string_pretty(&claim).context("serializing claim")?;
    body.push('\n');

    if let Some(parent) = target.path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }

    write_claim_file(&target.path, body.as_bytes(), target.system)?;
    eprintln!(
        "registered SecretSpec provider `{}` -> {} (claim: {})",
        target.scheme,
        exe.display(),
        target.path.display()
    );
    Ok(())
}

fn cmd_unregister(args: &[String]) -> Result<()> {
    let target = parse_registration_args(args)?;
    match std::fs::remove_file(&target.path) {
        Ok(()) => {
            eprintln!(
                "removed SecretSpec provider registration {}",
                target.path.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            bail!("registration not found: {}", target.path.display())
        }
        Err(err) => Err(err).with_context(|| format!("removing {}", target.path.display())),
    }
}

fn write_claim_file(path: &Path, data: &[u8], system: bool) -> Result<()> {
    use std::io::Write;
    let mode: u32 = if system { 0o644 } else { 0o600 };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {}", path.display()))?;
    }
    f.write_all(data)
        .with_context(|| format!("writing {}", path.display()))?;
    f.sync_all()
        .with_context(|| format!("syncing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uri_default_and_relative_use_base_dir() {
        let p = parse_provider_uri("s", "s://", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/work/project/.senv"));

        let p = parse_provider_uri("s", "s:", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/work/project/.senv"));

        let p = parse_provider_uri("s", "s://.senv.prod", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/work/project/.senv.prod"));

        let p = parse_provider_uri("s", "s://sub/.senv", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/work/project/sub/.senv"));

        let p = parse_provider_uri("s", "s:.senv.local", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/work/project/.senv.local"));
    }

    #[test]
    fn parse_uri_absolute_ignores_base_dir() {
        let p = parse_provider_uri("s", "s:///etc/app/.senv", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/etc/app/.senv"));

        let p = parse_provider_uri("s", "s:/etc/app/.senv", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/etc/app/.senv"));
    }

    #[test]
    fn parse_uri_normalizes_dot_segments() {
        let p = parse_provider_uri("s", "s://./sub/../.senv.prod", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/work/project/.senv.prod"));
    }

    #[test]
    fn parse_uri_rejects_bad_inputs() {
        assert!(parse_provider_uri("s", "other://.senv", Some("/work")).is_err());
        assert!(parse_provider_uri("s", "s:///tmp/", Some("/work")).is_err());
        assert!(parse_provider_uri("s", "s:///", Some("/work")).is_err());
        assert!(parse_provider_uri("s", "s://.senv?foo=bar", Some("/work")).is_err());
        assert!(parse_provider_uri("s", "s://.senv#frag", Some("/work")).is_err());
        assert!(parse_provider_uri("s", "s://~", Some("/work")).is_err());
        assert!(parse_provider_uri("s", "s://~other/.senv", Some("/work")).is_err());
    }

    #[test]
    fn parse_uri_does_not_consult_s_file() {
        // Even if S_FILE were set in the environment, parse_provider_uri only
        // uses the URI and base_dir.
        let p = parse_provider_uri("s", "s://", Some("/work/project")).unwrap();
        assert_eq!(p, PathBuf::from("/work/project/.senv"));
    }

    #[test]
    fn resolve_key_accepts_valid_and_rejects_invalid() {
        let conv = Address::Convention {
            project: "app".into(),
            profile: "prod".into(),
            key: "DATABASE_URL".into(),
        };
        assert_eq!(resolve_key(&conv).unwrap(), "DATABASE_URL");

        let native = Address::Native {
            coordinates: Coordinates {
                item: "API_KEY".into(),
                field: None,
                vault: None,
                section: None,
                version: None,
            },
        };
        assert_eq!(resolve_key(&native).unwrap(), "API_KEY");

        let bad_coord = Address::Native {
            coordinates: Coordinates {
                item: "API_KEY".into(),
                field: Some("password".into()),
                vault: None,
                section: None,
                version: None,
            },
        };
        assert_eq!(
            resolve_key(&bad_coord).unwrap_err().data.kind,
            ErrorKind::InvalidParams
        );

        let bad_name = Address::Convention {
            project: "app".into(),
            profile: "prod".into(),
            key: "BAD-KEY".into(),
        };
        assert_eq!(
            resolve_key(&bad_name).unwrap_err().data.kind,
            ErrorKind::InvalidParams
        );
    }
}
