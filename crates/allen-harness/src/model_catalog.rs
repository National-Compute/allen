//! Authoritative profile model catalog reads and live provider sync.
//!
//! Backed by `allen-model::catalog` (wire specs, `/models` parsers, built-in fallbacks)
//! and `allen-credentials::profile_store` (atomic `0600` `models.json` / `models-store.json`
//! / `auth.json` storage).

use allen_credentials::profile_store::{
    AuthFileStore, CatalogSource, LoadedModelCatalog, ProfileModelCatalog,
};
use allen_model::catalog::{NativeProviderId, fetch_provider_models};
use allen_model::provider::{HttpUrl, SecretString};
use allen_protocol::contracts::{
    CatalogModelEntry, Counter, ModelCatalogSyncResult, ModelCatalogView, ProviderSyncOutcome,
    PublicText,
};
use std::path::Path;
use std::time::Duration;

const SYNC_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Returns the authoritative model catalog for `agent_dir` in deterministic
/// `(provider, name, id)` order.
pub fn read_model_catalog(agent_dir: &Path) -> ModelCatalogView {
    let LoadedModelCatalog { catalog, source } = ProfileModelCatalog::load_authoritative(agent_dir);
    let synced = matches!(source, CatalogSource::ProfileFiles);
    let mut models: Vec<CatalogModelEntry> = catalog
        .entries()
        .map(|entry| CatalogModelEntry {
            provider: entry.provider.clone(),
            id: entry.id.clone(),
            spec: entry.spec(),
            name: PublicText(entry.name.clone()),
            reasoning: entry.reasoning,
            context_window: Counter(entry.context_window),
            max_tokens: Counter(entry.max_tokens),
        })
        .collect();
    models.sort_by(|left, right| {
        left.provider
            .cmp(&right.provider)
            .then_with(|| {
                left.name
                    .0
                    .to_ascii_lowercase()
                    .cmp(&right.name.0.to_ascii_lowercase())
            })
            .then_with(|| left.id.cmp(&right.id))
    });
    ModelCatalogView { models, synced }
}

/// Returns sorted distinct provider IDs and `"provider/id"` model specs for settings pickers.
pub fn profile_model_options(agent_dir: &Path) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let view = read_model_catalog(agent_dir);
    let mut providers: Vec<String> = view.models.iter().map(|m| m.provider.clone()).collect();
    providers.sort();
    providers.dedup();
    let mut specs: Vec<String> = view.models.iter().map(|m| m.spec.clone()).collect();
    specs.sort();
    specs.dedup();
    (
        providers
            .into_iter()
            .map(serde_json::Value::String)
            .collect(),
        specs.into_iter().map(serde_json::Value::String).collect(),
    )
}

fn resolve_provider_api_key(
    agent_dir: &Path,
    host_auth_fallback: Option<&Path>,
    provider: NativeProviderId,
) -> Option<SecretString> {
    let org_auth = agent_dir.join("auth.json");
    let store = match host_auth_fallback {
        Some(fallback) if fallback != org_auth.as_path() => {
            AuthFileStore::layered(org_auth, fallback.to_path_buf())
        }
        _ => AuthFileStore::file(org_auth),
    };
    if let Ok(Some(key)) = store.read_api_key(provider.as_str()) {
        return Some(key);
    }
    for var in provider.spec().env_vars {
        if let Ok(value) = std::env::var(var)
            && let Ok(secret) = SecretString::try_new(value.trim())
        {
            return Some(secret);
        }
    }
    None
}

/// Fetches live chat model catalogs for either one requested provider or every
/// configured provider (plus OpenRouter, which lists models without auth),
/// atomically merges results into `<agent_dir>/models.json` and
/// `<agent_dir>/models-store.json`, and returns the refreshed catalog.
pub async fn sync_model_catalog(
    agent_dir: &Path,
    provider_filter: Option<&str>,
    base_url_override: Option<&str>,
    host_auth_fallback: Option<&Path>,
) -> Result<ModelCatalogSyncResult, String> {
    let parsed_base_url = base_url_override
        .map(HttpUrl::try_new)
        .transpose()
        .map_err(|e| format!("invalid base_url_override: {e}"))?;
    let targets: Vec<NativeProviderId> = match provider_filter
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        Some(raw) => {
            let id = NativeProviderId::from_alias(raw).ok_or_else(|| {
                format!(
                    "unsupported provider {raw:?}; choose openrouter, anthropic, google, openai, or openai-codex"
                )
            })?;
            vec![id]
        }
        None => NativeProviderId::ALL
            .into_iter()
            .filter(|&id| {
                let spec = id.spec();
                !spec.requires_auth_for_models
                    || resolve_provider_api_key(agent_dir, host_auth_fallback, id).is_some()
            })
            .collect(),
    };

    let fetch_futures = targets.into_iter().map(|provider| {
        let api_key = resolve_provider_api_key(agent_dir, host_auth_fallback, provider);
        let base_override = parsed_base_url.clone();
        async move {
            if provider == NativeProviderId::OpenAiCodex && base_override.is_none() {
                let models = allen_credentials::codex::load_codex_models_cache_or_builtin();
                return (provider, Ok(models));
            }
            let fetched = tokio::time::timeout(
                SYNC_HTTP_TIMEOUT,
                fetch_provider_models(provider, api_key.as_ref(), base_override.as_ref()),
            )
            .await
            .map_err(|_| format!("{} /models request timed out", provider.display_name()))
            .and_then(|inner| inner.map_err(|e| e.to_string()));
            (provider, fetched)
        }
    });
    let fetched_all = futures_util::future::join_all(fetch_futures).await;

    let mut results = Vec::with_capacity(fetched_all.len());
    for (provider, outcome) in fetched_all {
        match outcome {
            Ok(records) => {
                let count = records.len() as u64;
                match ProfileModelCatalog::prune_and_merge_provider(agent_dir, provider, &records) {
                    Ok(_) => results.push(ProviderSyncOutcome {
                        provider: provider.as_str().to_owned(),
                        ok: true,
                        fetched: Counter(count),
                        error: None,
                    }),
                    Err(err) => results.push(ProviderSyncOutcome {
                        provider: provider.as_str().to_owned(),
                        ok: false,
                        fetched: Counter(0),
                        error: Some(err.to_string()),
                    }),
                }
            }
            Err(err) => results.push(ProviderSyncOutcome {
                provider: provider.as_str().to_owned(),
                ok: false,
                fetched: Counter(0),
                error: Some(err),
            }),
        }
    }

    let catalog = read_model_catalog(agent_dir);
    Ok(ModelCatalogSyncResult { catalog, results })
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_model::catalog::all_builtin_fallback_models;
    use serde_json::json;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "allen-model-catalog-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn empty_dir_returns_unsynced_builtin_fallback() {
        let dir = unique_temp_dir("empty");
        let view = read_model_catalog(&dir);
        assert!(!view.synced);
        let expected: Vec<String> = all_builtin_fallback_models()
            .into_iter()
            .map(|m| m.spec())
            .collect();
        assert_eq!(view.models.len(), expected.len());
        for spec in &expected {
            assert!(
                view.models.iter().any(|m| &m.spec == spec),
                "missing {spec}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sync_fetches_loopback_openrouter_models_and_persists_profile_files() {
        let dir = unique_temp_dir("sync");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await.unwrap();
            let body = json!({
                "data": [{
                    "id": "anthropic/claude-sonnet-4.5",
                    "name": "Claude Sonnet 4.5",
                    "context_length": 200000,
                    "supported_parameters": ["reasoning"],
                    "architecture": { "input_modalities": ["text", "image"], "output_modalities": ["text"] }
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let base = format!("http://{addr}");
        let res = sync_model_catalog(&dir, Some("openrouter"), Some(&base), None)
            .await
            .unwrap();
        srv.await.unwrap();
        assert_eq!(res.results.len(), 1);
        assert!(res.results[0].ok);
        assert_eq!(res.results[0].fetched.0, 1);
        assert!(res.catalog.synced);
        assert!(
            res.catalog
                .models
                .iter()
                .any(|m| m.spec == "openrouter/anthropic/claude-sonnet-4.5")
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
