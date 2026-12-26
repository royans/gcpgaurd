use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::sync::RwLock;

const TOKEN_REFRESH_TTL: Duration = Duration::from_secs(45 * 60);

#[async_trait]
pub trait TokenProvider: Send + Sync {
    async fn get_token(&self) -> Result<String>;
}

pub struct StaticTokenProvider {
    token: String,
}

impl StaticTokenProvider {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

#[async_trait]
impl TokenProvider for StaticTokenProvider {
    async fn get_token(&self) -> Result<String> {
        Ok(self.token.clone())
    }
}

pub struct ThreeTierAuth {
    cache: RwLock<Option<(String, Instant)>>,
    http: reqwest::Client,
}

impl Default for ThreeTierAuth {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreeTierAuth {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            cache: RwLock::new(None),
            http,
        }
    }

    async fn fetch_gcloud(&self) -> Option<String> {
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            Command::new("gcloud")
                .args(["auth", "print-access-token"])
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if tok.is_empty() {
            None
        } else {
            Some(tok)
        }
    }

    async fn fetch_metadata_server(&self) -> Option<String> {
        #[derive(Deserialize)]
        struct MetaToken {
            access_token: String,
        }

        let resp = self
            .http
            .get(
                "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
            )
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let parsed: MetaToken = resp.json().await.ok()?;
        if parsed.access_token.is_empty() {
            None
        } else {
            Some(parsed.access_token)
        }
    }

    async fn fetch_adc_file(&self) -> Option<String> {
        #[derive(Deserialize)]
        struct AdcFile {
            #[serde(rename = "type")]
            cred_type: Option<String>,
            client_id: Option<String>,
            client_secret: Option<String>,
            refresh_token: Option<String>,
            // Workload Identity Federation (external_account)
            audience: Option<String>,
            subject_token_type: Option<String>,
            token_url: Option<String>,
            service_account_impersonation_url: Option<String>,
            credential_source: Option<CredentialSource>,
        }
        #[derive(Deserialize)]
        struct CredentialSource {
            file: Option<String>,
            url: Option<String>,
            headers: Option<std::collections::HashMap<String, String>>,
        }
        #[derive(Deserialize)]
        struct OAuthResp {
            access_token: String,
        }

        let path = std::env::var("GOOGLE_APPLICATION_CREDENTIALS").ok()?;
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        let adc: AdcFile = serde_json::from_str(&raw).ok()?;
        match adc.cred_type.as_deref() {
            Some("authorized_user") => {
                let resp = self
                    .http
                    .post("https://oauth2.googleapis.com/token")
                    .form(&[
                        ("client_id", adc.client_id?),
                        ("client_secret", adc.client_secret?),
                        ("refresh_token", adc.refresh_token?),
                        ("grant_type", "refresh_token".to_string()),
                    ])
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let parsed: OAuthResp = resp.json().await.ok()?;
                Some(parsed.access_token)
            }
            Some("external_account") => {
                let src = adc.credential_source?;
                let subject_token = if let Some(file) = src.file {
                    tokio::fs::read_to_string(file)
                        .await
                        .ok()?
                        .trim()
                        .to_string()
                } else {
                    let url = src.url?;
                    if !url.starts_with("https://") && !url.starts_with("http://169.254.169.254/") {
                        return None;
                    }
                    let mut req = self.http.get(&url);
                    if let Some(hdrs) = src.headers {
                        for (k, v) in hdrs {
                            req = req.header(&k, &v);
                        }
                    }
                    let resp = req.send().await.ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    resp.text().await.ok()?.trim().to_string()
                };

                let token_url = adc
                    .token_url
                    .unwrap_or_else(|| "https://sts.googleapis.com/v1/token".to_string());
                if !token_url.starts_with("https://sts.googleapis.com/") {
                    return None;
                }
                let sts_resp = self
                    .http
                    .post(&token_url)
                    .form(&[
                        (
                            "grant_type",
                            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
                        ),
                        ("audience", adc.audience?),
                        (
                            "scope",
                            "https://www.googleapis.com/auth/cloud-platform".to_string(),
                        ),
                        (
                            "requested_token_type",
                            "urn:ietf:params:oauth:token-type:access_token".to_string(),
                        ),
                        ("subject_token", subject_token),
                        (
                            "subject_token_type",
                            adc.subject_token_type.unwrap_or_else(|| {
                                "urn:ietf:params:oauth:token-type:jwt".to_string()
                            }),
                        ),
                    ])
                    .send()
                    .await
                    .ok()?;
                if !sts_resp.status().is_success() {
                    return None;
                }
                let sts_tok: OAuthResp = sts_resp.json().await.ok()?;

                if let Some(imp_url) = adc.service_account_impersonation_url {
                    if !imp_url.starts_with("https://iamcredentials.googleapis.com/") {
                        return None;
                    }
                    #[derive(Deserialize)]
                    struct ImpResp {
                        #[serde(rename = "accessToken")]
                        access_token: String,
                    }
                    let imp_resp = self
                        .http
                        .post(&imp_url)
                        .bearer_auth(&sts_tok.access_token)
                        .json(&serde_json::json!({
                            "scope": ["https://www.googleapis.com/auth/cloud-platform"]
                        }))
                        .send()
                        .await
                        .ok()?;
                    if !imp_resp.status().is_success() {
                        return None;
                    }
                    let parsed: ImpResp = imp_resp.json().await.ok()?;
                    Some(parsed.access_token)
                } else {
                    Some(sts_tok.access_token)
                }
            }
            _ => None,
        }
    }

    fn fetch_env(&self) -> Option<String> {
        std::env::var("GOOGLE_ACCESS_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

#[async_trait]
impl TokenProvider for ThreeTierAuth {
    async fn get_token(&self) -> Result<String> {
        {
            let guard = self.cache.read().await;
            if let Some((tok, acquired)) = &*guard {
                if acquired.elapsed() < TOKEN_REFRESH_TTL {
                    return Ok(tok.clone());
                }
            }
        }

        let fresh = if let Some(t) = self.fetch_gcloud().await {
            t
        } else if let Some(t) = self.fetch_metadata_server().await {
            t
        } else if let Some(t) = self.fetch_adc_file().await {
            t
        } else if let Some(t) = self.fetch_env() {
            t
        } else {
            return Err(anyhow!("Not authenticated. Run: gcloud auth login"));
        };

        let mut guard = self.cache.write().await;
        *guard = Some((fresh.clone(), Instant::now()));
        Ok(fresh)
    }
}

/// Auto-detect active gcloud default project without requiring any env vars.
pub async fn detect_gcloud_project() -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("gcloud")
            .args(["config", "get-value", "project"])
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let proj = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if proj.is_empty() || proj == "(unset)" {
        None
    } else {
        Some(proj)
    }
}
