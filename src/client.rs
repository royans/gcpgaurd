use crate::auth::TokenProvider;
use rand::Rng;
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::Value;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub struct ApiEndpoints {
    pub cloudasset: String,
    pub iam: String,
    pub orgpolicy: String,
    pub cloudresourcemanager: String,
    pub serviceusage: String,
    pub cloudbilling: String,
    pub billingbudgets: String,
    pub storage: String,
    pub cloudkms: String,
    pub logging: String,
    pub apikeys: String,
    pub run: String,
    pub cloudfunctions: String,
    pub accesscontextmanager: String,
    pub compute: String,
    pub notebooks: String,
    pub dataproc: String,
    pub sqladmin: String,
    pub bigquery: String,
    pub cloudidentity: String,
    pub admin: String,
    pub container: String,
    pub artifactregistry: String,
    pub secretmanager: String,
    pub pubsub: String,
    pub dns: String,
    pub cloudscheduler: String,
    pub apigateway: String,
    pub workflows: String,
    pub policyanalyzer: String,
}

impl Default for ApiEndpoints {
    fn default() -> Self {
        Self {
            cloudasset: "https://cloudasset.googleapis.com".to_string(),
            iam: "https://iam.googleapis.com".to_string(),
            orgpolicy: "https://orgpolicy.googleapis.com".to_string(),
            cloudresourcemanager: "https://cloudresourcemanager.googleapis.com".to_string(),
            serviceusage: "https://serviceusage.googleapis.com".to_string(),
            cloudbilling: "https://cloudbilling.googleapis.com".to_string(),
            billingbudgets: "https://billingbudgets.googleapis.com".to_string(),
            storage: "https://storage.googleapis.com".to_string(),
            cloudkms: "https://cloudkms.googleapis.com".to_string(),
            logging: "https://logging.googleapis.com".to_string(),
            apikeys: "https://apikeys.googleapis.com".to_string(),
            run: "https://run.googleapis.com".to_string(),
            cloudfunctions: "https://cloudfunctions.googleapis.com".to_string(),
            accesscontextmanager: "https://accesscontextmanager.googleapis.com".to_string(),
            compute: "https://compute.googleapis.com".to_string(),
            notebooks: "https://notebooks.googleapis.com".to_string(),
            dataproc: "https://dataproc.googleapis.com".to_string(),
            sqladmin: "https://sqladmin.googleapis.com".to_string(),
            bigquery: "https://bigquery.googleapis.com".to_string(),
            cloudidentity: "https://cloudidentity.googleapis.com".to_string(),
            admin: "https://admin.googleapis.com".to_string(),
            container: "https://container.googleapis.com".to_string(),
            artifactregistry: "https://artifactregistry.googleapis.com".to_string(),
            secretmanager: "https://secretmanager.googleapis.com".to_string(),
            pubsub: "https://pubsub.googleapis.com".to_string(),
            dns: "https://dns.googleapis.com".to_string(),
            cloudscheduler: "https://cloudscheduler.googleapis.com".to_string(),
            apigateway: "https://apigateway.googleapis.com".to_string(),
            workflows: "https://workflows.googleapis.com".to_string(),
            policyanalyzer: "https://policyanalyzer.googleapis.com".to_string(),
        }
    }
}

impl ApiEndpoints {
    pub fn all_pointing_to(base_url: &str) -> Self {
        let base = base_url.trim_end_matches('/').to_string();
        Self {
            cloudasset: base.clone(),
            iam: base.clone(),
            orgpolicy: base.clone(),
            cloudresourcemanager: base.clone(),
            serviceusage: base.clone(),
            cloudbilling: base.clone(),
            billingbudgets: base.clone(),
            storage: base.clone(),
            cloudkms: base.clone(),
            logging: base.clone(),
            apikeys: base.clone(),
            run: base.clone(),
            cloudfunctions: base.clone(),
            accesscontextmanager: base.clone(),
            compute: base.clone(),
            notebooks: base.clone(),
            dataproc: base.clone(),
            sqladmin: base.clone(),
            bigquery: base.clone(),
            cloudidentity: base.clone(),
            admin: base.clone(),
            container: base.clone(),
            artifactregistry: base.clone(),
            secretmanager: base.clone(),
            pubsub: base.clone(),
            dns: base.clone(),
            cloudscheduler: base.clone(),
            apigateway: base.clone(),
            workflows: base.clone(),
            policyanalyzer: base,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ApiError {
    Forbidden(String),
    NotFound(String),
    Unauthorized(String),
    RateLimited(String),
    Other(String),
}

impl ApiError {
    pub fn is_permission_or_disabled(&self) -> bool {
        matches!(self, ApiError::Forbidden(_) | ApiError::Unauthorized(_))
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Forbidden(m) => write!(f, "403 Forbidden: {m}"),
            ApiError::NotFound(m) => write!(f, "404 Not Found: {m}"),
            ApiError::Unauthorized(m) => write!(f, "401 Unauthorized: {m}"),
            ApiError::RateLimited(m) => write!(f, "429/503 Rate Limited: {m}"),
            ApiError::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Clone)]
pub struct GcpClient {
    http: reqwest::Client,
    auth: Arc<dyn TokenProvider>,
    semaphore: Arc<Semaphore>,
    pub endpoints: ApiEndpoints,
    max_retries: u32,
    base_backoff_ms: u64,
    max_pages: usize,
    user_project: Option<String>,
}

impl GcpClient {
    pub fn new(
        auth: Arc<dyn TokenProvider>,
        concurrency: usize,
        timeout_secs: u64,
        endpoints: ApiEndpoints,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()?;
        Ok(Self {
            http,
            auth,
            semaphore: Arc::new(Semaphore::new(concurrency.max(1))),
            endpoints,
            max_retries: 4,
            base_backoff_ms: 250,
            max_pages: 50,
            user_project: None,
        })
    }

    pub fn with_retry_config(mut self, max_retries: u32, base_backoff_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.base_backoff_ms = base_backoff_ms;
        self
    }

    pub fn with_user_project(mut self, project: Option<String>) -> Self {
        self.user_project = project;
        self
    }

    fn join_url(base: &str, path: &str) -> String {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    async fn send_with_retry(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<&Value>,
    ) -> Result<Value, ApiError> {
        let mut attempt = 0u32;
        loop {
            let _permit = self
                .semaphore
                .acquire()
                .await
                .map_err(|e| ApiError::Other(e.to_string()))?;
            let token = self
                .auth
                .get_token()
                .await
                .map_err(|e| ApiError::Unauthorized(e.to_string()))?;

            let mut req = self.http.request(method.clone(), url).bearer_auth(token);
            if let Some(proj) = &self.user_project {
                req = req.header("X-Goog-User-Project", proj);
            }
            if let Some(b) = body {
                req = req.json(b);
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    drop(_permit);
                    if attempt < self.max_retries {
                        attempt += 1;
                        self.backoff_sleep(attempt, None).await;
                        continue;
                    }
                    return Err(ApiError::Other(e.to_string()));
                }
            };

            let status = resp.status();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());

            let text = resp.text().await.unwrap_or_default();
            drop(_permit);

            if status.is_success() {
                if text.trim().is_empty() {
                    return Ok(Value::Object(Default::default()));
                }
                return serde_json::from_str(&text)
                    .map_err(|e| ApiError::Other(format!("JSON parse error: {e}")));
            }

            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                if attempt < self.max_retries {
                    attempt += 1;
                    self.backoff_sleep(attempt, retry_after).await;
                    continue;
                }
                return Err(ApiError::RateLimited(extract_gcp_error_message(&text)));
            }

            let msg = extract_gcp_error_message(&text);
            return match status {
                StatusCode::FORBIDDEN => Err(ApiError::Forbidden(msg)),
                StatusCode::UNAUTHORIZED => Err(ApiError::Unauthorized(msg)),
                StatusCode::NOT_FOUND => Err(ApiError::NotFound(msg)),
                _ => Err(ApiError::Other(format!("HTTP {status}: {msg}"))),
            };
        }
    }

    async fn backoff_sleep(&self, attempt: u32, retry_after_secs: Option<u64>) {
        if let Some(secs) = retry_after_secs {
            let capped = secs.min(10);
            tokio::time::sleep(Duration::from_secs(capped)).await;
            return;
        }
        let exp = self.base_backoff_ms.saturating_mul(1u64 << attempt.min(6));
        let jitter: u64 = rand::thread_rng().gen_range(0..=self.base_backoff_ms.max(1));
        tokio::time::sleep(Duration::from_millis(exp + jitter)).await;
    }

    pub async fn get_json(&self, base: &str, path: &str) -> Result<Value, ApiError> {
        let url = Self::join_url(base, path);
        self.send_with_retry(reqwest::Method::GET, &url, None).await
    }

    pub async fn post_json<B: Serialize>(
        &self,
        base: &str,
        path: &str,
        body: &B,
    ) -> Result<Value, ApiError> {
        let url = Self::join_url(base, path);
        let val = serde_json::to_value(body).map_err(|e| ApiError::Other(e.to_string()))?;
        self.send_with_retry(reqwest::Method::POST, &url, Some(&val))
            .await
    }

    pub async fn get_paginated(
        &self,
        base: &str,
        path: &str,
        items_key: &str,
    ) -> Result<Vec<Value>, ApiError> {
        let mut all = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..self.max_pages {
            let paged_path = match &page_token {
                Some(tok) if path.contains('?') => {
                    format!("{path}&pageToken={}", urlencoding::encode(tok))
                }
                Some(tok) => format!("{path}?pageToken={}", urlencoding::encode(tok)),
                None => path.to_string(),
            };
            let resp = self.get_json(base, &paged_path).await?;
            if let Some(arr) = resp.get(items_key).and_then(|v| v.as_array()) {
                all.extend(arr.iter().cloned());
            }
            match resp.get("nextPageToken").and_then(|v| v.as_str()) {
                Some(tok) if !tok.is_empty() => page_token = Some(tok.to_string()),
                _ => break,
            }
        }
        Ok(all)
    }

    pub async fn post_paginated(
        &self,
        base: &str,
        path: &str,
        body: &Value,
        items_key: &str,
    ) -> Result<Vec<Value>, ApiError> {
        let mut all = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..self.max_pages {
            let mut req_body = body.clone();
            if let Some(tok) = &page_token {
                if let Some(obj) = req_body.as_object_mut() {
                    obj.insert("pageToken".to_string(), Value::String(tok.clone()));
                }
            }
            let resp = self.post_json(base, path, &req_body).await?;
            if let Some(arr) = resp.get(items_key).and_then(|v| v.as_array()) {
                all.extend(arr.iter().cloned());
            }
            match resp.get("nextPageToken").and_then(|v| v.as_str()) {
                Some(tok) if !tok.is_empty() => page_token = Some(tok.to_string()),
                _ => break,
            }
        }
        Ok(all)
    }
}

fn extract_gcp_error_message(raw: &str) -> String {
    let extracted = serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .and_then(|m| m.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| raw.to_string());
    let clean: String = extracted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = clean.trim();
    if trimmed.len() > 200 {
        format!("{}...", &trimmed[..197])
    } else {
        trimmed.to_string()
    }
}
