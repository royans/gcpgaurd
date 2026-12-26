use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashSet;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct IocFeed {
    pub images: HashSet<String>,
    pub ips: HashSet<String>,
    pub oauth_client_ids: HashSet<String>,
}

const MAX_IOC_BYTES: usize = 10 * 1024 * 1024;

impl IocFeed {
    pub async fn load(source: &str) -> Result<Self> {
        let content = if source.starts_with("https://")
            || source.starts_with("http://127.0.0.1")
            || source.starts_with("http://localhost")
        {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()?;
            let resp = client
                .get(source)
                .send()
                .await
                .with_context(|| format!("Failed to fetch IOC feed from {source}"))?
                .error_for_status()?;
            if let Some(len) = resp.content_length() {
                if len as usize > MAX_IOC_BYTES {
                    anyhow::bail!("IOC feed exceeds 10 MB limit ({len} bytes)");
                }
            }
            let bytes = resp.bytes().await?;
            if bytes.len() > MAX_IOC_BYTES {
                anyhow::bail!("IOC feed exceeds 10 MB limit ({} bytes)", bytes.len());
            }
            String::from_utf8_lossy(&bytes).into_owned()
        } else if source.starts_with("http://") {
            anyhow::bail!("Refusing insecure http:// IOC feed URL (use https://): {source}");
        } else {
            tokio::fs::read_to_string(source)
                .await
                .with_context(|| format!("Failed to read IOC feed file {source}"))?
        };

        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Result<Self> {
        let trimmed = content.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            Self::parse_json(trimmed)
        } else {
            Ok(Self::parse_csv(trimmed))
        }
    }

    fn parse_json(raw: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct JsonFeedObj {
            #[serde(default)]
            images: Vec<String>,
            #[serde(default)]
            ips: Vec<String>,
            #[serde(default)]
            oauth_client_ids: Vec<String>,
        }

        #[derive(Deserialize)]
        struct JsonFeedEntry {
            #[serde(rename = "type")]
            kind: String,
            value: String,
        }

        if raw.starts_with('{') {
            let obj: JsonFeedObj = serde_json::from_str(raw)?;
            Ok(Self {
                images: obj.images.into_iter().map(|s| s.to_lowercase()).collect(),
                ips: obj.ips.into_iter().collect(),
                oauth_client_ids: obj.oauth_client_ids.into_iter().collect(),
            })
        } else {
            let entries: Vec<JsonFeedEntry> = serde_json::from_str(raw)?;
            let mut feed = Self::default();
            for entry in entries {
                feed.insert(&entry.kind, &entry.value);
            }
            Ok(feed)
        }
    }

    fn parse_csv(raw: &str) -> Self {
        let mut feed = Self::default();
        for (idx, line) in raw.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
            if parts.len() < 2 {
                continue;
            }
            if idx == 0 && parts[0].eq_ignore_ascii_case("type") {
                continue;
            }
            feed.insert(parts[0], parts[1]);
        }
        feed
    }

    fn insert(&mut self, kind: &str, value: &str) {
        let val = value.trim();
        if val.is_empty() {
            return;
        }
        match kind.trim().to_lowercase().as_str() {
            "image" | "images" | "container_image" => {
                self.images.insert(val.to_lowercase());
            }
            "ip" | "ips" | "ip_address" => {
                self.ips.insert(val.to_string());
            }
            "oauth_client_id" | "oauth_client_ids" | "oauth" | "client_id" => {
                self.oauth_client_ids.insert(val.to_string());
            }
            _ => {}
        }
    }

    pub fn match_image(&self, image: &str) -> bool {
        let lower = image.to_lowercase();
        self.images
            .iter()
            .any(|ioc| lower == *ioc || lower.contains(ioc))
    }

    pub fn match_ip(&self, ip: &str) -> bool {
        self.ips.contains(ip.trim())
    }

    pub fn match_oauth_client(&self, client_id: &str) -> bool {
        self.oauth_client_ids.contains(client_id.trim())
    }
}
