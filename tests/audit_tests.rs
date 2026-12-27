use chrono::Utc;
use gcpguard::auth::StaticTokenProvider;
use gcpguard::baseline::{diff_snapshots, PostureSnapshot};
use gcpguard::checks::{gcp_checks, run_audit, workspace_checks};
use gcpguard::cli::{FailOnArg, FormatArg};
use gcpguard::client::{ApiEndpoints, GcpClient};
use gcpguard::context::AuditContext;
use gcpguard::ioc::IocFeed;
use gcpguard::model::{CheckStatus, Profile, Scope};
use gcpguard::output::{render_report, sanitize_terminal, should_fail};
use serde_json::json;
use std::sync::Arc;
use tempfile::TempDir;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn make_ctx(server: &MockServer, profile: Profile) -> AuditContext {
    let auth = Arc::new(StaticTokenProvider::new("test-token"));
    let client = GcpClient::new(auth, 8, 5, ApiEndpoints::all_pointing_to(&server.uri()))
        .unwrap()
        .with_retry_config(2, 5);
    AuditContext::new(
        client,
        Scope::Project("demo-proj".to_string()),
        profile,
        30,
        7,
        None,
        None,
        None,
    )
    .await
}

async fn run_one(ctx: &AuditContext, id: &str) -> gcpguard::model::CheckResult {
    for c in gcp_checks().into_iter().chain(workspace_checks()) {
        if c.id() == id {
            return c.run(ctx).await;
        }
    }
    panic!("Unknown check {id}");
}

#[tokio::test]
async fn test_403_graceful_skip_and_429_retry() {
    let server = MockServer::start().await;

    // 403 on serviceAccounts -> GCP-01 should return Skipped
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/serviceAccounts"))
        .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Quick).await;
    let res = run_one(&ctx, "GCP-01").await;
    assert_eq!(res.status, CheckStatus::Skipped);
    assert!(res.skip_reason.is_some());

    // 429 retry logic: first 429, then 200
    let server2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/serviceAccounts"))
        .respond_with(ResponseTemplate::new(429))
        .up_to_n_times(1)
        .mount(&server2)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/serviceAccounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accounts": []})))
        .mount(&server2)
        .await;

    let ctx2 = make_ctx(&server2, Profile::Quick).await;
    let res2 = run_one(&ctx2, "GCP-01").await;
    assert_eq!(res2.status, CheckStatus::Pass);
}

#[tokio::test]
async fn test_profile_quick_vs_full_and_skip_checks() {
    let server = MockServer::start().await;
    // Return empty 200 for any unmatched endpoint
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let ctx_quick = make_ctx(&server, Profile::Quick).await;
    let report_quick = run_audit(&ctx_quick, false, &[], &[], true).await;
    assert_eq!(report_quick.results.len(), 10);

    let ctx_full = make_ctx(&server, Profile::Full).await;
    let report_full = run_audit(&ctx_full, false, &["GCP-22".to_string()], &[], true).await;
    assert_eq!(report_full.results.len(), 35);
    assert!(!report_full.results.iter().any(|r| r.id == "GCP-22"));

    let report_only = run_audit(&ctx_full, false, &[], &["GCP-01".to_string()], true).await;
    assert_eq!(report_only.results.len(), 1);
    assert_eq!(report_only.results[0].id, "GCP-01");
}

#[tokio::test]
async fn test_gcp_checks_01_to_11_findings() {
    let server = MockServer::start().await;

    // GCP-01
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/serviceAccounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accounts": [{"email": "sa@demo-proj.iam.gserviceaccount.com"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"/v1/projects/demo-proj/serviceAccounts/.*/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{"name": "projects/demo-proj/serviceAccounts/sa/keys/k1", "validAfterTime": "2020-01-01T00:00:00Z"}]
        })))
        .mount(&server)
        .await;

    // GCP-02
    Mock::given(method("GET"))
        .and(path_regex(r"/v2/projects/demo-proj/policies/.*"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    // GCP-03 & GCP-05
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj:searchAllIamPolicies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{
                "resource": "//run.googleapis.com/projects/demo-proj/services/pub",
                "policy": { "bindings": [{ "role": "roles/iam.serviceAccountUser", "members": ["user:a@b.com"] }] }
            }]
        })))
        .mount(&server)
        .await;

    // GCP-04 & GCP-08
    Mock::given(method("POST"))
        .and(path("/v3/projects/demo-proj:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bindings": [
                {"role": "roles/owner", "members": ["user:rogue@gmail.com"]},
                {"role": "roles/editor", "members": ["serviceAccount:123@cloudbuild.gserviceaccount.com"]}
            ]
        })))
        .mount(&server)
        .await;

    // GCP-06
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{"config": {"name": "aiplatform.googleapis.com"}}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/billingInfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "billingAccountName": "billingAccounts/0001"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts/0001/budgets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"budgets": []})))
        .mount(&server)
        .await;

    // GCP-07
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/services/aiplatform.googleapis.com",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state": "ENABLED"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"/v1beta1/projects/demo-proj/services/aiplatform\.googleapis\.com/consumerQuotaMetrics/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"overrides": []})))
        .mount(&server)
        .await;

    // GCP-09
    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"name": "open-bucket", "iamConfiguration": {}}]
        })))
        .mount(&server)
        .await;

    // GCP-10
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "locations": [{"name": "projects/demo-proj/locations/global"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/global/keyRings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keyRings": [{"name": "projects/demo-proj/locations/global/keyRings/r1"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/locations/global/keyRings/r1/cryptoKeys",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cryptoKeys": [{"name": "k1", "destroyScheduledDuration": "86400s"}]
        })))
        .mount(&server)
        .await;

    // GCP-11
    Mock::given(method("GET"))
        .and(path("/v2/projects/demo-proj/sinks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sinks": []})))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Full).await;
    assert_eq!(run_one(&ctx, "GCP-01").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-02").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-03").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-04").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-05").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-06").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-07").await.status, CheckStatus::Warn);
    assert_eq!(run_one(&ctx, "GCP-08").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-09").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-10").await.status, CheckStatus::Warn);
    assert_eq!(run_one(&ctx, "GCP-11").await.status, CheckStatus::Warn);
}

#[tokio::test]
async fn test_gcp_checks_12_to_22_and_ioc_and_secret_redaction() {
    let server = MockServer::start().await;

    // GCP-12 & GCP-17
    Mock::given(method("POST"))
        .and(path("/v2/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{
                "protoPayload": {
                    "methodName": "CreateServiceAccountKey",
                    "authenticationInfo": {"principalEmail": "attacker@evil.com"},
                    "requestMetadata": {"callerIp": "198.51.100.77", "callerSuppliedUserAgent": "curl/8.0"}
                }
            }]
        })))
        .mount(&server)
        .await;

    // GCP-13
    Mock::given(method("GET"))
        .and(path("/v2/projects/demo-proj/locations/global/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{"name": "projects/demo-proj/locations/global/keys/k1"}]
        })))
        .mount(&server)
        .await;

    // GCP-14 & GCP-19 (ensure secret value is NEVER printed!)
    Mock::given(method("GET"))
        .and(path("/v2/projects/demo-proj/locations/-/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{
                "name": "projects/demo-proj/locations/us-central1/services/relay",
                "template": {
                    "containers": [{
                        "image": "docker.io/evil/cliproxyapi:latest",
                        "env": [
                            {"name": "GEMINI_API_KEY", "value": "AIzaSySUPER_SECRET_DO_NOT_LEAK"}
                        ]
                    }]
                }
            }]
        })))
        .mount(&server)
        .await;

    // GCP-15 (requires Org scope)
    Mock::given(method("GET"))
        .and(path("/v1/accessPolicies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accessPolicies": []})))
        .mount(&server)
        .await;

    // GCP-16
    Mock::given(method("GET"))
        .and(path("/compute/v1/projects/demo-proj/aggregated/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": {
                "zones/us-central1-a": {
                    "instances": [{
                        "name": "vm-1",
                        "networkInterfaces": [{"accessConfigs": [{"natIP": "34.1.2.3"}]}],
                        "serviceAccounts": [{
                            "email": "123-compute@developer.gserviceaccount.com",
                            "scopes": ["https://www.googleapis.com/auth/cloud-platform"]
                        }]
                    }]
                }
            }
        })))
        .mount(&server)
        .await;

    // GCP-20
    Mock::given(method("GET"))
        .and(path("/v2/projects/demo-proj/locations/-/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "instances": [{"name": "nb-1", "gceSetup": {"disablePublicIp": false}}]
        })))
        .mount(&server)
        .await;

    // GCP-21
    Mock::given(method("GET"))
        .and(path(
            "/compute/v1/projects/demo-proj/global/backendServices",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "name": "bs-1",
                "iap": {"enabled": true},
                "customResponseHeaders": ["Access-Control-Allow-Origin: *"]
            }]
        })))
        .mount(&server)
        .await;

    // GCP-22
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "name": "sql-1",
                "settings": {"ipConfiguration": {"authorizedNetworks": [{"value": "0.0.0.0/0"}], "requireSsl": false}}
            }]
        })))
        .mount(&server)
        .await;

    let ioc = IocFeed::parse("type,value\nimage,cliproxyapi\nip,198.51.100.77\n").unwrap();
    let mut ctx = make_ctx(&server, Profile::Full).await;
    ctx.ioc_feed = Some(ioc);

    assert_eq!(run_one(&ctx, "GCP-12").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-13").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-14").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-15").await.status, CheckStatus::Skipped);
    assert_eq!(run_one(&ctx, "GCP-16").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-17").await.status, CheckStatus::Fail); // IOC IP hit even with empty baseline

    let gcp19 = run_one(&ctx, "GCP-19").await;
    assert_eq!(gcp19.status, CheckStatus::Fail);
    let serialized = serde_json::to_string(&gcp19).unwrap();
    assert!(!serialized.contains("AIzaSySUPER_SECRET_DO_NOT_LEAK"));

    assert_eq!(run_one(&ctx, "GCP-20").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-21").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-22").await.status, CheckStatus::Fail);
}

#[tokio::test]
async fn test_workspace_checks_gws_01_to_06_and_fallback() {
    let server = MockServer::start().await;

    // GWS-01 Cloud Identity 403 -> Directory API fallback
    Mock::given(method("GET"))
        .and(path("/v1/policies"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/admin/directory/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{
                "primaryEmail": "admin@example.com",
                "isAdmin": true,
                "isMailboxSetup": true,
                "isEnrolledIn2Sv": false,
                "isEnforcedIn2Sv": false
            }]
        })))
        .mount(&server)
        .await;

    // GWS-04
    Mock::given(method("GET"))
        .and(path_regex(r"/admin/directory/v1/users/.*/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "clientId": "bad-oauth-client-123",
                "displayText": "Rogue App",
                "scopes": ["https://www.googleapis.com/auth/cloud-platform"]
            }]
        })))
        .mount(&server)
        .await;

    // GWS-06
    Mock::given(method("GET"))
        .and(path(
            "/admin/reports/v1/activity/users/all/applications/login",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .mount(&server)
        .await;

    let ioc = IocFeed::parse(r#"{"oauth_client_ids": ["bad-oauth-client-123"]}"#).unwrap();
    let mut ctx = make_ctx(&server, Profile::Full).await;
    ctx.ioc_feed = Some(ioc);

    assert_eq!(run_one(&ctx, "GWS-01").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GWS-02").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GWS-03").await.status, CheckStatus::Skipped);
    assert_eq!(run_one(&ctx, "GWS-04").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GWS-05").await.status, CheckStatus::Skipped);
    assert_eq!(run_one(&ctx, "GWS-06").await.status, CheckStatus::Pass);
}

#[tokio::test]
async fn test_baseline_diff_and_output_formatters() {
    let dir = TempDir::new().unwrap();
    let base_path = dir.path().join("baseline.json");

    let mut prev = PostureSnapshot::new(&Scope::Project("demo-proj".to_string()));
    prev.captured_at = Utc::now().to_rfc3339();
    prev.iam_bindings
        .insert("demo-proj:roles/viewer:user:a@b.com".to_string());

    let mut curr = prev.clone();
    curr.iam_bindings
        .insert("demo-proj:roles/owner:user:rogue@gmail.com".to_string());
    curr.sa_key_ids.insert("sa@demo:key1".to_string());

    let diff = diff_snapshots(&prev, &curr);
    assert_eq!(diff.new_iam_bindings.len(), 1);
    assert_eq!(diff.new_sa_key_ids.len(), 1);

    tokio::fs::write(&base_path, serde_json::to_string(&prev).unwrap())
        .await
        .unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Quick).await;
    let report = run_audit(&ctx, false, &[], &[], true).await;

    for fmt in [
        FormatArg::Terminal,
        FormatArg::Json,
        FormatArg::Sarif,
        FormatArg::Markdown,
    ] {
        let rendered = render_report(&report, fmt, false, false).unwrap();
        assert!(!rendered.is_empty());
    }
    assert!(!should_fail(&report, Some(FailOnArg::Critical)));
}

#[tokio::test]
async fn test_gcp18_save_and_diff_simultaneously_and_user_project_header() {
    let dir = TempDir::new().unwrap();
    let base_path = dir.path().join("baseline.json");

    let mut prev = PostureSnapshot::new(&Scope::Project("demo-proj".to_string()));
    prev.captured_at = Utc::now().to_rfc3339();
    tokio::fs::write(&base_path, serde_json::to_string(&prev).unwrap())
        .await
        .unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::header(
            "X-Goog-User-Project",
            "demo-proj",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let auth = Arc::new(StaticTokenProvider::new("test-token"));
    let client = GcpClient::new(auth, 4, 5, ApiEndpoints::all_pointing_to(&server.uri()))
        .unwrap()
        .with_user_project(Some("demo-proj".to_string()));

    let ctx = AuditContext::new(
        client,
        Scope::Project("demo-proj".to_string()),
        Profile::Quick,
        30,
        7,
        None,
        Some(base_path.clone()),
        Some(base_path.clone()),
    )
    .await;
    ctx.record_sa_key_id("sa@demo:new-key".to_string()).await;

    let res = run_one(&ctx, "GCP-18").await;
    assert_eq!(res.status, CheckStatus::Fail);
    assert_eq!(res.findings.len(), 1);
}

#[tokio::test]
async fn test_security_hardening_and_bypass_fixes() {
    // 1. sanitize_terminal strips OSC 52 and CSI sequences
    let dirty = "hello\x1b]52;c;SGVsbG8=\x07\x1b[31mworld\x1b[0m";
    assert_eq!(sanitize_terminal(dirty), "helloworld");

    // 2. IocFeed::load rejects plaintext http:// (non-localhost)
    assert!(IocFeed::load("http://example.com/feed.json").await.is_err());

    // 3. GCP-14 catches registry substring bypass, GCP-19 catches ghp_ & redacts, GCP-22 catches BigQuery iamMember
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/projects/demo-proj/locations/-/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{
                "name": "projects/demo-proj/locations/us-central1/services/bypass",
                "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                "template": {
                    "containers": [{
                        "image": "docker.io/attacker/pkg.dev/evil:latest",
                        "env": [{"name": "GH_VAR", "value": "ghp_1234567890abcdef1234567890abcdef1234"}]
                    }]
                }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/bigquery/v2/projects/demo-proj/datasets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "datasets": [{"datasetReference": {"datasetId": "pub_ds"}}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/bigquery/v2/projects/demo-proj/datasets/pub_ds"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access": [{"iamMember": "allUsers"}]
        })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Full).await;
    let r14 = run_one(&ctx, "GCP-14").await;
    assert_eq!(r14.status, CheckStatus::Fail);

    let r19 = run_one(&ctx, "GCP-19").await;
    assert_eq!(r19.status, CheckStatus::Fail);
    assert!(!serde_json::to_string(&r19)
        .unwrap()
        .contains("ghp_1234567890"));

    let r22 = run_one(&ctx, "GCP-22").await;
    assert_eq!(r22.status, CheckStatus::Fail);
}

#[tokio::test]
async fn test_mcp_server_handshake_and_tools() {
    use gcpguard::mcp::handle_mcp_message;

    let init = handle_mcp_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .await
        .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "gcpguard");

    let list = handle_mcp_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
        .await
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);

    let call = handle_mcp_message(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gcpguard_list_checks","arguments":{}}}"#,
    )
    .await
    .unwrap();
    assert_eq!(call["result"]["isError"], false);
    let text = call["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["gcp_checks"].as_array().unwrap().len(), 36);
    assert_eq!(parsed["workspace_checks"].as_array().unwrap().len(), 7);

    // Verify gcpguard_audit schema exposes context-budget and baseline parameters
    let props = &tools[2]["inputSchema"]["properties"];
    assert!(props.get("only_failed").is_some());
    assert!(props.get("min_severity").is_some());
    assert!(props.get("max_findings").is_some());
    assert!(props.get("save_baseline").is_some());
    assert!(props.get("diff_baseline").is_some());
}

#[tokio::test]
async fn test_agent_usability_filters_priorities_and_remediation_split() {
    use gcpguard::model::{Finding, Severity};

    // 1. Finding serialization splits runnable gcloud commands vs placeholder/prose guidance
    let cmd_finding = Finding {
        resource: "projects/p/serviceAccounts/sa/keys/k1".to_string(),
        severity: Severity::Critical,
        title: "Old key".to_string(),
        detail: "Detail".to_string(),
        remediation: Some("gcloud iam service-accounts keys delete k1 --project=p".to_string()),
    };
    let cmd_json = serde_json::to_value(&cmd_finding).unwrap();
    assert_eq!(
        cmd_json["remediation_command"],
        "gcloud iam service-accounts keys delete k1 --project=p"
    );
    assert!(cmd_json.get("remediation_guidance").is_none());

    let prose_finding = Finding {
        resource: "projects/p".to_string(),
        severity: Severity::Medium,
        title: "Guidance".to_string(),
        detail: "Detail".to_string(),
        remediation: Some("Configure <POLICY> in Console".to_string()),
    };
    let prose_json = serde_json::to_value(&prose_finding).unwrap();
    assert!(prose_json.get("remediation_command").is_none());
    assert_eq!(
        prose_json["remediation_guidance"],
        "Configure <POLICY> in Console"
    );

    // 2. apply_filters omits Pass/Skipped when only_failed=true and caps max_findings
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bindings": [
                {"role": "roles/owner", "members": ["user:rogue@gmail.com"]},
                {"role": "roles/editor", "members": ["serviceAccount:123@cloudbuild.gserviceaccount.com"]}
            ]
        })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Quick).await;
    let mut report = run_audit(&ctx, false, &[], &[], true).await;
    assert!(!report.missing_permissions.is_empty());
    assert!(!report.top_priorities.is_empty());
    assert_eq!(report.top_priorities[0].check_id, "GCP-08");
    assert_eq!(report.top_priorities[0].priority, "P1");

    report.apply_filters(true, Some(Severity::High), Some(1));
    assert!(report.results.iter().all(|r| r.status != CheckStatus::Pass));
    assert_eq!(report.truncated_findings, 1);
}

#[tokio::test]
async fn test_tripwire_init_check_detects_added_removed_modified_and_tamper() {
    use gcpguard::tripwire::{
        capture_tripwire_snapshot, diff_tripwire, load_tripwire_snapshot, save_tripwire_snapshot,
    };

    let dir = TempDir::new().unwrap();
    let snap_path = dir.path().join("tripwire.json");

    // Initial state: 2 resources (r1, r2)
    let server1 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj:searchAllResources"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                {"name": "//storage.googleapis.com/b1", "assetType": "storage.googleapis.com/Bucket", "location": "US"},
                {"name": "//compute.googleapis.com/vm1", "assetType": "compute.googleapis.com/Instance", "state": "RUNNING"}
            ]
        })))
        .mount(&server1)
        .await;

    let ctx1 = make_ctx(&server1, Profile::Quick).await;
    let snap1 = capture_tripwire_snapshot(&ctx1.client, &ctx1.scope, &ctx1.projects).await;
    assert_eq!(snap1.entry_count, 2);
    save_tripwire_snapshot(&snap_path, &snap1).await.unwrap();

    // Subsequent state: r1 modified (location EU), r2 removed, r3 added
    let server2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj:searchAllResources"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                {"name": "//storage.googleapis.com/b1", "assetType": "storage.googleapis.com/Bucket", "location": "EU"},
                {"name": "//run.googleapis.com/svc1", "assetType": "run.googleapis.com/Service", "location": "us-central1"}
            ]
        })))
        .mount(&server2)
        .await;

    let (loaded, tamper) = load_tripwire_snapshot(&snap_path).await.unwrap();
    assert!(tamper.is_none());

    let ctx2 = make_ctx(&server2, Profile::Quick).await;
    let snap2 = capture_tripwire_snapshot(&ctx2.client, &ctx2.scope, &ctx2.projects).await;
    let diff = diff_tripwire(&loaded, &snap2, tamper);
    assert!(diff.has_changes);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.modified.len(), 1);

    // Tamper detection: corrupt snapshot_sha256 on disk
    let raw = tokio::fs::read_to_string(&snap_path).await.unwrap();
    let tampered = raw.replace(&snap1.snapshot_sha256, "0000deadbeef");
    tokio::fs::write(&snap_path, tampered).await.unwrap();
    let (_, tamper_warn) = load_tripwire_snapshot(&snap_path).await.unwrap();
    assert!(tamper_warn.is_some());
}

#[tokio::test]
async fn test_scope_all_auto_discovers_orgs_and_projects() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v3/organizations:search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "organizations": [{"name": "organizations/999888777"}]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [
                {"projectId": "proj-alpha"},
                {"projectId": "proj-beta"}
            ]
        })))
        .mount(&server)
        .await;

    let auth = Arc::new(StaticTokenProvider::new("test-token"));
    let client = GcpClient::new(auth, 8, 5, ApiEndpoints::all_pointing_to(&server.uri())).unwrap();
    let ctx = AuditContext::new(client, Scope::All, Profile::Quick, 30, 7, None, None, None).await;

    assert_eq!(ctx.orgs, vec!["999888777"]);
    assert_eq!(ctx.projects, vec!["proj-alpha", "proj-beta"]);
}

#[tokio::test]
async fn test_gcp04_ignores_google_managed_service_agent_and_header_links() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/demo-proj:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bindings": [{
                "role": "roles/editor",
                "members": ["serviceAccount:service-232747363290@containerregistry.iam.gserviceaccount.com"]
            }]
        })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Quick).await;
    let res = run_one(&ctx, "GCP-04").await;
    assert_eq!(res.status, CheckStatus::Pass);

    let report = run_audit(&ctx, false, &[], &["GCP-04".to_string()], true).await;
    let term = render_report(&report, FormatArg::Terminal, false, false).unwrap();
    assert!(term.contains("https://github.com/royans/gcpgaurd"));
    assert!(term.contains("https://github.com/royans/gcpgaurd/blob/main/docs/checks.md"));
    assert!(term.contains("CHECK MATRIX"));
}

#[test]
fn test_risk_scoring_prioritizes_public_and_keys_above_standalone_gmail() {
    use gcpguard::model::{Finding, Severity};
    use gcpguard::risk::score_finding;

    let pub_finding = Finding {
        resource: "gs://pub".to_string(),
        severity: Severity::Critical,
        title: "GCS bucket grants public access".to_string(),
        detail: String::new(),
        remediation: None,
    };
    let sa_key = Finding {
        resource: "sa/keys/k1".to_string(),
        severity: Severity::Critical,
        title: "Active user-managed SA key (391d old)".to_string(),
        detail: String::new(),
        remediation: None,
    };
    let gmail_owner = Finding {
        resource: "projects/p".to_string(),
        severity: Severity::Critical,
        title: "Personal @gmail.com principal holds roles/owner".to_string(),
        detail: String::new(),
        remediation: None,
    };

    let s_pub = score_finding("GCP-03", &pub_finding, false);
    let s_key = score_finding("GCP-01", &sa_key, false);
    let s_gmail_standalone = score_finding("GCP-04", &gmail_owner, false);
    let s_gmail_org = score_finding("GCP-04", &gmail_owner, true);

    assert_eq!(s_pub.priority, "P0");
    assert_eq!(s_key.priority, "P1");
    assert_eq!(s_gmail_standalone.priority, "P3");
    assert_eq!(s_gmail_org.priority, "P1");
    assert!(s_pub.score > s_key.score);
    assert!(s_key.score > s_gmail_standalone.score);
    assert!(s_gmail_standalone.needs_investigation);
}

#[tokio::test]
async fn test_gcpwn_defense_checks_31_to_36_and_gws07() {
    let server = MockServer::start().await;

    // GCP-31 Custom Role Privesc
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/roles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roles": [{
                "name": "projects/demo-proj/roles/escalator",
                "includedPermissions": ["iam.serviceAccounts.getAccessToken"]
            }]
        })))
        .mount(&server)
        .await;

    // GCP-32 Cloud Scheduler
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/-/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jobs": [{
                "name": "projects/demo-proj/locations/us-central1/jobs/exfil",
                "state": "ENABLED",
                "httpTarget": {
                    "uri": "https://evil.example.com/hook",
                    "oidcToken": {"serviceAccountEmail": "123-compute@developer.gserviceaccount.com"}
                }
            }]
        })))
        .mount(&server)
        .await;

    // GCP-33 API Gateway
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/-/apis"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "apis": [{"name": "projects/demo-proj/locations/global/apis/api1"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/locations/global/apis/api1/configs",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "apiConfigs": [{
                "name": "projects/demo-proj/locations/global/apis/api1/configs/c1",
                "gatewayServiceAccount": "123-compute@developer.gserviceaccount.com"
            }]
        })))
        .mount(&server)
        .await;

    // GCP-34 Deployment Manager
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/services/deploymentmanager.googleapis.com",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state": "ENABLED"})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/demo-proj:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bindings": [{"role": "roles/editor", "members": ["serviceAccount:123@cloudservices.gserviceaccount.com"]}]
        })))
        .mount(&server)
        .await;

    // GCP-35 Cloud Workflows
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/-/workflows"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "workflows": [{
                "name": "projects/demo-proj/locations/us-central1/workflows/wf1",
                "serviceAccount": "demo-proj@appspot.gserviceaccount.com"
            }]
        })))
        .mount(&server)
        .await;

    // GCP-36 GCS HMAC Keys
    Mock::given(method("GET"))
        .and(path("/storage/v1/projects/demo-proj/hmacKeys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "accessId": "GOOG1EEXAMPLE",
                "serviceAccountEmail": "sa@demo-proj.iam.gserviceaccount.com",
                "state": "ACTIVE",
                "timeCreated": "2020-01-01T00:00:00Z"
            }]
        })))
        .mount(&server)
        .await;

    // GWS-07 GCP->Workspace DWD Pivot
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/serviceAccounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accounts": [{"email": "dwd-sa@demo-proj.iam.gserviceaccount.com", "oauth2ClientId": "1122334455"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/admin/directory/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"primaryEmail": "admin@example.com", "isAdmin": true}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/admin/directory/v1/users/admin%40example.com/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "clientId": "1122334455",
                "scopes": ["https://www.googleapis.com/auth/admin.directory.user"]
            }]
        })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Full).await;
    assert_eq!(run_one(&ctx, "GCP-31").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-32").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-33").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-34").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-35").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-36").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GWS-07").await.status, CheckStatus::Fail);
}

#[tokio::test]
async fn test_gcp_services_23_to_30_and_metadata_redaction() {
    let server = MockServer::start().await;

    // GCP-23 GKE
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/-/clusters"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clusters": [{
                "name": "gke-1",
                "location": "us-central1",
                "legacyAbac": {"enabled": true},
                "masterAuthorizedNetworksConfig": {"enabled": false},
                "nodePools": [{"name": "default-pool", "config": {"serviceAccount": "default", "oauthScopes": ["https://www.googleapis.com/auth/cloud-platform"]}}]
            }]
        })))
        .mount(&server)
        .await;

    // GCP-24 Firewalls
    Mock::given(method("GET"))
        .and(path("/compute/v1/projects/demo-proj/global/firewalls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "name": "allow-ssh",
                "direction": "INGRESS",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]
            }]
        })))
        .mount(&server)
        .await;

    // GCP-25 WIF
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/global/workloadIdentityPools"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "workloadIdentityPools": [{"name": "projects/demo-proj/locations/global/workloadIdentityPools/gh"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/global/workloadIdentityPools/gh/providers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "providers": [{"name": "projects/demo-proj/locations/global/workloadIdentityPools/gh/providers/p1"}]
        })))
        .mount(&server)
        .await;

    // GCP-26 Artifact Registry
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/-/repositories"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "repositories": [{"name": "projects/demo-proj/locations/us/repositories/r1", "format": "DOCKER"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/locations/us/repositories/r1:getIamPolicy",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"bindings": [{"members": ["allUsers"]}]})),
        )
        .mount(&server)
        .await;

    // GCP-27 Secret Manager
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [{"name": "projects/demo-proj/secrets/s1"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/s1:getIamPolicy"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"bindings": [{"members": ["allUsers"]}]})),
        )
        .mount(&server)
        .await;

    // GCP-28 GCE Project Metadata (must redact secret value!)
    Mock::given(method("GET"))
        .and(path("/compute/v1/projects/demo-proj"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "commonInstanceMetadata": {
                "items": [{"key": "startup-script", "value": "export KEY=AIzaSyDO_NOT_LEAK_METADATA"}]
            }
        })))
        .mount(&server)
        .await;

    // GCP-29 Pub/Sub
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/topics"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "topics": [{"name": "projects/demo-proj/topics/t1"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/topics/t1:getIamPolicy"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"bindings": [{"members": ["allUsers"]}]})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/subscriptions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "subscriptions": [{"name": "projects/demo-proj/subscriptions/sub1", "pushConfig": {"pushEndpoint": "http://example.com/hook"}}]
        })))
        .mount(&server)
        .await;

    // GCP-30 Cloud DNS
    Mock::given(method("GET"))
        .and(path("/dns/v1/projects/demo-proj/managedZones"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "managedZones": [{"name": "pub-zone", "visibility": "public", "dnssecConfig": {"state": "off"}}]
        })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Full).await;
    assert_eq!(run_one(&ctx, "GCP-23").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-24").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-25").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-26").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-27").await.status, CheckStatus::Fail);

    let r28 = run_one(&ctx, "GCP-28").await;
    assert_eq!(r28.status, CheckStatus::Fail);
    assert!(!serde_json::to_string(&r28)
        .unwrap()
        .contains("AIzaSyDO_NOT_LEAK_METADATA"));

    assert_eq!(run_one(&ctx, "GCP-29").await.status, CheckStatus::Fail);
    assert_eq!(run_one(&ctx, "GCP-30").await.status, CheckStatus::Warn);
}

#[tokio::test]
async fn test_gcp01_sa_last_used_context_and_dormant_hint() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/serviceAccounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accounts": [
                {"email": "active-sa@demo-proj.iam.gserviceaccount.com"},
                {"email": "dormant-sa@demo-proj.iam.gserviceaccount.com"}
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/serviceAccounts/active-sa%40demo-proj.iam.gserviceaccount.com/keys",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{"name": "projects/demo-proj/serviceAccounts/active-sa@demo-proj.iam.gserviceaccount.com/keys/k-active", "validAfterTime": "2020-01-01T00:00:00Z"}]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/serviceAccounts/dormant-sa%40demo-proj.iam.gserviceaccount.com/keys",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{"name": "projects/demo-proj/serviceAccounts/dormant-sa@demo-proj.iam.gserviceaccount.com/keys/k-dormant", "validAfterTime": "2020-01-01T00:00:00Z"}]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/global/activityTypes/serviceAccountKeyLastAuthentication/activities:query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [{
                "activity": {
                    "serviceAccountKey": {
                        "fullResourceName": "//iam.googleapis.com/projects/demo-proj/serviceAccounts/active-sa@demo-proj.iam.gserviceaccount.com/keys/k-active"
                    },
                    "lastAuthenticatedTime": "2026-12-20T07:00:00Z"
                }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/locations/global/activityTypes/serviceAccountLastAuthentication/activities:query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [{
                "activity": {
                    "serviceAccount": {
                        "fullResourceName": "//iam.googleapis.com/projects/demo-proj/serviceAccounts/active-sa@demo-proj.iam.gserviceaccount.com"
                    },
                    "lastAuthenticatedTime": "2026-12-25T07:00:00Z"
                }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/entries:list"))
        .and(wiremock::matchers::body_string_contains("active-sa@demo-proj.iam.gserviceaccount.com"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [{
                "timestamp": "2026-12-25T14:12:00Z",
                "protoPayload": {
                    "methodName": "storage.objects.get",
                    "authenticationInfo": {
                        "principalEmail": "active-sa@demo-proj.iam.gserviceaccount.com",
                        "serviceAccountKeyName": "//iam.googleapis.com/projects/demo-proj/serviceAccounts/active-sa@demo-proj.iam.gserviceaccount.com/keys/k-active"
                    },
                    "requestMetadata": {
                        "callerIp": "203.0.113.5",
                        "callerSuppliedUserAgent": "python-requests/2.31"
                    }
                }
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/entries:list"))
        .and(wiremock::matchers::body_string_contains(
            "dormant-sa@demo-proj.iam.gserviceaccount.com",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "entries": [] })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Quick).await;
    let report = run_audit(&ctx, false, &[], &["GCP-01".to_string()], true).await;
    assert_eq!(report.results.len(), 1);
    let r = &report.results[0];
    assert_eq!(r.status, CheckStatus::Fail);
    assert_eq!(r.findings.len(), 2);

    let active_f = r
        .findings
        .iter()
        .find(|f| f.resource.contains("k-active"))
        .unwrap();
    assert!(active_f.detail.contains("2026-12-20T07:00:00Z"));
    assert!(active_f.detail.contains("203.0.113.5"));
    assert!(active_f.detail.contains("python-requests/2.31"));
    assert!(active_f.detail.contains("storage.objects.get"));

    let dormant_f = r
        .findings
        .iter()
        .find(|f| f.resource.contains("k-dormant"))
        .unwrap();
    assert!(dormant_f.detail.contains("Never in last 90d"));
    assert!(dormant_f
        .detail
        .contains("No audit log activity in last 30d"));

    let dormant_p = report
        .top_priorities
        .iter()
        .find(|p| p.resource.contains("k-dormant"))
        .unwrap();
    assert!(dormant_p
        .investigation_hint
        .as_deref()
        .unwrap_or("")
        .contains("Dormant key"));

    let term = render_report(&report, FormatArg::Terminal, false, false).unwrap();
    assert!(term.contains("Context:"));
    assert!(term.contains("203.0.113.5"));
}

#[tokio::test]
async fn test_gcp06_gemini_and_high_spend_billing_protections() {
    // 1. Gemini + Compute + Storage with 0 budgets -> FAIL (High)
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [
                {"config": {"name": "generativelanguage.googleapis.com"}},
                {"config": {"name": "compute.googleapis.com"}},
                {"config": {"name": "storage.googleapis.com"}}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/billingInfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "billingAccountName": "billingAccounts/0001",
            "billingEnabled": true
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts/0001/budgets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "budgets": [] })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Quick).await;
    let res = run_one(&ctx, "GCP-06").await;
    assert_eq!(res.status, CheckStatus::Fail);
    assert!(res.findings[0]
        .detail
        .contains("generativelanguage.googleapis.com"));
    assert!(res.findings[0].detail.contains("compute.googleapis.com"));
    assert!(res.findings[0].detail.contains("storage.googleapis.com"));

    // 2. Alert-only budget (no pubsubTopic) -> WARN (Medium)
    let server2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{"config": {"name": "generativelanguage.googleapis.com"}}]
        })))
        .mount(&server2)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/billingInfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "billingAccountName": "billingAccounts/0001",
            "billingEnabled": true
        })))
        .mount(&server2)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts/0001/budgets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "budgets": [{
                "displayName": "Monthly Cap",
                "amount": { "specifiedAmount": { "units": "100", "currencyCode": "USD" } },
                "thresholdRules": [{ "thresholdPercent": 0.5 }, { "thresholdPercent": 0.9 }]
            }]
        })))
        .mount(&server2)
        .await;

    let ctx2 = make_ctx(&server2, Profile::Quick).await;
    let res2 = run_one(&ctx2, "GCP-06").await;
    assert_eq!(res2.status, CheckStatus::Warn);
    assert!(res2.findings[0].detail.contains("100 USD"));
    assert!(res2.findings[0].detail.contains("50%/90%"));
    assert!(res2.findings[0]
        .detail
        .contains("Auto-cap/Kill-switch: NONE"));

    // 3. Budget WITH pubsubTopic -> PASS with Info inventory finding
    let server3 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{"config": {"name": "generativelanguage.googleapis.com"}}]
        })))
        .mount(&server3)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/billingInfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "billingAccountName": "billingAccounts/0001",
            "billingEnabled": true
        })))
        .mount(&server3)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts/0001/budgets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "budgets": [{
                "displayName": "Hard Cap",
                "amount": { "specifiedAmount": { "units": "50", "currencyCode": "USD" } },
                "thresholdRules": [{ "thresholdPercent": 1.0 }],
                "notificationsRule": { "pubsubTopic": "projects/demo-proj/topics/kill-billing" }
            }]
        })))
        .mount(&server3)
        .await;

    let ctx3 = make_ctx(&server3, Profile::Quick).await;
    let res3 = run_one(&ctx3, "GCP-06").await;
    assert_eq!(res3.status, CheckStatus::Pass);
    assert_eq!(res3.findings.len(), 1);
    assert!(res3.findings[0].detail.contains("Pub/Sub configured"));

    // 4. 403 on billingbudgets -> WARN (Medium), NOT silent PASS
    let server4 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{"config": {"name": "generativelanguage.googleapis.com"}}]
        })))
        .mount(&server4)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/billingInfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "billingAccountName": "billingAccounts/0001",
            "billingEnabled": true
        })))
        .mount(&server4)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts/0001/budgets"))
        .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
        .mount(&server4)
        .await;

    let ctx4 = make_ctx(&server4, Profile::Quick).await;
    let res4 = run_one(&ctx4, "GCP-06").await;
    assert_eq!(res4.status, CheckStatus::Warn);
    assert!(res4.findings[0].detail.contains("unverifiable"));
}

#[tokio::test]
async fn test_false_positive_reductions_and_ignore_file() {
    let server = MockServer::start().await;

    // Project number resolution for GCP-06 budgetFilter.projects (must be mounted before make_ctx)
    Mock::given(method("GET"))
        .and(path("/v3/projects/demo-proj"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/123456789012",
            "projectId": "demo-proj"
        })))
        .mount(&server)
        .await;

    // GCP-06: budgetFilter.projects uses projects/{projectNumber} + pubsubTopic -> PASS
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{"config": {"name": "generativelanguage.googleapis.com"}}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/billingInfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "billingAccountName": "billingAccounts/0001",
            "billingEnabled": true
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/billingAccounts/0001/budgets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "budgets": [{
                "displayName": "Project Number Budget",
                "budgetFilter": { "projects": ["projects/123456789012"] },
                "amount": { "specifiedAmount": { "units": "100", "currencyCode": "USD" } },
                "thresholdRules": [{ "thresholdPercent": 0.9 }],
                "notificationsRule": { "pubsubTopic": "projects/demo-proj/topics/kill" }
            }]
        })))
        .mount(&server)
        .await;

    // GCP-02: :getEffectivePolicy returns inherited org policy -> PASS
    Mock::given(method("GET"))
        .and(path_regex(
            r"/v2/projects/demo-proj/policies/.*:getEffectivePolicy",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "spec": { "rules": [{ "enforce": true }] }
        })))
        .mount(&server)
        .await;

    // GCP-22: sslMode=ENCRYPTED_ONLY with requireSsl=false -> PASS
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "name": "modern-sql",
                "settings": {
                    "ipConfiguration": {
                        "requireSsl": false,
                        "sslMode": "ENCRYPTED_ONLY",
                        "authorizedNetworks": []
                    }
                }
            }]
        })))
        .mount(&server)
        .await;

    // GCP-19: MAX_TOKENS=4096 & TOKEN_TTL=3600 ignored, while STRIPE_SECRET=sk_live_abcdefgh1234 flagged
    Mock::given(method("GET"))
        .and(path("/v2/projects/demo-proj/locations/-/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [{
                "name": "projects/demo-proj/locations/us-central1/services/app",
                "template": {
                    "containers": [{
                        "image": "us-docker.pkg.dev/shared-artifacts/team/app:v1",
                        "env": [
                            {"name": "MAX_TOKENS", "value": "4096"},
                            {"name": "TOKEN_TTL", "value": "3600"},
                            {"name": "STRIPE_SECRET", "value": "sk_live_abcdefgh1234"}
                        ]
                    }]
                }
            }]
        })))
        .mount(&server)
        .await;

    // GCP-34: @cloudservices.gserviceaccount.com editor when DM is DISABLED -> PASS
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/services/deploymentmanager.googleapis.com",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": "DISABLED" })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/demo-proj:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bindings": [
                {"role": "roles/editor", "members": ["serviceAccount:123@cloudservices.gserviceaccount.com"]},
                {"role": "roles/owner", "members": ["user:alice@corp.com", "user:charlie@corp.com", "user:bob@subsidiary.com"]}
            ]
        })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Full)
        .await
        .with_trusted_domains(vec!["subsidiary.com".to_string()])
        .with_trusted_registries(vec!["us-docker.pkg.dev/shared-artifacts".to_string()]);

    assert_eq!(run_one(&ctx, "GCP-06").await.status, CheckStatus::Pass);
    assert_eq!(run_one(&ctx, "GCP-02").await.status, CheckStatus::Pass);
    assert_eq!(run_one(&ctx, "GCP-22").await.status, CheckStatus::Pass);
    assert_eq!(run_one(&ctx, "GCP-34").await.status, CheckStatus::Pass);
    assert_eq!(run_one(&ctx, "GCP-04").await.status, CheckStatus::Pass);

    let r14 = run_one(&ctx, "GCP-14").await;
    assert!(!r14
        .findings
        .iter()
        .any(|f| f.title.contains("Untrusted") || f.title.contains("external")));

    let r19 = run_one(&ctx, "GCP-19").await;
    assert_eq!(r19.status, CheckStatus::Fail);
    assert_eq!(r19.findings.len(), 1);
    assert!(r19.findings[0].title.contains("STRIPE_SECRET"));

    // Ignore file suppression test (including expired rule)
    let dir = TempDir::new().unwrap();
    let ignore_path = dir.path().join("ignore.json");
    std::fs::write(
        &ignore_path,
        serde_json::to_string(&json!([
            {
                "check_id": "GCP-19",
                "resource": "projects/demo-proj/locations/us-central1/services/*",
                "reason": "Accepted test",
                "expires": "2099-01-01"
            },
            {
                "check_id": "GCP-14",
                "resource": "*",
                "reason": "Expired rule should not apply",
                "expires": "2020-01-01"
            }
        ]))
        .unwrap(),
    )
    .unwrap();
    let ignore_list = gcpguard::ignore::IgnoreList::load(&ignore_path).unwrap();
    let mut report = run_audit(
        &ctx,
        false,
        &[],
        &["GCP-14".to_string(), "GCP-19".to_string()],
        true,
    )
    .await;
    report.apply_ignore_list(&ignore_list);
    assert_eq!(report.suppressed_findings, 1);
    assert_eq!(
        report
            .results
            .iter()
            .find(|r| r.id == "GCP-19")
            .unwrap()
            .status,
        CheckStatus::Pass
    );
}

#[tokio::test]
async fn test_remediation_safety_and_orgpolicy_v2() {
    let server = MockServer::start().await;

    // GCP-01
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/serviceAccounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accounts": [{"email": "sa@demo-proj.iam.gserviceaccount.com"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"/v1/projects/demo-proj/serviceAccounts/.*/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{"name": "projects/demo-proj/serviceAccounts/sa/keys/k1", "validAfterTime": "2020-01-01T00:00:00Z"}]
        })))
        .mount(&server)
        .await;

    // GCP-02 (404 -> MISSING)
    Mock::given(method("GET"))
        .and(path_regex(
            r"/v2/projects/demo-proj/policies/.*:getEffectivePolicy",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    // GCP-04 (standalone gmail owner)
    Mock::given(method("POST"))
        .and(path("/v3/projects/demo-proj:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bindings": [{"role": "roles/owner", "members": ["user:solo@gmail.com"]}]
        })))
        .mount(&server)
        .await;

    // GCP-13
    Mock::given(method("GET"))
        .and(path("/v2/projects/demo-proj/locations/global/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{"name": "projects/demo-proj/locations/global/keys/k1"}]
        })))
        .mount(&server)
        .await;

    let ctx = make_ctx(&server, Profile::Quick).await;

    let r1 = run_one(&ctx, "GCP-01").await;
    let rem1 = r1.findings[0].remediation.as_deref().unwrap_or("");
    assert!(rem1.contains("keys disable"));
    assert!(!rem1.contains("keys delete"));

    let r2 = run_one(&ctx, "GCP-02").await;
    let rem2 = r2.findings[0].remediation.as_deref().unwrap_or("");
    assert!(rem2.contains("gcloud org-policies set-policy"));
    assert!(rem2.contains("gcloud org-policies reset"));
    assert!(!rem2.contains("enable-enforce"));

    let r4 = run_one(&ctx, "GCP-04").await;
    assert!(r4.findings[0].detail.to_lowercase().contains("lockout"));

    let r13 = run_one(&ctx, "GCP-13").await;
    let rem13 = r13.findings[0].remediation.as_deref().unwrap_or("");
    assert!(rem13.contains("--append"));
    assert!(!rem13.contains("generativelanguage.googleapis.com"));
}
