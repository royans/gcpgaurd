use crate::model::{Finding, Severity};

#[derive(Debug, Clone)]
pub struct RiskAssessment {
    pub score: u8,
    pub priority: &'static str,
    pub needs_investigation: bool,
    pub investigation_hint: Option<&'static str>,
}

pub fn score_finding(check_id: &str, finding: &Finding, has_org: bool) -> RiskAssessment {
    let title_lower = finding.title.to_lowercase();

    // Active compromise / IOC hits are always P0 (100)
    if title_lower.contains("ioc") || title_lower.contains("proxy/relay") {
        return RiskAssessment {
            score: 100,
            priority: "P0",
            needs_investigation: false,
            investigation_hint: None,
        };
    }

    match check_id {
        // Public secrets, Cloud SQL 0.0.0.0/0, open firewall management/DB ports
        "GCP-24" | "GCP-27" => RiskAssessment {
            score: 95,
            priority: "P0",
            needs_investigation: false,
            investigation_hint: None,
        },
        "GCP-22" if title_lower.contains("0.0.0.0/0") => RiskAssessment {
            score: 95,
            priority: "P0",
            needs_investigation: false,
            investigation_hint: None,
        },
        // Plaintext secrets & unconditioned WIF & GCP->Workspace DWD pivot
        "GCP-19" | "GCP-25" | "GCP-28" | "GWS-07" => RiskAssessment {
            score: 92,
            priority: "P0",
            needs_investigation: false,
            investigation_hint: None,
        },
        // Custom IAM role privesc & active GCS HMAC keys
        "GCP-31" | "GCP-36" => RiskAssessment {
            score: 88,
            priority: "P1",
            needs_investigation: true,
            investigation_hint: Some(
                "Verify which principals hold this custom role or HMAC key and rotate/remove if unused.",
            ),
        },
        // Cloud Scheduler, API Gateway, Deployment Manager, Cloud Workflows SA abuse
        "GCP-32" | "GCP-33" | "GCP-34" | "GCP-35" => RiskAssessment {
            score: 82,
            priority: "P1",
            needs_investigation: true,
            investigation_hint: Some(
                "Replace default Compute/App Engine SAs with a dedicated least-privilege service account.",
            ),
        },
        // Public exposure (may be intentional CDN / open data -> needs investigation)
        "GCP-03" | "GCP-22" | "GCP-26" | "GCP-29" => RiskAssessment {
            score: 90,
            priority: "P0",
            needs_investigation: true,
            investigation_hint: Some(
                "Verify whether this resource is intentionally public (e.g. CDN/open data) or exposes private data.",
            ),
        },
        // Active SA JSON keys
        "GCP-01" => {
            let score = if finding.severity == Severity::Critical {
                88
            } else {
                80
            };
            let detail_lower = finding.detail.to_lowercase();
            let hint = if detail_lower.contains("never in last 90d")
                && detail_lower.contains("no audit log activity")
            {
                "Dormant key (no auth in 90d, no logs in 30d) — low blast radius to delete; verify no infrequent batch job uses it."
            } else {
                "Check SA IAM roles and usage context above before deleting to avoid breaking live workloads."
            };
            RiskAssessment {
                score,
                priority: "P1",
                needs_investigation: true,
                investigation_hint: Some(hint),
            }
        }
        // 7-day abuse triage & behavioral drift
        "GCP-12" | "GCP-17" | "GWS-06" => RiskAssessment {
            score: 85,
            priority: "P1",
            needs_investigation: true,
            investigation_hint: Some(
                "Confirm with the actor whether this control-plane action or login was an authorized change.",
            ),
        },
        // Personal @gmail.com & external principals (context-aware: org vs standalone)
        "GCP-04" => {
            if has_org || !title_lower.contains("@gmail.com") {
                RiskAssessment {
                    score: 85,
                    priority: "P1",
                    needs_investigation: true,
                    investigation_hint: Some(
                        "Verify whether this external/personal principal is an authorized contractor or should be replaced by a corporate group.",
                    ),
                }
            } else {
                RiskAssessment {
                    score: 35,
                    priority: "P3",
                    needs_investigation: true,
                    investigation_hint: Some(
                        "Standalone project without a GCP Organization — expected for personal accounts; migrate to Cloud Identity if used for business.",
                    ),
                }
            }
        }
        // Gemini / AI & High-Spend APIs + Billing Guardrails
        "GCP-06" => match finding.severity {
            Severity::High => RiskAssessment {
                score: 84,
                priority: "P1",
                needs_investigation: false,
                investigation_hint: None,
            },
            Severity::Medium => RiskAssessment {
                score: 62,
                priority: "P2",
                needs_investigation: true,
                investigation_hint: Some(
                    "GCP billing budgets only send alerts by default; add a Pub/Sub kill-switch or Service Usage quota caps to hard-limit spend.",
                ),
            },
            _ => RiskAssessment {
                score: 25,
                priority: "P3",
                needs_investigation: false,
                investigation_hint: None,
            },
        },
        "GCP-05" | "GCP-08" | "GCP-13" | "GCP-16" | "GCP-20" | "GCP-23" | "GWS-01" | "GWS-02"
        | "GWS-04" | "GWS-05" => RiskAssessment {
            score: 78,
            priority: "P1",
            needs_investigation: true,
            investigation_hint: Some(
                "Review attached permissions/scopes and confirm workload or admin requirements before restricting.",
            ),
        },
        // Baseline diff & untrusted Cloud Run images
        "GCP-14" if finding.severity >= Severity::High => RiskAssessment {
            score: 76,
            priority: "P1",
            needs_investigation: true,
            investigation_hint: Some(
                "Confirm the container image is from a trusted source and mirror it to Artifact Registry.",
            ),
        },
        "GCP-18" => RiskAssessment {
            score: 70,
            priority: "P2",
            needs_investigation: true,
            investigation_hint: Some(
                "Confirm whether this net-new resource/binding was part of a planned deployment.",
            ),
        },
        // Defense-in-depth & hardening
        _ => {
            let (score, priority) = match finding.severity {
                Severity::Critical => (85, "P1"),
                Severity::High => (70, "P2"),
                Severity::Medium => (55, "P2"),
                Severity::Low | Severity::Info => (35, "P3"),
            };
            RiskAssessment {
                score,
                priority,
                needs_investigation: true,
                investigation_hint: Some(
                    "Evaluate workload compatibility before applying hardening changes.",
                ),
            }
        }
    }
}
