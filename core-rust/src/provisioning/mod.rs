//! 1-Click Cloudflare Auto-Provisioning Engine (Rust)
//!
//! Invoked by the Desktop/Mobile Setup Wizard with a user-provided
//! Scoped Cloudflare API Token (D1:Edit, Workers Scripts:Edit, Pages:Edit).
//!
//! Workflow:
//!   1. Verify Scoped API Token via Cloudflare `/user/tokens/verify`.
//!   2. Generate CSPRNG (`OsRng`) Ed25519 Master Root Key & API Signing Secret.
//!   3. Persist private secrets ONLY in OS Secure Keystore (never plaintext disk).
//!   4. Create Cloudflare D1 Database via REST API & execute `schema.sql` migration.
//!   5. Seed `company_profile` with the Master Ed25519 Public Key.
//!   6. Push `API_SIGNING_SECRET` to Cloudflare Worker Secrets & create Cloudflare Pages project.

use crate::crypto::{
    keystore::{store_provisioning_secrets, SecureKeystore},
    CryptoError, ProvisioningSecrets,
};
use reqwest::{header, Client};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

#[derive(Debug, Error)]
pub enum ProvisionError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Cloudflare API error: {0}")]
    CloudflareApi(String),
    #[error("Keystore/Crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProvisionRequest {
    pub cf_account_id: String,
    pub cf_api_token: String,
    pub company_name: String,
    pub project_prefix: String,
    pub schema_sql: String,
    pub store_cf_token_in_keystore: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProvisionResult {
    pub company_id: String,
    pub master_ed25519_pubkey_b64: String,
    pub d1_database_id: String,
    pub d1_database_name: String,
    pub worker_name: String,
    pub pages_project_name: String,
}

#[derive(Debug, Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    result: Option<T>,
    errors: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct D1DatabaseResult {
    uuid: String,
    name: String,
}

pub struct CloudflareProvisioner {
    client: Client,
}

impl CloudflareProvisioner {
    pub fn new(scoped_api_token: String) -> Result<Self, ProvisionError> {
        let mut headers = header::HeaderMap::new();
        let auth_val = header::HeaderValue::from_str(&format!("Bearer {}", scoped_api_token))
            .map_err(|e| ProvisionError::CloudflareApi(e.to_string()))?;
        headers.insert(header::AUTHORIZATION, auth_val);
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );

        let client = Client::builder().default_headers(headers).build()?;
        Ok(Self { client })
    }

    /// Execute the full 1-Click BYOC Cloudflare provisioning pipeline.
    pub async fn provision_all(
        &self,
        req: &ProvisionRequest,
        keystore: &dyn SecureKeystore,
    ) -> Result<ProvisionResult, ProvisionError> {
        // Step 1: Verify Cloudflare Scoped Token
        self.verify_token().await?;

        // Step 2: Generate CSPRNG Master Root Key (Ed25519) & API Signing Secret
        let secrets = ProvisioningSecrets::generate();
        let master_pubkey_b64 = secrets.master_public_key_b64();

        // Step 3: Save secrets to OS Secure Keystore (DPAPI / Keychain / Keystore)
        let token_opt = if req.store_cf_token_in_keystore {
            Some(req.cf_api_token.as_str())
        } else {
            None
        };
        store_provisioning_secrets(keystore, &secrets, token_opt)?;

        // Step 4: Create Cloudflare D1 Database
        let d1_name = format!("{}-rmm-db", req.project_prefix);
        let d1 = self.create_d1_database(&req.cf_account_id, &d1_name).await?;

        // Step 5: Run schema.sql migration on D1
        self.execute_d1_sql(&req.cf_account_id, &d1.uuid, &req.schema_sql)
            .await?;

        // Step 6: Seed initial company_profile with Master Ed25519 Public Key
        let company_id = Uuid::new_v4().to_string();
        let seed_sql = "INSERT INTO company_profile (id, company_name, master_ed25519_pubkey) VALUES (?1, ?2, ?3);";
        self.execute_d1_parameterized(
            &req.cf_account_id,
            &d1.uuid,
            seed_sql,
            vec![
                company_id.clone(),
                req.company_name.clone(),
                master_pubkey_b64.clone(),
            ],
        )
        .await?;

        // Step 7: Create Cloudflare Pages Project for Admin Web Dashboard
        let pages_project_name = format!("{}-rmm-admin", req.project_prefix);
        self.create_pages_project(&req.cf_account_id, &pages_project_name)
            .await?;

        // Step 8: Push API_SIGNING_SECRET to Worker (once Worker script is deployed)
        let worker_name = format!("{}-rmm-signaling", req.project_prefix);
        let _ = self
            .put_worker_secret(
                &req.cf_account_id,
                &worker_name,
                "API_SIGNING_SECRET",
                &secrets.api_signing_secret_hex(),
            )
            .await;

        // `secrets` is automatically zeroized from RAM when dropped here.
        Ok(ProvisionResult {
            company_id,
            master_ed25519_pubkey_b64: master_pubkey_b64,
            d1_database_id: d1.uuid,
            d1_database_name: d1.name,
            worker_name,
            pages_project_name,
        })
    }

    async fn verify_token(&self) -> Result<(), ProvisionError> {
        let url = format!("{}/user/tokens/verify", CF_API_BASE);
        let resp: CfEnvelope<serde_json::Value> = self.client.get(url).send().await?.json().await?;
        if !resp.success {
            return Err(ProvisionError::CloudflareApi(format!(
                "Token verification failed: {:?}",
                resp.errors
            )));
        }
        Ok(())
    }

    async fn create_d1_database(
        &self,
        account_id: &str,
        db_name: &str,
    ) -> Result<D1DatabaseResult, ProvisionError> {
        let url = format!("{}/accounts/{}/d1/database", CF_API_BASE, account_id);
        let body = serde_json::json!({ "name": db_name });
        let resp: CfEnvelope<D1DatabaseResult> =
            self.client.post(url).json(&body).send().await?.json().await?;
        if !resp.success {
            return Err(ProvisionError::CloudflareApi(format!(
                "Create D1 failed: {:?}",
                resp.errors
            )));
        }
        resp.result
            .ok_or_else(|| ProvisionError::CloudflareApi("Missing D1 result".into()))
    }

    async fn execute_d1_sql(
        &self,
        account_id: &str,
        db_id: &str,
        sql: &str,
    ) -> Result<(), ProvisionError> {
        let url = format!(
            "{}/accounts/{}/d1/database/{}/query",
            CF_API_BASE, account_id, db_id
        );
        let body = serde_json::json!({ "sql": sql });
        let resp: CfEnvelope<serde_json::Value> =
            self.client.post(url).json(&body).send().await?.json().await?;
        if !resp.success {
            return Err(ProvisionError::CloudflareApi(format!(
                "D1 schema migration failed: {:?}",
                resp.errors
            )));
        }
        Ok(())
    }

    async fn execute_d1_parameterized(
        &self,
        account_id: &str,
        db_id: &str,
        sql: &str,
        params: Vec<String>,
    ) -> Result<(), ProvisionError> {
        let url = format!(
            "{}/accounts/{}/d1/database/{}/query",
            CF_API_BASE, account_id, db_id
        );
        let body = serde_json::json!({ "sql": sql, "params": params });
        let resp: CfEnvelope<serde_json::Value> =
            self.client.post(url).json(&body).send().await?.json().await?;
        if !resp.success {
            return Err(ProvisionError::CloudflareApi(format!(
                "D1 parameterized query failed: {:?}",
                resp.errors
            )));
        }
        Ok(())
    }

    async fn create_pages_project(
        &self,
        account_id: &str,
        project_name: &str,
    ) -> Result<(), ProvisionError> {
        let url = format!("{}/accounts/{}/pages/projects", CF_API_BASE, account_id);
        let body = serde_json::json!({
            "name": project_name,
            "production_branch": "main"
        });
        let resp: CfEnvelope<serde_json::Value> =
            self.client.post(url).json(&body).send().await?.json().await?;
        if !resp.success {
            return Err(ProvisionError::CloudflareApi(format!(
                "Create Pages project failed: {:?}",
                resp.errors
            )));
        }
        Ok(())
    }

    async fn put_worker_secret(
        &self,
        account_id: &str,
        worker_name: &str,
        secret_name: &str,
        secret_value: &str,
    ) -> Result<(), ProvisionError> {
        let url = format!(
            "{}/accounts/{}/workers/scripts/{}/secrets",
            CF_API_BASE, account_id, worker_name
        );
        let body = serde_json::json!({
            "name": secret_name,
            "text": secret_value,
            "type": "secret_text"
        });
        let resp: CfEnvelope<serde_json::Value> =
            self.client.put(url).json(&body).send().await?.json().await?;
        if !resp.success {
            return Err(ProvisionError::CloudflareApi(format!(
                "Put Worker secret failed: {:?}",
                resp.errors
            )));
        }
        Ok(())
    }
}
