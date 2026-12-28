//! CloudKit CKCode & CKDatabase HTTPS transport (`ckAppInit`, Cuttlefish RPCs,
//! CKKS record sync/save/delete, and zone sync/retrieve).

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use icp_proto::ckks::{
    FIELD_RECORD_DELETE, FIELD_RECORD_SAVE, FIELD_RETRIEVE_CHANGES, OP_TYPE_RECORD_DELETE,
    OP_TYPE_RECORD_RETRIEVE_CHANGES, OP_TYPE_RECORD_SAVE,
};
use icp_proto::cloudkit::{
    CUTTLEFISH_BUNDLE, CUTTLEFISH_CONTAINER, CUTTLEFISH_SERVICE, CloudKitResult, DB_PRIVATE,
    DeviceConfig, ENV_PRODUCTION, FIELD_FUNCTION_INVOKE, FIELD_ZONE_RETRIEVE_CHANGES,
    ISOLATION_ZONE, OP_TYPE_FUNCTION_INVOKE, OP_TYPE_ZONE_RETRIEVE_CHANGES, SECURITYD_BUNDLE,
    build_header, build_request_operation, delimit, gzip_compress, maybe_gunzip,
    parse_response_operation, undelimit,
};
use icp_proto::codec::Writer;
use icp_proto::cuttlefish::encode_function_invoke_request;
use rand::RngCore;
use reqwest::Client;
use serde_json::Value;

use crate::anisette::AnisetteClient;
use crate::apple_tls::build_apple_client;
use crate::gsa::to_header_map;
use crate::{ClientError, Result};

pub const DEFAULT_GATEWAY: &str = "https://gateway.icloud.com";
pub const CK_SERVICE_IDENTITY: &str =
    "com.apple.cloudkit.CloudKitDaemon/1970 (com.apple.cloudd/1970)";

pub const OP_TYPE_ZONE_RETRIEVE: u64 = 201;
pub const FIELD_ZONE_RETRIEVE: u32 = 201;

fn random_op_id() -> String {
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode_upper(b)
}

fn container_headers(
    bundle: &str,
    container: &str,
    mme_client_info: &str,
    database_scope: &str,
) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("accept".into(), "application/x-protobuf".into());
    h.insert("accept-encoding".into(), "gzip".into());
    h.insert("accept-language".into(), "en-US,en;q=0.9".into());
    h.insert("cache-control".into(), "no-transform".into());
    h.insert("content-encoding".into(), "gzip".into());
    h.insert(
        "content-type".into(),
        "application/x-protobuf; desc=\"https://gateway.icloud.com:443/static/protobuf/CloudDB/CloudDBClient.desc\"; messageType=RequestOperation; delimited=true".into(),
    );
    h.insert("user-agent".into(), "CloudKit/1970 (19H384)".into());
    h.insert("x-apple-c2-metric-triggers".into(), "0".into());
    h.insert("x-apple-operation-group-id".into(), random_op_id());
    h.insert("x-apple-operation-id".into(), random_op_id());
    h.insert(
        "x-apple-request-uuid".into(),
        uuid::Uuid::new_v4().to_string().to_uppercase(),
    );
    h.insert("x-cloudkit-bundleid".into(), bundle.into());
    h.insert("x-cloudkit-containerid".into(), container.into());
    h.insert("x-cloudkit-databasescope".into(), database_scope.into());
    h.insert("x-cloudkit-duetpreclearedmode".into(), "None".into());
    h.insert("x-cloudkit-environment".into(), "Production".into());
    h.insert("x-mme-client-info".into(), mme_client_info.into());
    h
}

/// Perform `ckAppInit` to resolve the per-container `cloudKitUserId`.
pub async fn ck_app_init(
    container: &str,
    bundle: &str,
    dsid: &str,
    mme_token: &str,
    anisette: &AnisetteClient,
) -> Result<String> {
    ck_app_init_at(DEFAULT_GATEWAY, container, bundle, dsid, mme_token, anisette).await
}

pub async fn ck_app_init_at(
    gateway: &str,
    container: &str,
    bundle: &str,
    dsid: &str,
    mme_token: &str,
    anisette: &AnisetteClient,
) -> Result<String> {
    let mci = anisette.service_client_info(CK_SERVICE_IDENTITY).await?;
    let mut h = container_headers(bundle, container, &mci, "Private");
    h.insert(
        "Authorization".into(),
        format!("Basic {}", B64.encode(format!("{dsid}:{mme_token}"))),
    );
    for (k, v) in anisette.headers().await? {
        h.insert(k, v);
    }

    let client = build_apple_client(30)?;
    let url = format!("{}/setup/setup/ck/v1/ckAppInit", gateway.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .query(&[("container", container)])
        .headers(to_header_map(&h)?)
        .body("")
        .send()
        .await?;

    let status = resp.status().as_u16();
    let retry_after = parse_retry_after(&resp);
    if status == 401 {
        return Err(ClientError::AuthExpired(
            "ckAppInit rejected mmeAuthToken (HTTP 401)".into(),
        ));
    }
    if status == 429 || status >= 500 {
        return Err(ClientError::CloudKit {
            message: format!("ckAppInit HTTP {status}"),
            code: None,
            http_status: Some(status),
            retry_after,
        });
    }

    let data: Value = resp.json().await?;
    data.get("cloudKitUserId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ClientError::CloudKit {
            message: "ckAppInit missing cloudKitUserId".into(),
            code: None,
            http_status: Some(status),
            retry_after: None,
        })
}

pub struct CloudKitTransport<'a> {
    http: Client,
    gateway: String,
    ck_token: String,
    user_id: String,
    device: DeviceConfig,
    anisette: &'a AnisetteClient,
    container: String,
}

impl<'a> CloudKitTransport<'a> {
    pub fn new(
        ck_token: impl Into<String>,
        user_id: impl Into<String>,
        device: DeviceConfig,
        anisette: &'a AnisetteClient,
    ) -> Result<Self> {
        Self::with_container_and_gateway(
            ck_token,
            user_id,
            device,
            anisette,
            CUTTLEFISH_CONTAINER,
            DEFAULT_GATEWAY,
        )
    }

    pub fn with_container(
        ck_token: impl Into<String>,
        user_id: impl Into<String>,
        device: DeviceConfig,
        anisette: &'a AnisetteClient,
        container: impl Into<String>,
    ) -> Result<Self> {
        Self::with_container_and_gateway(
            ck_token,
            user_id,
            device,
            anisette,
            container,
            DEFAULT_GATEWAY,
        )
    }

    pub fn with_container_and_gateway(
        ck_token: impl Into<String>,
        user_id: impl Into<String>,
        device: DeviceConfig,
        anisette: &'a AnisetteClient,
        container: impl Into<String>,
        gateway: impl Into<String>,
    ) -> Result<Self> {
        Ok(Self {
            http: build_apple_client(30)?,
            gateway: gateway.into().trim_end_matches('/').to_string(),
            ck_token: ck_token.into(),
            user_id: user_id.into(),
            device,
            anisette,
            container: container.into(),
        })
    }

    async fn build_headers(
        &self,
        bundle: &str,
        routing_hint: Option<&str>,
        database_scope: &str,
    ) -> Result<BTreeMap<String, String>> {
        let mci = self.anisette.service_client_info(CK_SERVICE_IDENTITY).await?;
        let mut h = container_headers(bundle, &self.container, &mci, database_scope);
        h.insert("x-cloudkit-userid".into(), self.user_id.clone());
        h.insert("x-cloudkit-authtoken".into(), self.ck_token.clone());
        if let Some(hint) = routing_hint {
            h.insert("x-cloudkit-functionroutinghint".into(), hint.into());
        }
        for (k, v) in self.anisette.headers().await? {
            h.insert(k, v);
        }
        Ok(h)
    }

    pub async fn perform(
        &self,
        path: &str,
        op_type: u64,
        request_field: u32,
        request_bytes: &[u8],
        bundle: &str,
        routing_hint: Option<&str>,
        database_scope: &str,
        database: u64,
    ) -> Result<CloudKitResult> {
        let header = build_header(
            &self.device,
            &self.container,
            bundle,
            ENV_PRODUCTION,
            database,
            ISOLATION_ZONE,
        );
        let op_uuid = uuid::Uuid::new_v4().to_string().to_uppercase();
        let req = build_request_operation(&header, op_type, request_field, request_bytes, Some(&op_uuid));
        let body = gzip_compress(&delimit(&req))?;
        let headers = self.build_headers(bundle, routing_hint, database_scope).await?;
        let url = format!("{}{path}", self.gateway);

        let resp = self
            .http
            .post(&url)
            .headers(to_header_map(&headers)?)
            .body(body)
            .send()
            .await?;

        let status = resp.status().as_u16();
        let retry_after = parse_retry_after(&resp);
        if status == 401 {
            return Err(ClientError::AuthExpired(format!(
                "CloudKit {path} returned HTTP 401"
            )));
        }
        if status == 429 || status >= 500 {
            return Err(ClientError::CloudKit {
                message: format!("{path}: HTTP {status} (throttled or unavailable)"),
                code: None,
                http_status: Some(status),
                retry_after,
            });
        }

        let raw_bytes = resp.bytes().await?;
        let uncompressed = maybe_gunzip(&raw_bytes)?;
        let messages = undelimit(&uncompressed)?;
        let first_msg = messages.first().ok_or_else(|| ClientError::CloudKit {
            message: format!("empty CloudKit response from {path} (HTTP {status})"),
            code: None,
            http_status: Some(status),
            retry_after: None,
        })?;
        let result = parse_response_operation(first_msg)?;
        if !result.ok() {
            return Err(ClientError::CloudKit {
                message: format!(
                    "CloudKit operation failed: {}",
                    result
                        .error_description
                        .as_deref()
                        .unwrap_or("unknown")
                ),
                code: Some(result.code),
                http_status: Some(status),
                retry_after: None,
            });
        }
        Ok(result)
    }

    /// CKCode function invoke (Cuttlefish RPC).
    pub async fn invoke(&self, op_name: &str, parameters: &[u8]) -> Result<CloudKitResult> {
        let fir = encode_function_invoke_request(CUTTLEFISH_SERVICE, op_name, parameters);
        let hint = format!("{CUTTLEFISH_SERVICE}/{op_name}");
        self.perform(
            "/ckcoderouter/api/client/code/invoke",
            OP_TYPE_FUNCTION_INVOKE,
            FIELD_FUNCTION_INVOKE,
            &fir,
            CUTTLEFISH_BUNDLE,
            Some(&hint),
            "Private",
            DB_PRIVATE,
        )
        .await
    }

    /// Fetch changed records in a zone (`record/sync`).
    pub async fn fetch_records(
        &self,
        zone_request_bytes: &[u8],
        bundle: &str,
    ) -> Result<Vec<u8>> {
        let res = self
            .perform(
                "/ckdatabase/api/client/record/sync",
                OP_TYPE_RECORD_RETRIEVE_CHANGES,
                FIELD_RETRIEVE_CHANGES,
                zone_request_bytes,
                bundle,
                None,
                "Private",
                DB_PRIVATE,
            )
            .await?;
        Ok(res.field(FIELD_RETRIEVE_CHANGES).unwrap_or(&[]).to_vec())
    }

    /// Convenience wrapper using `com.apple.securityd` bundle for CKKS zones.
    pub async fn fetch_ckks_records(&self, zone_request_bytes: &[u8]) -> Result<Vec<u8>> {
        self.fetch_records(zone_request_bytes, SECURITYD_BUNDLE).await
    }

    /// Enumerate changed zones (`zone/sync`).
    pub async fn fetch_zone_changes(
        &self,
        continuation: Option<&[u8]>,
        bundle: &str,
    ) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        if let Some(tok) = continuation {
            w = w.bytes(1, tok);
        }
        let res = self
            .perform(
                "/ckdatabase/api/client/zone/sync",
                OP_TYPE_ZONE_RETRIEVE_CHANGES,
                FIELD_ZONE_RETRIEVE_CHANGES,
                &w.finish(),
                bundle,
                None,
                "Private",
                DB_PRIVATE,
            )
            .await?;
        Ok(res.field(FIELD_ZONE_RETRIEVE_CHANGES).unwrap_or(&[]).to_vec())
    }

    /// Retrieve zone protection metadata (`zone/retrieve`).
    pub async fn fetch_zone(&self, zone_raw: &[u8], bundle: &str) -> Result<Vec<u8>> {
        let req = Writer::new().bytes(1, zone_raw).finish();
        let res = self
            .perform(
                "/ckdatabase/api/client/zone/retrieve",
                OP_TYPE_ZONE_RETRIEVE,
                FIELD_ZONE_RETRIEVE,
                &req,
                bundle,
                None,
                "Private",
                DB_PRIVATE,
            )
            .await?;
        Ok(res.field(FIELD_ZONE_RETRIEVE).unwrap_or(&[]).to_vec())
    }

    /// Save (create/update) a single CKKS record (`record/save`, op 210).
    pub async fn save_record(&self, save_request_bytes: &[u8]) -> Result<Vec<u8>> {
        let res = self
            .perform(
                "/ckdatabase/api/client/record/save",
                OP_TYPE_RECORD_SAVE,
                FIELD_RECORD_SAVE,
                save_request_bytes,
                SECURITYD_BUNDLE,
                None,
                "Private",
                DB_PRIVATE,
            )
            .await?;
        Ok(res.field(FIELD_RECORD_SAVE).unwrap_or(&[]).to_vec())
    }

    /// Delete a single CKKS record (`record/delete`, op 214).
    pub async fn delete_record(&self, delete_request_bytes: &[u8]) -> Result<CloudKitResult> {
        self.perform(
            "/ckdatabase/api/client/record/delete",
            OP_TYPE_RECORD_DELETE,
            FIELD_RECORD_DELETE,
            delete_request_bytes,
            SECURITYD_BUNDLE,
            None,
            "Private",
            DB_PRIVATE,
        )
        .await
    }
}

fn parse_retry_after(resp: &reqwest::Response) -> Option<f64> {
    resp.headers()
        .get("Retry-After")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<f64>().ok())
}
