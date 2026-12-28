//! iCloud `loginDelegates` (PET -> `mmeAuthToken`) and `get_account_settings`.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use icp_vault::store::{DeviceIdentity, Session};
use plist::{Dictionary, Value as PlistValue};
use serde_json::{Map, Value, json};

use crate::anisette::AnisetteClient;
use crate::apple_tls::build_apple_client;
use crate::gsa::to_header_map;
use crate::{ClientError, Result};

pub const LOGIN_DELEGATES_URL: &str = "https://setup.icloud.com/setup/iosbuddy/loginDelegates";
pub const ACCOUNT_SETTINGS_URL: &str = "https://setup.icloud.com/setup/get_account_settings";
pub const ICLOUD_USER_AGENT: &str = "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0";
pub const ICLOUD_SERVICE_IDENTITY: &str = "com.apple.AOSKit/282 (com.apple.accountsd/113)";

#[derive(Debug, Clone)]
pub struct MobileMeLogin {
    pub dsid: String,
    pub mme_auth_token: String,
    pub service_data: Dictionary,
    pub raw: Dictionary,
}

fn basic_auth(user: &str, secret: &str) -> String {
    format!("Basic {}", B64.encode(format!("{user}:{secret}")))
}

/// Exchange a fresh GSA PET for the persistent `mmeAuthToken` + `cloudKitToken`.
pub async fn login_mobileme(
    username: &str,
    pet: &str,
    adsid: &str,
    client_id: &str,
    device: &DeviceIdentity,
    anisette: &AnisetteClient,
) -> Result<MobileMeLogin> {
    login_mobileme_at(
        LOGIN_DELEGATES_URL,
        username,
        pet,
        adsid,
        client_id,
        device,
        anisette,
    )
    .await
}

pub async fn login_mobileme_at(
    url: &str,
    username: &str,
    pet: &str,
    adsid: &str,
    client_id: &str,
    device: &DeviceIdentity,
    anisette: &AnisetteClient,
) -> Result<MobileMeLogin> {
    let mut delegates = Dictionary::new();
    delegates.insert(
        "com.apple.mobileme".into(),
        PlistValue::Dictionary(Dictionary::new()),
    );
    let mut root = Dictionary::new();
    root.insert("apple-id".into(), PlistValue::String(username.to_string()));
    root.insert("delegates".into(), PlistValue::Dictionary(delegates));
    root.insert("password".into(), PlistValue::String(pet.to_string()));
    root.insert("client-id".into(), PlistValue::String(client_id.to_string()));

    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, &PlistValue::Dictionary(root))?;

    let mut hdrs = anisette.identity_headers(device).await?;
    hdrs.insert("X-Apple-ADSID".into(), adsid.to_string());
    hdrs.insert("User-Agent".into(), ICLOUD_USER_AGENT.into());
    hdrs.insert(
        "X-Mme-Client-Info".into(),
        anisette.service_client_info(ICLOUD_SERVICE_IDENTITY).await?,
    );
    hdrs.insert("Accept".into(), "*/*".into());
    hdrs.insert("Authorization".into(), basic_auth(username, pet));

    let client = build_apple_client(20)?;
    let resp = client
        .post(url)
        .headers(to_header_map(&hdrs)?)
        .body(body)
        .send()
        .await?;
    let bytes = resp.bytes().await?;
    let data = plist::from_bytes::<PlistValue>(&bytes)?
        .into_dictionary()
        .ok_or_else(|| ClientError::ICloud {
            message: "loginDelegates did not return a plist dictionary".into(),
            http_status: None,
            retry_after: None,
        })?;

    let mm = data
        .get("delegates")
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("com.apple.mobileme"))
        .and_then(|v| v.as_dictionary())
        .cloned()
        .unwrap_or_default();

    let status = mm
        .get("status")
        .or_else(|| data.get("status"))
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if status != 0 {
        let msg = mm
            .get("status-message")
            .or_else(|| data.get("status-message"))
            .and_then(|v| v.as_string())
            .unwrap_or("unknown error");
        return Err(ClientError::ICloud {
            message: format!("loginDelegates status {status}: {msg}"),
            http_status: None,
            retry_after: None,
        });
    }

    let service_data = mm
        .get("service-data")
        .and_then(|v| v.as_dictionary())
        .cloned()
        .unwrap_or_default();
    let dsid = data
        .get("dsid")
        .or_else(|| {
            service_data
                .get("appleAccountInfo")
                .and_then(|v| v.as_dictionary())
                .and_then(|a| a.get("dsid"))
        })
        .map(plist_val_to_string)
        .unwrap_or_default();
    let token = service_data
        .get("tokens")
        .and_then(|v| v.as_dictionary())
        .and_then(|t| t.get("mmeAuthToken"))
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();

    Ok(MobileMeLogin {
        dsid,
        mme_auth_token: token,
        service_data,
        raw: data,
    })
}

/// Fetch account settings (`webservices` + `tokens`) using the stored `mmeAuthToken`.
pub async fn fetch_account_settings(
    session: &Session,
    device: &DeviceIdentity,
    anisette: &AnisetteClient,
) -> Result<Dictionary> {
    fetch_account_settings_at(ACCOUNT_SETTINGS_URL, session, device, anisette).await
}

pub async fn fetch_account_settings_at(
    url: &str,
    session: &Session,
    device: &DeviceIdentity,
    anisette: &AnisetteClient,
) -> Result<Dictionary> {
    let mme = session
        .mme
        .as_ref()
        .and_then(|v| v.as_object())
        .ok_or_else(|| ClientError::ICloud {
            message: "no mme section in session; run login first".into(),
            http_status: None,
            retry_after: None,
        })?;
    let dsid = mme
        .get("dsid")
        .and_then(json_val_to_string)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ClientError::ICloud {
            message: "missing mme.dsid in session".into(),
            http_status: None,
            retry_after: None,
        })?;
    let token = mme
        .get("mmeAuthToken")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ClientError::ICloud {
            message: "missing mme.mmeAuthToken in session".into(),
            http_status: None,
            retry_after: None,
        })?;

    let mut hdrs = anisette.identity_headers(device).await?;
    hdrs.insert("Authorization".into(), basic_auth(&dsid, token));
    hdrs.insert(
        "X-Mme-Client-Info".into(),
        anisette.service_client_info(ICLOUD_SERVICE_IDENTITY).await?,
    );
    hdrs.insert("User-Agent".into(), ICLOUD_USER_AGENT.into());
    hdrs.insert("Accept".into(), "*/*".into());

    let client = build_apple_client(20)?;
    let resp = client
        .post(url)
        .headers(to_header_map(&hdrs)?)
        .body("")
        .send()
        .await?;
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get("Retry-After")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<f64>().ok());

    if status.as_u16() == 401 {
        return Err(ClientError::AuthExpired(
            "get_account_settings rejected mmeAuthToken (HTTP 401)".into(),
        ));
    }
    if status.as_u16() == 429 || status.is_server_error() {
        return Err(ClientError::ICloud {
            message: format!("account settings HTTP {} (throttled/unavailable)", status.as_u16()),
            http_status: Some(status.as_u16()),
            retry_after,
        });
    }

    let bytes = resp.bytes().await?;
    let dict = plist::from_bytes::<PlistValue>(&bytes)?
        .into_dictionary()
        .ok_or_else(|| ClientError::ICloud {
            message: format!("unreadable account settings response (HTTP {status})"),
            http_status: Some(status.as_u16()),
            retry_after: None,
        })?;
    Ok(dict)
}

/// Extract the flattened `webservices` map (`{name: {"url": ..., "status": ...}}`).
pub fn extract_webservices(settings: &Dictionary) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();

    if let Some(ws) = settings.get("webservices").and_then(|v| v.as_dictionary()) {
        for (name, val) in ws {
            if let Some(d) = val.as_dictionary() {
                if let Some(url) = d.get("url").and_then(|v| v.as_string()) {
                    let status = d.get("status").and_then(|v| v.as_string());
                    out.insert(name.clone(), json!({ "url": url, "status": status }));
                }
            }
        }
    }

    let alt_keys = ["url", "escrowProxyUrl", "configURL", "wsUrl"];
    if let Some(mm) = settings
        .get("com.apple.mobileme")
        .and_then(|v| v.as_dictionary())
    {
        for (name, val) in mm {
            let Some(d) = val.as_dictionary() else {
                continue;
            };
            let Some(url) = alt_keys
                .iter()
                .find_map(|k| d.get(*k).and_then(|v| v.as_string()))
            else {
                continue;
            };
            let mut obj = Map::new();
            obj.insert("url".into(), Value::String(url.to_string()));
            if let Some(st) = d.get("status").and_then(|v| v.as_string()) {
                obj.insert("status".into(), Value::String(st.to_string()));
            }
            if let Some(ep) = d.get("escrowProxyUrl").and_then(|v| v.as_string()) {
                obj.insert("escrowProxyUrl".into(), Value::String(ep.to_string()));
            }
            let entry = Value::Object(obj);
            out.entry(name.clone()).or_insert_with(|| entry.clone());
            if let Some(short) = name.rsplit('.').next() {
                out.entry(short.to_ascii_lowercase()).or_insert(entry);
            }
        }
    }

    out
}

/// Convert a `plist::Value` to a `serde_json::Value` (base64-encoding binary data).
pub fn plist_to_json(val: &PlistValue) -> Value {
    match val {
        PlistValue::Array(arr) => Value::Array(arr.iter().map(plist_to_json).collect()),
        PlistValue::Dictionary(dict) => {
            let mut m = Map::new();
            for (k, v) in dict {
                m.insert(k.clone(), plist_to_json(v));
            }
            Value::Object(m)
        }
        PlistValue::Boolean(b) => Value::Bool(*b),
        PlistValue::Data(b) => Value::String(B64.encode(b)),
        PlistValue::Date(d) => Value::String(d.to_xml_format()),
        PlistValue::Real(f) => json!(f),
        PlistValue::Integer(i) => {
            if let Some(s) = i.as_signed() {
                json!(s)
            } else if let Some(u) = i.as_unsigned() {
                json!(u)
            } else {
                Value::Null
            }
        }
        PlistValue::String(s) => Value::String(s.clone()),
        PlistValue::Uid(u) => json!(u.get()),
        _ => Value::Null,
    }
}

fn plist_val_to_string(v: &PlistValue) -> String {
    match v {
        PlistValue::String(s) => s.clone(),
        PlistValue::Integer(i) => i
            .as_signed()
            .map(|n| n.to_string())
            .or_else(|| i.as_unsigned().map(|n| n.to_string()))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

pub(crate) fn json_val_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
