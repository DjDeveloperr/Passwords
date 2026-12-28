//! Minimal `NSKeyedArchiver` binary-plist object graph expander.
//!
//! Resolves `plist::Uid` references and unwraps Foundation container objects
//! (`NS.data`, `NS.string`, `NS.objects`) into plain `plist::Value` trees.

use plist::{Dictionary, Value};

use crate::{ProtoError, Result};

pub fn expand(data: &[u8]) -> Result<Value> {
    let root: Value = plist::from_bytes(data).map_err(|e| ProtoError::Plist(e.to_string()))?;
    let dict = root
        .as_dictionary()
        .ok_or_else(|| ProtoError::Plist("NSKeyedArchiver root is not a dictionary".into()))?;
    let objects = dict
        .get("$objects")
        .and_then(Value::as_array)
        .ok_or_else(|| ProtoError::Plist("missing $objects array".into()))?;
    let top = dict
        .get("$top")
        .ok_or_else(|| ProtoError::Plist("missing $top entry".into()))?;

    let target = top
        .as_dictionary()
        .and_then(|t| t.get("root"))
        .unwrap_or(top);

    resolve(target, objects, 0)
}

fn resolve(node: &Value, objects: &[Value], depth: usize) -> Result<Value> {
    if depth > 64 {
        return Err(ProtoError::Plist("NSKeyedArchiver cycle or depth limit".into()));
    }
    match node {
        Value::Uid(uid) => {
            let idx = uid.get() as usize;
            let obj = objects
                .get(idx)
                .ok_or_else(|| ProtoError::Plist(format!("UID {idx} out of bounds")))?;
            resolve(obj, objects, depth + 1)
        }
        Value::String(s) if s == "$null" => Ok(Value::String(String::new())),
        Value::Dictionary(map) => {
            let is_object = map.contains_key("$class");
            let mut out = Dictionary::new();
            for (k, v) in map {
                if k.starts_with('$') {
                    continue;
                }
                if let Value::String(s) = v
                    && s == "$null"
                {
                    continue;
                }
                if let Value::Uid(uid) = v
                    && let Some(Value::String(s)) = objects.get(uid.get() as usize)
                    && s == "$null"
                {
                    continue;
                }
                out.insert(k.clone(), resolve(v, objects, depth + 1)?);
            }
            if is_object {
                if let Some(d) = out.remove("NS.data") {
                    return Ok(d);
                }
                if let Some(s) = out.remove("NS.string") {
                    return Ok(s);
                }
                if let Some(a) = out.remove("NS.objects") {
                    return Ok(a);
                }
            }
            Ok(Value::Dictionary(out))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                out.push(resolve(v, objects, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}
