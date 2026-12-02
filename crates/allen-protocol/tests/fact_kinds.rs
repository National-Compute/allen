//! Wire schema and fact-kind closed-set checks for `allen-protocol`.

#![cfg(feature = "schemars")]

use allen_protocol::contracts::{Fact, FactKind, wire_schema};
use allen_protocol::protocol::{
    ProtocolSchema, Request, Response, protocol_schema, protocol_schema_for,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum CustomExtRequest {
    GetStatus { project_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum CustomExtResponse {
    Status { ready: bool },
}

fn is_valid_ts_ident(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn assert_clean_schema_defs(schema_json: &serde_json::Value) {
    assert_eq!(schema_json["title"], "ProtocolSchema");
    let defs = schema_json["$defs"]
        .as_object()
        .expect("ProtocolSchema emits $defs");
    assert!(defs.contains_key("Request"));
    assert!(defs.contains_key("Response"));
    for key in defs.keys() {
        assert!(
            is_valid_ts_ident(key),
            "invalid $defs identifier key for TS codegen: {key}"
        );
    }
}

fn schema_kinds() -> Vec<String> {
    let schema = serde_json::to_value(schemars::schema_for!(Fact)).unwrap();
    let branches = schema["oneOf"]
        .as_array()
        .expect("Fact is a tagged union of arms");
    branches
        .iter()
        .map(|branch| {
            branch["properties"]["kind"]["const"]
                .as_str()
                .expect("every Fact arm names its kind")
                .to_owned()
        })
        .collect()
}

fn declared_kinds() -> Vec<String> {
    FactKind::ALL
        .iter()
        .map(|kind| {
            serde_json::to_value(kind)
                .unwrap()
                .as_str()
                .expect("FactKind serializes to its tag")
                .to_owned()
        })
        .collect()
}

#[test]
fn schema_kinds_are_declared_and_declared_kinds_have_an_arm() {
    let mut schema = schema_kinds();
    let mut declared = declared_kinds();
    schema.sort();
    declared.sort();
    assert_eq!(schema.len(), FactKind::ALL.len());
    assert_eq!(schema, declared);
}

#[test]
fn declared_kinds_are_unique_and_round_trip_through_their_tag() {
    let mut declared = declared_kinds();
    declared.sort();
    declared.dedup();
    assert_eq!(declared.len(), FactKind::ALL.len());
    for tag in declared {
        let kind: FactKind = serde_json::from_value(serde_json::Value::String(tag)).unwrap();
        assert!(FactKind::ALL.contains(&kind));
    }
}

#[test]
fn protocol_wire_and_extension_schemas_generate_cleanly() {
    let proto = serde_json::to_value(protocol_schema()).unwrap();
    assert_clean_schema_defs(&proto);

    let proto_default_macro = serde_json::to_value(schemars::schema_for!(ProtocolSchema)).unwrap();
    assert_clean_schema_defs(&proto_default_macro);

    let proto_custom =
        serde_json::to_value(protocol_schema_for::<CustomExtRequest, CustomExtResponse>()).unwrap();
    assert_clean_schema_defs(&proto_custom);
    let custom_defs = proto_custom["$defs"].as_object().unwrap();
    assert!(custom_defs.contains_key("CustomExtRequest"));
    assert!(custom_defs.contains_key("CustomExtResponse"));

    let wire = serde_json::to_value(wire_schema()).unwrap();
    assert_eq!(wire["title"], "WireMessage");
}

#[test]
fn extension_envelopes_round_trip_default_and_typed_payloads() {
    let raw_req = Request::Extension(Box::new(serde_json::json!({ "op": "ping", "count": 2 })));
    let raw_req_json = serde_json::to_value(&raw_req).unwrap();
    assert_eq!(raw_req_json["type"], "extension");
    assert_eq!(raw_req_json["data"]["op"], "ping");
    let decoded_raw_req: Request = serde_json::from_value(raw_req_json).unwrap();
    match decoded_raw_req {
        Request::Extension(ext) => assert_eq!(ext["count"], 2),
        other => panic!("unexpected variant: {other:?}"),
    }

    let raw_res = Response::Extension(Box::new(serde_json::json!({ "ok": true })));
    let raw_res_json = serde_json::to_value(&raw_res).unwrap();
    assert_eq!(raw_res_json["type"], "extension");
    let decoded_raw_res: Response = serde_json::from_value(raw_res_json).unwrap();
    match decoded_raw_res {
        Response::Extension(ext) => assert_eq!(ext["ok"], true),
        other => panic!("unexpected variant: {other:?}"),
    }

    let typed_req: Request<CustomExtRequest> =
        Request::Extension(Box::new(CustomExtRequest::GetStatus {
            project_id: "proj-1".to_owned(),
        }));
    let typed_req_json = serde_json::to_value(&typed_req).unwrap();
    assert_eq!(typed_req_json["type"], "extension");
    assert_eq!(typed_req_json["data"]["kind"], "get_status");
    let decoded_typed_req: Request<CustomExtRequest> =
        serde_json::from_value(typed_req_json).unwrap();
    match decoded_typed_req {
        Request::Extension(ext) => assert_eq!(
            *ext,
            CustomExtRequest::GetStatus {
                project_id: "proj-1".to_owned()
            }
        ),
        other => panic!("unexpected variant: {other:?}"),
    }

    let typed_res: Response<CustomExtResponse> =
        Response::Extension(Box::new(CustomExtResponse::Status { ready: true }));
    let typed_res_json = serde_json::to_value(&typed_res).unwrap();
    assert_eq!(typed_res_json["type"], "extension");
    assert_eq!(typed_res_json["data"]["kind"], "status");
    let decoded_typed_res: Response<CustomExtResponse> =
        serde_json::from_value(typed_res_json).unwrap();
    match decoded_typed_res {
        Response::Extension(ext) => assert_eq!(*ext, CustomExtResponse::Status { ready: true }),
        other => panic!("unexpected variant: {other:?}"),
    }
}
