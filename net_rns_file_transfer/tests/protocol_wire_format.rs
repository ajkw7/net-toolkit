//! Guards the line-delimited JSON contract against `rns_bridge/bridge.py`
//! drifting out of sync with `protocol.rs` on either side. Fixtures here
//! are copied from the exact shapes `bridge.py`'s `_respond`/`_event`
//! helpers emit (see bridge.py's `_respond`/`_event`), not reconstructed
//! from `protocol.rs` itself — a round trip through `Inbound`'s own
//! `Serialize` impl (which it doesn't have) couldn't catch a mismatch.

use net_file_transfer::Event;
use net_file_transfer::protocol::{Inbound, Request, cmd};
use serde_json::json;

#[test]
fn a_successful_response_with_no_result_payload_deserializes() {
    let line = json!({"type": "response", "id": 1, "ok": true}).to_string();

    let inbound: Inbound = serde_json::from_str(&line).unwrap();

    let Inbound::Response {
        id,
        ok,
        error,
        result,
    } = inbound
    else {
        unreachable!("expected a Response");
    };
    assert_eq!(id, Some(1));
    assert!(ok);
    assert_eq!(error, None);
    assert!(result.is_null());
}

#[test]
fn a_failed_response_carries_the_error_string_and_no_result() {
    let line = json!({"type": "response", "id": 2, "ok": false, "error": "boom"}).to_string();

    let inbound: Inbound = serde_json::from_str(&line).unwrap();

    let Inbound::Response { id, ok, error, .. } = inbound else {
        unreachable!("expected a Response");
    };
    assert_eq!(id, Some(2));
    assert!(!ok);
    assert_eq!(error.as_deref(), Some("boom"));
}

/// `bridge.py` sends `id: null` for exactly one case: a request line it
/// couldn't parse enough to even read an id from. `Inbound::Response.id`
/// must stay `Option<u64>`, not `u64`, or this line fails to deserialize
/// entirely and the reader thread logs it as unparseable instead of
/// surfacing the bridge's own error message.
#[test]
fn a_response_to_an_unparseable_request_has_a_null_id() {
    let line = json!({
        "type": "response",
        "id": null,
        "ok": false,
        "error": "invalid request JSON: ...",
    })
    .to_string();

    let inbound: Inbound = serde_json::from_str(&line).unwrap();

    let Inbound::Response { id, ok, .. } = inbound else {
        unreachable!("expected a Response");
    };
    assert_eq!(id, None);
    assert!(!ok);
}

#[test]
fn a_resource_incoming_event_with_no_filename_deserializes() {
    let line = json!({
        "type": "event",
        "event": "resource.incoming",
        "resource_id": "res_1",
        "link_id": "link_1",
        "file_name": null,
        "size": 4096,
    })
    .to_string();

    let inbound: Inbound = serde_json::from_str(&line).unwrap();

    let Inbound::Event(Event::ResourceIncoming {
        resource_id,
        link_id,
        file_name,
        size,
    }) = inbound
    else {
        unreachable!("expected a ResourceIncoming event");
    };
    assert_eq!(resource_id, "res_1");
    assert_eq!(link_id, "link_1");
    assert_eq!(file_name, None);
    assert_eq!(size, 4096);
}

#[test]
fn a_resource_concluded_event_deserializes() {
    let line = json!({
        "type": "event",
        "event": "resource.concluded",
        "resource_id": "res_1",
        "status": "complete",
        "path": "/tmp/received/file.bin",
    })
    .to_string();

    let inbound: Inbound = serde_json::from_str(&line).unwrap();

    let Inbound::Event(Event::ResourceConcluded {
        resource_id,
        status,
        path,
    }) = inbound
    else {
        unreachable!("expected a ResourceConcluded event");
    };
    assert_eq!(resource_id, "res_1");
    assert_eq!(status, "complete");
    assert_eq!(path.as_deref(), Some("/tmp/received/file.bin"));
}

/// The bridge dispatches on `**params`, i.e. a flat object — `Request`
/// must flatten `params` into the top level, not nest it under a
/// `"params"` key.
#[test]
fn a_request_serializes_with_params_flattened_to_the_top_level() {
    let req = Request {
        id: 7,
        cmd: cmd::RESOURCE_ACCEPT,
        params: json!({ "resource_id": "res_1" }),
    };

    let value: serde_json::Value = serde_json::to_value(&req).unwrap();

    assert_eq!(value.get("id").unwrap(), 7);
    assert_eq!(value.get("cmd").unwrap(), "resource.accept");
    assert_eq!(value.get("resource_id").unwrap(), "res_1");
    assert!(
        value.get("params").is_none(),
        "params must be flattened, not nested under a \"params\" key"
    );
}
