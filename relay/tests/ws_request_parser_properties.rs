//! Property tests: the relay's JSON request parser never panics on client-supplied text.

use proptest::prelude::*;
use relay::ws::WsRequest;

proptest! {
    #[test]
    fn should_not_panic_parsing_arbitrary_text_as_a_request(text in ".{0,512}") {
        let _ = serde_json::from_str::<WsRequest>(&text);
    }

    #[test]
    fn should_not_panic_parsing_arbitrary_fields_under_a_known_op(
        op in prop::sample::select(vec![
            "challenge", "authenticate", "publish_prekey", "lookup_prekey", "publish_discovery",
            "lookup_discovery", "send_envelope", "pickup_envelope",
        ]),
        recipient in ".{0,64}",
        payload in ".{0,256}",
        number in any::<i64>(),
    ) {
        let text = serde_json::json!({
            "op": op, "recipient_id": recipient, "bundle": payload, "envelope": payload,
            "blob": number, "kind": payload, "signature": number,
        })
        .to_string();
        let _ = serde_json::from_str::<WsRequest>(&text);
    }
}
