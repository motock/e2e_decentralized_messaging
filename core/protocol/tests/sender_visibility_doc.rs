use std::fs;

const SPEC_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/v0.md");
const THREAT_MODEL_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/threat-model.md");

fn read_doc(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

fn normalized(doc: &str) -> String {
    doc.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn threat_model_states_relay_sees_sender() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(threat_model.contains("**Sender identity is visible to the relay today.**"));
}

#[test]
fn threat_model_no_longer_claims_sealed_sender_hides_sender_from_relay() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(!threat_model.contains("No (Sealed Sender)"));
}

#[test]
fn threat_model_no_longer_claims_sealed_sender_is_in_v1() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(!threat_model.contains("Sealed Sender already in v1"));
}

#[test]
fn spec_states_sealed_sender_implementation_status() {
    let spec = normalized(&read_doc(SPEC_PATH));

    assert!(spec.contains("**Implementation status (2026-12-21):**"));
}
