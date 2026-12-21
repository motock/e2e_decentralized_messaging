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
fn threat_model_states_one_to_one_sender_is_sealed() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(threat_model.contains("**1:1 sender identity is sealed from the relay.**"));
}

#[test]
fn threat_model_no_longer_says_sender_is_visible_today() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(!threat_model.contains("**Sender identity is visible to the relay today.**"));
}

#[test]
fn threat_model_states_groups_are_sealed_to_each_recipient_device() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(threat_model.contains("**Group messages are sealed to each recipient device (web client).**"));
}

#[test]
fn threat_model_no_longer_says_groups_are_not_sealed() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(!threat_model.contains("Group messages are not sealed"));
}

#[test]
fn threat_model_states_device_linking_is_not_sealed() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(threat_model.contains("**Device-linking messages are not sealed.**"));
}

#[test]
fn threat_model_states_a_group_send_links_its_recipient_mailboxes() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(threat_model.contains("the relay can link the mailboxes that received it to each other"));
}

#[test]
fn threat_model_states_size_and_timing_remain_visible() {
    let threat_model = normalized(&read_doc(THREAT_MODEL_PATH));

    assert!(threat_model.contains("size and timing"));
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

#[test]
fn spec_states_sealed_envelope_key_derivation_label() {
    let spec = normalized(&read_doc(SPEC_PATH));

    assert!(spec.contains("SealedEnvelope-v1"));
}

#[test]
fn spec_states_no_unsealed_fallback() {
    let spec = normalized(&read_doc(SPEC_PATH));

    assert!(spec.contains("no fallback"));
}
