use std::fs;

const SPEC_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/v0.md");
const THREAT_MODEL_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/threat-model.md");

const GOLDEN_VECTOR_HEX: &str =
    "6532653a72656c61792d617574683a763100000003616263000102030405060708090a0b0c0d0e0f";

fn read_doc(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

#[test]
fn spec_names_the_relay_auth_domain() {
    let spec = read_doc(SPEC_PATH);
    let domain = std::str::from_utf8(protocol::relay_auth::RELAY_AUTH_DOMAIN).unwrap();

    assert!(spec.contains(domain));
    assert!(spec.contains(GOLDEN_VECTOR_HEX));
}

#[test]
fn spec_documents_authenticate_and_unauthorized() {
    let spec = read_doc(SPEC_PATH);

    assert!(spec.contains("## 6.2 Mailbox ownership authentication"));
    assert!(spec.contains("`Unauthorized`"));
}

#[test]
fn threat_model_states_enforcement() {
    let threat_model = read_doc(THREAT_MODEL_PATH);

    assert!(threat_model.contains("**Enforces**: mailbox ownership"));
}
