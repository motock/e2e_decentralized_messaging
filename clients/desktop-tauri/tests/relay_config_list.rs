//! A relay source may list several relays, comma-separated. `resolve_relay_configs` returns them
//! all; the single-address API keeps returning the first.

use clients_desktop_tauri::relay_config::{
    resolve_relay_config, resolve_relay_configs, RelayConfigError, RelayConfigState, RelaySources,
    MAX_RELAYS,
};

fn cli(value: &str) -> RelaySources {
    RelaySources {
        cli: Some(value.to_string()),
        ..Default::default()
    }
}

fn urls(sources: &RelaySources) -> Vec<String> {
    resolve_relay_configs(sources)
        .unwrap()
        .iter()
        .map(|config| config.url().to_string())
        .collect()
}

fn numbered_relays(count: usize) -> String {
    (0..count)
        .map(|n| format!("wss://relay{n}.example.com"))
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn should_return_one_config_for_a_single_address() {
    assert_eq!(urls(&cli("wss://a.example.com")), ["wss://a.example.com"]);
}

#[test]
fn should_return_every_address_in_configured_order() {
    assert_eq!(
        urls(&cli("wss://b.example.com,wss://a.example.com")),
        ["wss://b.example.com", "wss://a.example.com"]
    );
}

#[test]
fn should_trim_whitespace_around_each_address() {
    assert_eq!(
        urls(&cli(" wss://a.example.com , wss://b.example.com ")),
        ["wss://a.example.com", "wss://b.example.com"]
    );
}

#[test]
fn should_skip_empty_entries_between_commas() {
    assert_eq!(
        urls(&cli("wss://a.example.com,,wss://b.example.com,")),
        ["wss://a.example.com", "wss://b.example.com"]
    );
}

#[test]
fn should_keep_a_repeated_address_once() {
    assert_eq!(
        urls(&cli(
            "wss://a.example.com,wss://b.example.com,wss://a.example.com"
        )),
        ["wss://a.example.com", "wss://b.example.com"]
    );
}

#[test]
fn should_read_a_list_from_the_environment_source() {
    let sources = RelaySources {
        env: Some("wss://a.example.com,wss://b.example.com".to_string()),
        ..Default::default()
    };
    assert_eq!(
        urls(&sources),
        ["wss://a.example.com", "wss://b.example.com"]
    );
}

#[test]
fn should_take_the_whole_list_from_the_winning_source_only() {
    let sources = RelaySources {
        cli: Some("wss://cli.example.com".to_string()),
        env: Some("wss://env1.example.com,wss://env2.example.com".to_string()),
        ..Default::default()
    };
    assert_eq!(urls(&sources), ["wss://cli.example.com"]);
}

#[test]
fn should_reject_the_whole_list_when_one_entry_is_not_a_websocket_url() {
    let err = resolve_relay_configs(&cli("wss://a.example.com,https://b.example.com")).unwrap_err();
    assert!(matches!(err, RelayConfigError::InvalidUrl(_)));
}

#[test]
fn should_reject_the_whole_list_when_one_entry_is_insecure_remote() {
    let err = resolve_relay_configs(&cli("wss://a.example.com,ws://b.example.com")).unwrap_err();
    assert!(matches!(err, RelayConfigError::InsecureRemote(_)));
}

#[test]
fn should_accept_an_insecure_remote_entry_after_explicit_opt_in() {
    let sources = RelaySources {
        cli: Some("wss://a.example.com,ws://b.example.com".to_string()),
        allow_insecure_ws: true,
        ..Default::default()
    };
    assert_eq!(
        urls(&sources),
        ["wss://a.example.com", "ws://b.example.com"]
    );
}

#[test]
fn should_reject_a_list_of_only_separators() {
    let err = resolve_relay_configs(&cli(" , ,")).unwrap_err();
    assert!(matches!(err, RelayConfigError::InvalidUrl(_)));
}

#[test]
fn should_fail_closed_when_nothing_is_configured() {
    let err = resolve_relay_configs(&RelaySources::default()).unwrap_err();
    assert_eq!(err, RelayConfigError::NotConfigured);
}

#[test]
fn should_accept_the_maximum_number_of_relays() {
    assert_eq!(urls(&cli(&numbered_relays(MAX_RELAYS))).len(), MAX_RELAYS);
}

#[test]
fn should_reject_one_relay_more_than_the_maximum() {
    let err = resolve_relay_configs(&cli(&numbered_relays(MAX_RELAYS + 1))).unwrap_err();
    assert_eq!(err, RelayConfigError::TooManyRelays(MAX_RELAYS + 1));
}

#[test]
fn should_name_the_limit_in_the_too_many_relays_message() {
    let message = RelayConfigError::TooManyRelays(9).to_string();
    assert!(message.contains("9") && message.contains("at most 8"));
}

#[test]
fn should_return_the_first_address_from_the_single_address_api() {
    let config = resolve_relay_config(&cli("wss://b.example.com,wss://a.example.com")).unwrap();
    assert_eq!(config.url(), "wss://b.example.com");
}

#[test]
fn should_reject_a_bad_later_entry_from_the_single_address_api() {
    let err = resolve_relay_config(&cli("wss://a.example.com,not a url")).unwrap_err();
    assert!(matches!(err, RelayConfigError::InvalidUrl(_)));
}

#[test]
fn should_expose_every_relay_from_startup_state() {
    let state = RelayConfigState::resolve(cli("wss://a.example.com,wss://b.example.com"));
    assert_eq!(state.configs().len(), 2);
}

#[test]
fn should_expose_the_first_relay_as_the_single_config_of_startup_state() {
    let state = RelayConfigState::resolve(cli("wss://a.example.com,wss://b.example.com"));
    assert_eq!(state.config().unwrap().url(), "wss://a.example.com");
}

#[test]
fn should_expose_no_relays_from_startup_state_when_the_list_is_invalid() {
    let state = RelayConfigState::resolve(cli("wss://a.example.com,ftp://b.example.com"));
    assert!(state.configs().is_empty());
}

#[test]
fn should_report_the_error_from_startup_state_when_the_list_is_invalid() {
    let state = RelayConfigState::resolve(cli("wss://a.example.com,ftp://b.example.com"));
    assert!(matches!(
        state.require(),
        Err(RelayConfigError::InvalidUrl(_))
    ));
}
