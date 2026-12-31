use super::*;
use std::net::Ipv4Addr;

const PROVIDER: &str = include_str!("../tests/network-config.yaml");
const PROVIDER_V1: &str = include_str!("../tests/provider-network-config-v1.raw");

fn interfaces() -> Vec<Interface> {
    vec![
        Interface {
            name: "lo".into(),
            macaddress: "00:00:00:00:00:00".into(),
        },
        Interface {
            name: "ens18".into(),
            macaddress: "bc:24:11:c8:6f:1b".into(),
        },
        Interface {
            name: "ens19".into(),
            macaddress: "02:00:00:00:00:01".into(),
        },
    ]
}

fn ip(text: &str) -> Ipv4Addr {
    text.parse().unwrap()
}

#[test]
fn provider_parser_and_mac_selection() {
    let config = parse_network(PROVIDER).unwrap();
    assert_eq!(config.macaddress.as_deref(), Some("bc:24:11:c8:6f:1b"));
    let plan = plan_network(&config, &interfaces()).unwrap();
    assert_eq!(plan.interface, "ens18");
    assert_eq!(plan.addresses.len(), 1);
    assert_eq!(plan.addresses[0].address, ip("8.8.8.8"));
    assert_eq!(plan.addresses[0].netmask, ip("255.255.255.255"));
    assert_eq!(
        plan.resolv_conf,
        "nameserver 9.9.9.9\nnameserver 208.67.222.222\n"
    );
}

#[test]
fn on_link_32_has_host_route_before_default() {
    let plan = plan_network(&parse_network(PROVIDER).unwrap(), &interfaces()).unwrap();
    assert_eq!(
        plan.routes,
        vec![
            Route {
                destination: ip("172.16.0.1"),
                netmask: ip("255.255.255.255"),
                gateway: None
            },
            Route {
                destination: ip("0.0.0.0"),
                netmask: ip("0.0.0.0"),
                gateway: Some(ip("172.16.0.1"))
            },
        ]
    );
}

#[test]
fn provider_v1_raw_config_has_the_same_mac_selected_plan_as_v2() {
    assert_eq!(PROVIDER_V1.len(), 305);
    let config = parse_network(PROVIDER_V1).unwrap();
    assert_eq!(config, parse_network(PROVIDER).unwrap());
    let plan = plan_network(&config, &interfaces()).unwrap();
    let expected = plan_network(&parse_network(PROVIDER).unwrap(), &interfaces()).unwrap();
    assert_eq!(plan.interface, "ens18");
    assert_eq!(plan.addresses, expected.addresses);
    assert_eq!(plan.routes, expected.routes);
    assert_eq!(plan.resolv_conf, expected.resolv_conf);
}

#[test]
fn v1_unquoted_values_and_address_prefix_with_or_without_netmask_work() {
    let expected = parse_network(PROVIDER_V1).unwrap();
    for input in [
        PROVIDER_V1.replace('\'', ""),
        PROVIDER_V1.replace("'8.8.8.8'", "'8.8.8.8/32'"),
        PROVIDER_V1
            .replace("'8.8.8.8'", "8.8.8.8/32")
            .replace("        netmask: '255.255.255.255'\n", ""),
    ] {
        assert_eq!(parse_network(&input).unwrap(), expected, "input: {input}");
    }
}

#[test]
fn v1_24_netmask_and_missing_nameserver_entry_work() {
    let input = PROVIDER_V1
        .split("    - type: nameserver")
        .next()
        .unwrap()
        .replace("8.8.8.8", "192.0.2.10")
        .replace("255.255.255.255", "255.255.255.0")
        .replace("172.16.0.1", "192.0.2.1");
    let plan = plan_network(&parse_network(&input).unwrap(), &interfaces()).unwrap();
    assert_eq!(plan.addresses.len(), 1);
    assert_eq!(plan.addresses[0].address, ip("192.0.2.10"));
    assert_eq!(plan.addresses[0].netmask, ip("255.255.255.0"));
    assert_eq!(
        plan.routes,
        vec![Route {
            destination: ip("0.0.0.0"),
            netmask: ip("0.0.0.0"),
            gateway: Some(ip("192.0.2.1")),
        }]
    );
    assert_eq!(plan.resolv_conf, "");
}

#[test]
fn v1_selected_static_subnet_dns_nameservers_work() {
    let input = PROVIDER_V1
        .split("    - type: nameserver")
        .next()
        .unwrap()
        .replace(
            "        gateway: '172.16.0.1'",
            "        gateway: '172.16.0.1'\n        dns_nameservers: [9.9.9.9, '208.67.222.222']",
        );
    let plan = plan_network(&parse_network(&input).unwrap(), &interfaces()).unwrap();
    assert_eq!(
        plan.resolv_conf,
        "nameserver 9.9.9.9\nnameserver 208.67.222.222\n"
    );
}

#[test]
fn v1_separate_nameserver_search_is_written_as_a_resolver_directive() {
    let input =
        format!("{PROVIDER_V1}      search:\n      - 'example.test'\n      - corp.example.test\n");
    let plan = plan_network(&parse_network(&input).unwrap(), &interfaces()).unwrap();
    assert_eq!(
        plan.resolv_conf,
        "nameserver 9.9.9.9\nnameserver 208.67.222.222\nsearch example.test corp.example.test\n"
    );
}

#[test]
fn v1_first_static_subnet_is_selected_after_ignoring_dhcp_and_later_static() {
    let input = PROVIDER_V1
        .replace(
            "      - type: static",
            "      - type: dhcp\n      - type: dhcp4\n      - type: static",
        )
        .replace(
            "    - type: nameserver",
            "      - type: static\n        address: ignored-later-address\n        netmask: ignored-later-netmask\n        gateway: ignored-later-gateway\n        dns_nameservers: [ignored-later-dns]\n    - type: nameserver",
        );
    assert_eq!(
        parse_network(&input).unwrap(),
        parse_network(PROVIDER_V1).unwrap()
    );
}

#[test]
fn v1_unknown_config_types_and_keys_cannot_supply_runtime_actions() {
    let input = PROVIDER_V1
        .replace(
            "config:\n",
            "ignored-root: value\nconfig:\n    - type: ignored-provider-extension\n      address: ignored-address\n      runcmd: ['sh', '-c', 'bad']\n",
        )
        .replace(
            "      name: eth0",
            "      name: ignored-logical-name\n      set-name: ignored\n      unknown:\n        addresses: [1.2.3.4/32]\n        runcmd: ['sh', '-c', 'bad']",
        )
        .replace(
            "        gateway: '172.16.0.1'",
            "        gateway: '172.16.0.1'\n        unknown: ignored",
        );
    assert_eq!(
        parse_network(&input).unwrap(),
        parse_network(PROVIDER_V1).unwrap()
    );
}

#[test]
fn v1_malformed_selected_network_fields_are_rejected() {
    for input in [
        PROVIDER_V1.replace("version: 1", "version: 3"),
        PROVIDER_V1.replace("config:", "config: wrong-kind\nignored:"),
        PROVIDER_V1.replace("type: physical", "type: unsupported"),
        PROVIDER_V1.replace("type: static", "type: dhcp"),
        PROVIDER_V1.replace("8.8.8.8", "not-an-ip"),
        PROVIDER_V1.replace("8.8.8.8", "8.8.8.8/33"),
        PROVIDER_V1.replace("8.8.8.8", "8.8.8.8/no-prefix"),
        PROVIDER_V1.replace("8.8.8.8", "8.8.8.8/24"),
        PROVIDER_V1.replace("255.255.255.255", "255.0.255.0"),
        PROVIDER_V1.replace("255.255.255.255", "255.255.255.256"),
        PROVIDER_V1.replace("172.16.0.1", "not-a-gateway"),
        PROVIDER_V1.replace("bc:24:11:c8:6f:1b", "invalid-mac"),
        PROVIDER_V1.replace("9.9.9.9", "9.9.9.9;bad"),
        PROVIDER_V1.replace(
            "      subnets:\n",
            "      subnets: invalid\n      ignored:\n",
        ),
        PROVIDER_V1.replace("        address:", "        address: bad\n        address:"),
        PROVIDER_V1.replace("config:\n", "config:\t\n"),
    ] {
        assert!(
            parse_network(&input).is_err(),
            "accepted invalid v1 input: {input}"
        );
    }
}

#[test]
fn block_lists_24_missing_dns_and_single_interface_fallback() {
    let config = parse_network("network:\n  version: 2\n  ethernets:\n    ignored-name:\n      addresses:\n      - 192.0.2.10/24\n      routes:\n      - to: default\n        via: 192.0.2.1\n").unwrap();
    let plan = plan_network(&config, &interfaces()[..2]).unwrap();
    assert_eq!(plan.interface, "ens18");
    assert_eq!(plan.addresses[0].netmask, ip("255.255.255.0"));
    assert_eq!(plan.routes.len(), 1);
    assert_eq!(plan.routes[0].gateway, Some(ip("192.0.2.1")));
    assert_eq!(plan.resolv_conf, "");
}

#[test]
fn unknown_keys_cannot_supply_addresses_commands_or_paths() {
    let input = PROVIDER.replace("      set-name: \"eth0\"", "      set-name: \"ignored\"\n      unknown:\n        addresses: [1.2.3.4/32]\n        runcmd: ['sh', '-c', 'bad']\n      dhcp4: false");
    assert_eq!(
        parse_network(&input).unwrap(),
        parse_network(PROVIDER).unwrap()
    );
}

#[test]
fn block_nameservers_match_and_route_work_without_wrapper() {
    let config = parse_network("version: 2\nethernets:\n  eth0:\n    match:\n      macaddress: BC:24:11:C8:6F:1B\n    addresses:\n      - '192.0.2.10/24'\n      - 192.0.2.11/24\n    nameservers:\n      addresses:\n        - 9.9.9.9\n    routes:\n      - on-link: true\n        to: 203.0.113.0/24\n        via: 192.0.2.1\n").unwrap();
    let plan = plan_network(&config, &interfaces()).unwrap();
    assert_eq!(plan.addresses[1].interface, "ens18:1");
    assert_eq!(plan.routes.last().unwrap().destination, ip("203.0.113.0"));
    assert_eq!(plan.resolv_conf, "nameserver 9.9.9.9\n");
}

#[test]
fn no_match_or_ambiguous_fallback_is_rejected() {
    assert!(plan_network(&parse_network(PROVIDER).unwrap(), &interfaces()[..1]).is_err());
    let config =
        parse_network("version: 2\nethernets:\n  eth0:\n    addresses: [192.0.2.10/24]\n").unwrap();
    assert!(plan_network(&config, &interfaces()).is_err());
    assert!(plan_network(&config, &interfaces()[..1]).is_err());
}

#[test]
fn malformed_unsupported_or_oversized_network_data_is_rejected() {
    for input in [
        PROVIDER.replace("/32", "/33"),
        PROVIDER.replace("8.8.8.8/32", "not-an-ip/32"),
        PROVIDER.replace("9.9.9.9", "9.9.9.9;bad"),
        PROVIDER.replace("version: 2", "version: 1"),
        PROVIDER.replace("on-link: true", "on-link: maybe"),
        PROVIDER.replace("172.16.0.1", "example.org"),
        PROVIDER.replace("bc:24:11:c8:6f:1b", "wrong"),
        "x".repeat(65537),
        "network:\n  version: 2\n  version: 2\n".to_string(),
    ] {
        assert!(
            parse_network(&input).is_err(),
            "accepted invalid input: {input}"
        );
    }
}

#[test]
fn measured_tools_record_accepts_fixed_argv_boundaries() {
    let input = r#"{"tools":[{"id":"seller","argv":["/tools/seller","seller","argument with spaces","quoted \"value\"","","line\nbreak"]},{"id":"a-1","argv":["/tools/a-1"]}]}"#;
    assert_eq!(parse_tools(input).unwrap().len(), 2);
}

#[test]
fn measured_tools_record_accepts_socket_slots_and_mixed_launches() {
    let slots = parse_tools(r#"{"tools":[{"id":"seller"}]}"#).unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].id, "seller");
    let mixed = parse_tools(
        r#"{"tools":[{"id":"seller"},{"id":"worker","argv":["/tools/worker","seller"]},{"id":"reserve"}]}"#,
    )
    .unwrap();
    assert_eq!(
        mixed
            .iter()
            .map(|tool| tool.id.as_str())
            .collect::<Vec<_>>(),
        ["seller", "worker", "reserve"]
    );
}

#[test]
fn measured_tools_record_rejects_an_empty_list() {
    assert!(parse_tools(r#"{"tools":[]}"#).is_err());
}

#[test]
fn measured_tools_ids_use_the_miner_grammar() {
    for id in ["a".to_owned(), format!("a{}", "9".repeat(31))] {
        let input = format!(r#"{{"tools":[{{"id":"{id}","argv":["/tools/{id}"]}}]}}"#);
        assert_eq!(parse_tools(&input).unwrap().len(), 1);
    }
    for id in [
        "",
        "../seller",
        "--help",
        "Dexdo",
        "1seller",
        "dex_do",
        "seller extra",
        "a/b",
        "d\u{e8}xdo",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let input = format!(r#"{{"tools":[{{"id":"{id}","argv":["/tools/{id}"]}}]}}"#);
        assert!(parse_tools(&input).is_err(), "accepted id {id:?}");
    }
}

/// T §3.5: the measured tool record has one or more records, with no upper count bound.
#[test]
fn measured_tools_record_has_no_count_bound() {
    let records: Vec<_> = (0..9)
        .map(|index| format!(r#"{{"id":"t{index}","argv":["/tools/t{index}"]}}"#))
        .collect();
    assert_eq!(
        parse_tools(&format!(r#"{{"tools":[{}]}}"#, records.join(",")))
            .unwrap()
            .len(),
        9
    );
    assert_eq!(
        parse_tools(r#"{"tools":[]}"#).err().as_deref(),
        Some("at least one measured tool required")
    );
}

/// T §3.5: a measured tool id is never `miner`.
#[test]
fn measured_tools_refuse_the_tool_id_miner() {
    for record in [
        r#"{"tools":[{"id":"miner"}]}"#,
        r#"{"tools":[{"id":"seller"},{"id":"miner","argv":["/tools/miner"]}]}"#,
    ] {
        assert_eq!(
            parse_tools(record).err().as_deref(),
            Some("the measured tool id miner is reserved"),
            "{record}"
        );
    }
}

#[test]
fn measured_tools_reject_duplicates_invalid_types_paths_and_nul() {
    for invalid in [
        "",
        "seller\n",
        "[]",
        "{}",
        r#"{"tools":null}"#,
        r#"{"tools":{}}"#,
        r#"{"tools":["seller"]}"#,
        r#"{"tools":[{"argv":["/tools/seller"]}]}"#,
        r#"{"tools":[{"id":1,"argv":["/tools/seller"]}]}"#,
        r#"{"tools":[{"id":"seller","argv":null}]}"#,
        r#"{"tools":[{"id":"seller","argv":"/tools/seller"}]}"#,
        r#"{"tools":[{"id":"seller","argv":[]}]}"#,
        r#"{"tools":[{"id":"seller","argv":[1]}]}"#,
        r#"{"tools":[{"id":"seller","argv":["/tools/seller",false]}]}"#,
        r#"{"tools":[{"id":"seller","argv":["/tools/other"]}]}"#,
        r#"{"tools":[{"id":"seller","argv":["tools/seller"]}]}"#,
        r#"{"tools":[{"id":"seller","argv":["/tools/../tools/seller"]}]}"#,
        r#"{"tools":[{"id":"seller","argv":["/tools/seller","bad\u0000argument"]}]}"#,
        r#"{"tools":[{"id":"seller","argv":["/tools/seller"]},{"id":"seller","argv":["/tools/seller","second"]}]}"#,
        r#"{"tools":[{"id":"seller"},{"id":"seller","argv":["/tools/seller"]}]}"#,
        r#"{"tools":[{"id":"seller"},{"id":"seller"}]}"#,
    ] {
        assert!(parse_tools(invalid).is_err(), "accepted {invalid}");
    }
}

#[test]
fn measured_tools_json_rejects_invalid_values_even_when_shadowed_or_ignored() {
    for value in [
        "NaN",
        "Infinity",
        "-Infinity",
        "1e10000",
        r#""\ud800""#,
        r#""\udc00""#,
    ] {
        for text in [
            format!(r#"{{"tools":[{{"id":"seller"}}],"extension":{value}}}"#),
            format!(r#"{{"tools":[{{"id":"seller"}}],"extension":{value},"extension":0}}"#),
            format!(r#"{{"tools":[{{"id":"seller"}}],"extension":{{"value":{value},"value":0}}}}"#),
        ] {
            assert!(parse_tools(&text).is_err(), "accepted exact bytes {text}");
        }
    }
    let deep = format!(
        r#"{{"tools":[{{"id":"seller"}}],"extension":{}0{}}}"#,
        "[".repeat(150),
        "]".repeat(150)
    );
    assert!(
        parse_tools(&deep).is_err(),
        "ignored extension bypassed JSON depth limit"
    );
}

#[test]
fn measured_tools_json_keeps_valid_unicode_and_ignored_extensions() {
    let tool_text =
        "\u{418}\u{43d}\u{441}\u{442}\u{440}\u{443}\u{43c}\u{435}\u{43d}\u{442} \u{1F680}";
    let text = r#"{"tools":[{"id":"seller","argv":["/tools/seller","TOOL_TEXT",""]}],"extension":{"unicode":"\ud83d\ude80","values":[null,false,{},[],1e308,-0.0]}}"#
        .replace("TOOL_TEXT", tool_text);
    let tools = parse_tools(&text).unwrap();
    assert_eq!(
        tools[0].argv.as_deref().unwrap(),
        ["/tools/seller", tool_text, ""]
    );
}

#[test]
fn unquoted_address_hash_suffix_reaches_ipv4_validation() {
    let input = PROVIDER_V1.replace("'8.8.8.8'", "8.8.8.8#x");
    assert_eq!(
        parse_network(&input).unwrap_err(),
        "expected an IPv4 address"
    );
}

#[test]
fn unquoted_gateway_hash_suffix_reaches_ipv4_validation() {
    let input = PROVIDER_V1.replace("'172.16.0.1'", "172.16.0.1#x");
    assert_eq!(
        parse_network(&input).unwrap_err(),
        "expected an IPv4 address"
    );
}

#[test]
fn unclosed_address_key_quote_is_a_malformed_key() {
    let input = PROVIDER_V1.replace("        address:", "        'address:");
    assert_eq!(parse_network(&input).unwrap_err(), "malformed YAML key");
}

#[test]
fn unmatched_mac_key_quote_cannot_select_eth0() {
    let input = PROVIDER_V1.replace("mac_address:", "mac_address':");
    let devices = [
        Interface {
            name: "eth0".into(),
            macaddress: "bc:24:11:c8:6f:1b".into(),
        },
        Interface {
            name: "other".into(),
            macaddress: "02:00:00:00:00:01".into(),
        },
    ];
    let result = parse_network(&input).and_then(|config| plan_network(&config, &devices));
    assert_eq!(result.err().as_deref(), Some("malformed YAML key"));
}

#[test]
fn separated_and_full_line_comments_preserve_network_configuration() {
    for source in [PROVIDER_V1, PROVIDER] {
        let commented: String = source
            .lines()
            .map(|line| format!("{line}  # trailing comment\n"))
            .collect();
        let input = format!("# full comment\n{commented}  # indented full comment\n");
        assert_eq!(
            parse_network(&input).unwrap(),
            parse_network(source).unwrap()
        );
    }
}

#[test]
fn quoted_hash_scalars_preserve_their_bytes() {
    for quote in ['\'', '"'] {
        let scalar = format!("{quote}eth0#fragment{quote}");
        assert_eq!(flow(&scalar, 0).unwrap().scalar().unwrap(), "eth0#fragment");
        let input = PROVIDER_V1.replace("name: eth0", &format!("name: {scalar}"));
        assert_eq!(
            parse_network(&input).unwrap(),
            parse_network(PROVIDER_V1).unwrap()
        );
        for address in ["8.8.8.8", "172.16.0.1"] {
            let scalar = format!("{quote}{address}#fragment{quote}");
            assert_eq!(
                flow(&scalar, 0).unwrap().scalar().unwrap(),
                format!("{address}#fragment")
            );
            let input = PROVIDER_V1.replace(&format!("'{address}'"), &scalar);
            assert_eq!(
                parse_network(&input).unwrap_err(),
                "expected an IPv4 address"
            );
        }
    }
}

#[test]
fn paired_quoted_keys_preserve_supported_block_and_flow_configuration() {
    let expected = parse_network(PROVIDER_V1).unwrap();
    for quote in ['\'', '"'] {
        let block = PROVIDER_V1
            .replace("version:", &format!("{quote}version{quote}:"))
            .replace("config:", &format!("{quote}config{quote}:"))
            .replace("mac_address:", &format!("{quote}mac_address{quote}:"))
            .replace(
                "        address:",
                &format!("        {quote}address{quote}:"),
            );
        assert_eq!(parse_network(&block).unwrap(), expected);
        let flow = format!(
            "version: 1\nconfig: [{{type: physical, {quote}mac_address{quote}: bc:24:11:c8:6f:1b, subnets: [{{type: static, {quote}address{quote}: 8.8.8.8/32, {quote}gateway{quote}: 172.16.0.1}}]}}, {{type: nameserver, {quote}address{quote}: [9.9.9.9, 208.67.222.222]}}]\n"
        );
        assert_eq!(parse_network(&flow).unwrap(), expected);
    }
}

#[test]
fn network_config_accepts_many_lines_and_addresses() {
    let addresses = (1..=9)
        .map(|i| format!("10.0.0.{i}/24"))
        .collect::<Vec<_>>()
        .join(", ");
    let text = PROVIDER.replace("\"8.8.8.8/32\"", &addresses);
    assert_eq!(parse_network(&text).unwrap().addresses.len(), 9);
    let lines = "  - x\n".repeat(4097);
    let text = format!("{PROVIDER}extra:\n{lines}");
    assert_eq!(
        parse_network(&text).unwrap(),
        parse_network(PROVIDER).unwrap()
    );
}
