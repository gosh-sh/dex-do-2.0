//! Section 8.1 eligibility from the pinned IANA 2025-10-09 registries.
//! These literal labels are data; this module opens no network connection.

use crate::select_public_ip;
use std::net::IpAddr;

fn addresses(values: &[&str]) -> Vec<IpAddr> {
    values
        .iter()
        .map(|address| address.parse().unwrap())
        .collect()
}

fn assert_eligibility(values: &[&str], eligible: bool) {
    for address in values {
        let ip: IpAddr = address.parse().unwrap();
        assert_eq!(
            select_public_ip([ip]),
            if eligible { Some(ip) } else { None },
            "pinned registry eligibility for {address}"
        );
    }
}

#[test]
fn public_ip_selection_prefers_ipv4_then_numeric_order_independently_of_input_order() {
    let mut values = addresses(&[
        "2606:4700:4700::1111",
        "8.8.8.8",
        "10.0.0.1",
        "1.1.1.1",
        "192.0.2.31",
        "1.1.1.1",
    ]);
    let expected: Option<IpAddr> = Some("1.1.1.1".parse().unwrap());
    for _ in 0..values.len() {
        assert_eq!(select_public_ip(values.iter().copied()), expected);
        values.rotate_left(1);
    }
    values.reverse();
    assert_eq!(select_public_ip(values), expected);
}

#[test]
fn public_ip_selection_uses_lowest_global_ipv6_when_no_ipv4_is_eligible() {
    let mut values = addresses(&[
        "::1",
        "10.0.0.1",
        "2001:db8::1",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
    ]);
    let expected: Option<IpAddr> = Some("2606:4700:4700::1001".parse().unwrap());
    assert_eq!(select_public_ip(values.iter().copied()), expected);
    values.reverse();
    assert_eq!(select_public_ip(values), expected);
}

#[test]
fn public_ip_selection_returns_none_for_empty_or_all_ineligible_inputs() {
    assert_eq!(select_public_ip(std::iter::empty::<IpAddr>()), None);
    assert_eq!(
        select_public_ip(addresses(&[
            "127.0.0.1",
            "10.0.0.1",
            "192.0.2.31",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1"
        ])),
        None
    );
}

#[test]
fn public_ipv4_registry_eligibility_preserves_boundaries_and_most_specific_exceptions() {
    assert_eligibility(
        &[
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.1",
            "192.0.3.0",
            "192.31.196.0",
            "192.31.196.255",
            "192.52.193.1",
            "192.175.48.1",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
        ],
        true,
    );
    assert_eligibility(
        &[
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.0",
            "127.255.255.255",
            "169.254.0.0",
            "169.254.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.0",
            "192.0.0.8",
            "192.0.0.11",
            "192.0.0.255",
            "192.0.2.0",
            "192.0.2.255",
            "192.88.99.0",
            "192.88.99.2",
            "192.88.99.255",
            "192.168.0.0",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.0",
            "198.51.100.255",
            "203.0.113.0",
            "203.0.113.255",
            "224.0.0.0",
            "239.255.255.255",
            "240.0.0.0",
            "255.255.255.255",
        ],
        false,
    );
}

#[test]
fn public_ipv6_registry_eligibility_preserves_nested_global_exceptions_and_prefix_edges() {
    assert_eligibility(
        &[
            "2000::",
            "2606:4700:4700::1111",
            "2620:4f:8000::1",
            "64:ff9b::",
            "64:ff9b::ffff:ffff",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::",
            "2001:3:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:4:112::",
            "2001:4:112:ffff:ffff:ffff:ffff:ffff",
            "2001:20::",
            "2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:30::",
            "2001:3f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:200::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "2003::",
            "3fff:1000::",
            "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ],
        true,
    );
    assert_eligibility(
        &[
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "100::1",
            "100:0:0:1::1",
            "5f00::1",
            "64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff",
            "64:ff9b:0:0:0:1::",
            "64:ff9b:1::",
            "64:ff9c::",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001::",
            "2001:1::",
            "2001:1::4",
            "2001:2:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:4:111:ffff:ffff:ffff:ffff:ffff",
            "2001:4:113::",
            "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:40::",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2002::",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "4000::",
            "fc00::1",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe80::1",
            "ff00::1",
        ],
        false,
    );
}
