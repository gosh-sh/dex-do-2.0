//! T §11.4, X6: a provider's name is resolved once for a connection, and the connection goes only to
//! a public address of that answer. The host names of this test program are answered by its own
//! `getaddrinfo`, and its own `connect` records each destination and refuses it, so no packet leaves.

use std::{
    collections::{BTreeMap, VecDeque},
    ffi::{c_char, c_int},
    mem::size_of,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Mutex,
};
use tee_miner_provider_api::{Origins, Profile, Request};

const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const INTERNAL: [Ipv4Addr; 3] = [
    Ipv4Addr::new(127, 0, 0, 1),
    Ipv4Addr::new(10, 0, 0, 1),
    Ipv4Addr::new(169, 254, 169, 254),
];

/// The answers of the next lookups.
static ANSWERS: Mutex<VecDeque<Vec<Ipv4Addr>>> = Mutex::new(VecDeque::new());
static CONNECTS: Mutex<Vec<SocketAddrV4>> = Mutex::new(Vec::new());

/// The next answer, each address in its own leaked entry.
#[no_mangle]
unsafe extern "C" fn getaddrinfo(
    _: *const c_char,
    _: *const c_char,
    _: *const libc::addrinfo,
    result: *mut *mut libc::addrinfo,
) -> c_int {
    let Some(answer) = ANSWERS.lock().unwrap().pop_front() else {
        return libc::EAI_NONAME;
    };
    let mut next = std::ptr::null_mut();
    for ip in answer.into_iter().rev() {
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_addr.s_addr = u32::from(ip).to_be();
        let mut entry: libc::addrinfo = std::mem::zeroed();
        entry.ai_family = libc::AF_INET;
        entry.ai_socktype = libc::SOCK_STREAM;
        entry.ai_addrlen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        entry.ai_addr = Box::into_raw(Box::new(address)).cast();
        entry.ai_next = next;
        next = Box::into_raw(Box::new(entry));
    }
    *result = next;
    0
}

#[no_mangle]
unsafe extern "C" fn freeaddrinfo(_: *mut libc::addrinfo) {}

#[no_mangle]
unsafe extern "C" fn connect(
    _: c_int,
    address: *const libc::sockaddr,
    _: libc::socklen_t,
) -> c_int {
    assert_eq!(c_int::from((*address).sa_family), libc::AF_INET);
    let address = &*address.cast::<libc::sockaddr_in>();
    CONNECTS.lock().unwrap().push(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
        u16::from_be(address.sin_port),
    ));
    *libc::__errno_location() = libc::ECONNREFUSED;
    -1
}

/// SEC-13, TM-12: a name that shows a public address first and an internal one at the next lookup
/// gets one connection to the public address and none to the internal one; the public address of
/// an earlier answer is not used again.
#[tokio::test]
async fn t11_4_a_rebound_name_gets_connections_only_to_the_checked_address() {
    let profile = Profile {
        id: "https://api.provider.example/v1".into(),
        origins: BTreeMap::from([("api".into(), "https://api.provider.example".into())]),
        params: serde_json::json!({}),
        region: None,
        data_policy: None,
        request_overrides: None,
    };
    let origins = Origins::new(&profile, [0; 32]).unwrap();
    // The ordinary requests of the pool and the qualified connection of a protected route.
    for live in [false, true] {
        for internal in INTERNAL {
            *ANSWERS.lock().unwrap() =
                [vec![PUBLIC], vec![internal], vec![internal, PUBLIC]].into();
            for (left, reached) in [(2, true), (1, false), (0, true)] {
                let refused = if live {
                    origins.connect_live("api", None, b"label").await.is_err()
                } else {
                    let request = Request {
                        origin: "api".into(),
                        subdomain: None,
                        method: http::Method::GET,
                        path: "/v1/models".into(),
                        headers: vec![],
                        body: vec![],
                    };
                    origins.send(request).await.is_err()
                };
                assert!(refused);
                assert_eq!(ANSWERS.lock().unwrap().len(), left, "one lookup");
                let connects = std::mem::take(&mut *CONNECTS.lock().unwrap());
                let checked = SocketAddrV4::new(PUBLIC, 443);
                assert_eq!(connects, vec![checked; usize::from(reached)], "{internal}");
            }
        }
    }
}
