use std::{
    io,
    net::{IpAddr, Ipv4Addr, TcpListener},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    process::Command,
};

pub const MINER_UID: u32 = 1000;
pub const MINER_GID: u32 = 1000;
pub const MAX_NETWORK_BYTES: usize = 65536;

#[derive(Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    pub macaddress: Option<String>,
    addresses: Vec<(Ipv4Addr, u8)>,
    nameservers: Vec<Ipv4Addr>,
    search: Vec<String>,
    routes: Vec<(Ipv4Addr, u8, Ipv4Addr, bool)>,
}

pub struct Interface {
    pub name: String,
    pub macaddress: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Address {
    pub interface: String,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Route {
    pub destination: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
}

pub struct NetworkPlan {
    pub interface: String,
    pub addresses: Vec<Address>,
    pub routes: Vec<Route>,
    pub resolv_conf: String,
}

pub fn public_tls_ip(plan: &NetworkPlan) -> Result<Ipv4Addr, String> {
    match tee_miner_provider_api::select_public_ip(
        plan.addresses
            .iter()
            .map(|address| IpAddr::V4(address.address)),
    ) {
        Some(IpAddr::V4(address)) => Ok(address),
        _ => Err("network configuration has no public IPv4 address".into()),
    }
}

// NoCloud uses block maps/lists and their flow equivalents. This deliberately
// excludes YAML tags, aliases and multiline scalars; no value is executable.
enum Value {
    Scalar(String),
    Map(Vec<(String, Value)>),
    List(Vec<Value>),
}

impl Value {
    fn scalar(&self) -> Result<&str, String> {
        match self {
            Self::Scalar(value) => Ok(value),
            _ => Err("expected a scalar".into()),
        }
    }

    fn map(&self) -> Result<&[(String, Value)], String> {
        match self {
            Self::Map(value) => Ok(value),
            _ => Err("expected a mapping".into()),
        }
    }

    fn list(&self) -> Result<&[Value], String> {
        match self {
            Self::List(value) => Ok(value),
            _ => Err("expected a list".into()),
        }
    }

    fn get(&self, key: &str) -> Result<Option<&Value>, String> {
        Ok(self
            .map()?
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value))
    }

    fn required(&self, key: &str) -> Result<&Value, String> {
        self.get(key)?.ok_or_else(|| format!("missing {key}"))
    }
}

fn insert(map: &mut Vec<(String, Value)>, key: String, value: Value) -> Result<(), String> {
    if map.iter().any(|(name, _)| name == &key) {
        return Err("duplicate YAML key".into());
    }
    map.push((key, value));
    Ok(())
}

fn split_flow(text: &str) -> Result<Vec<&str>, String> {
    let (mut start, mut depth, mut quote) = (0, 0usize, None);
    let mut parts = Vec::new();
    for (i, ch) in text.char_indices() {
        match (quote, ch) {
            (Some(q), c) if q == c => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(ch),
            (None, '[' | '{') => depth += 1,
            (None, ']' | '}') => depth = depth.checked_sub(1).ok_or("invalid flow value")?,
            (None, ',') if depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        if depth > 32 {
            return Err("YAML nesting too deep".into());
        }
    }
    if depth != 0 || quote.is_some() {
        return Err("unterminated flow value".into());
    }
    if start < text.len() {
        parts.push(text[start..].trim());
    }
    Ok(parts)
}

fn pair(text: &str) -> Result<(String, &str), String> {
    let (key, value) = text.split_once(':').ok_or("expected key: value")?;
    let key = key.trim();
    let key = if key.starts_with(['\'', '"']) {
        if key.len() < 2 || key.as_bytes().last() != key.as_bytes().first() {
            return Err("malformed YAML key".into());
        }
        &key[1..key.len() - 1]
    } else if key.ends_with(['\'', '"']) {
        return Err("malformed YAML key".into());
    } else {
        key
    };
    if key.is_empty() {
        return Err("empty YAML key".into());
    }
    Ok((key.into(), value.trim()))
}

fn flow(text: &str, depth: usize) -> Result<Value, String> {
    if depth > 32 {
        return Err("YAML nesting too deep".into());
    }
    if let Some(inner) = text.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Ok(Value::List(
            split_flow(inner)?
                .into_iter()
                .map(|v| flow(v, depth + 1))
                .collect::<Result<_, _>>()?,
        ));
    }
    if let Some(inner) = text.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut map = Vec::new();
        for part in split_flow(inner)? {
            let (key, value) = pair(part)?;
            insert(&mut map, key, flow(value, depth + 1)?)?;
        }
        return Ok(Value::Map(map));
    }
    if text.starts_with(['\'', '"']) {
        let quote = text.as_bytes()[0];
        if text.len() < 2 || text.as_bytes().last() != Some(&quote) {
            return Err("unterminated quoted scalar".into());
        }
        return Ok(Value::Scalar(text[1..text.len() - 1].into()));
    }
    if text.starts_with(['[', '{', '&', '*', '!', '|', '>']) {
        return Err("unsupported YAML value".into());
    }
    Ok(Value::Scalar(text.into()))
}

fn block(
    lines: &[(usize, &str)],
    at: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<Value, String> {
    if depth > 32 {
        return Err("YAML nesting too deep".into());
    }
    let sequence = lines[*at].1.starts_with("- ");
    let (mut map, mut list) = (Vec::new(), Vec::new());
    while *at < lines.len() && lines[*at].0 == indent {
        let text = lines[*at].1;
        if text.starts_with("- ") != sequence {
            break;
        }
        *at += 1;
        let text = if sequence { text[2..].trim() } else { text };
        let value =
            if !sequence || (text.contains(": ") && !text.starts_with(['{', '[', '\'', '"'])) {
                let (key, rest) = pair(text)?;
                let value = if rest.is_empty()
                    && *at < lines.len()
                    && (lines[*at].0 > indent
                        || (lines[*at].0 == indent && lines[*at].1.starts_with("- ")))
                {
                    block(lines, at, lines[*at].0, depth + 1)?
                } else {
                    flow(rest, depth + 1)?
                };
                if !sequence {
                    insert(&mut map, key, value)?;
                    continue;
                }
                let mut item = vec![(key, value)];
                if *at < lines.len() && lines[*at].0 > indent {
                    if let Value::Map(rest) = block(lines, at, lines[*at].0, depth + 1)? {
                        for (key, value) in rest {
                            insert(&mut item, key, value)?;
                        }
                    } else {
                        return Err("expected route mapping".into());
                    }
                }
                Value::Map(item)
            } else if text.is_empty() && *at < lines.len() && lines[*at].0 > indent {
                block(lines, at, lines[*at].0, depth + 1)?
            } else {
                flow(text, depth + 1)?
            };
        list.push(value);
    }
    Ok(if sequence {
        Value::List(list)
    } else {
        Value::Map(map)
    })
}

fn ipv4(value: &str) -> Result<Ipv4Addr, String> {
    value.parse().map_err(|_| "expected an IPv4 address".into())
}

fn cidr(value: &str) -> Result<(Ipv4Addr, u8), String> {
    let (address, prefix) = value.split_once('/').ok_or("expected IPv4/prefix")?;
    let prefix: u8 = prefix.parse().map_err(|_| "invalid IPv4 prefix")?;
    if prefix > 32 {
        return Err("invalid IPv4 prefix".into());
    }
    Ok((ipv4(address)?, prefix))
}

fn macaddress(value: &Value) -> Result<String, String> {
    let mac = value.scalar()?.to_ascii_lowercase();
    if mac.len() != 17
        || !mac
            .split(':')
            .all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok())
    {
        return Err("invalid MAC address".into());
    }
    Ok(mac)
}

fn ipv4_list(value: &Value) -> Result<Vec<Ipv4Addr>, String> {
    value.list()?.iter().map(|v| ipv4(v.scalar()?)).collect()
}

fn parse_v1(network: &Value) -> Result<NetworkConfig, String> {
    let (mut config, mut nameservers, mut search) = (None, None, Vec::new());
    for entry in network.required("config")?.list()? {
        match entry.required("type")?.scalar()? {
            "physical" if config.is_none() => {
                // This logical name never renames the MAC-selected device.
                entry.get("name")?.map(Value::scalar).transpose()?;
                let macaddress = entry.get("mac_address")?.map(macaddress).transpose()?;
                for subnet in entry.required("subnets")?.list()? {
                    if subnet.required("type")?.scalar()? != "static" {
                        continue;
                    }
                    let netmask = subnet
                        .get("netmask")?
                        .map(|value| -> Result<u8, String> {
                            let netmask = ipv4(value.scalar()?)?;
                            let prefix = u32::from(netmask).leading_ones() as u8;
                            if mask(prefix) != netmask {
                                return Err("noncontiguous IPv4 netmask".into());
                            }
                            Ok(prefix)
                        })
                        .transpose()?;
                    let value = subnet.required("address")?.scalar()?;
                    let (address, prefix) = if value.contains('/') {
                        let (address, prefix) = cidr(value)?;
                        if netmask.is_some_and(|mask| mask != prefix) {
                            return Err("IPv4 prefix conflicts with netmask".into());
                        }
                        (address, prefix)
                    } else {
                        (
                            ipv4(value)?,
                            netmask.ok_or("static IPv4 address requires a netmask")?,
                        )
                    };
                    let gateway = ipv4(subnet.required("gateway")?.scalar()?)?;
                    let on_link = u32::from(address) & u32::from(mask(prefix))
                        != u32::from(gateway) & u32::from(mask(prefix));
                    config = Some(NetworkConfig {
                        macaddress,
                        addresses: vec![(address, prefix)],
                        nameservers: subnet
                            .get("dns_nameservers")?
                            .map(ipv4_list)
                            .transpose()?
                            .unwrap_or_default(),
                        search: Vec::new(),
                        routes: vec![(Ipv4Addr::UNSPECIFIED, 0, gateway, on_link)],
                    });
                    // Only the first static subnet is part of the supported input.
                    break;
                }
            }
            "nameserver" => {
                nameservers
                    .get_or_insert_with(Vec::new)
                    .extend(ipv4_list(entry.required("address")?)?);
                if let Some(value) = entry.get("search")? {
                    for value in value.list()? {
                        let name = value.scalar()?;
                        let domain = name.strip_suffix('.').unwrap_or(name);
                        if domain.is_empty()
                            || domain.len() > 253
                            || !domain.split('.').all(|label| {
                                !label.is_empty()
                                    && label.len() <= 63
                                    && label.as_bytes()[0].is_ascii_alphanumeric()
                                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                                    && label
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            })
                        {
                            return Err("invalid resolver search domain".into());
                        }
                        search.push(name.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    let mut config = config.ok_or("one static IPv4 subnet required")?;
    if let Some(nameservers) = nameservers {
        config.nameservers = nameservers;
    }
    config.search = search;
    Ok(config)
}

pub fn parse_network(text: &str) -> Result<NetworkConfig, String> {
    if text.len() > MAX_NETWORK_BYTES || text.contains('\t') {
        return Err("network-config is too large or contains tabs".into());
    }
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut quote = None;
        let mut end = line.len();
        for (i, ch) in line.char_indices() {
            if quote == Some(ch) {
                quote = None;
            } else if quote.is_none() && matches!(ch, '\'' | '"') {
                quote = Some(ch);
            } else if quote.is_none()
                && ch == '#'
                && (i == 0 || line[..i].ends_with(char::is_whitespace))
            {
                end = i;
                break;
            }
        }
        let line = line[..end].trim_end();
        if !line.is_empty() && line.trim() != "---" {
            lines.push((line.len() - line.trim_start().len(), line.trim_start()));
        }
    }
    if lines.is_empty() || lines.len() > 4096 {
        return Err("invalid network-config length".into());
    }
    let mut at = 0;
    let root = block(&lines, &mut at, lines[0].0, 0)?;
    if at != lines.len() {
        return Err("invalid YAML indentation".into());
    }
    let network = root.get("network")?.unwrap_or(&root);
    match network.required("version")?.scalar()? {
        "1" => return parse_v1(network),
        "2" => {}
        _ => return Err("only network-config versions 1 and 2 are supported".into()),
    }
    let ethernets = network.required("ethernets")?.map()?;
    if ethernets.len() != 1 {
        return Err("one static ethernet configuration required".into());
    }
    let ethernet = &ethernets[0].1;
    let macaddress = ethernet
        .get("match")?
        .map(|m| macaddress(m.required("macaddress")?))
        .transpose()?;
    let addresses = ethernet
        .required("addresses")?
        .list()?
        .iter()
        .map(|v| cidr(v.scalar()?))
        .collect::<Result<Vec<_>, String>>()?;
    if addresses.is_empty() || addresses.len() > 8 {
        return Err("one to eight static IPv4 addresses required".into());
    }
    let nameservers = match ethernet.get("nameservers")? {
        Some(value) => match value.get("addresses")? {
            Some(value) => value
                .list()?
                .iter()
                .map(|v| ipv4(v.scalar()?))
                .collect::<Result<Vec<_>, String>>()?,
            None => Vec::new(),
        },
        None => Vec::new(),
    };
    let mut routes = Vec::new();
    if let Some(value) = ethernet.get("routes")? {
        for route in value.list()? {
            let to = route.required("to")?.scalar()?;
            let (destination, prefix) = if to == "default" {
                (Ipv4Addr::UNSPECIFIED, 0)
            } else {
                cidr(to)?
            };
            let gateway = ipv4(route.required("via")?.scalar()?)?;
            let on_link = match route.get("on-link")?.map(Value::scalar).transpose()? {
                None | Some("false") => false,
                Some("true") => true,
                _ => return Err("on-link must be true or false".into()),
            };
            routes.push((destination, prefix, gateway, on_link));
        }
    }
    Ok(NetworkConfig {
        macaddress,
        addresses,
        nameservers,
        search: Vec::new(),
        routes,
    })
}

fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    })
}

pub fn plan_network(
    config: &NetworkConfig,
    interfaces: &[Interface],
) -> Result<NetworkPlan, String> {
    let candidates: Vec<_> = interfaces
        .iter()
        .filter(|i| i.name != "lo")
        .filter(|i| {
            config
                .macaddress
                .as_ref()
                .is_none_or(|mac| mac.eq_ignore_ascii_case(&i.macaddress))
        })
        .collect();
    if candidates.len() != 1 {
        return Err("network interface selection is missing or ambiguous".into());
    }
    let interface = candidates[0].name.clone();
    if interface.is_empty()
        || interface.len() >= libc::IFNAMSIZ
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err("invalid network interface name".into());
    }
    let mut addresses = Vec::new();
    for (i, &(address, prefix)) in config.addresses.iter().enumerate() {
        let name = if i == 0 {
            interface.clone()
        } else {
            format!("{interface}:{i}")
        };
        if name.len() >= libc::IFNAMSIZ {
            return Err("interface alias is too long".into());
        }
        addresses.push(Address {
            interface: name,
            address,
            netmask: mask(prefix),
        });
    }
    let mut routes = Vec::new();
    for &(destination, prefix, gateway, on_link) in &config.routes {
        let host = Route {
            destination: gateway,
            netmask: Ipv4Addr::BROADCAST,
            gateway: None,
        };
        if on_link && !routes.contains(&host) {
            routes.push(host);
        }
        routes.push(Route {
            destination: Ipv4Addr::from(u32::from(destination) & u32::from(mask(prefix))),
            netmask: mask(prefix),
            gateway: Some(gateway),
        });
    }
    let mut resolv_conf: String = config
        .nameservers
        .iter()
        .map(|ip| format!("nameserver {ip}\n"))
        .collect();
    if !config.search.is_empty() {
        resolv_conf.push_str(&format!("search {}\n", config.search.join(" ")));
    }
    Ok(NetworkPlan {
        interface,
        addresses,
        routes,
        resolv_conf,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ToolRecord {
    pub id: String,
    pub argv: Option<Vec<String>>,
}

pub fn miner_arguments(tools: &[ToolRecord], tls_ip: Ipv4Addr) -> Vec<String> {
    tools
        .iter()
        .flat_map(|tool| ["--tool".to_owned(), tool.id.clone()])
        .chain(["--tls-ip".to_owned(), tls_ip.to_string()])
        .collect()
}

/// T §3: `CAP_SYS_TIME`, which only the `seller` record keeps, to set the
/// guest clock (market P13).
pub const CAP_SYS_TIME: u32 = 25;

/// T §3: the capabilities a tool record keeps after init changes its uid
/// and gid, as a bit set: `CAP_SYS_TIME` for `seller`, none otherwise.
pub fn tool_capabilities(id: &str) -> u64 {
    if id == "seller" {
        1 << CAP_SYS_TIME
    } else {
        0
    }
}

/// Between fork and exec, after the uid change with `PR_SET_KEEPCAPS`: the
/// process keeps exactly `capabilities` as its permitted, effective,
/// inheritable and ambient sets, so they survive the exec of the
/// unprivileged program under `no_new_privs`; every other capability goes.
pub fn keep_capabilities(capabilities: u64) -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let half = |shift: u32| {
        let bits = (capabilities >> shift) as u32;
        Data {
            effective: bits,
            permitted: bits,
            inheritable: bits,
        }
    };
    // `_LINUX_CAPABILITY_VERSION_3`: two 32-bit halves.
    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [half(0), half(32)];
    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    for capability in (0..64).filter(|bit| capabilities >> bit & 1 == 1) {
        let raise = libc::PR_CAP_AMBIENT_RAISE as libc::c_ulong;
        if unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                raise,
                capability as libc::c_ulong,
                0,
                0,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn configure_child(command: &mut Command, http01: Option<&TcpListener>) -> io::Result<()> {
    let inherited = match http01 {
        Some(listener) => {
            let flags = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFD) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe {
                libc::fcntl(
                    listener.as_raw_fd(),
                    libc::F_SETFD,
                    flags | libc::FD_CLOEXEC,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            // Keep the source above FD3 so dup2 always clears close-on-exec
            // on the miner's one inherited descriptor.
            let source = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 4) };
            if source < 0 {
                return Err(io::Error::last_os_error());
            }
            Some(unsafe { OwnedFd::from_raw_fd(source) })
        }
        None => None,
    };
    unsafe {
        command.pre_exec(move || {
            if let Some(listener) = &inherited {
                if libc::dup2(listener.as_raw_fd(), 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// Whether every number token of already parsed JSON `text` is a finite
/// `f64`. serde_json refuses such numbers only without its
/// `arbitrary_precision` feature, which another crate may enable.
fn numbers_finite(text: &str) -> bool {
    let bytes = text.as_bytes();
    let (mut i, mut in_string) = (0, false);
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            match b {
                b'\\' => i += 1,
                b'"' => in_string = false,
                _ => {}
            }
        } else if b == b'"' {
            in_string = true;
        } else if b == b'-' || b.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && matches!(bytes[i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                i += 1;
            }
            if !text[start..i].parse::<f64>().is_ok_and(f64::is_finite) {
                return false;
            }
            continue;
        }
        i += 1;
    }
    true
}

pub fn parse_tools(text: &str) -> Result<Vec<ToolRecord>, String> {
    let record: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| format!("invalid measured tools JSON: {error}"))?;
    if !numbers_finite(text) {
        return Err("invalid measured tools JSON: number out of range".into());
    }
    let records = record
        .get("tools")
        .and_then(serde_json::Value::as_array)
        .ok_or("measured tools must be an array")?;
    if records.is_empty() {
        return Err("at least one measured tool required".into());
    }
    let mut tools = Vec::new();
    for record in records {
        let id = record
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or("measured tool id must be a string")?;
        let bytes = id.as_bytes();
        if !(1..=32).contains(&bytes.len())
            || !bytes[0].is_ascii_lowercase()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            || tools.iter().any(|tool: &ToolRecord| tool.id == id)
        {
            return Err("invalid or duplicate measured tool id".into());
        }
        // The miner refuses the tool id `miner` (T §3.4); the measured record
        // follows the same rule (T §3.5).
        if id == "miner" {
            return Err("the measured tool id miner is reserved".into());
        }
        let argv = record
            .get("argv")
            .map(|value| -> Result<Vec<String>, String> {
                let argv = value
                    .as_array()
                    .ok_or("measured tool argv must be an array")?
                    .iter()
                    .map(|value| {
                        value
                            .as_str()
                            .filter(|value| !value.contains('\0'))
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                "measured tool argv must contain NUL-free strings".to_owned()
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if argv.first() != Some(&format!("/tools/{id}")) {
                    return Err("measured tool argv must start with /tools/<id>".into());
                }
                Ok(argv)
            })
            .transpose()?;
        tools.push(ToolRecord {
            id: id.into(),
            argv,
        });
    }
    Ok(tools)
}

#[cfg(test)]
mod tests;
