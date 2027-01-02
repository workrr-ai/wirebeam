use std::net::Ipv4Addr;

/// Builds platform-specific route commands for mesh CIDR and optional exit node.
pub fn mesh_route_command(iface: &str, cidr: &str) -> Vec<String> {
    if cfg!(target_os = "macos") {
        vec![
            "route".into(),
            "-n".into(),
            "add".into(),
            "-net".into(),
            cidr.into(),
            "-interface".into(),
            iface.into(),
        ]
    } else if cfg!(target_os = "linux") {
        vec![
            "ip".into(),
            "route".into(),
            "replace".into(),
            cidr.into(),
            "dev".into(),
            iface.into(),
        ]
    } else if cfg!(target_os = "windows") {
        vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "route".into(),
            cidr.into(),
            iface.into(),
        ]
    } else {
        vec!["route".into(), "add".into(), cidr.into(), iface.into()]
    }
}

pub fn mesh_route_delete_command(iface: &str, cidr: &str) -> Vec<String> {
    if cfg!(target_os = "macos") {
        vec![
            "route".into(),
            "-n".into(),
            "delete".into(),
            "-net".into(),
            cidr.into(),
            "-interface".into(),
            iface.into(),
        ]
    } else if cfg!(target_os = "linux") {
        vec![
            "ip".into(),
            "route".into(),
            "del".into(),
            cidr.into(),
            "dev".into(),
            iface.into(),
        ]
    } else if cfg!(target_os = "windows") {
        vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "delete".into(),
            "route".into(),
            cidr.into(),
            iface.into(),
        ]
    } else {
        vec!["route".into(), "delete".into(), cidr.into()]
    }
}

/// Parses Linux `ip route show default` output into `(gateway_ip, wan_iface)`.
pub fn parse_linux_default_route(output: &str) -> Option<(String, String)> {
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() != Some(&"default") {
            continue;
        }
        let mut gw: Option<String> = None;
        let mut dev: Option<String> = None;
        let mut i = 1;
        while i + 1 < tokens.len() {
            match tokens[i] {
                "via" => {
                    gw = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "dev" => {
                    dev = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let (Some(g), Some(d)) = (gw, dev) {
            if g.parse::<Ipv4Addr>().is_ok() {
                return Some((g, d));
            }
        }
    }
    None
}

/// Parses macOS `route -n get default` output into `(gateway_ip, wan_iface)`.
pub fn parse_macos_default_route(output: &str) -> Option<(String, String)> {
    let mut gw: Option<String> = None;
    let mut iface: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            gw = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            iface = Some(rest.trim().to_string());
        }
    }
    if let (Some(g), Some(d)) = (gw, iface) {
        if g.parse::<Ipv4Addr>().is_ok() {
            return Some((g, d));
        }
    }
    None
}

/// Parses Windows `route print 0.0.0.0` output into `(gateway_ip, iface_ip)`.
pub fn parse_windows_default_route(output: &str) -> Option<(String, String)> {
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 4 && tokens[0] == "0.0.0.0" && tokens[1] == "0.0.0.0" {
            let gw = tokens[2];
            let iface = tokens[3];
            if gw.parse::<Ipv4Addr>().is_ok() {
                return Some((gw.to_string(), iface.to_string()));
            }
        }
    }
    None
}

/// Detects the physical default IPv4 gateway and WAN interface name.
pub fn detect_default_gateway() -> Option<(String, String)> {
    if cfg!(target_os = "linux") {
        let out = std::process::Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .ok()?;
        parse_linux_default_route(&String::from_utf8_lossy(&out.stdout))
    } else if cfg!(target_os = "macos") {
        let out = std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        parse_macos_default_route(&String::from_utf8_lossy(&out.stdout))
    } else if cfg!(target_os = "windows") {
        let out = std::process::Command::new("route")
            .args(["print", "0.0.0.0"])
            .output()
            .ok()?;
        parse_windows_default_route(&String::from_utf8_lossy(&out.stdout))
    } else {
        None
    }
}

pub fn exit_node_route_commands(iface: &str, gateway: Option<&str>) -> Vec<Vec<String>> {
    if cfg!(target_os = "linux") {
        if let Some(gw) = gateway {
            vec![
                vec!["ip".into(), "route".into(), "replace".into(), "0.0.0.0/1".into(), "via".into(), gw.into(), "dev".into(), iface.into()],
                vec!["ip".into(), "route".into(), "replace".into(), "128.0.0.0/1".into(), "via".into(), gw.into(), "dev".into(), iface.into()],
            ]
        } else {
            vec![
                vec!["ip".into(), "route".into(), "replace".into(), "0.0.0.0/1".into(), "dev".into(), iface.into()],
                vec!["ip".into(), "route".into(), "replace".into(), "128.0.0.0/1".into(), "dev".into(), iface.into()],
            ]
        }
    } else if cfg!(target_os = "windows") {
        vec![
            vec!["netsh".into(), "interface".into(), "ipv4".into(), "add".into(), "route".into(), "0.0.0.0/1".into(), iface.into()],
            vec!["netsh".into(), "interface".into(), "ipv4".into(), "add".into(), "route".into(), "128.0.0.0/1".into(), iface.into()],
        ]
    } else {
        vec![
            vec!["route".into(), "-n".into(), "add".into(), "-net".into(), "0.0.0.0/1".into(), "-interface".into(), iface.into()],
            vec!["route".into(), "-n".into(), "add".into(), "-net".into(), "128.0.0.0/1".into(), "-interface".into(), iface.into()],
        ]
    }
}

pub fn exit_node_route_delete_commands(iface: &str) -> Vec<Vec<String>> {
    if cfg!(target_os = "linux") {
        vec![
            vec!["ip".into(), "route".into(), "del".into(), "0.0.0.0/1".into(), "dev".into(), iface.into()],
            vec!["ip".into(), "route".into(), "del".into(), "128.0.0.0/1".into(), "dev".into(), iface.into()],
        ]
    } else if cfg!(target_os = "windows") {
        vec![
            vec!["netsh".into(), "interface".into(), "ipv4".into(), "delete".into(), "route".into(), "0.0.0.0/1".into(), iface.into()],
            vec!["netsh".into(), "interface".into(), "ipv4".into(), "delete".into(), "route".into(), "128.0.0.0/1".into(), iface.into()],
        ]
    } else {
        vec![
            vec!["route".into(), "-n".into(), "delete".into(), "-net".into(), "0.0.0.0/1".into(), "-interface".into(), iface.into()],
            vec!["route".into(), "-n".into(), "delete".into(), "-net".into(), "128.0.0.0/1".into(), "-interface".into(), iface.into()],
        ]
    }
}

pub fn is_external_routable_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_reserved = o[0] >= 240;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_cgnat
        || is_benchmark
        || is_reserved)
}

pub fn exit_node_ipv6_killswitch_commands() -> Vec<Vec<String>> {
    if cfg!(target_os = "linux") {
        vec![vec![
            "ip".into(),
            "-6".into(),
            "route".into(),
            "replace".into(),
            "blackhole".into(),
            "2000::/3".into(),
        ]]
    } else if cfg!(target_os = "windows") {
        vec![vec![
            "netsh".into(),
            "interface".into(),
            "ipv6".into(),
            "add".into(),
            "route".into(),
            "2000::/3".into(),
            "1".into(),
            "store=active".into(),
        ]]
    } else {
        vec![vec![
            "route".into(),
            "-n".into(),
            "add".into(),
            "-inet6".into(),
            "-net".into(),
            "2000::/3".into(),
            "::1".into(),
            "-reject".into(),
        ]]
    }
}

pub fn exit_node_ipv6_killswitch_delete_commands() -> Vec<Vec<String>> {
    if cfg!(target_os = "linux") {
        vec![vec![
            "ip".into(),
            "-6".into(),
            "route".into(),
            "del".into(),
            "blackhole".into(),
            "2000::/3".into(),
        ]]
    } else if cfg!(target_os = "windows") {
        vec![vec![
            "netsh".into(),
            "interface".into(),
            "ipv6".into(),
            "delete".into(),
            "route".into(),
            "2000::/3".into(),
            "1".into(),
            "store=active".into(),
        ]]
    } else {
        vec![vec![
            "route".into(),
            "-n".into(),
            "delete".into(),
            "-inet6".into(),
            "-net".into(),
            "2000::/3".into(),
        ]]
    }
}

pub fn should_enable_exit_ipv6_killswitch() -> bool {
    !matches!(
        std::env::var("WIREBEAM_EXIT_IPV6_KILLSWITCH")
            .ok()
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("0" | "false" | "off")
    )
}

pub fn apply_exit_node_ipv6_killswitch(dry_run: bool) -> bool {
    if !should_enable_exit_ipv6_killswitch() {
        return false;
    }
    let mut ok = true;
    for cmd in exit_node_ipv6_killswitch_commands() {
        ok &= run_cmd(&cmd, dry_run, "exit-node ipv6 kill-switch add");
    }
    ok
}

pub fn cleanup_exit_node_ipv6_killswitch(dry_run: bool) {
    for cmd in exit_node_ipv6_killswitch_delete_commands() {
        run_cmd(&cmd, dry_run, "exit-node ipv6 kill-switch cleanup");
    }
}

pub fn apply_bypass_host_routes(ips: &[Ipv4Addr], dry_run: bool) -> Vec<Ipv4Addr> {
    let mut unique = Vec::new();
    for &ip in ips {
        if is_external_routable_ipv4(ip) && !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    if unique.is_empty() {
        return unique;
    }
    if let Some((gw, wan_iface)) = if dry_run {
        Some(("192.0.2.1".to_string(), "eth0".to_string()))
    } else {
        detect_default_gateway()
    } {
        for &ip in &unique {
            let cmd = bypass_route_add_cmd(ip, &gw, &wan_iface);
            run_cmd(&cmd, dry_run, "exit-node bypass add");
        }
    } else {
        eprintln!("Warning: could not detect default gateway for exit-node bypass routes.");
    }
    unique
}

pub fn cleanup_bypass_host_routes(ips: &[Ipv4Addr], dry_run: bool) {
    for &ip in ips {
        let cmd = bypass_route_del_cmd(ip);
        run_cmd(&cmd, dry_run, "exit-node bypass cleanup");
    }
}

fn bypass_route_add_cmd(ip: Ipv4Addr, gw: &str, wan_iface: &str) -> Vec<String> {
    if cfg!(target_os = "linux") {
        vec![
            "ip".into(),
            "route".into(),
            "replace".into(),
            format!("{ip}/32"),
            "via".into(),
            gw.into(),
            "dev".into(),
            wan_iface.into(),
        ]
    } else if cfg!(target_os = "windows") {
        vec![
            "route".into(),
            "add".into(),
            ip.to_string(),
            "mask".into(),
            "255.255.255.255".into(),
            gw.into(),
        ]
    } else {
        vec![
            "route".into(),
            "-n".into(),
            "add".into(),
            "-host".into(),
            ip.to_string(),
            gw.into(),
        ]
    }
}

fn bypass_route_del_cmd(ip: Ipv4Addr) -> Vec<String> {
    if cfg!(target_os = "linux") {
        vec!["ip".into(), "route".into(), "del".into(), format!("{ip}/32")]
    } else if cfg!(target_os = "windows") {
        vec!["route".into(), "delete".into(), ip.to_string()]
    } else {
        vec!["route".into(), "-n".into(), "delete".into(), "-host".into(), ip.to_string()]
    }
}

fn run_cmd(cmd: &[String], dry_run: bool, label: &str) -> bool {
    if cmd.is_empty() {
        return true;
    }
    if dry_run {
        println!("[dry-run] {label}: {}", cmd.join(" "));
        return true;
    }
    match std::process::Command::new(&cmd[0]).args(&cmd[1..]).status() {
        Ok(s) if s.success() => true,
        Ok(s) => {
            eprintln!("Warning: {label} exited with {s}: {}", cmd.join(" "));
            false
        }
        Err(e) => {
            eprintln!("Warning: {label} failed to execute ({e}): {}", cmd.join(" "));
            false
        }
    }
}

pub fn apply_mesh_routes(iface: &str, cidr: &str, dry_run: bool) {
    let cmd = mesh_route_command(iface, cidr);
    run_cmd(&cmd, dry_run, "route add");
}

pub fn cleanup_mesh_routes(iface: &str, cidr: &str, dry_run: bool) {
    let cmd = mesh_route_delete_command(iface, cidr);
    run_cmd(&cmd, dry_run, "route cleanup");
}

/// Parses an IPv4 CIDR string (`a.b.c.d/prefix`) requiring `8 <= prefix <= 32`.
/// Returns the masked network address and prefix length.
pub fn parse_ipv4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_str, mask_str) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u8 = mask_str.parse().ok()?;
    if !(8..=32).contains(&prefix) {
        return None;
    }
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    Some((net, prefix))
}

/// Checks whether `ip` falls within `(net, prefix)`.
pub fn cidr_contains(net: Ipv4Addr, prefix: u8, ip: Ipv4Addr) -> bool {
    let mask = if prefix == 0 {
        0
    } else if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// Checks whether two IPv4 CIDRs overlap.
pub fn cidrs_overlap(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let min_prefix = a.1.min(b.1);
    let mask = if min_prefix == 0 {
        0
    } else if min_prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - min_prefix)
    };
    (u32::from(a.0) & mask) == (u32::from(b.0) & mask)
}

pub fn apply_scoped_egress_route(iface: &str, cidr: &str, dry_run: bool) {
    let cmd = mesh_route_command(iface, cidr);
    run_cmd(&cmd, dry_run, "scoped-egress route add");
}

pub fn cleanup_scoped_egress_route(iface: &str, cidr: &str, dry_run: bool) {
    let cmd = mesh_route_delete_command(iface, cidr);
    run_cmd(&cmd, dry_run, "scoped-egress route cleanup");
}

/// Pins `/32` bypass routes via the physical default gateway for control-plane / endpoint / TURN IPs,
/// then installs split default routes `0.0.0.0/1` and `128.0.0.0/1` into `iface`.
/// Returns the deduplicated list of bypass IPs installed so cleanup can remove them reliably.
pub fn apply_exit_node_routes(
    iface: &str,
    bypass_ips: &[Ipv4Addr],
    dry_run: bool,
) -> Vec<Ipv4Addr> {
    let unique = apply_bypass_host_routes(bypass_ips, dry_run);

    for cmd in exit_node_route_commands(iface, None) {
        run_cmd(&cmd, dry_run, "exit-node route add");
    }
    unique
}

pub fn cleanup_exit_node_routes(iface: &str, bypass_ips: &[Ipv4Addr], dry_run: bool) {
    for cmd in exit_node_route_delete_commands(iface) {
        run_cmd(&cmd, dry_run, "exit-node route cleanup");
    }
    cleanup_bypass_host_routes(bypass_ips, dry_run);
}

fn valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Builds the ordered iptables rule definitions for Linux exit-node NAT hosting.
/// Each tuple is `(action_flag_on_add, rule_args)`. Metadata/loopback/RFC1918 DROP rules use `-I`
/// so they always evaluate ahead of `FORWARD -j ACCEPT`.
#[allow(dead_code)]
pub fn exit_node_nat_rules(iface: &str, mesh_cidr: &str, wan_iface: &str) -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            "-A",
            vec![
                "-t".into(),
                "nat".into(),
                "POSTROUTING".into(),
                "-s".into(),
                mesh_cidr.into(),
                "-o".into(),
                wan_iface.into(),
                "-j".into(),
                "MASQUERADE".into(),
            ],
        ),
        (
            "-I",
            vec![
                "FORWARD".into(),
                "-i".into(),
                iface.into(),
                "-d".into(),
                "169.254.0.0/16".into(),
                "-j".into(),
                "DROP".into(),
            ],
        ),
        (
            "-I",
            vec![
                "FORWARD".into(),
                "-i".into(),
                iface.into(),
                "-d".into(),
                "127.0.0.0/8".into(),
                "-j".into(),
                "DROP".into(),
            ],
        ),
        (
            "-I",
            vec![
                "FORWARD".into(),
                "-i".into(),
                iface.into(),
                "-d".into(),
                "10.0.0.0/8".into(),
                "-j".into(),
                "DROP".into(),
            ],
        ),
        (
            "-I",
            vec![
                "FORWARD".into(),
                "-i".into(),
                iface.into(),
                "-d".into(),
                "172.16.0.0/12".into(),
                "-j".into(),
                "DROP".into(),
            ],
        ),
        (
            "-I",
            vec![
                "FORWARD".into(),
                "-i".into(),
                iface.into(),
                "-d".into(),
                "192.168.0.0/16".into(),
                "-j".into(),
                "DROP".into(),
            ],
        ),
        (
            "-A",
            vec![
                "FORWARD".into(),
                "-i".into(),
                iface.into(),
                "-o".into(),
                wan_iface.into(),
                "-j".into(),
                "ACCEPT".into(),
            ],
        ),
        (
            "-A",
            vec![
                "FORWARD".into(),
                "-i".into(),
                wan_iface.into(),
                "-o".into(),
                iface.into(),
                "-m".into(),
                "conntrack".into(),
                "--ctstate".into(),
                "RELATED,ESTABLISHED".into(),
                "-j".into(),
                "ACCEPT".into(),
            ],
        ),
    ]
}

/// Enables Linux IPv4 forwarding + outbound NAT (MASQUERADE) so this node can serve as an
/// internet / scoped-egress exit node for mesh peers. Exit-node hosting is Linux-only.
/// Returns the detected WAN interface name when enabled, or `None` on non-Linux platforms.
pub fn enable_exit_node_nat(iface: &str, mesh_cidr: &str, dry_run: bool) -> Option<String> {
    if !cfg!(target_os = "linux") {
        eprintln!("Exit-node NAT hosting is supported on Linux only.");
        return None;
    }
    if !valid_iface_name(iface) {
        return None;
    }
    let wan_iface = if dry_run {
        "eth0".to_string()
    } else {
        detect_default_gateway().map(|(_, d)| d)?
    };
    if !valid_iface_name(&wan_iface) {
        return None;
    }

    run_cmd(
        &["sysctl".into(), "-w".into(), "net.ipv4.ip_forward=1".into()],
        dry_run,
        "exit-node sysctl",
    );
    let rules = exit_node_nat_rules(iface, mesh_cidr, &wan_iface);
    for (op, r) in rules {
        if dry_run {
            println!("[dry-run] exit-node iptables: iptables {op} {}", r.join(" "));
            continue;
        }
        if r.first().map(|s| s.as_str()) == Some("-t") {
            let mut c = vec!["iptables".to_string(), r[0].clone(), r[1].clone(), "-C".to_string()];
            c.extend(r[2..].iter().cloned());
            let exists = std::process::Command::new(&c[0]).args(&c[1..]).status().map(|s| s.success()).unwrap_or(false);
            if !exists {
                let mut a = vec!["iptables".to_string(), r[0].clone(), r[1].clone(), op.to_string()];
                a.extend(r[2..].iter().cloned());
                run_cmd(&a, false, "exit-node iptables");
            }
        } else {
            let mut check = vec!["-C".to_string()];
            check.extend(r.iter().cloned());
            let exists = std::process::Command::new("iptables").args(&check).status().map(|s| s.success()).unwrap_or(false);
            if !exists {
                let mut a = vec!["iptables".to_string(), op.to_string()];
                a.extend(r.iter().cloned());
                run_cmd(&a, false, "exit-node iptables");
            }
        }
    }

    println!("Exit-node NAT enabled on {iface} -> {wan_iface} for {mesh_cidr}");
    Some(wan_iface)
}

pub fn disable_exit_node_nat(iface: &str, mesh_cidr: &str, wan_iface: &str, dry_run: bool) {
    if !cfg!(target_os = "linux") {
        return;
    }
    for (_, r) in exit_node_nat_rules(iface, mesh_cidr, wan_iface) {
        let cmd = if r.first().map(|s| s.as_str()) == Some("-t") {
            let mut d = vec!["iptables".to_string(), r[0].clone(), r[1].clone(), "-D".to_string()];
            d.extend(r[2..].iter().cloned());
            d
        } else {
            let mut d = vec!["iptables".to_string(), "-D".to_string()];
            d.extend(r.iter().cloned());
            d
        };
        run_cmd(&cmd, dry_run, "exit-node iptables cleanup");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_default_gateway() {
        let out = "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.42 metric 100\n";
        assert_eq!(
            parse_linux_default_route(out),
            Some(("192.168.1.1".into(), "eth0".into()))
        );
        assert_eq!(parse_linux_default_route("10.0.0.0/8 dev tun0\n"), None);
    }

    #[test]
    fn parses_macos_default_gateway() {
        let out = "   route to: default\ndestination: default\n       mask: default\n    gateway: 10.0.0.1\n  interface: en0\n";
        assert_eq!(
            parse_macos_default_route(out),
            Some(("10.0.0.1".into(), "en0".into()))
        );
    }

    #[test]
    fn parses_windows_default_gateway() {
        let out = "Active Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     25\n";
        assert_eq!(
            parse_windows_default_route(out),
            Some(("192.168.1.1".into(), "192.168.1.50".into()))
        );
    }

    #[test]
    fn builds_split_default_exit_node_routes() {
        let cmds = exit_node_route_commands("utun9", None);
        assert_eq!(cmds.len(), 2);
        assert!(cmds[0].iter().any(|t| t == "0.0.0.0/1"));
        assert!(cmds[1].iter().any(|t| t == "128.0.0.0/1"));
    }

    #[test]
    fn filters_private_ips_out_of_bypass_routes() {
        assert!(!is_external_routable_ipv4(Ipv4Addr::new(10, 13, 0, 2)));
        assert!(!is_external_routable_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_external_routable_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_external_routable_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_external_routable_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(!is_external_routable_ipv4(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(is_external_routable_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn rejects_leading_dash_iface_names_and_builds_ipv6_killswitch() {
        assert!(valid_iface_name("wirebeam0"));
        assert!(!valid_iface_name("-bad"));
        assert!(!valid_iface_name(""));
        let add_cmds = exit_node_ipv6_killswitch_commands();
        let del_cmds = exit_node_ipv6_killswitch_delete_commands();
        assert!(!add_cmds.is_empty() && add_cmds[0].iter().any(|t| t == "2000::/3"));
        assert!(!del_cmds.is_empty() && del_cmds[0].iter().any(|t| t == "2000::/3"));
    }

    #[test]
    fn parses_and_matches_ipv4_cidrs() {
        assert_eq!(parse_ipv4_cidr("0.0.0.0/0"), None);
        assert_eq!(parse_ipv4_cidr("10.0.0.0/7"), None);
        assert_eq!(parse_ipv4_cidr("203.0.113.55/24"), Some((Ipv4Addr::new(203, 0, 113, 0), 24)));
        let (net, prefix) = parse_ipv4_cidr("54.12.0.0/16").unwrap();
        assert!(cidr_contains(net, prefix, Ipv4Addr::new(54, 12, 99, 1)));
        assert!(!cidr_contains(net, prefix, Ipv4Addr::new(54, 13, 0, 1)));
        assert!(cidrs_overlap((Ipv4Addr::new(10, 13, 0, 0), 16), (Ipv4Addr::new(10, 13, 5, 0), 24)));
        assert!(!cidrs_overlap((Ipv4Addr::new(10, 13, 0, 0), 16), (Ipv4Addr::new(54, 12, 0, 0), 16)));
    }

    #[test]
    fn exit_node_nat_inserts_imds_and_loopback_drops_before_forward_accept() {
        let rules = exit_node_nat_rules("wb0", "10.13.0.0/16", "eth0");
        let idx_imds = rules
            .iter()
            .position(|(op, r)| *op == "-I" && r.iter().any(|x| x == "169.254.0.0/16") && r.iter().any(|x| x == "DROP"))
            .expect("must insert IMDS DROP rule");
        let idx_lo = rules
            .iter()
            .position(|(op, r)| *op == "-I" && r.iter().any(|x| x == "127.0.0.0/8") && r.iter().any(|x| x == "DROP"))
            .expect("must insert loopback DROP rule");
        let idx_accept = rules
            .iter()
            .position(|(op, r)| *op == "-A" && r.first().map(|s| s.as_str()) == Some("FORWARD") && r.iter().any(|x| x == "ACCEPT"))
            .expect("must have FORWARD ACCEPT rule");
        assert!(idx_imds < idx_accept);
        assert!(idx_lo < idx_accept);
        for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            let idx = rules
                .iter()
                .position(|(op, r)| *op == "-I" && r.iter().any(|x| x == cidr) && r.iter().any(|x| x == "DROP"))
                .expect("must insert RFC 1918 DROP rule");
            assert!(idx < idx_accept);
        }
    }
}
