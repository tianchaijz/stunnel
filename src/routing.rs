use ipnet::IpNet;
use serde::Deserialize;
use std::{
    io,
    net::{IpAddr, SocketAddr},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Direct,
    Tunnel,
}

#[derive(Debug, Clone)]
enum Matcher {
    Network(IpNet),
    Domain { suffix: String, wildcard: bool },
}
#[derive(Debug, Clone)]
pub struct Rule {
    matcher: Matcher,
    action: Action,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "crate::config::RawRoutingConfig")]
pub struct Routing {
    pub bypass_local: bool,
    rules: Vec<Rule>,
}
impl Default for Routing {
    fn default() -> Self {
        Self {
            bypass_local: true,
            rules: Vec::new(),
        }
    }
}
impl Routing {
    pub(crate) fn new(bypass_local: bool, rules: Vec<Rule>) -> Self {
        Self {
            bypass_local,
            rules,
        }
    }
    pub fn action(&self, target: &Target) -> Action {
        for rule in &self.rules {
            let matches = match (&rule.matcher, &target.host) {
                (Matcher::Network(net), Host::Ip(ip)) => net.contains(ip),
                (Matcher::Domain { suffix, wildcard }, Host::Name(name)) if valid_domain(name) => {
                    name == suffix && !wildcard
                        || *wildcard
                            && name
                                .strip_suffix(suffix)
                                .is_some_and(|s| s.ends_with('.') && s.len() > 1)
                }
                _ => false,
            };
            if matches {
                return rule.action;
            }
        }
        if self.bypass_local
            && match &target.host {
                Host::Ip(ip) => is_local(*ip),
                Host::Name(name) => name == "localhost",
            }
        {
            Action::Direct
        } else {
            Action::Tunnel
        }
    }
}
impl Rule {
    pub(crate) fn new(
        cidr: Option<String>,
        domain: Option<String>,
        action: Action,
    ) -> Result<Self, String> {
        let matcher = match (cidr, domain) {
            (Some(cidr), None) => {
                let mut net: IpNet = cidr
                    .parse()
                    .map_err(|_| format!("invalid routing CIDR: {cidr}"))?;
                if net.addr() != net.network() {
                    return Err(format!("routing CIDR has host bits: {cidr}"));
                }
                if let IpNet::V6(v6) = net
                    && let Some(v4) = v6.addr().to_ipv4_mapped()
                {
                    if v6.prefix_len() < 96 {
                        return Err("mapped routing CIDR must have prefix >=96".into());
                    }
                    net = IpNet::new(v4.into(), v6.prefix_len() - 96).map_err(|e| e.to_string())?;
                }
                Matcher::Network(net)
            }
            (None, Some(domain)) => {
                let wildcard = domain.starts_with("*.");
                let suffix = canonical_name(if wildcard { &domain[2..] } else { &domain });
                if !valid_domain(&suffix)
                    || suffix.parse::<IpAddr>().is_ok()
                    || suffix
                        .split('.')
                        .all(|s| s.bytes().all(|b| b.is_ascii_digit()))
                {
                    return Err(format!("invalid routing domain: {domain}"));
                }
                Matcher::Domain { suffix, wildcard }
            }
            _ => return Err("routing rule requires exactly one of cidr or domain".into()),
        };
        Ok(Self { matcher, action })
    }
}
fn canonical_name(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}
fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.is_ascii()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        _ => ip,
    }
}
pub fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() && v6.scope_id() == 0 => {
            SocketAddr::new(normalize_ip(addr.ip()), addr.port())
        }
        _ => addr,
    }
}
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}
#[derive(Debug, Clone)]
pub(crate) enum Host {
    Ip(IpAddr),
    Name(String),
}
#[derive(Debug, Clone)]
pub struct Target {
    pub(crate) host: Host,
    pub(crate) port: u16,
    pub authority: String,
}
impl Target {
    pub fn parse(authority: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid or scoped proxy authority",
            )
        };
        if authority.contains('%') {
            return Err(invalid());
        }
        let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
        let port = port.parse::<u16>().map_err(|_| invalid())?;
        let host = if host.starts_with('[') {
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .ok_or_else(invalid)?;
            host.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
            host
        } else {
            if host.contains(':') {
                return Err(invalid());
            }
            host
        };
        if host.is_empty() {
            return Err(invalid());
        }
        let host = host
            .parse::<IpAddr>()
            .map(|ip| Host::Ip(normalize_ip(ip)))
            .unwrap_or_else(|_| Host::Name(canonical_name(host)));
        Ok(Self {
            host,
            port,
            authority: authority.into(),
        })
    }
    pub fn from_addr(addr: SocketAddr) -> Self {
        Self {
            host: Host::Ip(normalize_ip(addr.ip())),
            port: addr.port(),
            authority: addr.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn action(routing: &Routing, host: &str) -> Action {
        routing.action(&Target::parse(&format!("{host}:80")).unwrap())
    }
    #[test]
    fn preset_has_explicit_boundaries() {
        for host in [
            "127.0.0.0",
            "127.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "169.254.0.0",
            "169.254.255.255",
            "[::1]",
            "[fc00::]",
            "[fdff:ffff::]",
            "[fe80::]",
            "[febf:ffff::]",
            "localhost",
            "LOCALHOST.",
            "[::ffff:127.0.0.1]",
        ] {
            assert_eq!(action(&Routing::default(), host), Action::Direct, "{host}");
        }
        for host in [
            "0.0.0.0",
            "9.255.255.255",
            "11.0.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "[::]",
            "[fbff::]",
            "[fe00::]",
            "[fe7f::]",
            "[fec0::]",
            "[ff02::1]",
            "[2001:db8::1]",
            "foo.localhost",
            "localhost..",
            "local",
            "example.local",
            "public.invalid",
        ] {
            assert_eq!(action(&Routing::default(), host), Action::Tunnel, "{host}");
        }
    }
    #[test]
    fn ordered_rules_override_preset_without_resolving_names() {
        let routing: Routing = toml::from_str("bypass_local=false\n[[rules]]\ndomain='*.office.example'\naction='direct'\n[[rules]]\ndomain='deep.office.example'\naction='tunnel'\n[[rules]]\ncidr='127.0.0.0/8'\naction='direct'\n").unwrap();
        for host in [
            "child.office.example",
            "DEEP.OFFICE.EXAMPLE.",
            "many.labels.office.example",
            "127.1.2.3",
        ] {
            assert_eq!(action(&routing, host), Action::Direct, "{host}");
        }
        for host in [
            "office.example",
            "badoffice.example",
            "foo..office.example",
            "localhost",
            "10.1.2.3",
        ] {
            assert_eq!(action(&routing, host), Action::Tunnel, "{host}");
        }
        let routing: Routing =
            toml::from_str("[[rules]]\ncidr='::ffff:127.0.0.0/104'\naction='tunnel'\n").unwrap();
        assert_eq!(action(&routing, "[::ffff:127.0.0.1]"), Action::Tunnel);
        assert_eq!(action(&routing, "127.0.0.1"), Action::Tunnel);
        let routing: Routing = toml::from_str("[[rules]]\ncidr='::/0'\naction='tunnel'").unwrap();
        assert_eq!(action(&routing, "[::ffff:127.0.0.1]"), Action::Direct);
    }
    #[test]
    fn rejects_ambiguous_invalid_or_noncanonical_rules() {
        for rule in [
            "action='direct'",
            "cidr='10.0.0.0/8'\ndomain='example.com'\naction='direct'",
            "cidr='10.1.0.0/8'\naction='direct'",
            "cidr='::ffff:0:0/95'\naction='direct'",
            "cidr='bad'\naction='direct'",
            "domain='example.com'\naction='DIRECT'",
            "domain='a.*.example'\naction='direct'",
            "domain='example..com'\naction='direct'",
            "domain='-example.com'\naction='direct'",
            "domain='127.0.0.1'\naction='direct'",
            "domain='[::1]'\naction='direct'",
            "domain='münich.example'\naction='direct'",
            "domain='example.com:80'\naction='direct'",
            "domain='example.com'\naction='direct'\nextra=true",
        ] {
            assert!(
                toml::from_str::<Routing>(&format!("[[rules]]\n{rule}")).is_err(),
                "{rule}"
            );
        }
        assert!(toml::from_str::<Routing>("extra=true").is_err());
    }
    #[test]
    fn preserves_tunnel_authority_and_normalizes_mapped_direct_ip() {
        let target = Target::parse("[::ffff:127.0.0.1]:8080").unwrap();
        assert_eq!(target.authority, "[::ffff:127.0.0.1]:8080");
        assert!(matches!(target.host, Host::Ip(IpAddr::V4(_))));
        assert!(Target::parse("[fe80::1%eth0]:80").is_err());
        assert!(Target::parse("[localhost]:80").is_err());
    }
    #[test]
    fn ipv6_authorities_require_brackets_and_names_remain_opaque() {
        assert!(Target::parse("::1:80").is_err());
        assert!(Target::parse("2001:db8::1:80").is_err());
        assert!(Target::parse("[::1]:80").is_ok());
        for authority in ["service_name:80", "127.0.0.1.:80"] {
            let target = Target::parse(authority).unwrap();
            assert_eq!(target.authority, authority);
            assert!(matches!(target.host, Host::Name(_)));
            assert_eq!(Routing::default().action(&target), Action::Tunnel);
        }
    }
}
