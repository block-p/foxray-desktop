use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RecordType},
};
use socket2::{Domain, Protocol, Socket, Type};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::net::{TcpStream, UdpSocket as TokioUdpSocket};

const DNS_QUERY_TIMEOUT: Duration = Duration::from_millis(1800);
const DNS_TOTAL_TIMEOUT: Duration = Duration::from_secs(6);
const DNS_CACHE_MIN: Duration = Duration::from_secs(15);
const DNS_CACHE_MAX: Duration = Duration::from_secs(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

struct CacheEntry {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

#[cfg(target_os = "linux")]
type Interface = String;
#[cfg(target_os = "macos")]
type Interface = std::num::NonZeroU32;
#[cfg(target_os = "windows")]
type Interface = u32;

pub struct DirectEgress {
    interface: Interface,
    dns_servers: Vec<SocketAddr>,
    cache: Mutex<HashMap<String, CacheEntry>>,
}

impl DirectEgress {
    /// Captures the physical egress and resolver while the tunnel is still inactive.
    pub fn capture(upstream: SocketAddr) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        let (interface, dns_servers) = {
            let physical = |device: &String| device != "lo" && !crate::tunnel::is_tunnel(device);
            let interface = crate::tunnel::route_device(&upstream.ip().to_string())
                .filter(physical)
                .or_else(|| crate::tunnel::route_device("1.1.1.1").filter(physical))
                .ok_or_else(|| {
                    "Could not determine the physical interface for direct rules.".to_owned()
                })?;
            let dns_servers = detect_dns_servers(&interface);
            (interface, dns_servers)
        };
        #[cfg(target_os = "windows")]
        let (interface, dns_servers) = {
            let interface = crate::windows_routes::route_fingerprint(upstream.ip())
                .map(|(index, _, _)| index)
                .or_else(crate::windows_routes::physical_interface)
                .ok_or_else(|| {
                    "Could not determine the physical interface for direct rules.".to_owned()
                })?;
            let dns_servers = detect_dns_servers(&interface);
            (interface, dns_servers)
        };
        #[cfg(target_os = "macos")]
        let (interface, dns_servers) = {
            let output = std::process::Command::new("/sbin/route")
                .args([
                    "-n",
                    "get",
                    if upstream.is_ipv4() {
                        "-inet"
                    } else {
                        "-inet6"
                    },
                    &upstream.ip().to_string(),
                ])
                .output()
                .map_err(|e| e.to_string())?;
            let route = String::from_utf8_lossy(&output.stdout);
            let name = route
                .lines()
                .find_map(|line| line.trim().strip_prefix("interface:"))
                .map(str::trim)
                .filter(|name| !name.starts_with("utun") && *name != "lo0")
                .ok_or("Could not identify the physical interface for direct rules.")?;
            let name = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
            let index = std::num::NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
                .ok_or("The physical network interface is unavailable.")?;
            (index, parse_resolv_conf("/etc/resolv.conf"))
        };
        Ok(Self {
            interface,
            dns_servers,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let addresses = self.resolve(host).await?;
        let mut last_error = None;
        for ip in addresses {
            let target = SocketAddr::new(ip, port);
            match tokio::time::timeout(CONNECT_TIMEOUT, self.connect_addr(target)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last_error = Some(error),
                Err(_) => {
                    last_error = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Direct connection timed out",
                    ));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("Host did not resolve")))
    }

    async fn connect_addr(&self, target: SocketAddr) -> io::Result<TcpStream> {
        let domain = if target.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        bind_interface(&socket, &self.interface, target.is_ipv6())?;
        socket.set_nonblocking(true)?;
        match socket.connect(&target.into()) {
            Ok(()) => {}
            #[cfg(unix)]
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(libc::EINPROGRESS) => {}
            #[cfg(not(unix))]
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        let stream = TcpStream::from_std(socket.into())?;
        stream.writable().await?;
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        Ok(stream)
    }

    pub async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let now = Instant::now();
        if let Some(entry) = self.cache.lock().unwrap().get(&host)
            && entry.expires > now
        {
            return Ok(entry.addresses.clone());
        }
        let (addresses, ttl) =
            tokio::time::timeout(DNS_TOTAL_TIMEOUT, self.resolve_uncached(&host))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "Direct DNS lookup timed out")
                })??;
        if addresses.is_empty() {
            return Err(io::Error::other("Host did not resolve"));
        }
        let min_ttl = DNS_CACHE_MIN.as_secs().min(u32::MAX as u64) as u32;
        let max_ttl = DNS_CACHE_MAX.as_secs().min(u32::MAX as u64) as u32;
        let seconds = u64::from(ttl.clamp(min_ttl, max_ttl));
        self.cache.lock().unwrap().insert(
            host,
            CacheEntry {
                addresses: addresses.clone(),
                expires: Instant::now() + Duration::from_secs(seconds),
            },
        );
        Ok(addresses)
    }

    async fn resolve_uncached(&self, host: &str) -> io::Result<(Vec<IpAddr>, u32)> {
        let mut last_error = None;
        let mut addresses = Vec::new();
        let mut min_ttl = u32::MAX;
        for record_type in [RecordType::A, RecordType::AAAA] {
            match self.query(host, record_type).await {
                Ok((found, ttl)) => {
                    addresses.extend(found);
                    min_ttl = min_ttl.min(ttl);
                    // Prefer IPv4 when available, matching the VPN transport preference.
                    if !addresses.is_empty() {
                        break;
                    }
                }
                Err(error) => last_error = Some(error),
            }
        }
        if addresses.is_empty() {
            return Err(last_error.unwrap_or_else(|| io::Error::other("Host did not resolve")));
        }
        Ok((addresses, if min_ttl == u32::MAX { 30 } else { min_ttl }))
    }

    async fn query(&self, host: &str, record_type: RecordType) -> io::Result<(Vec<IpAddr>, u32)> {
        let name = Name::from_utf8(format!("{host}.")).map_err(io::Error::other)?;
        let mut last_error = None;
        for server in &self.dns_servers {
            match tokio::time::timeout(
                DNS_QUERY_TIMEOUT,
                self.query_server(*server, &name, record_type),
            )
            .await
            {
                Ok(Ok((ResponseCode::NoError, found, ttl))) => return Ok((found, ttl)),
                Ok(Ok((code, _, _))) => {
                    last_error = Some(io::Error::other(format!("DNS server returned {code:?}")));
                }
                Ok(Err(error)) => last_error = Some(error),
                Err(_) => {
                    last_error = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "DNS server did not respond",
                    ));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("No DNS servers configured")))
    }

    async fn query_server(
        &self,
        server: SocketAddr,
        name: &Name,
        record_type: RecordType,
    ) -> io::Result<(ResponseCode, Vec<IpAddr>, u32)> {
        let id = rand::random::<u16>();
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name.clone(), record_type));
        let request = message.to_vec().map_err(io::Error::other)?;
        let socket = TokioUdpSocket::from_std(self.bound_udp(server)?)?;
        socket.connect(server).await?;
        socket.send(&request).await?;
        let mut buffer = vec![0u8; 4096];
        let len = socket.recv(&mut buffer).await?;
        let response = Message::from_vec(&buffer[..len]).map_err(io::Error::other)?;
        if response.metadata.id != id || response.metadata.message_type != MessageType::Response {
            return Err(io::Error::other("Invalid DNS response"));
        }
        let mut addresses = Vec::new();
        let mut ttl = u32::MAX;
        for record in &response.answers {
            if let Some(ip) = record.data.ip_addr() {
                if !addresses.contains(&ip) {
                    addresses.push(ip);
                }
                ttl = ttl.min(record.ttl);
            }
        }
        Ok((response.metadata.response_code, addresses, ttl))
    }

    fn bound_udp(&self, server: SocketAddr) -> io::Result<UdpSocket> {
        let domain = if server.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let bind = if server.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        bind_interface(&socket, &self.interface, server.is_ipv6())?;
        socket.bind(&bind.into())?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }

    /// Creates a UDP socket pinned to the physical egress interface.
    pub fn bind_udp(&self, ipv6: bool) -> io::Result<TokioUdpSocket> {
        let (domain, bind) = if ipv6 {
            (
                Domain::IPV6,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            )
        } else {
            (
                Domain::IPV4,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        bind_interface(&socket, &self.interface, ipv6)?;
        socket.bind(&bind.into())?;
        socket.set_nonblocking(true)?;
        TokioUdpSocket::from_std(socket.into())
    }
}

#[cfg(target_os = "linux")]
fn bind_interface(socket: &Socket, interface: &Interface, _ipv6: bool) -> io::Result<()> {
    socket.bind_device(Some(interface.as_bytes()))
}

#[cfg(target_os = "macos")]
fn bind_interface(socket: &Socket, interface: &Interface, ipv6: bool) -> io::Result<()> {
    if ipv6 {
        socket.bind_device_by_index_v6(Some(*interface))
    } else {
        socket.bind_device_by_index_v4(Some(*interface))
    }
}

#[cfg(target_os = "windows")]
fn bind_interface(socket: &Socket, interface: &Interface, ipv6: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, setsockopt,
    };
    // IP_UNICAST_IF takes the IPv4 interface index in network byte order;
    // IPV6_UNICAST_IF takes the IPv6 interface index in host byte order.
    let (level, option, index) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, *interface)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, interface.to_be())
    };
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&index as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn detect_dns_servers(interface: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for path in [
        "/etc/resolv.conf",
        "/run/systemd/resolve/resolv.conf",
        "/run/NetworkManager/no-stub-resolv.conf",
    ] {
        servers = parse_resolv_conf(path);
        if !servers.is_empty() {
            break;
        }
    }
    if servers.is_empty() {
        servers = resolvectl_dns(interface);
    }
    if servers.is_empty() {
        for server in ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"] {
            if let Ok(address) = server.parse() {
                servers.push(address);
            }
        }
    }
    servers.truncate(4);
    servers
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn parse_resolv_conf(path: &str) -> Vec<SocketAddr> {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for line in contents.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(value) = fields.next() else {
            continue;
        };
        let Ok(ip) = value.parse::<IpAddr>() else {
            continue;
        };
        if !usable_dns(ip) {
            continue;
        }
        let address = SocketAddr::new(ip, 53);
        if !servers.contains(&address) {
            servers.push(address);
        }
    }
    servers
}

#[cfg(target_os = "linux")]
fn resolvectl_dns(interface: &str) -> Vec<SocketAddr> {
    let Ok(output) = Command::new("/usr/bin/resolvectl")
        .args(["dns", interface])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let Ok(text) = String::from_utf8(output.stdout) else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for line in text.lines() {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        for token in rest.split_ascii_whitespace() {
            let Ok(ip) = token.parse::<IpAddr>() else {
                continue;
            };
            if !usable_dns(ip) {
                continue;
            }
            let address = SocketAddr::new(ip, 53);
            if !servers.contains(&address) {
                servers.push(address);
            }
        }
    }
    servers
}

#[cfg(target_os = "windows")]
fn detect_dns_servers(interface: &Interface) -> Vec<SocketAddr> {
    let mut servers = windows_dns_servers(*interface);
    if servers.is_empty() {
        for server in ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"] {
            if let Ok(address) = server.parse() {
                servers.push(address);
            }
        }
    }
    servers.truncate(4);
    servers
}

#[cfg(target_os = "windows")]
fn windows_dns_servers(interface: u32) -> Vec<SocketAddr> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let mut size = 16 * 1024u32;
    let mut buffer: Vec<u64> = Vec::new();
    loop {
        buffer.resize(((size as usize + 7) / 8).max(1), 0);
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                std::ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            if size == 0 || size as usize > 4 * 1024 * 1024 {
                return Vec::new();
            }
            continue;
        }
        if result != 0 {
            return Vec::new();
        }
        break;
    }
    let mut servers = Vec::new();
    let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !adapter.is_null() {
        let current = unsafe { &*adapter };
        if unsafe { current.Anonymous1.Anonymous.IfIndex } == interface {
            let mut dns = current.FirstDnsServerAddress;
            while !dns.is_null() {
                let entry = unsafe { &*dns };
                let address = entry.Address;
                if let Some(ip) = socket_address(address.lpSockaddr, address.iSockaddrLength)
                    && usable_dns(ip)
                {
                    let address = SocketAddr::new(ip, 53);
                    if !servers.contains(&address) {
                        servers.push(address);
                    }
                }
                dns = entry.Next;
            }
            if !servers.is_empty() {
                break;
            }
        }
        adapter = current.Next;
    }
    servers
}

#[cfg(target_os = "windows")]
fn socket_address(
    address: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
    length: i32,
) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    if address.is_null() || length < 2 {
        return None;
    }
    let length = length as usize;
    let family = unsafe { (*address).sa_family };
    if family == AF_INET && length >= std::mem::size_of::<SOCKADDR_IN>() {
        let value = unsafe { &*address.cast::<SOCKADDR_IN>() };
        Some(IpAddr::V4(Ipv4Addr::from(unsafe {
            value.sin_addr.S_un.S_addr.to_ne_bytes()
        })))
    } else if family == AF_INET6 && length >= std::mem::size_of::<SOCKADDR_IN6>() {
        let value = unsafe { &*address.cast::<SOCKADDR_IN6>() };
        Some(IpAddr::V6(Ipv6Addr::from(unsafe {
            value.sin6_addr.u.Byte
        })))
    } else {
        None
    }
}

fn usable_dns(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local(),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn resolv_conf_keeps_only_usable_nameservers() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            file,
            "# comment\nnameserver 127.0.0.53\nnameserver 172.20.10.1\nnameserver fe80::1%wlo1\nnameserver 169.254.1.1\nnameserver 9.9.9.9 # trailing\nnameserver not-an-ip"
        )
        .unwrap();
        let parsed = parse_resolv_conf(file.path().to_str().unwrap());
        assert_eq!(
            parsed,
            vec![
                "172.20.10.1:53".parse::<SocketAddr>().unwrap(),
                "9.9.9.9:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn ip_literals_resolve_without_dns_servers() {
        let egress = DirectEgress {
            interface: "lo".into(),
            dns_servers: Vec::new(),
            cache: Mutex::new(HashMap::new()),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let resolved = runtime.block_on(egress.resolve("203.0.113.7")).unwrap();
        assert_eq!(resolved, vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
    }
}
