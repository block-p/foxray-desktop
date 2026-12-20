use crate::network;
use std::{
    ffi::c_void,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering},
        mpsc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tun2proxy::{ArgDns, Args, CancellationToken, ProxyParameters};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
        ERROR_SERVICE_EXISTS, ERROR_SERVICE_NOT_ACTIVE, GetLastError, WAIT_OBJECT_0,
    },
    System::{
        Services::{
            ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
            CreateServiceW, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
            RegisterServiceCtrlHandlerExW, SC_HANDLE, SC_MANAGER_CONNECT,
            SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN,
            SERVICE_ACCEPT_STOP, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
            SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
            SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG,
            SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
            SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
            SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
            StartServiceCtrlDispatcherW, StartServiceW,
        },
        Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
            WaitForSingleObject,
        },
    },
    UI::{
        Shell::{
            IsUserAnAdmin, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
        },
        WindowsAndMessaging::SW_HIDE,
    },
};

const WINTUN_DLL: &[u8] = include_bytes!("../assets/wintun/wintun.dll");
const TUN_GATEWAY: Ipv4Addr = Ipv4Addr::new(172, 31, 255, 1);
const TUN_ADDRESS: Ipv4Addr = Ipv4Addr::new(172, 31, 255, 2);
const TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);

pub const HELPER_VERSION: &str = "1";
const HELPER_PORT: u16 = 47653;
const SERVICE_NAME: &str = "FoxrayTunnel";
const SERVICE_DISPLAY_NAME: &str = "Foxray Tunnel Helper";
const HELPER_EXE_NAME: &str = "foxray-helper.exe";

static SERVICE_CONFIG_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
static SERVICE_SHUTDOWN: AtomicBool = AtomicBool::new(false);
static SERVICE_STATE: AtomicU32 = AtomicU32::new(SERVICE_STOPPED);
static SERVICE_STATUS_HANDLE_VALUE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_CONNECTIONS: Mutex<Vec<(u64, TcpStream)>> = Mutex::new(Vec::new());

#[derive(serde::Deserialize)]
struct HelperConfig {
    token: String,
}

struct TunnelRequest {
    local: SocketAddr,
    upstream: SocketAddr,
    bypass: Vec<cidr::IpCidr>,
    kill_switch: bool,
    firewall_bypass: Vec<cidr::IpCidr>,
    vpn_endpoints: Vec<SocketAddr>,
}

pub struct Tunnel {
    control: Option<TcpStream>,
    name: String,
}

impl Tunnel {
    pub fn start(
        local: SocketAddr,
        upstream: SocketAddr,
        kill_switch: bool,
        bypass: &[cidr::IpCidr],
        firewall_bypass: &[cidr::IpCidr],
        vpn_endpoints: &[SocketAddr],
        cancelled: &AtomicBool,
    ) -> Result<(Self, network::PublicIp), String> {
        if !upstream.is_ipv4() {
            return Err("System tunnel needs an IPv4 Mozilla VPN server endpoint.".into());
        }
        crate::logfile::note("windows tunnel: connecting to the helper service");
        let config = read_helper_config(&helper_config_path()?)
            .map_err(|_| "Install the system tunnel helper to use Tunnel mode.".to_owned())?;
        cleanup_stale_session()?;
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, HELPER_PORT));
        let connect_deadline = Instant::now() + Duration::from_secs(5);
        let mut control = loop {
            if cancelled.load(Ordering::Relaxed) {
                return Err("Connection cancelled.".into());
            }
            match TcpStream::connect_timeout(&endpoint, Duration::from_secs(1)) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < connect_deadline => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(_) => {
                    return Err(
                        "Windows tunnel helper service is not running. Set up the system tunnel helper and try again."
                            .into(),
                    );
                }
            }
        };
        control
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        control
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;

        let bypass = bypass
            .iter()
            .map(|network| format!("{network:#}"))
            .collect::<Vec<_>>();
        let payload = serde_json::json!({
            "local": local.to_string(),
            "upstream": upstream.to_string(),
            "bypass": bypass,
            "kill_switch": kill_switch,
            "firewall_bypass": firewall_bypass.iter().map(|network| format!("{network:#}")).collect::<Vec<_>>(),
            "vpn_endpoints": vpn_endpoints.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        writeln!(control, "{}", config.token).map_err(|error| error.to_string())?;
        writeln!(control, "{payload}").map_err(|error| error.to_string())?;
        control.flush().map_err(|error| error.to_string())?;

        control
            .set_read_timeout(Some(Duration::from_millis(250)))
            .map_err(|error| error.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut response = Vec::new();
        while !response.ends_with(b"\n") {
            if cancelled.load(Ordering::Relaxed) {
                return Err("Connection cancelled.".into());
            }
            if Instant::now() >= deadline || response.len() >= 16_384 {
                return Err("Windows system tunnel did not respond.".into());
            }
            let mut byte = [0u8; 1];
            match control.read(&mut byte) {
                Ok(0) => return Err("Windows system tunnel stopped during startup.".into()),
                Ok(_) => response.push(byte[0]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(format!("Windows system tunnel failed: {error}")),
            }
        }
        let response =
            String::from_utf8(response).map_err(|_| "Invalid Windows tunnel response.")?;
        let response = response.trim();
        let name = response
            .strip_prefix("READY ")
            .ok_or_else(|| {
                response
                    .strip_prefix("ERROR ")
                    .unwrap_or("Windows system tunnel failed.")
                    .to_owned()
            })?
            .to_owned();
        control
            .set_read_timeout(None)
            .and_then(|_| control.set_nonblocking(true))
            .map_err(|error| error.to_string())?;

        let tunnel = Self {
            control: Some(control),
            name,
        };
        let ip = match verify_public_ip(&tunnel.name) {
            Ok(ip) => ip,
            Err(error) => {
                crate::logfile::note(&format!("windows tunnel: public IP check failed: {error}"));
                drop(tunnel);
                return Err(error);
            }
        };
        Ok((tunnel, ip))
    }

    pub fn interface_name(&self) -> String {
        self.name.clone()
    }

    pub fn wait_for_cleanup(mut self) -> Result<(), String> {
        let Some(control) = self.control.take() else {
            return Ok(());
        };
        let response = control
            .set_nonblocking(false)
            .and_then(|_| control.set_read_timeout(Some(Duration::from_secs(30))))
            .and_then(|_| control.shutdown(std::net::Shutdown::Write))
            .map_err(|error| error.to_string())
            .and_then(|_| {
                let mut reader = BufReader::new(control);
                let mut response = String::new();
                read_limited_line(&mut reader, &mut response)
                    .map_err(|_| "Windows tunnel helper did not confirm cleanup.".to_owned())?;
                if response.starts_with("FAILED ") {
                    read_limited_line(&mut reader, &mut response)
                        .map_err(|_| "Windows tunnel helper did not confirm cleanup.".to_owned())?;
                }
                if response.trim() == "STOPPED" {
                    Ok(())
                } else {
                    Err(response
                        .strip_prefix("ERROR ")
                        .unwrap_or("Windows tunnel cleanup failed.")
                        .trim()
                        .to_owned())
                }
            });
        response
    }

    pub fn exited(&mut self) -> bool {
        let Some(control) = self.control.as_mut() else {
            return true;
        };
        let mut byte = [0_u8; 1];
        match control.peek(&mut byte) {
            Ok(0) | Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
            Err(_) => true,
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(control) = self.control.take() {
            let _ = control.shutdown(std::net::Shutdown::Write);
            thread::spawn(move || {
                let _ = control.set_nonblocking(false);
                let _ = control.set_read_timeout(Some(Duration::from_secs(30)));
                let mut response = String::new();
                let _ = read_limited_line(&mut BufReader::new(control), &mut response);
            });
        }
    }
}

pub fn verify_public_ip(interface: &str) -> Result<network::PublicIp, String> {
    crate::windows_routes::verify(interface)?;
    let index = crate::windows_routes::interface_index(interface)?;
    crate::http::with_tunnel_interface(index, || network::public_ip(None))
}

fn peer_process_id(stream: &TcpStream) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let local = stream.local_addr().ok()?;
    let peer = stream.peer_addr().ok()?;
    if local.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)
        || peer.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) { return None; }
    for _ in 0..10 {
        let mut size = 0u32;
        unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0); }
        if size < 4 || size > 16 * 1024 * 1024 { return None; }
        let mut table = vec![0u32; (size as usize + 3) / 4];
        let result = unsafe { GetExtendedTcpTable(table.as_mut_ptr().cast(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if result == 0 {
            let count = table[0] as usize;
            let capacity = (size as usize).saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            if count > capacity { return None; }
            let rows = unsafe { std::slice::from_raw_parts(table.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), count) };
            let loopback = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
            if let Some(row) = rows.iter().find(|row| row.dwState == MIB_TCP_STATE_ESTAB as u32 && row.dwLocalAddr == loopback
                && row.dwRemoteAddr == loopback
                && u16::from_be(row.dwLocalPort as u16) == peer.port()
                && u16::from_be(row.dwRemotePort as u16) == local.port()) {
                return Some(row.dwOwningPid);
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    None
}

#[cfg(test)]
mod ipc_tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn cleanup_detects_an_active_tunnel_helper() {
        let is_active = || std::thread::spawn(CleanupLock::helper_active).join().unwrap().unwrap();
        assert!(!is_active());
        let lock = TunnelLock::acquire().unwrap();
        assert!(is_active());
        drop(lock);
        assert!(!is_active());
    }

    #[test]
    #[ignore = "started by the IPC integration test"]
    fn peer_child() {
        let port = std::env::var("FOXRAY_TEST_IPC_PORT").unwrap().parse::<u16>().unwrap();
        let parent = std::env::var("FOXRAY_TEST_IPC_PARENT").unwrap().parse::<u32>().unwrap();
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        assert_eq!(peer_process_id(&stream), Some(parent));
        stream.write_all(b"ok").unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut acknowledgement = [0; 1];
        stream.read_exact(&mut acknowledgement).unwrap();
    }

    #[test]
    #[ignore = "starts a second process to verify Windows IPC ownership"]
    fn authenticates_both_tcp_peers() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tunnel::ipc_tests::peer_child", "--nocapture"])
            .env("FOXRAY_TEST_IPC_PORT", listener.local_addr().unwrap().port().to_string())
            .env("FOXRAY_TEST_IPC_PARENT", std::process::id().to_string())
            .stdout(Stdio::null()).stderr(Stdio::inherit()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(pair) => break pair,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                Err(error) => { let _ = child.kill(); panic!("IPC child did not connect: {error}"); }
            }
        };
        assert_eq!(peer_process_id(&stream), Some(child.id()));
        assert_ne!(peer_process_id(&stream), Some(std::process::id()));
        let mut response = [0; 2];
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"ok");
        stream.write_all(b"!").unwrap();
        assert!(child.wait().unwrap().success());
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn helper_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    Ok(base.join("Foxray"))
}

fn helper_exe() -> Result<PathBuf, String> {
    Ok(helper_dir()?.join(HELPER_EXE_NAME))
}

fn helper_config_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .ok_or("Could not find the current user's local app data directory.")?;
    Ok(PathBuf::from(base).join("Foxray").join("tunnel-helper.json"))
}

fn valid_token(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn read_helper_config(path: &Path) -> Result<HelperConfig, String> {
    let bytes = fs::read(path).map_err(|error| format!("Could not read the tunnel helper setup: {error}"))?;
    if bytes.len() > 4096 {
        return Err("The tunnel helper setup file was invalid.".into());
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| "The tunnel helper setup file was invalid.".to_owned())?;
    let token = value["token"]
        .as_str()
        .filter(|token| valid_token(token))
        .ok_or("The tunnel helper setup file was invalid.")?;
    Ok(HelperConfig { token: token.to_owned() })
}

fn prepare_helper_config() -> Result<PathBuf, String> {
    let path = helper_config_path()?;
    if read_helper_config(&path).is_ok() {
        return Ok(path);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("Could not prepare the tunnel helper setup: {error}"))?;
    }
    let token = format!("{:032x}", rand::random::<u128>());
    let bytes = serde_json::to_vec(&serde_json::json!({"version": 1, "token": token}))
        .map_err(|error| error.to_string())?;
    fs::write(&path, bytes)
        .map_err(|error| format!("Could not save the tunnel helper setup: {error}"))?;
    Ok(path)
}

fn token_matches(expected: &HelperConfig, supplied: &str) -> bool {
    let expected = expected.token.as_bytes();
    let supplied = supplied.trim().as_bytes();
    if expected.len() != supplied.len() || expected.len() != 32 {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in expected.iter().zip(supplied) {
        difference |= left ^ right;
    }
    difference == 0
}

struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    fn new(handle: SC_HANDLE, context: &str) -> Result<Self, String> {
        if handle.is_null() {
            Err(format!("{context}: {}", std::io::Error::last_os_error()))
        } else {
            Ok(Self(handle))
        }
    }
    fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn service_running() -> bool {
    let Ok(scm) = ServiceHandle::new(
        unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) },
        "Opening the Windows service manager",
    ) else {
        return false;
    };
    let name = wide(SERVICE_NAME);
    let Ok(service) = ServiceHandle::new(
        unsafe { OpenServiceW(scm.raw(), name.as_ptr(), SERVICE_QUERY_STATUS) },
        "Opening the Windows tunnel helper service",
    ) else {
        return false;
    };
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            service.raw(),
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    ok != 0 && status.dwCurrentState == SERVICE_RUNNING
}

fn config_ready() -> bool {
    helper_config_path()
        .ok()
        .and_then(|path| read_helper_config(&path).ok())
        .is_some()
}

pub fn ready() -> bool {
    service_running() && config_ready()
}

pub fn installed() -> bool {
    if !ready() {
        return false;
    }
    let Ok(exe) = helper_exe() else {
        return false;
    };
    let Ok(output) = Command::new(exe)
        .arg("--tun-helper-version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == HELPER_VERSION
}

pub fn install() -> Result<(), String> {
    let config = prepare_helper_config()?;
    let result_path = config
        .parent()
        .ok_or("Could not locate the tunnel helper setup folder.")?
        .join("tunnel-helper-install.txt");
    let _ = fs::remove_file(&result_path);
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let params = format!(
        "\"--tun-helper-install\" \"{}\" \"{}\"",
        config.display(),
        result_path.display()
    );
    use std::os::windows::ffi::OsStrExt;
    let verb = wide("runas");
    let exe_wide: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params_wide = wide(&params);
    let mut execute = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: exe_wide.as_ptr(),
        lpParameters: params_wide.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut execute) } == 0 || execute.hProcess.is_null() {
        return Err(
            "Windows administrator permission was declined or the tunnel helper installer could not start."
                .into(),
        );
    }
    let waited = unsafe { WaitForSingleObject(execute.hProcess, 180_000) };
    let mut exit_code = u32::MAX;
    let got_code = unsafe {
        windows_sys::Win32::System::Threading::GetExitCodeProcess(execute.hProcess, &mut exit_code)
    };
    unsafe { CloseHandle(execute.hProcess) };
    let result = fs::read_to_string(&result_path).unwrap_or_default();
    let _ = fs::remove_file(&result_path);
    if waited != WAIT_OBJECT_0 || got_code == 0 {
        return Err("Windows tunnel helper setup did not finish.".into());
    }
    if exit_code == 0 && installed() {
        return Ok(());
    }
    let message = result.trim();
    if !message.is_empty() && message != "OK" {
        Err(message.to_owned())
    } else if exit_code != 0 {
        Err("Windows tunnel helper setup failed.".into())
    } else {
        Err("The Windows tunnel helper was installed but did not start.".into())
    }
}

fn query_service_state(service: SC_HANDLE) -> Result<(u32, u32), String> {
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(format!(
            "Could not read the Windows tunnel helper service status: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok((status.dwCurrentState, status.dwWin32ExitCode))
}

fn wait_service_state(
    service: SC_HANDLE,
    wanted: u32,
    timeout: Duration,
    action: &str,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let (state, exit_code) = query_service_state(service)?;
        if state == wanted {
            return Ok(());
        }
        if wanted == SERVICE_RUNNING && state == SERVICE_STOPPED {
            return Err(format!(
                "The Windows tunnel helper service stopped during startup (error {exit_code})."
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for the Windows tunnel helper service to {action}."
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn install_elevated(config_path: &Path) -> Result<(), String> {
    if unsafe { IsUserAnAdmin() } == 0 {
        return Err("Administrator permission is required to set up the Windows tunnel helper.".into());
    }
    read_helper_config(config_path)?;
    let helper = helper_exe()?;
    let dir = helper_dir()?;
    let current = std::env::current_exe().map_err(|error| error.to_string())?;
    let scm = ServiceHandle::new(
        unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            )
        },
        "Opening the Windows service manager",
    )?;
    let name = wide(SERVICE_NAME);
    let display_name = wide(SERVICE_DISPLAY_NAME);
    let access = SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG;
    let existing = unsafe { OpenServiceW(scm.raw(), name.as_ptr(), access) };
    let existing = if existing.is_null() {
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(format!(
                "Could not open the Windows tunnel helper service: {}",
                std::io::Error::from_raw_os_error(code as i32)
            ));
        }
        None
    } else {
        Some(ServiceHandle::new(existing, "Opening the Windows tunnel helper service")?)
    };
    if let Some(service) = &existing {
        let (state, _) = query_service_state(service.raw())?;
        if state != SERVICE_STOPPED {
            if state != SERVICE_STOP_PENDING {
                let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
                let stopped = unsafe { ControlService(service.raw(), SERVICE_CONTROL_STOP, &mut status) };
                if stopped == 0 {
                    let code = unsafe { GetLastError() };
                    if code != ERROR_SERVICE_NOT_ACTIVE && code != ERROR_SERVICE_DOES_NOT_EXIST {
                        return Err(format!(
                            "Could not stop the previous Windows tunnel helper service: {}",
                            std::io::Error::from_raw_os_error(code as i32)
                        ));
                    }
                }
            }
            wait_service_state(service.raw(), SERVICE_STOPPED, Duration::from_secs(20), "stop")?;
        }
    }
    fs::create_dir_all(&dir)
        .map_err(|error| format!("Could not prepare the Windows tunnel helper folder: {error}"))?;
    let same_exe = current == helper
        || matches!(
            (current.canonicalize(), helper.canonicalize()),
            (Ok(current), Ok(helper)) if current == helper
        );
    if !same_exe {
        let mut last_error = None;
        for attempt in 0..60 {
            match fs::copy(&current, &helper) {
                Ok(_) => {
                    last_error = None;
                    break;
                }
                Err(error) => {
                    let retry = matches!(error.raw_os_error(), Some(5) | Some(32)) && attempt < 59;
                    last_error = Some(error);
                    if retry {
                        thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                    break;
                }
            }
        }
        if let Some(error) = last_error {
            return Err(format!("Could not install the Windows tunnel helper: {error}"));
        }
    }
    let binary = format!(
        "\"{}\" --tun-service \"{}\"",
        helper.display(),
        config_path.display()
    );
    let binary_wide = wide(&binary);
    let service = if let Some(service) = existing {
        let changed = unsafe {
            ChangeServiceConfigW(
                service.raw(),
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                binary_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                display_name.as_ptr(),
            )
        };
        if changed == 0 {
            return Err(format!(
                "Could not update the Windows tunnel helper service: {}",
                std::io::Error::last_os_error()
            ));
        }
        service
    } else {
        let created = unsafe {
            CreateServiceW(
                scm.raw(),
                name.as_ptr(),
                display_name.as_ptr(),
                access,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                binary_wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if created.is_null() {
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_EXISTS {
                let opened = unsafe { OpenServiceW(scm.raw(), name.as_ptr(), access) };
                let service = ServiceHandle::new(opened, "Opening the Windows tunnel helper service")?;
                let changed = unsafe {
                    ChangeServiceConfigW(
                        service.raw(),
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        binary_wide.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        display_name.as_ptr(),
                    )
                };
                if changed == 0 {
                    return Err(format!(
                        "Could not update the Windows tunnel helper service: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                service
            } else {
                return Err(format!(
                    "Could not create the Windows tunnel helper service: {}",
                    std::io::Error::from_raw_os_error(code as i32)
                ));
            }
        } else {
            ServiceHandle::new(created, "Creating the Windows tunnel helper service")?
        }
    };
    let description_wide = wide("Provides the Foxray system tunnel without repeated administrator prompts.");
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: description_wide.as_ptr() as *mut u16,
    };
    unsafe {
        ChangeServiceConfig2W(
            service.raw(),
            SERVICE_CONFIG_DESCRIPTION,
            (&description as *const SERVICE_DESCRIPTIONW).cast(),
        );
    }
    let started = unsafe { StartServiceW(service.raw(), 0, std::ptr::null()) };
    if started == 0 {
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!(
                "Could not start the Windows tunnel helper service: {}",
                std::io::Error::from_raw_os_error(code as i32)
            ));
        }
    }
    wait_service_state(service.raw(), SERVICE_RUNNING, Duration::from_secs(15), "start")?;
    Ok(())
}

fn report_service_status(state: u32, exit_code: u32, wait_hint: u32) {
    let handle = SERVICE_STATUS_HANDLE_VALUE.load(Ordering::SeqCst);
    if handle.is_null() {
        return;
    }
    SERVICE_STATE.store(state, Ordering::SeqCst);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    unsafe { SetServiceStatus(handle, &status) };
}

fn shutdown_active_connections() {
    if let Ok(mut active) = ACTIVE_CONNECTIONS.lock() {
        for (_, stream) in active.iter() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        active.clear();
    }
}

unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SERVICE_SHUTDOWN.store(true, Ordering::SeqCst);
            report_service_status(SERVICE_STOP_PENDING, 0, 5000);
            shutdown_active_connections();
            0
        }
        SERVICE_CONTROL_INTERROGATE => {
            report_service_status(SERVICE_STATE.load(Ordering::SeqCst), 0, 0);
            0
        }
        _ => 0,
    }
}

unsafe extern "system" fn service_main(
    _argc: u32,
    _argv: *mut windows_sys::core::PWSTR,
) {
    let name = wide(SERVICE_NAME);
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_control_handler), std::ptr::null())
    };
    if handle.is_null() {
        return;
    }
    SERVICE_STATUS_HANDLE_VALUE.store(handle, Ordering::SeqCst);
    report_service_status(SERVICE_START_PENDING, 0, 5000);
    match serve_service() {
        Ok(()) => report_service_status(SERVICE_STOPPED, 0, 0),
        Err(error) => {
            crate::logfile::note_error("windows tunnel service", &error);
            report_service_status(SERVICE_STOPPED, 1, 0);
        }
    }
}

pub fn run_service(config_path: PathBuf) -> Result<(), String> {
    if config_path.as_os_str().is_empty() {
        return Err("Windows tunnel service configuration path was missing.".into());
    }
    SERVICE_CONFIG_PATH
        .set(config_path)
        .map_err(|_| "Windows tunnel service was already configured.".to_owned())?;
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    let started = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if started == 0 {
        return Err(format!(
            "Could not start the Windows service dispatcher: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn serve_service() -> Result<(), String> {
    let config_path = SERVICE_CONFIG_PATH
        .get()
        .cloned()
        .ok_or("Windows tunnel service configuration was missing.")?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, HELPER_PORT))
        .map_err(|error| format!("Could not start the Foxray tunnel helper service: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    report_service_status(SERVICE_RUNNING, 0, 0);
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    while !SERVICE_SHUTDOWN.load(Ordering::SeqCst) {
        let mut index = workers.len();
        while index > 0 {
            index -= 1;
            if workers[index].is_finished() {
                let worker = workers.swap_remove(index);
                let _ = worker.join();
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let mut active = match ACTIVE_CONNECTIONS.lock() {
                    Ok(active) => active,
                    Err(_) => continue,
                };
                if active.len() >= 16 {
                    continue;
                }
                let Ok(control) = stream.try_clone() else {
                    continue;
                };
                let id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
                active.push((id, control));
                drop(active);
                let config_path = config_path.clone();
                let worker = thread::spawn(move || {
                    handle_service_connection(stream, &config_path);
                    if let Ok(mut active) = ACTIVE_CONNECTIONS.lock() {
                        active.retain(|(entry, _)| *entry != id);
                    }
                });
                workers.push(worker);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => {
                crate::logfile::note_error("windows tunnel service accept failed", &error.to_string());
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    shutdown_active_connections();
    for worker in workers {
        let _ = worker.join();
    }
    if let Ok(mut active) = ACTIVE_CONNECTIONS.lock() {
        active.clear();
    }
    Ok(())
}

fn process_image_path(pid: u32) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let mut buffer = vec![0u16; 32768];
    let mut length = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) };
    unsafe { CloseHandle(process) };
    if ok == 0 || length == 0 {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length as usize])))
}

fn handle_service_connection(mut stream: TcpStream, config_path: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let expected = match read_helper_config(config_path) {
        Ok(config) => config,
        Err(error) => {
            crate::logfile::note_error("windows tunnel service config", &error);
            let _ = writeln!(stream, "ERROR Windows tunnel helper configuration is unavailable.");
            let _ = stream.flush();
            return;
        }
    };
    let mut reader = match stream.try_clone() {
        Ok(stream) => BufReader::new(stream),
        Err(_) => return,
    };
    let mut supplied = String::new();
    if read_limited_line(&mut reader, &mut supplied).is_err() {
        return;
    }
    if !token_matches(&expected, &supplied) {
        crate::logfile::note("windows tunnel service: rejected an unauthorised connection");
        return;
    }
    let mut payload = String::new();
    if read_limited_line(&mut reader, &mut payload).is_err() {
        let _ = writeln!(stream, "ERROR Tunnel request was not received.");
        let _ = stream.flush();
        return;
    }
    let value: serde_json::Value = match serde_json::from_str(&payload) {
        Ok(value) => value,
        Err(_) => {
            let _ = writeln!(stream, "ERROR Tunnel request was invalid.");
            let _ = stream.flush();
            return;
        }
    };
    if value["cleanup"].as_bool() == Some(true) {
        let result = cleanup_helper();
        match result {
            Ok(()) => {
                let _ = writeln!(stream, "STOPPED");
                let _ = stream.flush();
            }
            Err(error) => {
                let _ = writeln!(stream, "ERROR {}", error.replace(['\r', '\n'], " "));
                let _ = stream.flush();
            }
        }
        return;
    }
    let request = match parse_tunnel_request(&value) {
        Ok(request) => request,
        Err(error) => {
            let _ = writeln!(stream, "ERROR {}", error.replace(['\r', '\n'], " "));
            let _ = stream.flush();
            return;
        }
    };
    let Some(peer_exe) = peer_process_id(&stream).and_then(process_image_path) else {
        let _ = writeln!(
            stream,
            "ERROR Could not verify the Foxray process for the tunnel."
        );
        let _ = stream.flush();
        return;
    };
    drop(reader);
    crate::logfile::note(&format!(
        "windows helper service: starting for proxy {} and VPN server {} (client {})",
        request.local,
        request.upstream,
        peer_exe.display()
    ));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_helper(
            &mut stream,
            request.local,
            request.bypass,
            request.kill_switch,
            request.firewall_bypass,
            request.vpn_endpoints,
            Some(peer_exe.as_path()),
        )
    }))
    .unwrap_or_else(|_| {
        Err("Windows tunnel helper stopped unexpectedly while configuring the adapter.".into())
    });
    if let Err(error) = result {
        crate::logfile::note_error("windows helper failed", &error);
        let _ = writeln!(stream, "ERROR {}", error.replace(['\r', '\n'], " "));
        let _ = stream.flush();
    }
}

pub fn cleanup_stale_session() -> Result<(), String> {
    let directory = tunnel_directory()?;
    let marker = directory.join("tunnel-session-v1.json");
    let journal = directory.join("tunnel-routes-v1.json");
    if !marker.exists() && !journal.exists() {
        return Ok(());
    }
    crate::logfile::note("windows tunnel: requesting cleanup of a previous session");
    let config = read_helper_config(&helper_config_path()?)?;
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, HELPER_PORT));
    let mut control = TcpStream::connect_timeout(&endpoint, Duration::from_secs(3)).map_err(|_| {
        "A previous Windows tunnel session needs cleanup, but the Foxray tunnel helper service is not running. Install the system tunnel helper to restore network settings."
            .to_owned()
    })?;
    control
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    control
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|error| error.to_string())?;
    writeln!(control, "{}", config.token).map_err(|error| error.to_string())?;
    writeln!(control, "{{\"cleanup\":true}}").map_err(|error| error.to_string())?;
    control.flush().map_err(|error| error.to_string())?;
    let mut reader = BufReader::new(control);
    let mut response = String::new();
    read_limited_line(&mut reader, &mut response)
        .map_err(|_| "Windows tunnel helper did not confirm cleanup.".to_owned())?;
    let response = response.trim();
    if response == "STOPPED" {
        Ok(())
    } else if let Some(error) = response.strip_prefix("ERROR ") {
        Err(error.to_owned())
    } else {
        Err("Windows tunnel cleanup failed.".into())
    }
}

pub fn cleanup_helper() -> Result<(), String> {
    let _lock = CleanupLock::acquire()?;
    let directory = tunnel_directory()?;
    let journal = directory.join("tunnel-routes-v1.json");
    crate::windows_routes::recover_stale(&journal)?;
    crate::firewall::cleanup_stale()?;
    match std::fs::remove_file(directory.join("tunnel-session-v1.json")) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove the protected tunnel session record: {error}")),
    }
}

pub fn helper(args: Vec<String>) -> Result<(), String> {
    if args.len() != 3 {
        return Err("Invalid Windows tunnel helper arguments.".into());
    }
    let port = args[0]
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or("Invalid tunnel control port.")?;
    let token = args[1].clone();
    if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Invalid tunnel control token.".into());
    }
    let parent_pid = args[2].parse::<u32>().ok().filter(|pid| *pid != 0)
        .ok_or("Invalid tunnel parent process.")?;

    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut control = loop {
        match TcpStream::connect_timeout(&endpoint, Duration::from_secs(2)) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(150)),
            Err(_) => return Err("Foxray closed before the tunnel helper connected.".into()),
        }
    };
    if peer_process_id(&control) != Some(parent_pid) {
        return Err("Tunnel control peer is not the Foxray parent process.".into());
    }
    control
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|error| error.to_string())?;
    writeln!(control, "{token}").map_err(|error| error.to_string())?;
    control.flush().map_err(|error| error.to_string())?;

    let mut reader = BufReader::new(control.try_clone().map_err(|error| error.to_string())?);
    let mut payload = String::new();
    read_limited_line(&mut reader, &mut payload)
        .map_err(|_| "Tunnel request was not received.".to_owned())?;
    let value: serde_json::Value =
        serde_json::from_str(&payload).map_err(|_| "Tunnel request was invalid.".to_owned())?;
    let request = parse_tunnel_request(&value)?;
    crate::logfile::note(&format!(
        "windows helper: starting for proxy {} and VPN server {}",
        request.local, request.upstream
    ));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_helper(
            &mut control,
            request.local,
            request.bypass,
            request.kill_switch,
            request.firewall_bypass,
            request.vpn_endpoints,
            None,
        )
    }))
    .unwrap_or_else(|_| {
        Err("Windows tunnel helper stopped unexpectedly while configuring the adapter.".into())
    });
    if let Err(error) = &result {
        crate::logfile::note(&format!("windows helper failed: {error}"));
        let _ = writeln!(control, "ERROR {}", error.replace(['\r', '\n'], " "));
        let _ = control.flush();
    }
    result
}

fn parse_tunnel_request(request: &serde_json::Value) -> Result<TunnelRequest, String> {
    let local: SocketAddr = request["local"]
        .as_str()
        .ok_or("Tunnel proxy address was missing.")?
        .parse()
        .map_err(|_| "Tunnel proxy address was invalid.")?;
    let upstream: SocketAddr = request["upstream"]
        .as_str()
        .ok_or("VPN server address was missing.")?
        .parse()
        .map_err(|_| "VPN server address was invalid.")?;
    let mut bypass = Vec::new();
    match request.get("bypass") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(items)) => {
            for item in items {
                let value = item.as_str().ok_or("Tunnel bypass rule was invalid.")?;
                bypass.push(
                    crate::routing::parse_bypass(value)
                        .map_err(|_| "Tunnel bypass rule was invalid.")?,
                );
            }
        }
        Some(_) => return Err("Tunnel bypass rules were invalid.".into()),
    }
    if !local.ip().is_loopback()
        || local.port() == 0
        || !upstream.is_ipv4()
        || upstream.port() == 0
        || upstream.ip().is_loopback()
        || upstream.ip().is_unspecified()
    {
        return Err("Tunnel endpoints were not valid.".into());
    }
    if !bypass.iter().any(|network| network.contains(&upstream.ip())) {
        bypass.push(
            upstream
                .ip()
                .to_string()
                .parse()
                .map_err(|_| "VPN server route was invalid.")?,
        );
    }

    let kill_switch = request["kill_switch"]
        .as_bool()
        .ok_or("Kill Switch setting was invalid.")?;
    let firewall_bypass = request["firewall_bypass"]
        .as_array()
        .ok_or("Kill Switch bypass rules were invalid.")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or("Invalid Kill Switch bypass rule")
                .and_then(|value| {
                    crate::routing::parse_bypass(value)
                        .map_err(|_| "Invalid Kill Switch bypass rule")
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let vpn_endpoints = request["vpn_endpoints"]
        .as_array()
        .ok_or("VPN endpoint bypasses were missing.")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or("Invalid VPN endpoint bypass")
                .and_then(|value| {
                    value
                        .parse::<SocketAddr>()
                        .map_err(|_| "Invalid VPN endpoint bypass")
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if vpn_endpoints
        .iter()
        .any(|endpoint| {
            endpoint.port() == 0
                || !endpoint.ip().is_ipv4()
                || !bypass.iter().any(|route| route.contains(&endpoint.ip()))
        })
    {
        return Err("VPN endpoint bypasses did not match the tunnel routes.".into());
    }
    if firewall_bypass.iter().any(|entry| !bypass.contains(entry)) {
        return Err("Kill Switch bypass does not match the requested routes.".into());
    }
    Ok(TunnelRequest {
        local,
        upstream,
        bypass,
        kill_switch,
        firewall_bypass,
        vpn_endpoints,
    })
}

fn run_helper(
    control: &mut TcpStream,
    local: SocketAddr,
    bypass: Vec<cidr::IpCidr>,
    kill_switch: bool,
    firewall_bypass: Vec<cidr::IpCidr>,
    vpn_endpoints: Vec<SocketAddr>,
    client_exe: Option<&Path>,
) -> Result<(), String> {
    let _exclusive = TunnelLock::acquire()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let gateway: IpAddr = TUN_GATEWAY.into();
        let address: IpAddr = TUN_ADDRESS.into();
        let netmask: IpAddr = TUN_NETMASK.into();
        let dll_path = extract_wintun()?;
        let journal = dll_path.with_file_name("tunnel-routes-v1.json");
        crate::windows_routes::recover_stale(&journal)?;
        let name = "Foxray";
        let mut config = tun::Configuration::default();
        config
            .tun_name(name)
            .address(address)
            .netmask(netmask)
            .mtu(1500)
            .up()
            .platform_config(|platform| {
                platform.device_guid(0x5748_4f4c_4546_4f58_0000_0000_0000_0001);
                platform.wintun_file(dll_path.clone());
            });
        let device = tun::create_as_async(&config)
            .map_err(|error| format!("Could not create the Wintun adapter: {error}"))?;
        let tun_name = tun::AbstractDevice::tun_name(&*device)
            .map_err(|error| format!("Could not read the Wintun adapter name: {error}"))?;
        write_tunnel_marker(&dll_path)?;
        let firewall = Some(if kill_switch {
            crate::firewall::KillSwitch::install_for(
                &tun_name,
                &firewall_bypass,
                &vpn_endpoints,
                client_exe,
            )?
        } else {
            crate::firewall::KillSwitch::install_dns_protection_for(&tun_name, client_exe)?
        });
        let proxy = ProxyParameters::try_from(format!("socks5://{local}").as_str())
            .map_err(|error| format!("Could not configure the local proxy: {error}"))?;
        let mut args = Args::default();
        args.proxy = proxy;
        args.tun = Some(tun_name.clone());
        args.ipv6_enabled = true;
        args.dns = ArgDns::Virtual;
        args.dns_addr = gateway;
        args.setup = false;
        args.bypass.clear();

        let mut routes = crate::windows_routes::Routes::setup(
            &tun_name,
            gateway,
            &bypass,
            &firewall_bypass,
            journal,
        )?;

        control
            .set_read_timeout(None)
            .map_err(|error| error.to_string())?;
        let stop = CancellationToken::new();
        let mut proxy = tokio::spawn(tun2proxy::run(device, 1500, args, stop.clone()));
        tokio::task::yield_now().await;
        let mut route_check = tokio::time::interval(Duration::from_secs(2));
        let mut manual_stop = false;
        let result: Result<(), String> = async {
            if proxy.is_finished() {
                let result = (&mut proxy).await.map_err(|error| error.to_string())?;
                return Err(format!(
                    "Tunnel packet processing could not start: {}",
                    result.err().map_or_else(|| "stopped".to_owned(), |error| error.to_string())
                ));
            }
            let thread_stop = stop.clone();
            let mut reader = match control.try_clone() {
                Ok(reader) => reader,
                Err(error) => {
                    stop.cancel();
                    let _ = (&mut proxy).await;
                    return Err(error.to_string());
                }
            };
            let (closed_tx, closed_rx) = mpsc::sync_channel(1);
            thread::spawn(move || {
                let mut byte = [0_u8; 1];
                let _ = reader.read(&mut byte);
                thread_stop.cancel();
                let _ = closed_tx.send(());
            });
            let mut closed = tokio::task::spawn_blocking(move || { let _ = closed_rx.recv(); });
            if let Err(error) = writeln!(control, "READY {tun_name}").and_then(|_| control.flush()) {
                stop.cancel();
                let _ = (&mut proxy).await;
                return Err(error.to_string());
            }
            let result = loop {
                tokio::select! {
                    result = &mut proxy => {
                        let result = result.map_err(|error| error.to_string()).and_then(|result| result.map_err(|error| error.to_string()));
                        break result.and(Err("Tunnel packet processing stopped unexpectedly.".to_owned()));
                    }
                    _ = &mut closed => {
                        manual_stop = true;
                        stop.cancel();
                        break proxy.await.map_err(|error| error.to_string()).and_then(|result| result.map_err(|error| error.to_string()));
                    }
                    _ = route_check.tick() => {
                        if let Err(error) = routes.refresh_disconnected_bypasses() {
                            stop.cancel();
                            let _ = proxy.await;
                            break Err(error);
                        }
                    },
                }
            };
            if result.is_err() && firewall.is_some() && !manual_stop {
                let _ = writeln!(control, "FAILED Tunnel packet processing stopped");
                let _ = control.flush();
                let _ = closed.await;
            }
            result.map(|_| ())
        }.await;
        let route_cleanup = routes.cleanup();
        let firewall_cleanup = if route_cleanup.is_ok() {
            firewall
                .map(crate::firewall::KillSwitch::disable)
                .transpose()
                .map(|_| ())
        } else {
            firewall.map(crate::firewall::KillSwitch::leave_policy_installed);
            Ok(())
        };
        let _ = std::fs::remove_file(&dll_path);
        let marker_cleanup = if route_cleanup.is_ok() && firewall_cleanup.is_ok() {
            remove_tunnel_marker(&dll_path)
        } else {
            Ok(())
        };
        result?;
        route_cleanup?;
        firewall_cleanup?;
        marker_cleanup?;
        let _ = writeln!(control, "STOPPED");
        let _ = control.flush();
        Ok(())
    })
}

struct TunnelLock(windows_sys::Win32::Foundation::HANDLE);

struct CleanupLock(windows_sys::Win32::Foundation::HANDLE);

impl CleanupLock {
    #[cfg(test)]
    fn helper_active() -> Result<bool, String> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::{
                OpenMutexW, ReleaseMutex, WaitForSingleObject, SYNCHRONIZATION_SYNCHRONIZE,
            },
        };
        let name: Vec<u16> = "Global\\FoxrayTunnelSession".encode_utf16().chain(Some(0)).collect();
        let mutex = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
        if mutex.is_null() {
            let error = unsafe { GetLastError() };
            if error == 2 { return Ok(false); }
            return Err(format!("Could not inspect the previous tunnel session: {}", std::io::Error::from_raw_os_error(error as i32)));
        }
        let waited = unsafe { WaitForSingleObject(mutex, 0) };
        if waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED {
            unsafe { ReleaseMutex(mutex) };
        }
        unsafe { CloseHandle(mutex) };
        match waited {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(false),
            _ => Err("Could not inspect the previous tunnel session.".into()),
        }
    }

    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::{
            Foundation::{
                CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, SetLastError, WAIT_ABANDONED,
                WAIT_OBJECT_0,
            },
            System::Threading::{CreateMutexW, WaitForSingleObject},
        };
        let name: Vec<u16> = "Global\\FoxrayTunnelSession".encode_utf16().chain(Some(0)).collect();
        unsafe { SetLastError(0) };
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
        if mutex.is_null() {
            let error = std::io::Error::last_os_error();
            return Err(format!("Could not open the tunnel session lock: {error}"));
        }
        let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if !already_exists { return Ok(Self(mutex)); }
        let waited = unsafe { WaitForSingleObject(mutex, Duration::from_secs(8).as_millis() as u32) };
        if waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED {
            Ok(Self(mutex))
        } else {
            unsafe { CloseHandle(mutex) };
            Err("The previous Foxray tunnel helper is still active; stale-session cleanup was skipped.".into())
        }
    }
}

impl Drop for CleanupLock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::System::Threading::ReleaseMutex(self.0);
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

impl TunnelLock {
    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, SetLastError},
            System::Threading::CreateMutexW,
        };
        let name: Vec<u16> = "Global\\FoxrayTunnelSession"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        unsafe { SetLastError(0) };
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
        if handle.is_null() {
            return Err(format!(
                "Could not lock the Windows tunnel: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(handle) };
            return Err("Another Foxray tunnel session is already running.".into());
        }
        Ok(Self(handle))
    }
}

impl Drop for TunnelLock {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Threading::ReleaseMutex(self.0);
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

fn tunnel_directory() -> Result<std::path::PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err("Could not find the Windows system directory for Wintun.".into());
    }
    let mut directory = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length]));
    directory.push("Foxray");
    Ok(directory)
}

fn write_tunnel_marker(dll_path: &std::path::Path) -> Result<(), String> {
    use std::io::Write;
    let marker = dll_path.with_file_name("tunnel-session-v1.json");
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(marker)
        .map_err(|error| format!("Could not record the protected tunnel session: {error}"))?;
    let record = serde_json::json!({"version": 1, "pid": std::process::id(), "nonce": format!("{:032x}", rand::random::<u128>())});
    file.write_all(&serde_json::to_vec(&record).map_err(|error| error.to_string())?)
        .and_then(|_| file.sync_all())
        .map_err(|error| format!("Could not record the protected tunnel session: {error}"))
}

fn remove_tunnel_marker(dll_path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(dll_path.with_file_name("tunnel-session-v1.json")) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove the protected tunnel session record: {error}")),
    }
}

fn extract_wintun() -> Result<std::path::PathBuf, String> {
    use std::io::ErrorKind;
    let dir = tunnel_directory()?;
    std::fs::create_dir_all(&dir).map_err(|error| format!("Could not prepare Wintun: {error}"))?;
    let path = dir.join("wintun-0.14.1.dll");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut file) => file
            .write_all(WINTUN_DLL)
            .map_err(|error| format!("Could not unpack Wintun: {error}"))?,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let existing =
                std::fs::read(&path).map_err(|error| format!("Could not read Wintun: {error}"))?;
            if existing != WINTUN_DLL {
                return Err(
                    "The installed Wintun file does not match the bundled signed driver.".into(),
                );
            }
        }
        Err(error) => return Err(format!("Could not unpack Wintun: {error}")),
    }
    Ok(path)
}


fn run_with_timeout(mut command: Command, timeout: Duration) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            return child.wait_with_output();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "Windows network command timed out"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn run_powershell(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new("powershell.exe");
    command.creation_flags(0x08000000).args([
        "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script,
    ]);
    let output = run_with_timeout(command, Duration::from_secs(30))
        .map_err(|error| format!("Could not run Windows network configuration: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(if stderr.is_empty() { String::from_utf8_lossy(&output.stdout).trim().to_owned() } else { stderr })
    }
}

/// One-shot, script-free diagnostic for Tunnel mode on Windows.
///
/// The GUI build has no console, so this writes a report to
/// `%SystemDrive%\foxray-diag.txt` and opens it in Notepad. It requests
/// administrator rights, starts the real tunnel helper, prints the helper's
/// answer, and inspects routes before and after cleanup.
pub fn diagnose() -> i32 {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    let drive = std::env::var_os("SystemDrive").unwrap_or_else(|| "C:".into());
    let path = PathBuf::from(format!("{}\\foxray-diag.txt", drive.to_string_lossy()));
    let elevated_flag = std::env::args().any(|arg| arg == "--elevated");
    let admin = unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0;

    let mut report = String::new();
    let _ = writeln!(
        report,
        "Foxray {} Windows tunnel diagnostic",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(report, "Time: {}", timestamp());
    let _ = writeln!(report, "Administrator: {admin}");

    if !admin && !elevated_flag {
        match launch_self_elevated("--tunnel-diagnose --elevated") {
            Ok(()) => {
                let _ = writeln!(
                    report,
                    "Requesting administrator rights. A new elevated window will write"
                );
                let _ = writeln!(report, "the full report to this file: {}", path.display());
                let _ = std::fs::write(&path, report);
                return 0;
            }
            Err(error) => {
                let _ = writeln!(report, "Could not request administrator rights: {error}");
                let _ = writeln!(
                    report,
                    "Close Foxray, open Terminal (Admin), and run the same command again."
                );
                let _ = std::fs::write(&path, report);
                let _ = Command::new("notepad.exe").arg(&path).spawn();
                return 2;
            }
        }
    }

    if !admin {
        let _ = writeln!(
            report,
            "This report was started without administrator rights, so the tunnel helper"
        );
        let _ = writeln!(
            report,
            "cannot create the Wintun adapter. Results may be incomplete."
        );
    }

    let _ = writeln!(report, "Executable: {:?}", std::env::current_exe());
    for (title, program, args) in [
        ("ipconfig /all", "ipconfig", vec!["/all"]),
        ("route print -4", "route", vec!["print", "-4"]),
        ("route print -6", "route", vec!["print", "-6"]),
    ] {
        let _ = writeln!(report, "\n===== {title} =====");
        match collect(program, &args) {
            Ok(output) => {
                let _ = writeln!(report, "{}", output.trim_end());
            }
            Err(error) => {
                let _ = writeln!(report, "(failed: {error})");
            }
        }
    }

    let _ = writeln!(report, "\n===== Tunnel helper =====");
    match helper_probe(&mut report) {
        Ok(()) => {}
        Err(error) => {
            let _ = writeln!(report, "Probe failed: {error}");
        }
    }

    let _ = writeln!(report, "\n===== route print -4 after cleanup =====");
    match collect("route", &["print", "-4"]) {
        Ok(output) => {
            let _ = writeln!(report, "{}", output.trim_end());
        }
        Err(error) => {
            let _ = writeln!(report, "(failed: {error})");
        }
    }

    let _ = std::fs::write(&path, report);
    let _ = Command::new("notepad.exe").arg(&path).spawn();
    0
}

fn collect(program: &str, args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new(program);
    command.creation_flags(0x0800_0000).args(args);
    let output =
        run_with_timeout(command, Duration::from_secs(45)).map_err(|error| error.to_string())?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let errors = String::from_utf8_lossy(&output.stderr);
    if !errors.trim().is_empty() {
        text.push_str(&errors);
    }
    Ok(text)
}

fn timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{} seconds since epoch", now.as_secs())
}

fn launch_self_elevated(params: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = format!("{params}\0").encode_utf16().collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        return Err("administrator permission was declined".into());
    }
    Ok(())
}

fn helper_probe(report: &mut String) -> Result<(), String> {
    use std::fmt::Write as _;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("could not open a control port: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let token = format!("{:032x}", rand::random::<u128>());
    let _ = writeln!(report, "Control port: {port}");

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut child = Command::new(&exe)
        .creation_flags(0x0800_0000)
        .args([
            "--tun-helper-ipc",
            &port.to_string(),
            &token,
            &std::process::id().to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not start the helper: {error}"))?;

    let deadline = Instant::now() + Duration::from_secs(90);
    let control = loop {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = writeln!(
                report,
                "The helper did not connect within 90 seconds. It probably exited early."
            );
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Ok(Some(status)) = child.try_wait() {
                    let _ = writeln!(
                        report,
                        "The helper exited immediately with status {status}."
                    );
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error.to_string()),
        }
    };
    listener.set_nonblocking(false).ok();

    let _ = writeln!(
        report,
        "The helper connected. Sending the tunnel request..."
    );
    let mut writer = control.try_clone().map_err(|error| error.to_string())?;
    let mut reader = BufReader::new(control.try_clone().map_err(|error| error.to_string())?);

    let mut supplied = String::new();
    read_limited_line(&mut reader, &mut supplied).map_err(|error| error.to_string())?;
    let _ = writeln!(report, "Token accepted: {}", supplied.trim() == token);

    let started = Instant::now();
    writeln!(
        writer,
        "{{\"local\":\"127.0.0.1:1080\",\"upstream\":\"1.1.1.1:443\",\"bypass\":[\"1.1.1.1/32\"],\"kill_switch\":false,\"firewall_bypass\":[],\"vpn_endpoints\":[]}}"
    )
    .map_err(|error| error.to_string())?;
    writer.flush().map_err(|error| error.to_string())?;

    control
        .set_read_timeout(Some(Duration::from_secs(150)))
        .map_err(|error| error.to_string())?;
    let mut response = String::new();
    let read = loop {
        let mut line = String::new();
        match read_limited_line(&mut reader, &mut line) {
            Ok(()) => {
                let text = line.trim().to_owned();
                if let Some(step) = text.strip_prefix("STATUS ") {
                    let _ = writeln!(report, "Helper status: {step}");
                    continue;
                }
                response = text;
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    let elapsed = started.elapsed();
    let _ = writeln!(
        report,
        "Helper response after {:.1}s: {}",
        elapsed.as_secs_f64(),
        response.trim()
    );
    if let Err(error) = read {
        let _ = writeln!(report, "Reading the response failed: {error}");
    }

    if response.starts_with("READY ") {
        let name = response.trim().trim_start_matches("READY ").to_owned();
        match collect("ipconfig", &["/all"]) {
            Ok(output) => {
                let _ = writeln!(report, "\n===== ipconfig /all while the tunnel is up =====");
                let _ = writeln!(report, "{}", output.trim_end());
            }
            Err(error) => {
                let _ = writeln!(report, "ipconfig failed: {error}");
            }
        }
        let script = format!(
            "Get-DnsClientServerAddress -InterfaceAlias '{name}' | Format-Table InterfaceAlias,AddressFamily,ServerAddresses"
        );
        if let Ok(output) = run_powershell(&script) {
            let _ = writeln!(report, "\n===== DNS on adapter {name} =====");
            let _ = writeln!(report, "{}", output.trim_end());
        }
    }

    let _ = writeln!(
        report,
        "\nClosing the control connection so the helper cleans up..."
    );
    let _ = writer.shutdown(std::net::Shutdown::Write);
    let mut stopped = String::new();
    if read_limited_line(&mut reader, &mut stopped).is_ok() {
        let _ = writeln!(report, "Cleanup response: {}", stopped.trim());
    } else {
        let _ = writeln!(report, "The helper did not confirm cleanup.");
    }

    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = writeln!(report, "Helper exit status: {status}");
                break;
            }
            _ if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = writeln!(report, "Helper did not exit; it was stopped.");
                break;
            }
            _ => thread::sleep(Duration::from_millis(200)),
        }
    }
    Ok(())
}

fn read_limited_line(reader: &mut impl BufRead, output: &mut String) -> io::Result<()> {
    let mut bytes = Vec::new();
    let read = reader.take(16_384).read_until(b'\n', &mut bytes)?;
    if read == 0 || read > 16_384 || !bytes.ends_with(b"\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid tunnel control message",
        ));
    }
    *output = String::from_utf8(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(())
}
