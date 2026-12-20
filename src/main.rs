#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
gpui::actions!(foxhole, [QuitFoxhole, ShowFoxhole]);
gpui::actions!(foxhole, [NavigateBack]);

mod account;
#[cfg(target_os = "linux")]
mod app_vpn;
mod auth;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
mod direct_egress;
#[cfg(any(target_os = "windows", test))]
mod diagnostics;
#[cfg(target_os = "linux")]
mod firewall;
#[cfg(target_os = "windows")]
#[path = "firewall_windows.rs"]
mod firewall;
mod flags;
mod guardian;
mod http;
mod icons;
mod logfile;
mod network;
mod proxy;
mod routing;
mod serverlist;
#[cfg(target_os = "linux")]
mod tray;
#[cfg(target_os = "linux")]
mod tunnel;
#[cfg(target_os = "windows")]
#[path = "tunnel_windows.rs"]
mod tunnel;
#[cfg(target_os = "macos")]
#[path = "tunnel_macos.rs"]
mod tunnel;
#[cfg(target_os = "windows")]
mod system_proxy_windows;
#[cfg(target_os = "macos")]
mod system_proxy_macos;
#[cfg(target_os = "windows")]
use system_proxy_windows::SystemProxy;
#[cfg(target_os = "macos")]
use system_proxy_macos::SystemProxy;
#[cfg(target_os = "windows")]
mod windows_routes;
mod udp;
mod updates;

use account::{AccountState, FirefoxAccount};
use gpui::{
    App, Bounds, Context, FocusHandle, InteractiveElement, Render, SharedString, Window,
    WindowBounds, WindowOptions, div, prelude::*, px, rgb, size,
};
use gpui_platform::application;
use serverlist::Country;
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

struct Connection {
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    tunnel: Option<tunnel::Tunnel>,
    proxy: proxy::Proxy,
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    system_proxy: Option<SystemProxy>,
    country: String,
    country_code: String,
    kill_switch: bool,
    failed: bool,
    recovering: bool,
    login_prompted: bool,
    next_login_check: Instant,
    #[cfg(target_os = "linux")]
    apps: Vec<app_vpn::AppSession>,
}

#[cfg(target_os = "linux")]
struct SystemProxy {
    values: Vec<(&'static str, &'static str, String)>,
}

#[cfg(target_os = "linux")]
impl SystemProxy {
    fn enable(address: std::net::SocketAddr) -> Result<Self, String> {
        let keys = [
            ("org.gnome.system.proxy", "mode"),
            ("org.gnome.system.proxy.http", "enabled"),
            ("org.gnome.system.proxy.http", "host"),
            ("org.gnome.system.proxy.http", "port"),
            ("org.gnome.system.proxy.https", "host"),
            ("org.gnome.system.proxy.https", "port"),
            ("org.gnome.system.proxy.socks", "host"),
            ("org.gnome.system.proxy.socks", "port"),
        ];
        let mut values = Vec::new();
        for (schema, key) in keys {
            let output = std::process::Command::new("gsettings")
                .args(["get", schema, key])
                .output()
                .map_err(|e| e.to_string())?;
            if !output.status.success() {
                return Err("Could not read system proxy settings".into());
            }
            values.push((
                schema,
                key,
                String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            ));
        }
        let guard = Self { values };
        let host = address.ip().to_string();
        let port = address.port().to_string();
        for (schema, key, value) in [
            ("org.gnome.system.proxy.http", "host", host.as_str()),
            ("org.gnome.system.proxy.http", "port", port.as_str()),
            ("org.gnome.system.proxy.http", "enabled", "true"),
            ("org.gnome.system.proxy.https", "host", host.as_str()),
            ("org.gnome.system.proxy.https", "port", port.as_str()),
            ("org.gnome.system.proxy.socks", "host", host.as_str()),
            ("org.gnome.system.proxy.socks", "port", port.as_str()),
            ("org.gnome.system.proxy", "mode", "manual"),
        ] {
            let status = std::process::Command::new("gsettings")
                .args(["set", schema, key, value])
                .status()
                .map_err(|e| e.to_string())?;
            if !status.success() {
                return Err("Could not set system proxy".into());
            }
        }
        Ok(guard)
    }
}

#[cfg(target_os = "linux")]
impl Drop for SystemProxy {
    fn drop(&mut self) {
        for (schema, key, value) in self.values.iter().rev() {
            let _ = std::process::Command::new("gsettings")
                .args(["set", schema, key, value])
                .status();
        }
    }
}

const FONT_SANS: &str = "Space Grotesk";
const FONT_MONO: &str = "IBM Plex Mono";

const BACKGROUND: u32 = 0x0B0D0C;
const PANEL: u32 = 0x121513;
const SURFACE_2: u32 = 0x171B18;
const SURFACE_HOVER: u32 = 0x1E2420;
const BORDER: u32 = 0x242A25;
const BORDER_STRONG: u32 = 0x343D36;
const TEXT: u32 = 0xF4F7F3;
const MUTED: u32 = 0xA3ADA5;
const SUBTLE: u32 = 0x8A938C;
const GREEN: u32 = 0xC6FF7A;
const ACCENT_PRESS: u32 = 0xB4F06A;
const ON_ACCENT: u32 = 0x0B0D0C;
const WARNING: u32 = 0xFFC857;
const DANGER: u32 = 0xFF6B5E;
const ACCENT_SOFT: u32 = 0x1B2417;
const ACCENT_BORDER: u32 = 0x35432A;
const DANGER_SOFT: u32 = 0x1F1514;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Overview,
    Settings,
    Locations,
    Account,
}

const ROUTING_ACTIONS: [(&str, &str, &str); 6] = [
    ("route-vpn", "VPN", "proxy vpn"),
    ("route-direct", "Direct", "proxy direct"),
    ("route-block", "Block", "proxy block"),
    ("route-bypass", "Bypass IP", "tun direct"),
    ("route-shield-allow", "Shield allow", "shield allow"),
    ("route-shield-block", "Shield block", "shield block"),
];

#[derive(Clone, Copy)]
enum ProxyField {
    Ip,
    Port,
}

#[derive(Clone)]
struct Candidate {
    server: serverlist::Server,
    country: String,
    code: String,
}

struct FoxholeApp {
    page: Page,
    locations: Vec<Country>,
    locations_busy: bool,
    locations_error: Option<SharedString>,
    account: Option<FirefoxAccount>,
    account_status: SharedString,
    account_busy: bool,
    account_request: u64,
    connection: Option<Connection>,
    connecting: bool,
    cancel_connect: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    disconnecting: bool,
    installing: bool,
    helper_installed: bool,
    helper_prompt: bool,
    pending_connect_bind: Option<Option<std::net::SocketAddr>>,
    helper_error: Option<SharedString>,
    connection_error: Option<SharedString>,
    use_system_proxy: bool,
    proxy_ip: String,
    proxy_port: String,
    proxy_config_error: Option<SharedString>,
    proxy_ip_focus: FocusHandle,
    proxy_port_focus: FocusHandle,
    selected: Option<String>,
    routing_rules: routing::Rules,
    routing_draft: Option<String>,
    routing_target: String,
    routing_target_focus: FocusHandle,
    locations_query: String,
    locations_focus: FocusHandle,
    routing_target_selected: bool,
    routing_action: usize,
    #[cfg(target_os = "linux")]
    app_launch_busy: bool,
    routing_status: Option<SharedString>,
    whole_system: bool,
    public_ip: Option<network::PublicIp>,
    ip_revealed: bool,
    available_update: Option<(String, String)>,
    ip_request: u64,
    ip_busy: bool,
    ip_error: Option<SharedString>,
    traffic: Option<(Instant, u64, u64)>,
    speeds: (u64, u64),
    #[cfg(target_os = "linux")]
    direct_traffic: Option<(String, Instant, u64, u64)>,
    #[cfg(target_os = "linux")]
    tray: Option<ksni::blocking::Handle<tray::Tray>>,
}

impl FoxholeApp {
    fn refresh_regions(&mut self, cx: &mut Context<Self>) {
        if self.locations_busy {
            return;
        }
        self.locations_busy = true;
        self.locations_error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { serverlist::fetch_countries() })
                .await;
            this.update(cx, |this, cx| {
                this.locations_busy = false;
                match result {
                    Ok(countries) => {
                        if this.selected.as_ref().is_some_and(|code| {
                            !countries.iter().any(|country| {
                                &country.code == code
                                    && country.servers.iter().any(|server| !server.quarantined)
                            })
                        }) {
                            this.selected = None;
                        }
                        #[cfg(target_os = "linux")]
                        if let Some(tray) = &this.tray {
                            let regions = countries
                                .iter()
                                .filter(|country| {
                                    country.servers.iter().any(|server| !server.quarantined)
                                })
                                .map(|country| (country.code.clone(), country.name.clone()))
                                .collect();
                            tray.update(|tray| tray.regions = regions);
                        }
                        this.locations = countries;
                    }
                    Err(error) => this.locations_error = Some(error.into()),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn open_firefox(&mut self, cx: &mut Context<Self>) {
        self.account_status = match account::open_firefox_sign_in() {
            Ok(()) => {
                "Firefox opened. Sign in there, then return to Foxray and press Connect.".into()
            }
            Err(error) => error.into(),
        };
        cx.notify();
    }

    fn check_account(&mut self, cx: &mut Context<Self>) {
        let needs_login = self.connection.as_ref().is_some_and(|connection| connection.proxy.login_required());
        if (self.connection.is_some() && !needs_login) || self.connecting || self.account_busy {
            return;
        }
        let state = account::check_firefox_account();
        self.finish_account_check(state, cx);
    }

    fn finish_account_check(&mut self, state: AccountState, cx: &mut Context<Self>) {
        let needs_login = self.connection.as_ref().is_some_and(|connection| connection.proxy.login_required());
        if needs_login {
            if let AccountState::SignedIn(account) = &state {
                if self.connection.as_ref().is_some_and(|connection| connection.proxy.resume_with_account(account.clone())) {
                    self.apply_firefox_account(state);
                    self.account_status = "New Firefox session found. Reconnecting to the same region…".into();
                } else {
                    self.account_status = "Sign in again in Firefox, then check the account.".into();
                }
            } else {
                self.apply_firefox_account(state);
            }
        } else {
            self.apply_firefox_account(state);
        }
        cx.notify();
    }

    fn apply_firefox_account(&mut self, state: AccountState) {
        match state {
            AccountState::SignedIn(account) => {
                let verified = if account.verified {
                    "verified"
                } else {
                    "not verified yet"
                };
                self.account_status =
                    format!("Firefox account found: {} · {}", account.email, verified).into();
                self.account = Some(account);
            }
            AccountState::NoProfile => {
                self.account_status = "No Firefox profile found for this user.".into();
                self.account = None;
            }
            AccountState::SignedOut => {
                self.account_status =
                    "Firefox is not signed in. Open Firefox and sign in first.".into();
                self.account = None;
            }
            AccountState::Error(error) => {
                self.account_status = error.into();
                self.account = None;
            }
        }
    }

    fn authorize_mozilla(&mut self, cx: &mut Context<Self>) {
        if self.account_busy {
            return;
        }
        let Some(account) = self.account.clone() else {
            self.account_status = "Check or sign in to your Firefox account first.".into();
            cx.notify();
            return;
        };
        self.account_busy = true;
        let request = self.account_request;
        self.account_status = "Asking Mozilla for the Firefox VPN permission…".into();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { auth::request_vpn_token(&account) })
                .await;
            this.update(cx, |this, cx| {
                if this.account_request != request {
                    return;
                }
                this.account_busy = false;
                this.account_status = match result {
                    Ok(_) => {
                        "Mozilla issued a VPN pass. Choose a region on Overview to connect.".into()
                    }
                    Err(error) => error.into(),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn sign_out(&mut self, cx: &mut Context<Self>) {
        if self.connecting {
            return;
        }
        if self.connection.is_some() {
            self.disconnect(cx);
        }
        self.account_request += 1;
        self.account = None;
        self.account_busy = false;
        self.account_status = "Signed out of Foxray. Your Firefox sign-in stays unchanged.".into();
        cx.notify();
    }
    fn candidates(&self) -> Vec<Candidate> {
        let mut seen = std::collections::HashSet::new();
        self.locations
            .iter()
            .filter(|country| {
                self.selected
                    .as_ref()
                    .map_or(!country.locked, |code| *code == country.code)
            })
            .flat_map(|country| {
                country
                    .servers
                    .iter()
                    .filter(|server| !server.quarantined)
                    .map(move |server| (country, server))
            })
            .filter(|(_, server)| seen.insert((server.hostname.as_str(), server.port)))
            .take(32)
            .map(|(country, server)| Candidate {
                server: server.clone(),
                country: country.name.clone(),
                code: country.code.clone(),
            })
            .collect()
    }

    fn edit_proxy_field(
        &mut self,
        field: ProxyField,
        event: &gpui::KeyDownEvent,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        if key == "escape" {
            self.navigate_back(cx);
            return;
        }
        if self.whole_system || self.connection.is_some() || self.connecting || self.disconnecting {
            return;
        }
        let value = match field {
            ProxyField::Ip => &mut self.proxy_ip,
            ProxyField::Port => &mut self.proxy_port,
        };
        let select_all = (event.keystroke.modifiers.control || event.keystroke.modifiers.platform)
            && key.eq_ignore_ascii_case("a");
        let changed = if select_all || key == "delete" {
            if value.is_empty() {
                false
            } else {
                value.clear();
                true
            }
        } else if key == "backspace" {
            value.pop().is_some()
        } else if let Some(text) = event.keystroke.key_char.as_deref() {
            let valid_chars = match field {
                ProxyField::Ip => text
                    .chars()
                    .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | ':')),
                ProxyField::Port => text.chars().all(|ch| ch.is_ascii_digit()),
            };
            if valid_chars && value.len() + text.len() <= 45 {
                value.push_str(text);
                true
            } else {
                false
            }
        } else {
            false
        };
        if !changed {
            return;
        }

        self.proxy_config_error = match proxy::local_bind(&self.proxy_ip, &self.proxy_port) {
            Ok(_) => match proxy::save_local_settings(&self.proxy_ip, &self.proxy_port) {
                Ok(()) => None,
                Err(error) => Some(error.into()),
            },
            Err(error) => Some(error.into()),
        };
        cx.notify();
    }

    fn refresh_ip(&mut self, cx: &mut Context<Self>) {
        if self.ip_busy
            || self.connecting
            || self.disconnecting
            || self
                .connection
                .as_ref()
                .is_some_and(|connection| connection.failed)
        {
            return;
        }
        self.ip_request += 1;
        let request = self.ip_request;
        let endpoint = self
            .connection
            .as_ref()
            .map(|connection| connection.proxy.ip_lookup());
        #[cfg(target_os = "linux")]
        let tunnel_interface = self
            .connection
            .as_ref()
            .and_then(|connection| connection.tunnel.as_ref())
            .map(|tunnel| tunnel.interface_name());
        #[cfg(target_os = "windows")]
        let tunnel_interface = self
            .connection
            .as_ref()
            .and_then(|connection| connection.tunnel.as_ref())
            .map(|tunnel| tunnel.interface_name());
        #[cfg(target_os = "macos")]
        let tunnel_interface = self
            .connection
            .as_ref()
            .and_then(|connection| connection.tunnel.as_ref())
            .map(|tunnel| tunnel.interface_name());
        self.ip_busy = true;
        self.ip_error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    #[cfg(target_os = "linux")]
                    if let Some(interface) = tunnel_interface {
                        return tunnel::verify_public_ip(&interface);
                    }
                    #[cfg(target_os = "windows")]
                    if let Some(interface) = tunnel_interface {
                        return tunnel::verify_public_ip(&interface);
                    }
                    #[cfg(target_os = "macos")]
                    if tunnel_interface.is_some() {
                        return network::public_ip(None);
                    }
                    match endpoint {
                        Some((addr, routes)) => network::proxy_public_ip(addr, routes),
                        None => network::public_ip(None),
                    }
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.ip_request != request {
                    return;
                }
                this.ip_busy = false;
                match result {
                    Ok(ip) => this.public_ip = Some(ip),
                    Err(error) => {
                        this.public_ip = None;
                        this.ip_error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn connect(&mut self, cx: &mut Context<Self>) {
        let bind = if self.whole_system {
            None
        } else {
            match proxy::local_bind(&self.proxy_ip, &self.proxy_port) {
                Ok(address) => Some(address),
                Err(error) => {
                    self.connection_error = Some(error.into());
                    cx.notify();
                    return;
                }
            }
        };
        self.connect_on(bind, cx);
    }

    fn toggle_system_proxy(&mut self, cx: &mut Context<Self>) {
        if self.connecting || self.disconnecting || self.installing {
            return;
        }

        let enabled = !self.use_system_proxy;
        self.connection_error = None;
        if let Some(connection) = self.connection.as_mut() {
            // Proxy mode always enables the system proxy. This optional toggle
            // only applies while Tunnel mode is selected.
            if !self.whole_system {
                return;
            }

            #[cfg(target_os = "linux")]
            let result = if enabled {
                SystemProxy::enable(connection.proxy.local).map(|proxy| {
                    connection.system_proxy = Some(proxy);
                })
            } else {
                drop(connection.system_proxy.take());
                Ok(())
            };

            #[cfg(target_os = "windows")]
            let result = if enabled {
                system_proxy_windows::SystemProxy::enable(connection.proxy.local).map(|proxy| {
                    connection.system_proxy = Some(proxy);
                })
            } else {
                match connection.system_proxy.take() {
                    Some(proxy) => proxy.disable(),
                    None => Ok(()),
                }
            };

            #[cfg(target_os = "macos")]
            let result = if enabled {
                system_proxy_macos::SystemProxy::enable(connection.proxy.local).map(|proxy| {
                    connection.system_proxy = Some(proxy);
                })
            } else {
                match connection.system_proxy.take() {
                    Some(proxy) => proxy.disable(),
                    None => Ok(()),
                }
            };

            if let Err(error) = result {
                self.connection_error = Some(error.into());
                cx.notify();
                return;
            }
        }

        self.use_system_proxy = enabled;
        #[cfg(target_os = "windows")]
        if let Err(error) = system_proxy_windows::save_preference(enabled) {
            self.connection_error = Some(error.into());
        }
        #[cfg(target_os = "macos")]
        if let Err(error) = system_proxy_macos::save_preference(enabled) {
            self.connection_error = Some(error.into());
        }
        cx.notify();
    }

    fn connect_on(&mut self, bind: Option<std::net::SocketAddr>, cx: &mut Context<Self>) {
        if self.connecting
            || self.disconnecting
            || self.installing
            || self.helper_prompt
            || self.connection.is_some()
        {
            return;
        }
        if self.whole_system && !self.helper_installed {
            self.connection_error = None;
            self.helper_error = None;
            self.pending_connect_bind = Some(bind);
            self.helper_prompt = true;
            cx.notify();
            return;
        }
        let candidates = self.candidates();
        let all_locations = self.locations.clone();
        if candidates.is_empty() {
            self.connection_error =
                Some("No usable VPN locations are loaded. Check your connection and restart Foxray.".into());
            cx.notify();
            return;
        }
        let Some(account) = self.account.clone() else {
            self.connecting = true;
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            self.cancel_connect = Some(cancel.clone());
            self.connection_error = None;
            cx.notify();
            cx.spawn(async move |this, cx| {
                let state = cx
                    .background_spawn(async { account::check_firefox_account() })
                    .await;
                let _ = this.update(cx, |this, cx| {
                    if cancel.load(Ordering::Relaxed) {
                        this.disconnecting = false;
                        cx.notify();
                        return;
                    }
                    this.connecting = false;
                    this.cancel_connect = None;
                    this.apply_firefox_account(state);
                    if this.account.is_some() {
                        this.connect_on(bind, cx);
                    } else {
                        this.page = Page::Account;
                        cx.notify();
                    }
                });
            })
            .detach();
            return;
        };
        let automatic = self.selected.is_none();
        let whole_system = self.whole_system;
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        let use_system_proxy = !whole_system || self.use_system_proxy;
        self.connecting = true;
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.cancel_connect = Some(cancel.clone());
        let worker_cancel = cancel.clone();
        self.public_ip = None;
        self.ip_revealed = false;
        self.connection_error = None;
        self.ip_request += 1;
        self.ip_busy = false;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result: Result<_, String> = cx
                .background_spawn(async move {
                    let rules = routing::Rules::load()?;
                    let proxy_rules = if whole_system {
                        rules.for_tunnel()
                    } else {
                        rules.clone()
                    };
                    let order = if automatic {
                        let endpoints = candidates
                            .iter()
                            .map(|entry| (entry.server.hostname.clone(), entry.server.port, None))
                            .collect();
                        let ranked = network::rank_endpoints(endpoints)
                            .into_iter()
                            .map(|(index, _)| index)
                            .collect::<Vec<_>>();
                        if ranked.is_empty() {
                            (0..candidates.len()).collect()
                        } else {
                            ranked
                        }
                    } else {
                        (0..candidates.len()).collect()
                    };
                    let mut last_error =
                        "No VPN server responded. Try again or pick a region.".to_owned();
                    let mut active = None;
                    for index in order.into_iter().take(4) {
                        if worker_cancel.load(Ordering::Relaxed) {
                            return Err("Connection cancelled.".into());
                        }
                        let entry = &candidates[index];
                        match proxy::Proxy::start(
                            account.clone(),
                            entry.server.clone(),
                            bind,
                            proxy_rules.clone(),
                            whole_system,
                        ) {
                            Ok(proxy) => {
                                active = Some((proxy, entry.country.clone(), entry.code.clone()));
                                break;
                            }
                            Err(error) => {
                                let auth_error = ["HTTP 401", "HTTP 403", "HTTP 429", "HTTP 451"]
                                    .iter()
                                    .any(|status| error.contains(status));
                                last_error = error;
                                if auth_error {
                                    break;
                                }
                            }
                        }
                    }
                    let (mut proxy, country, country_code) = active.ok_or(last_error)?;
                    if !whole_system {
                        proxy.set_alternatives(all_locations.iter()
                            .filter(|candidate| candidate.code == country_code)
                            .flat_map(|candidate| candidate.servers.iter())
                            .filter(|server| !server.quarantined)
                            .cloned()
                            .collect());
                    }
                    if worker_cancel.load(Ordering::Relaxed) {
                        proxy.stop_and_wait();
                        return Err("Connection cancelled.".into());
                    }
                    let mut ip = proxy.initial_ip.take();
                    #[cfg(target_os = "linux")]
                    let tunnel = if whole_system {
                        // Capture the physical interface and resolver before the
                        // helper switches routes and DNS to the virtual tunnel.
                        let direct_egress = match direct_egress::DirectEgress::capture(proxy.upstream) {
                            Ok(egress) => Some(std::sync::Arc::new(egress)),
                            Err(error) => {
                                crate::logfile::note_error("direct routing egress unavailable", &error);
                                None
                            }
                        };
                        let (tunnel, system_ip) = tunnel::Tunnel::start(
                            proxy.local,
                            proxy.upstream,
                            rules.kill_switch,
                            &rules.bypass,
                        )?;
                        if let Some(egress) = direct_egress {
                            proxy.set_direct_egress(egress);
                        }
                        ip = system_ip;
                        Some(tunnel)
                    } else {
                        None
                    };
                    #[cfg(target_os = "windows")]
                    let tunnel = if whole_system {
                        tunnel::cleanup_stale_session()?;
                        let alternatives = proxy::Proxy::prepare_tunnel_alternatives(
                            all_locations.iter()
                                .filter(|candidate| candidate.code == country_code)
                                .flat_map(|candidate| candidate.servers.iter())
                                .filter(|server| !server.quarantined)
                                .cloned()
                                .collect(),
                            &worker_cancel,
                        );
                        let renewal_addresses = proxy::Proxy::prepare_renewal_addresses(&worker_cancel);
                        let mut bypass = rules.bypass.clone();
                        let mut vpn_endpoints: Vec<std::net::SocketAddr> = Vec::new();
                        for endpoint in std::iter::once(proxy.upstream)
                            .chain(alternatives.iter().flat_map(|item| item.addresses.iter().copied()))
                            .chain(renewal_addresses.iter().flat_map(|(_, addresses)| addresses.iter().copied()))
                        {
                            if !vpn_endpoints.contains(&endpoint) {
                                vpn_endpoints.push(endpoint);
                            }
                            if !bypass.iter().any(|network| network.contains(&endpoint.ip())) {
                                bypass.push(cidr::IpCidr::new_host(endpoint.ip()));
                            }
                        }
                        if worker_cancel.load(Ordering::Relaxed) {
                            proxy.stop_and_wait();
                            return Err("Connection cancelled.".into());
                        }
                        let direct_egress = match direct_egress::DirectEgress::capture(proxy.upstream) {
                            Ok(egress) => Some(std::sync::Arc::new(egress)),
                            Err(error) => {
                                crate::logfile::note_error("direct routing egress unavailable", &error);
                                None
                            }
                        };
                        let (tunnel, system_ip) = tunnel::Tunnel::start(
                            proxy.local,
                            proxy.upstream,
                            rules.kill_switch,
                            &bypass,
                            &rules.bypass,
                            &vpn_endpoints,
                            &worker_cancel,
                        )?;
                        if let Some(egress) = direct_egress {
                            proxy.set_direct_egress(egress);
                        }
                        proxy.set_tunnel_alternatives(alternatives);
                        proxy.set_renewal_addresses(renewal_addresses);
                        ip = Some(system_ip);
                        Some(tunnel)
                    } else {
                        None
                    };
                    #[cfg(target_os = "macos")]
                    let tunnel = if whole_system {
                        let alternatives = proxy::Proxy::prepare_tunnel_alternatives(
                            all_locations.iter()
                                .filter(|candidate| candidate.code == country_code)
                                .flat_map(|candidate| candidate.servers.iter())
                                .filter(|server| !server.quarantined)
                                .cloned()
                                .collect(),
                            &worker_cancel,
                        );
                        let renewal_addresses = proxy::Proxy::prepare_renewal_addresses(&worker_cancel);
                        let mut bypass = rules.bypass.clone();
                        for endpoint in std::iter::once(proxy.upstream)
                            .chain(alternatives.iter().flat_map(|item| item.addresses.iter().copied()))
                            .chain(renewal_addresses.iter().flat_map(|(_, addresses)| addresses.iter().copied()))
                        {
                            if !bypass.iter().any(|network| network.contains(&endpoint.ip())) {
                                bypass.push(cidr::IpCidr::new_host(endpoint.ip()));
                            }
                        }
                        if worker_cancel.load(Ordering::Relaxed) {
                            proxy.stop_and_wait();
                            return Err("Connection cancelled.".into());
                        }
                        proxy.set_direct_egress(std::sync::Arc::new(direct_egress::DirectEgress::capture(proxy.upstream)?));
                        let (tunnel, system_ip) = tunnel::Tunnel::start(
                            proxy.local,
                            proxy.upstream,
                            rules.kill_switch,
                            &bypass,
                            &worker_cancel,
                        )?;
                        proxy.set_tunnel_alternatives(alternatives);
                        proxy.set_renewal_addresses(renewal_addresses);
                        ip = system_ip;
                        Some(tunnel)
                    } else {
                        None
                    };
                    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                    let system_proxy = if use_system_proxy {
                        Some(SystemProxy::enable(proxy.local)?)
                    } else {
                        None
                    };
                    if worker_cancel.load(Ordering::Relaxed) {
                        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                        if let Some(tunnel) = tunnel {
                            let _ = tunnel.wait_for_cleanup();
                        }
                        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                        drop(system_proxy);
                        proxy.stop_and_wait();
                        return Err("Connection cancelled.".into());
                    }
                    Ok((
                        Connection {
                            #[cfg(target_os = "linux")]
                            tunnel,
                            #[cfg(target_os = "windows")]
                            tunnel,
                            #[cfg(target_os = "macos")]
                            tunnel,
                            proxy,
                            #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                            system_proxy,
                            country,
                            country_code,
                            kill_switch: whole_system && rules.kill_switch,
                            failed: false,
                            recovering: false,
                            login_prompted: false,
                            next_login_check: Instant::now(),
                            #[cfg(target_os = "linux")]
                            apps: Vec::new(),
                        },
                        ip,
                    ))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if cancel.load(Ordering::Relaxed) {
                    if let Ok((connection, _)) = result {
                        cx.spawn(async move |this, cx| {
                            cx.background_spawn(async move {
                                #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                                if let Some(tunnel) = connection.tunnel {
                                    let _ = tunnel.wait_for_cleanup();
                                }
                                connection.proxy.stop_and_wait();
                            })
                            .await;
                            let _ = this.update(cx, |this, cx| {
                                this.disconnecting = false;
                                this.cancel_connect = None;
                                cx.notify();
                            });
                        })
                        .detach();
                    } else {
                        this.disconnecting = false;
                        this.cancel_connect = None;
                    }
                    cx.notify();
                    return;
                }
                this.connecting = false;
                this.cancel_connect = None;
                match result {
                    Ok((connection, ip)) => {
                        this.speeds = (0, 0);
                        this.connection = Some(connection);
                        this.public_ip = ip;
                        this.ip_error = None;
                        this.update_tray_connection();
                    }
                    Err(error) => {
                        #[cfg(target_os = "windows")]
                        diagnostics::record(&error);
                        logfile::note_error("connection failed", &error);
                        this.connection_error = Some(error.into());
                        this.refresh_ip(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn select_region(&mut self, code: String, cx: &mut Context<Self>) {
        if self.connecting
            || self.disconnecting
            || self.installing
            || !self.locations.iter().any(|country| {
                country.code == code && country.servers.iter().any(|server| !server.quarantined)
            })
        {
            return;
        }
        self.page = Page::Overview;
        self.reset_locations_search(cx);
        self.connection_error = None;
        if self
            .connection
            .as_ref()
            .is_some_and(|active| active.country_code == code)
        {
            cx.notify();
            return;
        }
        if self
            .connection
            .as_ref()
            .is_some_and(|active| active.kill_switch)
        {
            self.connection_error =
                Some("Disconnect before changing region while Kill Switch is active.".into());
            cx.notify();
            return;
        }
        self.selected = Some(code);
        if self.connection.is_some() {
            self.stop_connection(true, cx);
        }
        cx.notify();
    }

    fn disconnect(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = &self.cancel_connect {
            cancel.store(true, Ordering::Relaxed);
            self.connecting = false;
            self.disconnecting = true;
            self.connection_error = None;
            cx.notify();
            return;
        }
        self.stop_connection(false, cx);
    }

    fn stop_connection(&mut self, reconnect: bool, cx: &mut Context<Self>) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        self.traffic = None;
        #[cfg(target_os = "linux")]
        {
            self.direct_traffic = None;
        }
        self.speeds = (0, 0);
        self.public_ip = None;
        self.ip_request += 1;
        self.ip_busy = false;
        self.disconnecting = true;
        self.update_tray_connection();
        let previous_address = connection.proxy.local;
        cx.spawn(async move |this, cx| {
            let result: Result<(), String> = cx
                .background_spawn(async move {
                    #[cfg(target_os = "linux")]
                    let result = connection
                        .tunnel
                        .take()
                        .map(tunnel::Tunnel::wait_for_cleanup)
                        .transpose()
                        .map(|_| ());
                    #[cfg(target_os = "windows")]
                    let result = connection
                        .tunnel
                        .take()
                        .map(tunnel::Tunnel::wait_for_cleanup)
                        .transpose()
                        .map(|_| ());
                    #[cfg(target_os = "macos")]
                    let result = connection
                        .tunnel
                        .take()
                        .map(tunnel::Tunnel::wait_for_cleanup)
                        .transpose()
                        .map(|_| ());
                    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
                    let result = Ok(());
                    #[cfg(target_os = "linux")]
                    drop(connection.system_proxy.take());
                    #[cfg(target_os = "windows")]
                    let result = match connection.system_proxy.take() {
                        Some(system_proxy) => result.and(system_proxy.disable()),
                        None => result,
                    };
                    #[cfg(target_os = "macos")]
                    let result = match connection.system_proxy.take() {
                        Some(system_proxy) => result.and(system_proxy.disable()),
                        None => result,
                    };
                    connection.proxy.stop_and_wait();
                    result
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.disconnecting = false;
                match result {
                    Ok(()) if reconnect => this.connect_on(Some(previous_address), cx),
                    result => {
                        if let Err(error) = result
                            && this.connection_error.is_none()
                        {
                            this.connection_error = Some(error.into());
                        }
                        this.refresh_ip(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    fn install_helper(&mut self, cx: &mut Context<Self>) {
        if self.installing {
            return;
        }
        self.installing = true;
        self.helper_prompt = false;
        self.helper_error = None;
        self.connection_error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx.background_spawn(async { tunnel::install() }).await;
            let _ = this.update(cx, |this, cx| {
                this.installing = false;
                match result {
                    Ok(()) => {
                        this.helper_installed = true;
                        this.helper_error = None;
                        if let Some(bind) = this.pending_connect_bind.take() {
                            this.connect_on(bind, cx);
                        }
                    }
                    Err(error) => {
                        this.pending_connect_bind = None;
                        logfile::note_error("helper install failed", &error);
                        this.helper_error = Some(error.clone().into());
                        this.connection_error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn cancel_helper_prompt(&mut self, cx: &mut Context<Self>) {
        if !self.helper_prompt {
            return;
        }
        self.helper_prompt = false;
        self.pending_connect_bind = None;
        cx.notify();
    }

    fn has_tray(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            return self.tray.as_ref().is_some_and(|handle| !handle.is_closed());
        }
        #[cfg(not(target_os = "linux"))]
        cfg!(target_os = "macos")
    }

    fn update_tray_connection(&self) {
        #[cfg(target_os = "linux")]
        if let Some(tray) = &self.tray {
            let active = self
                .connection
                .as_ref()
                .map(|connection| (connection.country_code.clone(), connection.country.clone()));
            tray.update(|tray| tray.active = active);
        }
    }

    fn close_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.has_tray() {
            window.remove_window();
        } else {
            cx.quit();
        }
    }

    fn sample(&mut self, cx: &mut Context<Self>) {
        let Some(connection) = self.connection.as_mut() else {
            #[cfg(target_os = "linux")]
            if !self.connecting && !self.disconnecting {
                let sample = network::interface_traffic()
                    .map(|(interface, down, up)| (interface, Instant::now(), down, up));
                let previous = std::mem::replace(&mut self.direct_traffic, sample);
                let old_speeds = self.speeds;
                self.speeds = match (&self.direct_traffic, previous) {
                    (Some((interface, now, down, up)), Some((old, before, old_down, old_up)))
                        if *interface == old =>
                    {
                        let seconds = now.duration_since(before).as_secs_f64();
                        (
                            (down.saturating_sub(old_down) as f64 / seconds) as u64,
                            (up.saturating_sub(old_up) as f64 / seconds) as u64,
                        )
                    }
                    _ => (0, 0),
                };
                if self.page == Page::Overview && old_speeds != self.speeds {
                    cx.notify();
                }
            }
            return;
        };
        #[cfg(target_os = "linux")]
        connection.apps.retain(app_vpn::AppSession::is_alive);
        let error = connection.proxy.failure();
        #[cfg(target_os = "linux")]
        let error = error.or_else(|| {
            connection
                .tunnel
                .as_mut()
                .is_some_and(tunnel::Tunnel::exited)
                .then(|| "System tunnel stopped.".into())
        });
        #[cfg(target_os = "windows")]
        let error = error.or_else(|| {
            connection
                .tunnel
                .as_mut()
                .is_some_and(tunnel::Tunnel::exited)
                .then(|| "System tunnel stopped.".into())
        });
        #[cfg(target_os = "macos")]
        let error = error.or_else(|| {
            connection
                .tunnel
                .as_mut()
                .is_some_and(tunnel::Tunnel::exited)
                .then(|| "System tunnel stopped.".into())
        });
        if let Some(error) = error {
            #[cfg(target_os = "windows")]
            if !connection.failed { diagnostics::record(&error); }
            if connection.kill_switch {
                if error == "Connection lost after repeated reconnect attempts." {
                    self.connection_error = Some(
                        "Disconnected after repeated VPN recovery attempts. Check your connection and reconnect.".into(),
                    );
                    self.disconnect(cx);
                    return;
                }
                if !connection.failed {
                    self.ip_request += 1;
                    self.ip_busy = false;
                }
                connection.failed = true;
                #[cfg(target_os = "windows")]
                let message = format!("Connection failed. Kill Switch blocks traffic while the tunnel helper is stopped. Disconnect to clear the session. {error}");
                #[cfg(not(target_os = "windows"))]
                let message = format!("Connection failed. Kill Switch keeps traffic blocked until you disconnect. {error}");
                self.connection_error = Some(message.into());
                self.public_ip = None;
                self.speeds = (0, 0);
                cx.notify();
                return;
            }
            self.disconnect(cx);
            self.connection_error = Some(error.into());
            return;
        }
        let recovering = connection.proxy.recovering();
        let login_required = connection.proxy.login_required();
        if login_required && !connection.login_prompted {
            connection.login_prompted = true;
            self.page = Page::Account;
            self.account_status = auth::SESSION_INVALID.into();
            cx.notify();
        } else if !login_required {
            connection.login_prompted = false;
        }
        if login_required && Instant::now() >= connection.next_login_check && !self.account_busy {
            connection.next_login_check = Instant::now() + Duration::from_secs(5);
            self.account_busy = true;
            let request = self.account_request;
            cx.spawn(async move |this, cx| {
                let state = cx.background_spawn(async { account::check_firefox_account() }).await;
                let _ = this.update(cx, |this, cx| {
                    if this.account_request != request { return; }
                    this.account_busy = false;
                    if this.connection.as_ref().is_some_and(|connection| connection.proxy.login_required()) {
                        this.finish_account_check(state, cx);
                    }
                });
            }).detach();
        }
        if connection.recovering != recovering {
            connection.recovering = recovering;
            cx.notify();
            if recovering {
                self.ip_request += 1;
                self.ip_busy = false;
                self.public_ip = None;
            } else {
                self.refresh_ip(cx);
                return;
            }
        }
        let old = (self.speeds, self.traffic.map(|(_, down, up)| (down, up)));
        let now = Instant::now();
        let down = connection.proxy.traffic.received.load(Ordering::Relaxed);
        let up = connection.proxy.traffic.sent.load(Ordering::Relaxed);
        if let Some((previous, old_down, old_up)) = self.traffic.replace((now, down, up)) {
            let seconds = now.duration_since(previous).as_secs_f64();
            self.speeds = (
                ((down - old_down) as f64 / seconds) as u64,
                ((up - old_up) as f64 / seconds) as u64,
            );
        }
        if self.page == Page::Overview && old != (self.speeds, Some((down, up))) {
            cx.notify();
        }
    }
}

impl Render for FoxholeApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_page = self.page;
        let page = match active_page {
            Page::Overview => self.home_page(cx).into_any_element(),
            Page::Settings => self.settings_page(cx).into_any_element(),
            Page::Locations => self.locations_page(cx).into_any_element(),
            Page::Account => self.account_page(cx).into_any_element(),
        };

        // With client-side decorations there is no window-manager frame, so
        // the window edges have to start resizes themselves. Only add the
        // hit zones when the window really owns its decorations; otherwise
        // the desktop frame handles resizing.
        let owns_decorations = cfg!(target_os = "linux")
            && matches!(
                window.window_decorations(),
                gpui::Decorations::Client { .. }
            );

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(BACKGROUND))
            .text_color(rgb(TEXT))
            .font_family(FONT_SANS)
            .on_action(cx.listener(|this, _: &NavigateBack, _, cx| this.navigate_back(cx)))
            .child(self.titlebar(active_page, window, cx))
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_hidden()
                    .child(page),
            )
            .when(owns_decorations, |root| {
                root.child(resize_edge_zone(
                    gpui::ResizeEdge::Top,
                    gpui::CursorStyle::ResizeUpDown,
                ))
                .child(resize_edge_zone(
                    gpui::ResizeEdge::Bottom,
                    gpui::CursorStyle::ResizeUpDown,
                ))
                .child(resize_edge_zone(
                    gpui::ResizeEdge::Left,
                    gpui::CursorStyle::ResizeLeftRight,
                ))
                .child(resize_edge_zone(
                    gpui::ResizeEdge::Right,
                    gpui::CursorStyle::ResizeLeftRight,
                ))
                .child(resize_edge_zone(
                    gpui::ResizeEdge::TopLeft,
                    gpui::CursorStyle::ResizeUpLeftDownRight,
                ))
                .child(resize_edge_zone(
                    gpui::ResizeEdge::TopRight,
                    gpui::CursorStyle::ResizeUpRightDownLeft,
                ))
                .child(resize_edge_zone(
                    gpui::ResizeEdge::BottomLeft,
                    gpui::CursorStyle::ResizeUpRightDownLeft,
                ))
                .child(resize_edge_zone(
                    gpui::ResizeEdge::BottomRight,
                    gpui::CursorStyle::ResizeUpLeftDownRight,
                ))
            })
            .when(self.helper_prompt, |root| {
                root.child(self.helper_dialog(cx))
            })
    }
}

impl FoxholeApp {
    fn helper_dialog(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .absolute()
            .top(px(0.))
            .left(px(0.))
            .right(px(0.))
            .bottom(px(0.))
            .child(
                div()
                    .id("helper-dialog-backdrop")
                    .absolute()
                    .top(px(0.))
                    .left(px(0.))
                    .right(px(0.))
                    .bottom(px(0.))
                    .occlude()
                    .bg(gpui::rgba(0x050706D9)),
            )
            .child(
                div()
                    .absolute()
                    .top(px(0.))
                    .left(px(0.))
                    .right(px(0.))
                    .bottom(px(0.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .px(px(24.))
                    .child(
                        div()
                            .w_full()
                            .max_w(px(360.))
                            .rounded(px(14.))
                            .border_1()
                            .border_color(rgb(BORDER_STRONG))
                            .bg(rgb(PANEL))
                            .p(px(18.))
                            .flex()
                            .flex_col()
                            .gap(px(10.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(icons::icon_colored("shield", 17., GREEN))
                                    .child(
                                        div()
                                            .text_size(px(15.))
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(rgb(TEXT))
                                            .child("Set up Tunnel mode"),
                                    ),
                            )
                            .child(
                                div()
                                    .whitespace_normal()
                                    .text_size(px(12.))
                                    .line_height(px(18.))
                                    .text_color(rgb(MUTED))
                                    .child(
                                        "Tunnel mode needs a one-time system helper. You'll be asked for administrator permission once; later Tunnel connections won't ask again.",
                                    ),
                            )
                            .child(div().h(px(4.)).flex_shrink_0())
                            .child(
                                div()
                                    .flex()
                                    .justify_end()
                                    .gap(px(8.))
                                    .child(
                                        button("helper-cancel", "Not now", false)
                                            .h(px(32.))
                                            .px(px(12.))
                                            .py(px(0.))
                                            .text_size(px(11.))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.cancel_helper_prompt(cx)
                                            })),
                                    )
                                    .child(
                                        button("helper-install-connect", "Install and connect", true)
                                            .h(px(32.))
                                            .px(px(12.))
                                            .py(px(0.))
                                            .text_size(px(11.))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.install_helper(cx)
                                            })),
                                    ),
                            ),
                    ),
            )
    }

    fn titlebar(
        &self,
        active_page: Page,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let signed_in = self.account.is_some();
        // Draw our own window controls only when the window really has
        // client-side decorations. With GNOME/KDE server-side frames, the
        // desktop already provides the close button, so adding another one
        // here duplicates it.
        let owns_decorations = !cfg!(target_os = "linux")
            || matches!(
                window.window_decorations(),
                gpui::Decorations::Client { .. }
            );
        div()
            .w_full()
            .h(px(44.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(px(6.))
            .pl(px(14.))
            .pr(px(10.))
            .child(
                div()
                    .id("nav-overview")
                    .role(gpui::Role::Button)
                    .aria_label("Overview")
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if this.page == Page::Locations {
                            this.reset_locations_search(cx);
                        }
                        this.page = Page::Overview;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .size(px(22.))
                            .rounded(px(6.))
                            .bg(rgb(GREEN))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(14.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(rgb(ON_ACCENT))
                            .child("f"),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("foxray"),
                    )
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(9.))
                            .letter_spacing(px(0.6))
                            .text_color(rgb(SUBTLE))
                            .child(format!("v{}", env!("CARGO_PKG_VERSION"))),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .on_mouse_down(gpui::MouseButton::Left, |_, window, _| {
                        window.start_window_move()
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .child(
                        header_icon_button(
                            "nav-account",
                            "Mozilla account",
                            "account",
                            active_page == Page::Account,
                            signed_in,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.page == Page::Locations {
                                this.reset_locations_search(cx);
                            }
                            this.page = if this.page == Page::Account {
                                Page::Overview
                            } else {
                                Page::Account
                            };
                            cx.notify();
                        })),
                    )
                    .child(
                        header_icon_button(
                            "nav-routing",
                            "Routing",
                            "settings",
                            active_page == Page::Settings,
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.page == Page::Locations {
                                this.reset_locations_search(cx);
                            }
                            this.page = if this.page == Page::Settings {
                                Page::Overview
                            } else {
                                Page::Settings
                            };
                            cx.notify();
                        })),
                    )
                    .when(owns_decorations, |el| {
                        el.child(
                            div()
                                .w(px(1.))
                                .h(px(18.))
                                .bg(rgb(BORDER))
                                .mx(px(8.)),
                        )
                        .children(window.window_controls().minimize.then(|| {
                            window_button(WindowIcon::Minimize)
                                .on_click(|_, window, _| window.minimize_window())
                        }))
                        .children(window.window_controls().maximize.then(|| {
                            window_button(if window.is_maximized() {
                                WindowIcon::Restore
                            } else {
                                WindowIcon::Maximize
                            })
                            .on_click(|_, window, _| window.zoom_window())
                        }))
                        .child(
                            window_button(WindowIcon::Close).on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.close_window(window, cx)
                                }),
                            ),
                        )
                    }),
            )
    }

    fn back_button(
        &self,
        id: &'static str,
        label: &'static str,
        target: Page,
        cx: &Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        div()
            .id(id)
            .role(gpui::Role::Button)
            .aria_label(label)
            .cursor_pointer()
            .size(px(32.))
            .flex_shrink_0()
            .rounded(px(8.))
            .flex()
            .items_center()
            .justify_center()
            .hover(|style| style.bg(rgb(SURFACE_2)))
            .child(icons::icon_colored("arrow-left", 17., MUTED))
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.page == Page::Locations {
                    this.reset_locations_search(cx);
                }
                this.page = target;
                cx.notify();
            }))
    }

    fn reset_locations_search(&mut self, cx: &mut Context<Self>) {
        self.locations_query.clear();
        self.locations_focus = cx.focus_handle();
    }

    fn navigate_back(&mut self, cx: &mut Context<Self>) {
        if self.helper_prompt {
            self.cancel_helper_prompt(cx);
            return;
        }
        if self.page == Page::Overview {
            return;
        }
        if self.page == Page::Locations {
            self.reset_locations_search(cx);
        }
        self.page = Page::Overview;
        cx.notify();
    }

    fn page_header(
        &self,
        title: &'static str,
        back_id: &'static str,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        div()
            .flex()
            .items_center()
            .gap(px(10.))
            .w_full()
            .child(self.back_button(back_id, "Back", Page::Overview, cx))
            .child(
                div()
                    .text_size(px(22.))
                    .font_weight(gpui::FontWeight::BOLD)
                    .text_color(rgb(TEXT))
                    .child(title),
            )
    }

    fn home_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let connected = self.connection.as_ref();
        let active_connection = connected.filter(|connection| !connection.failed);
        let is_connected = active_connection.is_some();
        let recovering = connected.is_some_and(|connection| connection.recovering);
        let pending = self.disconnecting;
        let card_error = self
            .connection_error
            .clone()
            .or_else(|| self.proxy_config_error.clone())
            .or_else(|| {
                connected
                    .filter(|connection| connection.recovering)
                    .map(|_| "Reconnecting to the same country…".into())
            });
        let headline = if self.connecting {
            "Connecting…"
        } else if self.installing {
            "Setting up tunnel…"
        } else if recovering {
            "Reconnecting…"
        } else if self.disconnecting {
            "Disconnecting…"
        } else if is_connected {
            "Connected"
        } else {
            "Not connected"
        };
        let pending_phase = self.connecting || self.installing || recovering || self.disconnecting;
        let headline_color = if pending_phase {
            WARNING
        } else if is_connected {
            GREEN
        } else {
            TEXT
        };
        let ring_border = if pending_phase {
            WARNING
        } else if is_connected {
            GREEN
        } else {
            BORDER_STRONG
        };
        let ring_bg = if is_connected && !recovering {
            ACCENT_SOFT
        } else {
            PANEL
        };
        let power_icon = if is_connected && !recovering {
            "power-active"
        } else {
            "power"
        };
        let power_icon_color = if pending_phase {
            WARNING
        } else if is_connected {
            GREEN
        } else {
            TEXT
        };
        let power_aria = if pending {
            "VPN connection in progress"
        } else if connected.is_some() || self.connecting {
            "Disconnect VPN"
        } else {
            "Connect VPN"
        };
        let mode_label = if self.whole_system {
            "TUNNEL MODE"
        } else {
            "PROXY MODE"
        };

        let selected_country = self
            .selected
            .as_ref()
            .and_then(|code| self.locations.iter().find(|country| &country.code == code));
        let location_name = active_connection
            .map(|connection| connection.country.clone())
            .or_else(|| selected_country.map(|country| country.name.clone()))
            .unwrap_or_else(|| "Fastest".to_owned());
        let location_code = active_connection
            .map(|connection| connection.country_code.clone())
            .or_else(|| selected_country.map(|country| country.code.clone()));
        let has_flag = location_code.is_some();

        let ip_label = if is_connected && !self.whole_system {
            "PROXY IP"
        } else {
            "IP"
        };
        let ip_display = self
            .public_ip
            .as_ref()
            .map(|ip| {
                if self.ip_revealed {
                    ip.address.to_string()
                } else {
                    match ip.address {
                        std::net::IpAddr::V4(addr) => {
                            let [a, b, ..] = addr.octets();
                            format!("{a}.{b}.**.**")
                        }
                        std::net::IpAddr::V6(addr) => {
                            let [a, b, ..] = addr.segments();
                            format!("{a:x}:{b:x}:••••")
                        }
                    }
                }
            })
            .unwrap_or_else(|| {
                if self.ip_busy {
                    "Checking IP…".into()
                } else {
                    "IP unavailable".into()
                }
            });
        let ip_detail = if let Some(error) = &self.ip_error {
            Some((error.to_string(), DANGER))
        } else {
            self.public_ip.as_ref().and_then(|ip| {
                let details = [&ip.place, &ip.network]
                    .into_iter()
                    .filter(|text| !text.is_empty())
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" · ");
                (!details.is_empty()).then_some((details, SUBTLE))
            })
        };
        let error_text = if self.installing {
            Some(("Waiting for administrator permission…".to_owned(), MUTED))
        } else {
            card_error.map(|error| (error.to_string(), DANGER))
        };

        let update_banner = self.available_update.clone().map(|(version, url)| {
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(10.))
                .rounded(px(10.))
                .border_1()
                .border_color(rgb(ACCENT_BORDER))
                .bg(rgb(ACCENT_SOFT))
                .pl(px(12.))
                .pr(px(8.))
                .py(px(7.))
                .mb(px(20.))
                .child(icons::icon_colored("download", 15., GREEN))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .truncate()
                        .text_size(px(12.))
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(rgb(TEXT))
                        .child(format!("Foxray {version} is available")),
                )
                .child(
                    button("download-update", "Get update", true)
                        .h(px(28.))
                        .px(px(10.))
                        .py(px(0.))
                        .text_size(px(11.))
                        .on_click(cx.listener(move |_, _, _, cx| cx.open_url(&url))),
                )
                .into_any_element()
        });

        let location_row = div()
            .id("vpn-location")
            .role(gpui::Role::Status)
            .aria_label(format!("VPN location: {location_name}"))
            .cursor_pointer()
            .w_full()
            .h(px(58.))
            .flex_shrink_0()
            .rounded(px(12.))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(PANEL))
            .px(px(14.))
            .flex()
            .items_center()
            .gap(px(12.))
            .hover(|style| style.bg(rgb(SURFACE_2)).border_color(rgb(BORDER_STRONG)))
            .on_click(cx.listener(|this, _, _, cx| {
                this.page = Page::Locations;
                cx.notify();
            }))
            .when(has_flag, |el| {
                el.child(flags::badge(
                    location_code.as_deref().unwrap_or_default(),
                    24.,
                ))
            })
            .when(!has_flag, |el| {
                el.child(
                    div()
                        .size(px(28.))
                        .flex_shrink_0()
                        .rounded(px(7.))
                        .border_1()
                        .border_color(rgb(ACCENT_BORDER))
                        .bg(rgb(ACCENT_SOFT))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icons::icon_colored("bolt", 14., GREEN)),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .child(section_label("LOCATION"))
                    .child(
                        div()
                            .truncate()
                            .text_size(px(14.))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(rgb(TEXT))
                            .child(location_name),
                    ),
            )
            .child(icons::icon_colored("chevron-right", 14., SUBTLE));

        let ip_row = div()
            .w_full()
            .flex()
            .items_center()
            .gap(px(10.))
            .py(px(12.))
            .border_b_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .w(px(74.))
                    .flex_shrink_0()
                    .font_family(FONT_MONO)
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .text_size(px(9.))
                    .letter_spacing(px(1.0))
                    .text_color(rgb(SUBTLE))
                    .child(ip_label),
            )
            .child(
                div()
                    .id("reveal-ip")
                    .role(gpui::Role::Button)
                    .aria_label(if self.ip_revealed {
                        "Hide IP address"
                    } else {
                        "Reveal IP address"
                    })
                    .cursor_pointer()
                    .flex_1()
                    .min_w(px(0.))
                    .truncate()
                    .font_family(FONT_MONO)
                    .text_size(px(13.))
                    .text_color(rgb(TEXT))
                    .child(ip_display)
                    .on_click(cx.listener(|this, _, _, cx| {
                        if this.public_ip.is_some() {
                            this.ip_revealed = !this.ip_revealed;
                            cx.notify();
                        }
                    })),
            )
            .child(
                div()
                    .id("refresh-ip")
                    .role(gpui::Role::Button)
                    .aria_label(if self.ip_busy {
                        "Refreshing IP"
                    } else {
                        "Refresh IP"
                    })
                    .cursor_pointer()
                    .size(px(28.))
                    .flex_shrink_0()
                    .rounded(px(6.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .hover(|style| style.bg(rgb(SURFACE_2)))
                    .when(self.ip_busy, |el| el.opacity(0.5))
                    .child(icons::icon_colored("refresh", 14., MUTED))
                    .on_click(cx.listener(|this, _, _, cx| this.refresh_ip(cx))),
            );

        let (down, up) = self.speeds;
        let total = self
            .traffic
            .map(|(_, down, up)| (down, up))
            .unwrap_or_default();
        let traffic = div()
            .w_full()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(3.))
            .pt(px(16.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(16.))
                    .font_family(FONT_MONO)
                    .text_size(px(11.))
                    .text_color(rgb(MUTED))
                    .child(format!("↓ {}/s", bytes(down)))
                    .child(format!("↑ {}/s", bytes(up))),
            )
            .child(
                div()
                    .font_family(FONT_MONO)
                    .text_size(px(9.))
                    .letter_spacing(px(0.6))
                    .text_color(rgb(SUBTLE))
                    .child(format!(
                        "{} down · {} up",
                        bytes(total.0),
                        bytes(total.1)
                    )),
            );

        scroll_y("overview-scroll")
            .flex()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .h_full()
            .overflow_x_hidden()
            .flex()
            .flex_col()
            .items_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(440.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .flex_1()
                    .justify_center()
                    .px(px(24.))
                    .py(px(24.))
                    .when_some(update_banner, |el, banner| el.child(banner))
                    .child(
                        div()
                            .id("vpn-power")
                            .role(gpui::Role::Button)
                            .aria_label(power_aria)
                            .cursor_pointer()
                            .size(px(152.))
                            .flex_shrink_0()
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(ring_border))
                            .bg(rgb(ring_bg))
                            .flex()
                            .items_center()
                            .justify_center()
                            .hover(move |style| style.border_color(rgb(GREEN)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.disconnecting || this.installing {
                                    return;
                                }
                                if this.connection.is_some() || this.connecting {
                                    this.disconnect(cx);
                                } else {
                                    this.connect(cx);
                                }
                            }))
                            .child(
                                div()
                                    .size(px(124.))
                                    .rounded_full()
                                    .bg(rgb(PANEL))
                                    .border_1()
                                    .border_color(rgb(BORDER))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(icons::icon_colored(
                                        power_icon,
                                        40.,
                                        power_icon_color,
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("connection-status")
                            .role(gpui::Role::Status)
                            .aria_label(headline)
                            .mt(px(18.))
                            .text_size(px(24.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .line_height(px(28.))
                            .text_color(rgb(headline_color))
                            .child(headline),
                    )
                    .child(
                        div()
                            .mt(px(5.))
                            .font_family(FONT_MONO)
                            .text_size(px(9.))
                            .letter_spacing(px(1.0))
                            .text_color(rgb(SUBTLE))
                            .child(mode_label),
                    )
                    .when(cfg!(target_os = "macos") && !is_connected, |el| {
                        el.child(div().mt(px(8.)).child(self.mode_selector(cx)))
                    })
                    .when_some(error_text, |el, (message, color)| {
                        el.child(
                            div()
                                .mt(px(10.))
                                .w_full()
                                .whitespace_normal()
                                .text_center()
                                .text_size(px(12.))
                                .text_color(rgb(color))
                                .child(message),
                        )
                    })
                    .child(div().h(px(28.)).flex_shrink_0())
                    .child(location_row)
                    .child(div().h(px(12.)).flex_shrink_0())
                    .child(ip_row)
                    .when_some(ip_detail, |el, (text, color)| {
                        el.child(
                            div()
                                .w_full()
                                .pt(px(8.))
                                .truncate()
                                .text_size(px(11.))
                                .text_color(rgb(color))
                                .child(text),
                        )
                    })
                    .child(traffic),
            )
    }

    fn mode_selector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let can_select = self.connection.is_none() && !self.connecting && !self.disconnecting && !self.installing && !self.helper_prompt;
        div()
                            .flex()
                            .items_center()
                            .gap(px(2.))
                            .p(px(2.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(BORDER))
                            .bg(rgb(PANEL))
                            .when(!can_select, |el| el.opacity(0.55))
                            .child({
                                let selected = !self.whole_system;
                                div()
                                    .id("proxy-mode")
                                    .role(gpui::Role::Button)
                                    .aria_label("Proxy mode")
                                    .h(px(26.))
                                    .px(px(10.))
                                    .rounded(px(6.))
                                    .flex()
                                    .items_center()
                                    .cursor_pointer()
                                    .bg(rgb(if selected { GREEN } else { PANEL }))
                                    .text_color(rgb(if selected { ON_ACCENT } else { MUTED }))
                                    .font_family(FONT_SANS)
                                    .font_weight(if selected {
                                        gpui::FontWeight::BOLD
                                    } else {
                                        gpui::FontWeight::MEDIUM
                                    })
                                    .text_size(px(11.))
                                    .child("Proxy")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if can_select {
                                            this.whole_system = false;
                                            cx.notify();
                                        }
                                    }))
                            })
                            .when(
                                cfg!(any(
                                    target_os = "linux",
                                    target_os = "windows",
                                    target_os = "macos"
                                )),
                                |el| {
                                    el.child({
                                        let selected = self.whole_system;
                                        div()
                                            .id("tun-mode")
                                            .role(gpui::Role::Button)
                                            .aria_label("Tunnel mode")
                                            .h(px(26.))
                                            .px(px(10.))
                                            .rounded(px(6.))
                                            .flex()
                                            .items_center()
                                            .cursor_pointer()
                                            .bg(rgb(if selected { GREEN } else { PANEL }))
                                            .text_color(rgb(if selected {
                                                ON_ACCENT
                                            } else {
                                                MUTED
                                            }))
                                            .font_family(FONT_SANS)
                                            .font_weight(if selected {
                                                gpui::FontWeight::BOLD
                                            } else {
                                                gpui::FontWeight::MEDIUM
                                            })
                                            .text_size(px(11.))
                                            .child("Tunnel")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if can_select {
                                                    this.whole_system = true;
                                                    cx.notify();
                                                }
                                            }))
                                    })
                                },
                            )
    }

    fn settings_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let connected = self.connection.as_ref();
        let can_select =
            connected.is_none() && !self.connecting && !self.disconnecting && !self.installing;
        let can_edit_proxy = can_select && !self.whole_system;
        let kill_note = if cfg!(target_os = "linux") {
            "Kill Switch works in Tunnel mode on Linux. Explicit bypass rules still apply."
        } else if cfg!(any(target_os = "macos", target_os = "windows")) {
            "Kill Switch keeps traffic blocked if the tunnel helper stops. Disconnect to clear stale protection; explicit bypass rules still apply."
        } else {
            "A system Kill Switch is unavailable in this desktop build."
        };
        let account_text = if self.account.is_some() {
            "Signed in"
        } else if self.account_busy {
            "Checking…"
        } else {
            "Not signed in"
        };
        let account_color = if self.account.is_some() {
            GREEN
        } else {
            SUBTLE
        };

        let helper_ready = self.helper_installed && self.whole_system;
        let helper_error = self.helper_error.clone();
        let mut content = div()
            .w_full()
            .max_w(px(540.))
            .flex()
            .flex_col()
            .flex_shrink_0()
            .px(px(24.))
            .pt(px(10.))
            .pb(px(40.))
            .child(section_label("ACCOUNT"))
            .child(
                div()
                    .id("settings-account")
                    .role(gpui::Role::Button)
                    .aria_label("Mozilla account")
                    .cursor_pointer()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .py(px(13.))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .hover(|style| style.bg(rgb(PANEL)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.page = Page::Account;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(rgb(TEXT))
                            .child("Mozilla account"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(account_color))
                                    .child(account_text),
                            )
                            .child(icons::icon_colored("chevron-right", 13., SUBTLE)),
                    ),
            )
            .child(div().h(px(22.)).flex_shrink_0())
            .child(section_label("CONNECTION"))
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .py(px(10.))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(rgb(TEXT))
                            .child("Mode"),
                    )
                    .child(
                        self.mode_selector(cx)
                    ),
            )
            .child(
                div()
                    .w_full()
                    .py(px(12.))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(rgb(TEXT))
                                    .child("Local proxy"),
                            )
                            .child(
                                div()
                                    .font_family(FONT_MONO)
                                    .text_size(px(9.))
                                    .letter_spacing(px(0.8))
                                    .text_color(rgb(SUBTLE))
                                    .child(if self.whole_system {
                                        "INACTIVE IN TUNNEL"
                                    } else {
                                        "SOCKS5 / HTTP"
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.))
                                    .child(
                                        div()
                                            .font_family(FONT_MONO)
                                            .text_size(px(9.))
                                            .letter_spacing(px(0.8))
                                            .text_color(rgb(SUBTLE))
                                            .child("IP ADDRESS"),
                                    )
                                    .child(
                                        proxy_text_field(
                                            "proxy-listen-ip",
                                            "Local proxy IP address",
                                            &self.proxy_ip,
                                            &self.proxy_ip_focus,
                                            160.,
                                        )
                                        .w_full()
                                        .when(!can_edit_proxy, |el| {
                                            el.bg(rgb(PANEL))
                                                .text_color(rgb(SUBTLE))
                                                .border_color(rgb(BORDER))
                                        })
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            if can_edit_proxy {
                                                this.proxy_ip_focus.focus(window, cx)
                                            }
                                        }))
                                        .on_key_down(cx.listener(|this, event, _, cx| {
                                            this.edit_proxy_field(ProxyField::Ip, event, cx)
                                        })),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.))
                                    .child(
                                        div()
                                            .font_family(FONT_MONO)
                                            .text_size(px(9.))
                                            .letter_spacing(px(0.8))
                                            .text_color(rgb(SUBTLE))
                                            .child("PORT"),
                                    )
                                    .child(
                                        proxy_text_field(
                                            "proxy-listen-port",
                                            "Local proxy port",
                                            &self.proxy_port,
                                            &self.proxy_port_focus,
                                            68.,
                                        )
                                        .w(px(68.))
                                        .flex_shrink_0()
                                        .when(!can_edit_proxy, |el| {
                                            el.bg(rgb(PANEL))
                                                .text_color(rgb(SUBTLE))
                                                .border_color(rgb(BORDER))
                                        })
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            if can_edit_proxy {
                                                this.proxy_port_focus.focus(window, cx)
                                            }
                                        }))
                                        .on_key_down(cx.listener(|this, event, _, cx| {
                                            this.edit_proxy_field(ProxyField::Port, event, cx)
                                        })),
                                    ),
                            ),
                    )
                    .when_some(self.proxy_config_error.clone(), |el, error| {
                        el.child(
                            div()
                                .whitespace_normal()
                                .text_size(px(11.))
                                .text_color(rgb(DANGER))
                                .child(error),
                        )
                    }),
            )
            .when(
                cfg!(any(
                    target_os = "linux",
                    target_os = "windows",
                    target_os = "macos"
                )) && !self.whole_system,
                |el| {
                    el.child(
                        div()
                            .id("system-proxy-auto")
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(16.))
                            .py(px(12.))
                            .border_b_1()
                            .border_color(rgb(BORDER))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(rgb(TEXT))
                                            .child("System proxy"),
                                    )
                                    .child(
                                        div()
                                            .whitespace_normal()
                                            .text_size(px(11.))
                                            .text_color(rgb(SUBTLE))
                                            .child("Always on in Proxy mode. Routes apps via the local proxy."),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .child(icons::icon_colored("check", 15., GREEN)),
                            ),
                    )
                },
            )
            .when(
                cfg!(any(
                    target_os = "linux",
                    target_os = "windows",
                    target_os = "macos"
                )) && self.whole_system,
                |el| {
                    el.child(
                        div()
                            .id("system-proxy")
                            .role(gpui::Role::Button)
                            .aria_label("System proxy")
                            .cursor_pointer()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(16.))
                            .py(px(12.))
                            .border_b_1()
                            .border_color(rgb(BORDER))
                            .hover(|style| style.bg(rgb(PANEL)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_system_proxy(cx);
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(rgb(TEXT))
                                            .child("System proxy"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(rgb(SUBTLE))
                                            .child("Also route this computer's apps through the local proxy."),
                                    ),
                            )
                            .child(toggle_pill(self.use_system_proxy)),
                    )
                },
            )
            .when(
                can_select && self.whole_system && !self.helper_installed,
                |el| {
                    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                    {
                        let label: &'static str = if cfg!(target_os = "macos") {
                            "Set up Mac tunnel"
                        } else {
                            "Install system tunnel helper"
                        };
                        return el.child(
                            div()
                                .w_full()
                                .py(px(12.))
                                .border_b_1()
                                .border_color(rgb(BORDER))
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .child(
                                    button("install-helper", label, true)
                                        .w_full()
                                        .h(px(36.))
                                        .text_size(px(12.))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.install_helper(cx)
                                        })),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(SUBTLE))
                                        .child(if cfg!(target_os = "macos") { "macOS requests administrator approval to install and start the tunnel helper." } else { "One-time admin setup. After that, Tunnel connects without asking for a password." }),
                                ),
                        );
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
                    el
                },
            )
            .when(self.whole_system && helper_ready, |el| {
                el.child(
                    div()
                        .w_full()
                        .py(px(12.))
                        .border_b_1()
                        .border_color(rgb(BORDER))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(13.))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(rgb(TEXT))
                                        .child("System tunnel helper"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(SUBTLE))
                                        .child("Installed and ready. Tunnel connects without another password prompt."),
                                ),
                        )
                        .child(icons::icon_colored("check", 15., GREEN)),
                )
            })
            .when(self.whole_system && self.installing, |el| {
                el.child(
                    div()
                        .w_full()
                        .py(px(12.))
                        .border_b_1()
                        .border_color(rgb(BORDER))
                        .text_size(px(11.))
                        .text_color(rgb(MUTED))
                        .child("Waiting for administrator permission…"),
                )
            })
            .when_some(helper_error, |el, error| {
                el.child(
                    div()
                        .w_full()
                        .whitespace_normal()
                        .pt(px(8.))
                        .text_size(px(11.))
                        .text_color(rgb(DANGER))
                        .child(error),
                )
            });

        let features: Vec<_> = [
            (
                routing::Feature::Ads,
                "shield-ads",
                "Ads blocking",
                "Block ad domains from the HaGeZi list while connected.",
            ),
            (
                routing::Feature::Malware,
                "shield-malware",
                "Malware blocking",
                "Block malicious domains from the HaGeZi list while connected.",
            ),
            (
                routing::Feature::KillSwitch,
                "kill-switch",
                "Kill Switch",
                "Keep traffic blocked outside the VPN if the tunnel stops.",
            ),
        ]
        .into_iter()
        .filter(|(feature, ..)| {
            cfg!(any(target_os = "linux", target_os = "windows", target_os = "macos")) || !matches!(feature, routing::Feature::KillSwitch)
        })
        .collect();

        content = content.when(self.routing_draft.is_none(), |el| {
            el.child(div().h(px(22.)).flex_shrink_0())
                .child(section_label("SHIELD & KILL SWITCH"))
                .children(features.into_iter().map(
                |(feature, id, title, description)| {
                    let enabled = self.routing_rules.enabled(feature);
                    div()
                        .id(id)
                        .role(gpui::Role::Button)
                        .aria_label(format!(
                            "{title}: {}",
                            if enabled { "on" } else { "off" }
                        ))
                        .cursor_pointer()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(16.))
                        .py(px(12.))
                        .border_b_1()
                        .border_color(rgb(BORDER))
                        .hover(|style| style.bg(rgb(PANEL)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.toggle_routing(feature, cx)
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(13.))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(rgb(TEXT))
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .whitespace_normal()
                                        .text_size(px(11.))
                                        .text_color(rgb(SUBTLE))
                                        .child(description),
                                ),
                        )
                        .child(toggle_pill(enabled))
                },
            ))
                .child(
                    div()
                        .w_full()
                        .whitespace_normal()
                        .pt(px(10.))
                        .text_size(px(11.))
                        .text_color(rgb(SUBTLE))
                        .child(kill_note),
                )
        });
        content = content
            .child(div().h(px(22.)).flex_shrink_0())
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(section_label("ROUTING RULES"))
                    .when(self.routing_draft.is_none(), |el| {
                        el.child(
                            div()
                                .id("edit-routing")
                                .role(gpui::Role::Button)
                                .aria_label("Manage rules")
                                .cursor_pointer()
                                .text_size(px(11.))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(rgb(MUTED))
                                .px(px(8.))
                                .py(px(4.))
                                .rounded(px(6.))
                                .hover(|style| style.bg(rgb(SURFACE_2)).text_color(rgb(TEXT)))
                                .child("Manage rules")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    match routing::read() {
                                        Ok(text) => {
                                            this.routing_draft = Some(text);
                                            this.routing_status = None;
                                        }
                                        Err(error) => {
                                            this.routing_status = Some(error.into())
                                        }
                                    }
                                    cx.notify();
                                })),
                        )
                    }),
            )
            .when(self.routing_draft.is_none(), |el| {
                el.child(
                    div()
                        .w_full()
                        .pt(px(8.))
                        .text_size(px(12.))
                        .text_color(rgb(MUTED))
                        .child(if self.routing_rules.len() == 0 {
                            "No routing rules yet.".to_owned()
                        } else {
                            format!(
                                "{} saved rules. Changes apply the next time you connect.",
                                self.routing_rules.len()
                            )
                        }),
                )
            })
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .pt(px(10.))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(6.))
                            .children(ROUTING_ACTIONS.iter().enumerate().filter(|(index, _)| {
                                *index != 3
                                    || cfg!(any(
                                        target_os = "linux",
                                        target_os = "windows",
                                        target_os = "macos"
                                    ))
                            }).map(
                                |(index, (id, label, _))| {
                                    let selected = index == self.routing_action;
                                    button(id, label, selected)
                                        .h(px(26.))
                                        .px(px(8.))
                                        .py(px(0.))
                                        .rounded(px(6.))
                                        .text_size(px(10.))
                                        .on_click(cx.listener(
                                            move |this, _, window, cx| {
                                                this.routing_action = index;
                                                this.routing_target_focus.focus(window, cx);
                                                cx.notify();
                                            },
                                        ))
                                },
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                proxy_text_field(
                                    "routing-target",
                                    "Domain or IP range",
                                    if self.routing_target.is_empty() {
                                        if self.routing_action == 3 {
                                            "192.0.2.0/24"
                                        } else {
                                            "example.org"
                                        }
                                    } else {
                                        self.routing_target.as_str()
                                    },
                                    &self.routing_target_focus,
                                    220.,
                                )
                                .flex_1()
                                .min_w(px(0.))
                                .h(px(36.))
                                .when(self.routing_target.is_empty(), |el| {
                                    el.text_color(rgb(SUBTLE))
                                })
                                .when(self.routing_target_selected, |el| {
                                    el.bg(rgb(ACCENT_SOFT))
                                        .border_color(rgb(ACCENT_BORDER))
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.routing_target_selected = false;
                                    this.routing_target_focus.focus(window, cx);
                                    cx.notify();
                                }))
                                .on_key_down(cx.listener(|this, event, _, cx| {
                                    this.edit_routing_target(event, cx)
                                })),
                            )
                            .child(
                                button("add-routing-rule", "Add rule", true)
                                    .h(px(36.))
                                    .px(px(12.))
                                    .py(px(0.))
                                    .text_size(px(11.))
                                    .flex_shrink_0()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.add_routing_target(cx)
                                    })),
                            ),
                    ),
            );

        content = content.when_some(self.routing_draft.clone(), |el, draft| {
            el.child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.))
                    .pt(px(10.))
                    .child(
                        button("copy-routing", "Copy rules", false)
                            .h(px(28.))
                            .px(px(9.))
                            .py(px(0.))
                            .text_size(px(10.))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(draft) = &this.routing_draft {
                                    cx.write_to_clipboard(
                                        gpui::ClipboardItem::new_string(draft.clone()),
                                    );
                                }
                            })),
                    )
                    .child(
                        button("paste-routing", "Paste rules", false)
                            .h(px(28.))
                            .px(px(9.))
                            .py(px(0.))
                            .text_size(px(10.))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(text) =
                                    cx.read_from_clipboard().and_then(|item| item.text())
                                {
                                    match routing::Rules::parse(&text) {
                                        Ok(_) if text.len() <= 65_536 => {
                                            this.routing_draft = Some(text);
                                            this.routing_status = None;
                                        }
                                        Ok(_) => {
                                            this.routing_status =
                                                Some("Routing rules exceed 64 KiB.".into())
                                        }
                                        Err(error) => {
                                            this.routing_status = Some(error.into())
                                        }
                                    }
                                } else {
                                    this.routing_status =
                                        Some("Clipboard has no text.".into());
                                }
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        button("cancel-routing", "Cancel", false)
                            .h(px(28.))
                            .px(px(10.))
                            .py(px(0.))
                            .text_size(px(10.))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.routing_draft = None;
                                this.routing_status = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        button("save-routing", "Save", true)
                            .h(px(28.))
                            .px(px(12.))
                            .py(px(0.))
                            .text_size(px(10.))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(draft) = &this.routing_draft {
                                    match routing::save(draft) {
                                        Ok(rules) => {
                                            this.routing_rules = rules;
                                            this.routing_draft = None;
                                            this.routing_status = Some(
                                                "Rules saved. Reconnect to apply them.".into(),
                                            );
                                        }
                                        Err(error) => {
                                            this.routing_status = Some(error.into())
                                        }
                                    }
                                    cx.notify();
                                }
                            })),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .pt(px(6.))
                    .children(
                        draft
                            .lines()
                            .enumerate()
                            .filter(|(_, line)| !line.trim().is_empty())
                            .map(|(index, line)| {
                                div()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .gap(px(10.))
                                    .py(px(7.))
                                    .border_b_1()
                                    .border_color(rgb(BORDER))
                                    .child(
                                        div()
                                            .w(px(20.))
                                            .flex_shrink_0()
                                            .font_family(FONT_MONO)
                                            .text_size(px(9.))
                                            .text_color(rgb(SUBTLE))
                                            .child(format!("{:02}", index + 1)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.))
                                            .font_family(FONT_MONO)
                                            .text_size(px(11.))
                                            .text_color(rgb(TEXT))
                                            .whitespace_normal()
                                            .child(line.to_owned()),
                                    )
                                    .child(
                                        div()
                                            .id(("remove-rule", index))
                                            .role(gpui::Role::Button)
                                            .aria_label(format!("Remove rule {}", index + 1))
                                            .cursor_pointer()
                                            .size(px(26.))
                                            .rounded(px(6.))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .hover(|style| style.bg(rgb(DANGER_SOFT)))
                                            .child(icons::icon_colored("trash", 14., DANGER))
                                            .on_click(cx.listener(
                                                move |this, _, _, cx| {
                                                    if let Some(draft) = &mut this.routing_draft {
                                                        *draft = draft
                                                            .lines()
                                                            .enumerate()
                                                            .filter(|(line, _)| *line != index)
                                                            .map(|(_, line)| line)
                                                            .collect::<Vec<_>>()
                                                            .join("\n");
                                                        cx.notify();
                                                    }
                                                },
                                            )),
                                    )
                            }),
                    ),
            )
        });

        content = content
            .when_some(self.routing_status.clone(), |el, status| {
                el.child(
                    div()
                        .w_full()
                        .whitespace_normal()
                        .pt(px(10.))
                        .text_size(px(11.))
                        .text_color(rgb(MUTED))
                        .child(status),
                )
            })
            .child(div().h(px(22.)).flex_shrink_0())
            .child(section_label("UPDATES"))
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.))
                    .py(px(12.))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(rgb(TEXT))
                                    .child(format!("Foxray {}", env!("CARGO_PKG_VERSION"))),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(SUBTLE))
                                    .child(
                                        if self.available_update.is_some() {
                                            "A new version is available from GitHub."
                                        } else {
                                            "Updates are checked from GitHub releases."
                                        },
                                    ),
                            ),
                    )
                    .when_some(self.available_update.clone(), |el, (_, url)| {
                        el.child(
                            button("download-update", "Get update", true)
                                .h(px(32.))
                                .px(px(12.))
                                .py(px(0.))
                                .text_size(px(11.))
                                .flex_shrink_0()
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.open_url(&url)
                                })),
                        )
                    }),
            );

        #[cfg(target_os = "linux")]
        let apps_section = (connected.is_some() && !self.whole_system).then(|| {
            let status = if self.app_launch_busy {
                "Opening isolated app…".to_owned()
            } else {
                self.connection
                    .as_ref()
                    .filter(|connection| !connection.apps.is_empty())
                    .map(|connection| {
                        format!(
                            "Launched in VPN: {}",
                            connection
                                .apps
                                .iter()
                                .map(|app| app.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    })
                    .unwrap_or_else(|| "Run any app with only this connection.".to_owned())
            };
            div()
                .w_full()
                .flex()
                .flex_col()
                .child(div().h(px(22.)).flex_shrink_0())
                .child(section_label("APPS VIA VPN"))
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.))
                        .py(px(12.))
                        .border_b_1()
                        .border_color(rgb(BORDER))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .truncate()
                                .text_size(px(11.))
                                .text_color(rgb(SUBTLE))
                                .child(status),
                        )
                        .child(
                            button("app-vpn", "Launch app through VPN", false)
                                .h(px(32.))
                                .px(px(10.))
                                .py(px(0.))
                                .text_size(px(11.))
                                .flex_shrink_0()
                                .on_click(cx.listener(|this, _, _, cx| this.launch_app(cx))),
                        ),
                )
                .into_any_element()
        });
        #[cfg(not(target_os = "linux"))]
        let apps_section: Option<gpui::AnyElement> = None;

        content = content.when_some(apps_section, |el, section| el.child(section));

        div()
            .w_full()
            .h_full()
            .flex()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .flex_col()
            .items_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(540.))
                    .flex()
                    .flex_col()
                    .flex_shrink_0()
                    .px(px(24.))
                    .pt(px(8.))
                    .pb(px(14.))
                    .child(self.page_header("Settings", "settings-back", cx)),
            )
            .child(
                scroll_y("routing-scroll")
                    .w_full()
                    .flex()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .overflow_x_hidden()
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(content),
            )
    }

    fn edit_locations_query(&mut self, event: &gpui::KeyDownEvent, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        if key == "escape" {
            self.navigate_back(cx);
            return;
        }
        let select_all = (event.keystroke.modifiers.control
            || event.keystroke.modifiers.platform)
            && key.eq_ignore_ascii_case("a");
        let mut changed = false;
        if select_all || key == "delete" {
            if !self.locations_query.is_empty() {
                self.locations_query.clear();
                changed = true;
            }
        } else if key == "backspace" {
            changed = self.locations_query.pop().is_some();
        } else if let Some(text) = event.keystroke.key_char.as_deref() {
            if !text.chars().any(char::is_control)
                && self.locations_query.len() + text.len() <= 64
            {
                self.locations_query.push_str(text);
                changed = true;
            }
        }
        if changed {
            cx.notify();
        }
    }

    fn locations_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let loading = self.locations_busy;
        let error = self.locations_error.clone();
        let connected = self.connection.as_ref();
        let can_select =
            connected.is_none() && !self.connecting && !self.disconnecting && !self.installing;
        let can_change = !self.connecting && !self.disconnecting && !self.installing;
        let query = self.locations_query.trim().to_lowercase();
        let countries: Vec<_> = self
            .locations
            .iter()
            .filter(|country| {
                query.is_empty()
                    || country.name.to_lowercase().contains(&query)
                    || country.code.to_lowercase() == query
            })
            .collect();
        let rows: Vec<(String, String, bool, bool)> = countries
            .into_iter()
            .map(|country| {
                (
                    country.code.clone(),
                    country.name.clone(),
                    country.locked,
                    country.servers.iter().any(|server| !server.quarantined),
                )
            })
            .collect();
        let selected_code = self.selected.clone();
        let fastest_selected = selected_code.is_none();
        let locations_empty = rows.is_empty();
        let app = cx.entity().downgrade();
        let has_query = !self.locations_query.trim().is_empty();

        let fastest_row = div()
            .id("choose-fastest")
            .role(gpui::Role::Button)
            .aria_label("Fastest")
            .w_full()
            .h(px(56.))
            .flex_shrink_0()
            .rounded(px(10.))
            .border_1()
            .border_color(rgb(if fastest_selected {
                ACCENT_BORDER
            } else {
                BORDER
            }))
            .bg(rgb(if fastest_selected {
                ACCENT_SOFT
            } else {
                PANEL
            }))
            .px(px(12.))
            .flex()
            .items_center()
            .gap(px(12.))
            .when(can_select, |el| {
                el.cursor_pointer()
                    .hover(|style| style.border_color(rgb(BORDER_STRONG)))
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                if can_select {
                    this.selected = None;
                    this.connection_error = None;
                    this.page = Page::Overview;
                    this.reset_locations_search(cx);
                    cx.notify();
                }
            }))
            .child(
                div()
                    .size(px(30.))
                    .flex_shrink_0()
                    .rounded(px(7.))
                    .bg(rgb(if fastest_selected {
                        BACKGROUND
                    } else {
                        SURFACE_2
                    }))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(icons::icon_colored(
                        "bolt",
                        14.,
                        if fastest_selected { GREEN } else { MUTED },
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(rgb(TEXT))
                            .child("Fastest"),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_size(px(11.))
                            .text_color(rgb(SUBTLE))
                            .child("Automatically picks the best server"),
                    ),
            )
            .when(fastest_selected, |el| {
                el.child(icons::icon_colored("check", 16., GREEN))
            });

        let list = gpui::uniform_list(
            "locations-scroll",
            rows.len(),
            move |range, _, _| {
                range
                    .map(|index| {
                        let (code, name, locked, available) = &rows[index];
                        let selected = selected_code.as_ref() == Some(code);
                        div()
                            .id(format!("country-{code}"))
                            .role(gpui::Role::Button)
                            .aria_label(name.clone())
                            .w_full()
                            .h(px(50.))
                            .flex()
                            .items_center()
                            .gap(px(12.))
                            .px(px(8.))
                            .border_b_1()
                            .border_color(rgb(BORDER))
                            .when(selected, |el| el.bg(rgb(SURFACE_2)))
                            .child(flags::badge(code, 24.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .text_size(px(14.))
                                    .font_weight(if selected {
                                        gpui::FontWeight::MEDIUM
                                    } else {
                                        gpui::FontWeight::NORMAL
                                    })
                                    .text_color(rgb(TEXT))
                                    .child(name.clone()),
                            )
                            .when(*locked, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .rounded(px(5.))
                                        .border_1()
                                        .border_color(rgb(ACCENT_BORDER))
                                        .bg(rgb(ACCENT_SOFT))
                                        .px(px(6.))
                                        .py(px(2.))
                                        .font_family(FONT_MONO)
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_size(px(8.))
                                        .letter_spacing(px(0.6))
                                        .text_color(rgb(GREEN))
                                        .child("PRO"),
                                )
                            })
                            .when(selected, |el| {
                                el.child(icons::icon_colored("check", 15., GREEN))
                            })
                            .when(can_change && *available, |el| {
                                let app = app.clone();
                                let code = code.clone();
                                el.cursor_pointer()
                                    .hover(|style| style.bg(rgb(SURFACE_2)))
                                    .on_click(move |_, _, cx| {
                                        let _ = app.update(cx, |this, cx| {
                                            this.select_region(code.clone(), cx);
                                        });
                                    })
                            })
                    })
                    .collect::<Vec<_>>()
            },
        )
        .flex_1()
        .min_h(px(0.))
        .w_full();

        div()
            .flex()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .h_full()
            .overflow_hidden()
            .flex()
            .flex_col()
            .items_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(540.))
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.))
                    .px(px(24.))
                    .pt(px(8.))
                    .pb(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .pb(px(12.))
                            .child(self.back_button(
                                "locations-back",
                                "Back",
                                Page::Overview,
                                cx,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(22.))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(rgb(TEXT))
                                    .child("Locations"),
                            ),
                    )
                    .child(
                        div()
                            .id("locations-search")
                            .role(gpui::Role::TextInput)
                            .aria_label("Search country")
                            .key_context("TextInput")
                            .track_focus(&self.locations_focus)
                            .cursor(gpui::CursorStyle::IBeam)
                            .w_full()
                            .h(px(38.))
                            .px(px(12.))
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .rounded(px(8.))
                            .bg(rgb(PANEL))
                            .border_1()
                            .border_color(rgb(BORDER))
                            .hover(|style| style.border_color(rgb(BORDER_STRONG)))
                            .focus(|style| style.border_color(rgb(GREEN)))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.locations_focus.focus(window, cx);
                            }))
                            .on_key_down(cx.listener(|this, event, _, cx| {
                                this.edit_locations_query(event, cx)
                            }))
                            .child(icons::icon_colored("search", 15., SUBTLE))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .font_family(FONT_MONO)
                                    .text_size(px(12.))
                                    .text_color(rgb(if self.locations_query.is_empty() {
                                        SUBTLE
                                    } else {
                                        TEXT
                                    }))
                                    .child(if self.locations_query.is_empty() {
                                        "Search country".to_owned()
                                    } else {
                                        self.locations_query.clone()
                                    }),
                            ),
                    )
                    .child(div().h(px(14.)).flex_shrink_0())
                    .when_some(error, |el, error| {
                        el.child(
                            div()
                                .id("regions-error")
                                .role(gpui::Role::Status)
                                .aria_label(error.clone())
                                .w_full()
                                .whitespace_normal()
                                .pb(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(DANGER))
                                .child(error),
                        )
                    })
                    .child(section_label("RECOMMENDED"))
                    .child(div().h(px(8.)).flex_shrink_0())
                    .child(fastest_row)
                    .child(div().h(px(18.)).flex_shrink_0())
                    .child(section_label("ALL LOCATIONS"))
                    .child(div().h(px(8.)).flex_shrink_0())
                    .child(
                        div()
                            .w_full()
                            .flex_1()
                            .min_h(px(0.))
                            .flex()
                            .flex_col()
                            .child(list)
                            .when(locations_empty, |el| {
                                el.child(
                                    div()
                                        .w_full()
                                        .py(px(16.))
                                        .text_size(px(12.))
                                        .text_color(rgb(MUTED))
                                        .child(if loading {
                                            "Loading regions…"
                                        } else if has_query {
                                            "No locations match your search."
                                        } else {
                                            "No regions available."
                                        }),
                                )
                            }),
                    ),
            )
    }

    fn account_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let signed_in = self.account.is_some();
        let can_verify = signed_in && !self.account_busy && !self.connecting;
        let show_region = signed_in && !self.account_busy;
        let show_signout = signed_in && !self.connecting;

        div()
            .w_full()
            .h_full()
            .flex()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .flex_col()
            .items_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(540.))
                    .flex()
                    .flex_col()
                    .flex_shrink_0()
                    .px(px(24.))
                    .pt(px(8.))
                    .pb(px(14.))
                    .child(self.page_header("Mozilla account", "account-back", cx)),
            )
            .child(
                scroll_y("account-scroll")
                    .w_full()
                    .flex()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .overflow_x_hidden()
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(
                        div()
                            .w_full()
                            .max_w(px(540.))
                            .flex()
                            .flex_col()
                            .flex_shrink_0()
                            .px(px(24.))
                            .pt(px(10.))
                            .pb(px(32.))
                            .child(
                                div()
                                    .whitespace_normal()
                                    .text_size(px(12.))
                                    .text_color(rgb(MUTED))
                                    .child("Foxray uses the sign-in already stored by Firefox. Your password is never requested here."),
                            )
                            .child(
                                div()
                                    .mt(px(20.))
                                    .w_full()
                                    .whitespace_normal()
                                    .text_size(px(16.))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(rgb(TEXT))
                                    .child(self.account_status.clone()),
                            )
                            .child(
                                div()
                                    .mt(px(14.))
                                    .flex()
                                    .flex_wrap()
                                    .gap(px(8.))
                                    .child(
                                        button("open-firefox", "Open Firefox sign-in", false)
                                            .h(px(36.))
                                            .text_size(px(12.))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.open_firefox(cx)
                                            })),
                                    )
                                    .child(
                                        button("check-firefox", "Check Firefox sign-in", false)
                                            .h(px(36.))
                                            .text_size(px(12.))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.check_account(cx)
                                            })),
                                    ),
                            )
                            .when(can_verify, |el| {
                                el.child(
                                    button("verify-mozilla", "Verify Mozilla VPN access", true)
                                        .mt(px(10.))
                                        .w_full()
                                        .h(px(38.))
                                        .text_size(px(12.))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.authorize_mozilla(cx)
                                        })),
                                )
                            })
                            .when(show_region, |el| {
                                el.child(
                                    button("to-regions", "Choose a VPN region", false)
                                        .mt(px(8.))
                                        .w_full()
                                        .h(px(38.))
                                        .text_size(px(12.))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.page = Page::Overview;
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(div().mt(px(18.)).w_full().h(px(1.)).bg(rgb(BORDER)))
                            .child(
                                div()
                                    .mt(px(12.))
                                    .w_full()
                                    .whitespace_normal()
                                    .text_size(px(11.))
                                    .text_color(rgb(SUBTLE))
                                    .child("The session token stays local. The VPN permission request is signed and sent directly to Mozilla; the temporary access token is discarded after validation."),
                            )
                            .child(
                                div()
                                    .mt(px(12.))
                                    .w_full()
                                    .flex()
                                    .items_start()
                                    .gap(px(8.))
                                    .child(
                                        div()
                                            .mt(px(2.))
                                            .child(icons::icon_colored("alert", 13., WARNING)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.))
                                            .whitespace_normal()
                                            .text_size(px(11.))
                                            .text_color(rgb(MUTED))
                                            .child("Verify checks whether Mozilla issues a VPN pass. To start forwarding traffic, choose a region and connect from Overview."),
                                    ),
                            )
                            .when(show_signout, |el| {
                                el.child(
                                    button("sign-out-sidebar", "Sign out of Foxray", false)
                                        .mt(px(20.))
                                        .w_full()
                                        .h(px(36.))
                                        .text_size(px(12.))
                                        .on_click(cx.listener(|this, _, _, cx| this.sign_out(cx))),
                                )
                            }),
                    ),
            )
    }

    fn edit_routing_target(&mut self, event: &gpui::KeyDownEvent, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        if key == "escape" {
            self.navigate_back(cx);
            return;
        }
        let shortcut = event.keystroke.modifiers.control || event.keystroke.modifiers.platform;
        if key == "enter" {
            self.add_routing_target(cx);
            return;
        }
        if shortcut && key.eq_ignore_ascii_case("a") {
            self.routing_target_selected = true;
        } else if matches!(key, "backspace" | "delete") {
            if self.routing_target_selected {
                self.routing_target.clear();
            } else {
                self.routing_target.pop();
            }
            self.routing_target_selected = false;
        } else {
            let pasted = if shortcut && key.eq_ignore_ascii_case("v") {
                cx.read_from_clipboard().and_then(|item| item.text())
            } else {
                None
            };
            let Some(text) = pasted
                .as_deref()
                .or_else(|| event.keystroke.key_char.as_deref())
            else {
                return;
            };
            let text = text.trim();
            if !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-:/".contains(&byte))
            {
                if self.routing_target_selected {
                    self.routing_target.clear();
                }
                self.routing_target_selected = false;
                if self.routing_target.len() + text.len() <= 254 {
                    self.routing_target.push_str(text);
                }
            }
        }
        cx.notify();
    }

    fn add_routing_target(&mut self, cx: &mut Context<Self>) {
        let target = self.routing_target.trim();
        if target.is_empty() {
            self.routing_status = Some("Enter a domain or an IP range.".into());
            cx.notify();
            return;
        }
        let result = (|| {
            let mut updated = match &self.routing_draft {
                Some(draft) => draft.clone(),
                None => routing::read()?,
            };
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(ROUTING_ACTIONS[self.routing_action].2);
            updated.push(' ');
            updated.push_str(target);
            updated.push('\n');
            if self.routing_draft.is_some() {
                routing::Rules::parse(&updated)?;
                self.routing_draft = Some(updated);
            } else {
                self.routing_rules = routing::save(&updated)?;
            }
            Ok::<(), String>(())
        })();
        self.routing_status = Some(match result {
            Ok(()) => {
                self.routing_target.clear();
                self.routing_target_selected = false;
                if self.routing_draft.is_some() {
                    "Rule added to the draft. Choose Save to apply it.".into()
                } else {
                    "Rule saved. Reconnect to apply it.".into()
                }
            }
            Err(error) => error.into(),
        });
        cx.notify();
    }

    fn toggle_routing(&mut self, feature: routing::Feature, cx: &mut Context<Self>) {
        if self.routing_draft.is_some() {
            return;
        }
        self.routing_status = Some(match routing::toggle(feature) {
            Ok(rules) => {
                self.routing_rules = rules;
                "Settings saved. Reconnect to apply them.".into()
            }
            Err(error) => error.into(),
        });
        cx.notify();
    }

    #[cfg(target_os = "linux")]
    fn launch_app(&mut self, cx: &mut Context<Self>) {
        if self.app_launch_busy || self.whole_system {
            return;
        }
        let Some(connection) = &self.connection else {
            return;
        };
        let proxy = connection.proxy.local;
        self.app_launch_busy = true;
        self.connection_error = None;
        cx.notify();
        let selection = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select an executable to run in the VPN".into()),
        });
        cx.spawn(async move |this, cx| {
            let result = match selection.await {
                Ok(Ok(Some(paths))) => match paths.into_iter().next() {
                    Some(path) => {
                        cx.background_spawn(async move {
                            app_vpn::launch_selected(proxy, path).map(Some)
                        })
                        .await
                    }
                    None => Ok(None),
                },
                Ok(Ok(None)) => Ok(None),
                Ok(Err(error)) => Err(error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            let _ = this.update(cx, |this, cx| {
                this.app_launch_busy = false;
                if let Some(connection) = &mut this.connection
                    && connection.proxy.local == proxy
                {
                    match result {
                        Ok(Some(app)) => connection.apps.push(app),
                        Ok(None) => {}
                        Err(error) => this.connection_error = Some(error.into()),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

fn section_label(label: &'static str) -> impl IntoElement {
    div()
        .font_family(FONT_MONO)
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_size(px(10.))
        .letter_spacing(px(1.2))
        .text_color(rgb(SUBTLE))
        .child(label)
}

fn button(id: &'static str, label: &'static str, primary: bool) -> gpui::Stateful<gpui::Div> {
    let icon = match id {
        "connect" | "disconnect" => Some("power"),
        "sign-out-sidebar" => Some("logout"),
        "open-firefox" | "app-vpn" => Some("external"),
        "refresh-regions" => Some("refresh"),
        "download-update" => Some("download"),
        "copy-routing" => Some("copy"),
        "paste-routing" => Some("paste"),
        "save-routing" => Some("check"),
        "verify-mozilla" => Some("shield"),
        _ => None,
    };
    let fg = if primary { ON_ACCENT } else { TEXT };
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(label)
        .rounded(px(8.))
        .bg(rgb(if primary { GREEN } else { SURFACE_2 }))
        .border_1()
        .border_color(rgb(if primary { GREEN } else { BORDER }))
        .px(px(14.))
        .py(px(8.))
        .text_color(rgb(fg))
        .font_family(FONT_SANS)
        .font_weight(if primary {
            gpui::FontWeight::BOLD
        } else {
            gpui::FontWeight::MEDIUM
        })
        .text_size(px(13.))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .cursor_pointer()
        .hover(move |style| {
            if primary {
                style.bg(rgb(ACCENT_PRESS)).border_color(rgb(ACCENT_PRESS))
            } else {
                style.bg(rgb(SURFACE_HOVER)).border_color(rgb(BORDER_STRONG))
            }
        })
        .when_some(icon, |el, icon| {
            el.child(icons::icon_colored(
                icon,
                15.,
                if primary { ON_ACCENT } else { MUTED },
            ))
        })
        .child(label)
}

fn toggle_pill(enabled: bool) -> impl IntoElement {
    div()
        .w(px(42.))
        .h(px(24.))
        .flex_shrink_0()
        .rounded(px(12.))
        .bg(rgb(if enabled { GREEN } else { SURFACE_2 }))
        .border_1()
        .border_color(rgb(if enabled { GREEN } else { BORDER_STRONG }))
        .p(px(2.))
        .flex()
        .items_center()
        .when(enabled, |el| el.justify_end())
        .when(!enabled, |el| el.justify_start())
        .child(
            div()
                .size(px(18.))
                .rounded(px(9.))
                .bg(rgb(if enabled { ON_ACCENT } else { SUBTLE })),
        )
}

fn proxy_text_field(
    id: &'static str,
    label: &'static str,
    value: &str,
    focus: &FocusHandle,
    width: f32,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .role(gpui::Role::TextInput)
        .aria_label(label)
        .key_context("TextInput")
        .track_focus(focus)
        .cursor(gpui::CursorStyle::IBeam)
        .w(px(width))
        .h(px(34.))
        .px(px(10.))
        .flex()
        .items_center()
        .rounded(px(8.))
        .bg(rgb(BACKGROUND))
        .border_1()
        .border_color(rgb(BORDER))
        .font_family(FONT_MONO)
        .text_size(px(12.))
        .text_color(rgb(TEXT))
        .hover(|style| style.border_color(rgb(BORDER_STRONG)))
        .focus(|style| style.border_color(rgb(GREEN)))
        .child(value.to_owned())
}

fn scroll_y(id: &'static str) -> gpui::Stateful<gpui::Div> {
    div().id(id).overflow_y_scroll()
}

fn header_icon_button(
    id: &'static str,
    label: &'static str,
    icon: &'static str,
    active: bool,
    dot: bool,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(label)
        .cursor_pointer()
        .size(px(30.))
        .rounded(px(8.))
        .flex()
        .items_center()
        .justify_center()
        .when(active, |el| el.bg(rgb(SURFACE_2)))
        .hover(|style| style.bg(rgb(SURFACE_2)))
        .child(icons::icon_colored(
            icon,
            16.,
            if active {
                TEXT
            } else if dot {
                GREEN
            } else {
                MUTED
            },
        ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WindowIcon {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn resize_edge_zone(edge: gpui::ResizeEdge, cursor: gpui::CursorStyle) -> gpui::Div {
    let zone = div()
        .absolute()
        .cursor(cursor)
        .on_mouse_down(gpui::MouseButton::Left, move |_, window, _| {
            window.start_window_resize(edge);
        });
    match edge {
        gpui::ResizeEdge::Top => zone.top(px(0.)).left(px(10.)).right(px(10.)).h(px(5.)),
        gpui::ResizeEdge::Bottom => zone.bottom(px(0.)).left(px(10.)).right(px(10.)).h(px(5.)),
        gpui::ResizeEdge::Left => zone.left(px(0.)).top(px(10.)).bottom(px(10.)).w(px(5.)),
        gpui::ResizeEdge::Right => zone.right(px(0.)).top(px(10.)).bottom(px(10.)).w(px(5.)),
        gpui::ResizeEdge::TopLeft => zone.top(px(0.)).left(px(0.)).size(px(10.)),
        gpui::ResizeEdge::TopRight => zone.top(px(0.)).right(px(0.)).size(px(10.)),
        gpui::ResizeEdge::BottomLeft => zone.bottom(px(0.)).left(px(0.)).size(px(10.)),
        gpui::ResizeEdge::BottomRight => zone.bottom(px(0.)).right(px(0.)).size(px(10.)),
    }
}

fn window_button(icon: WindowIcon) -> gpui::Stateful<gpui::Div> {
    let (id, label) = match icon {
        WindowIcon::Minimize => ("window-minimize", "Minimize"),
        WindowIcon::Maximize | WindowIcon::Restore => ("window-maximize", "Maximize or restore"),
        WindowIcon::Close => ("window-close", "Close window"),
    };

    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(label)
        .size(px(30.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(6.))
        .cursor_pointer()
        .hover(move |style| {
            style.bg(rgb(if icon == WindowIcon::Close {
                0x3A1D1B
            } else {
                SURFACE_2
            }))
        })
        .child(
            gpui::canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let position = |x, y| bounds.origin + gpui::point(px(x), px(y));
                    let mut path = gpui::PathBuilder::stroke(px(1.4));
                    match icon {
                        WindowIcon::Minimize => {
                            path.move_to(position(2.5, 7.));
                            path.line_to(position(11.5, 7.));
                        }
                        WindowIcon::Maximize => {
                            path.move_to(position(2.5, 2.5));
                            path.line_to(position(11.5, 2.5));
                            path.line_to(position(11.5, 11.5));
                            path.line_to(position(2.5, 11.5));
                            path.close();
                        }
                        WindowIcon::Restore => {
                            path.move_to(position(2., 4.5));
                            path.line_to(position(9.5, 4.5));
                            path.line_to(position(9.5, 12.));
                            path.line_to(position(2., 12.));
                            path.close();
                            path.move_to(position(4.5, 4.5));
                            path.line_to(position(4.5, 2.));
                            path.line_to(position(12., 2.));
                            path.line_to(position(12., 9.5));
                            path.line_to(position(9.5, 9.5));
                        }
                        WindowIcon::Close => {
                            path.move_to(position(2.5, 2.5));
                            path.line_to(position(11.5, 11.5));
                            path.move_to(position(11.5, 2.5));
                            path.line_to(position(2.5, 11.5));
                        }
                    }
                    if let Ok(path) = path.build() {
                        window.paint_path(path, rgb(if icon == WindowIcon::Close {
                            0xC9D2CA
                        } else {
                            MUTED
                        }));
                    }
                },
            )
            .size(px(14.)),
        )
}

fn bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / 1048576.)
    } else {
        format!("{:.2} GiB", n as f64 / 1073741824.)
    }
}

fn show_window(app: gpui::Entity<FoxholeApp>, cx: &mut App) {
    if let Some(window) = cx.windows().first().copied() {
        let _ = window.update(cx, |_, window, _| window.activate_window());
        return;
    }
    let bounds = Bounds::centered(None, size(px(460.), px(680.)), cx);
    let result = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: None,
            app_id: Some("foxray".into()),
            window_min_size: Some(size(px(400.), px(600.))),
            window_decorations: Some(gpui::WindowDecorations::Client),
            ..Default::default()
        },
        move |window, cx| {
            window.set_window_title("Foxray");
            let root = app.downgrade();
            window.on_window_should_close(cx, move |window, cx| {
                let _ = root.update(cx, |app, cx| app.close_window(window, cx));
                false
            });
            app
        },
    );
    if let Err(error) = result {
        eprintln!("Could not open Foxray: {error}");
        cx.quit();
    }
    cx.activate(true);
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--app-vpn-run")) {
        let run = || -> Result<(), String> {
            let mut args = std::env::args_os().skip(2);
            let proxy = args
                .next()
                .and_then(|value| value.to_str()?.parse().ok())
                .ok_or("Invalid proxy address")?;
            let app = args.next().ok_or("Missing application path")?;
            let session = app_vpn::launch(proxy, app.into())?;
            loop {
                if let Some(result) = session.result() {
                    return result;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        if let Err(error) = run() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--app-vpn-child")) {
        let run = || -> Result<(), Box<dyn std::error::Error>> {
            let mut args = std::env::args_os().skip(2);
            let fd = args
                .next()
                .and_then(|value| value.to_str()?.parse().ok())
                .ok_or("Invalid socket")?;
            let proxy = args
                .next()
                .and_then(|value| value.to_str()?.parse().ok())
                .ok_or("Invalid proxy")?;
            let app = args.next().ok_or("Missing application")?;
            app_vpn::child(fd, proxy, app.into())
        };
        if let Err(error) = run() {
            use std::io::Write;
            let _ = writeln!(std::io::stdout(), "ERROR {error}");
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-version") {
        println!("{}", tunnel::HELPER_VERSION);
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper") {
        if let Err(error) = tunnel::helper(std::env::args().skip(2).collect()) {
            println!("ERROR {error}");
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-version") {
        println!("{}", tunnel::HELPER_VERSION);
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tun-service") {
        let result = match std::env::args_os().nth(2) {
            Some(path) => tunnel::run_service(std::path::PathBuf::from(path)),
            None => Err("Windows tunnel service configuration path was missing.".to_owned()),
        };
        if let Err(error) = result {
            logfile::note_error("windows tunnel service failed", &error);
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-install") {
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(2).collect();
        let outcome = if args.len() == 2 {
            tunnel::install_elevated(std::path::Path::new(&args[0]))
        } else {
            Err("Invalid Windows tunnel helper installer arguments.".to_owned())
        };
        if let Some(result_path) = args.get(1) {
            let message = match &outcome {
                Ok(()) => "OK".to_owned(),
                Err(error) => error.replace(['\r', '\n'], " "),
            };
            if let Err(error) = std::fs::write(result_path, message) {
                logfile::note_error("windows tunnel helper install result", &error.to_string());
            }
        }
        if let Err(error) = outcome {
            logfile::note_error("windows tunnel helper install failed", &error);
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-cleanup") {
        if let Err(error) = tunnel::cleanup_helper() {
            logfile::note_error("windows tunnel helper cleanup failed", &error);
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-ipc") {
        if let Err(error) = tunnel::helper(std::env::args().skip(2).collect()) {
            logfile::note_error("windows tunnel helper ipc failed", &error);
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tunnel-diagnose") {
        std::process::exit(tunnel::diagnose());
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-version") {
        println!("{}", tunnel::HELPER_VERSION);
        return;
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-ipc") {
        if let Err(error) = tunnel::helper(std::env::args().skip(2).collect()) {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-cleanup") {
        if let Err(error) = tunnel::cleanup_helper() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    let system_proxy_restore_error = system_proxy_windows::restore().err();
    #[cfg(target_os = "macos")]
    let system_proxy_restore_error = system_proxy_macos::restore().err();
    #[cfg(target_os = "macos")]
    let tunnel_cleanup_error = tunnel::cleanup_stale_session().err();
    #[cfg(target_os = "windows")]
    let tunnel_cleanup_error = tunnel::cleanup_stale_session().err();
    let application = application();
    #[cfg(target_os = "macos")]
    let dock_app: std::rc::Rc<std::cell::RefCell<Option<gpui::WeakEntity<FoxholeApp>>>> =
        Default::default();
    #[cfg(target_os = "macos")]
    application.on_reopen({
        let dock_app = dock_app.clone();
        move |cx| {
            if let Some(app) = dock_app.borrow().as_ref().and_then(|app| app.upgrade()) {
                show_window(app, cx);
            }
        }
    });
    application
        .with_assets(icons::Assets)
        .with_quit_mode(gpui::QuitMode::Explicit)
        .run(move |cx: &mut App| {
            let fonts: Vec<std::borrow::Cow<'static, [u8]>> = vec![
                std::borrow::Cow::Borrowed(&include_bytes!("../assets/fonts/SpaceGrotesk-Regular.ttf")[..]),
                std::borrow::Cow::Borrowed(&include_bytes!("../assets/fonts/SpaceGrotesk-Medium.ttf")[..]),
                std::borrow::Cow::Borrowed(&include_bytes!("../assets/fonts/SpaceGrotesk-Bold.ttf")[..]),
                std::borrow::Cow::Borrowed(&include_bytes!("../assets/fonts/IBMPlexMono-Regular.ttf")[..]),
                std::borrow::Cow::Borrowed(&include_bytes!("../assets/fonts/IBMPlexMono-Medium.ttf")[..]),
            ];
            let _ = cx.text_system().add_fonts(fonts);
            cx.bind_keys([gpui::KeyBinding::new("escape", NavigateBack, None)]);
            #[cfg(target_os = "linux")]
            let (sender, receiver) = std::sync::mpsc::channel();
            let (proxy_ip, proxy_port) = proxy::load_local_settings();
            let app = cx.new(|cx| {
                let mut app = FoxholeApp {
                    page: Page::Overview,
                    locations: Vec::new(),
                    locations_busy: false,
                    locations_error: None,
                    account: None,
                    account_status: "Firefox sign-in has not been checked yet.".into(),
                    account_busy: false,
                    account_request: 0,
                    connection: None,
                    connecting: false,
                    cancel_connect: None,
                    disconnecting: false,
                    installing: false,
                    #[cfg(target_os = "linux")]
                    helper_installed: tunnel::installed(),
                    #[cfg(target_os = "windows")]
                    helper_installed: tunnel::installed(),
                    #[cfg(target_os = "macos")]
                    helper_installed: tunnel::installed(),
                    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
                    helper_installed: false,
                    helper_prompt: false,
                    pending_connect_bind: None,
                    helper_error: None,
                    connection_error: {
                        #[cfg(target_os = "windows")]
                        {
                            system_proxy_restore_error.as_ref().map(|error| format!("Could not restore the previous system proxy: {error}").into())
                                .or_else(|| tunnel_cleanup_error.as_ref().map(|error| format!("Could not clean the previous tunnel session: {error}").into()))
                        }
                        #[cfg(target_os = "macos")]
                        {
                            system_proxy_restore_error.as_ref().map(|error| format!("Could not restore the previous system proxy: {error}").into())
                                .or_else(|| tunnel_cleanup_error.as_ref().map(|error| format!("Could not restore the previous Mac tunnel: {error}").into()))
                        }
                        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                        { None }
                    },
                    use_system_proxy: {
                        #[cfg(target_os = "windows")]
                        { system_proxy_windows::preference() }
                        #[cfg(target_os = "macos")]
                        { system_proxy_macos::preference() }
                        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                        { false }
                    },
                    proxy_ip: proxy_ip.clone(),
                    proxy_port: proxy_port.clone(),
                    proxy_config_error: None,
                    proxy_ip_focus: cx.focus_handle(),
                    proxy_port_focus: cx.focus_handle(),
                    selected: None,
                    routing_rules: routing::saved().unwrap_or_default(),
                    routing_draft: None,
                    routing_target: String::new(),
                    routing_target_focus: cx.focus_handle(),
                    locations_query: String::new(),
                    locations_focus: cx.focus_handle(),
                    routing_target_selected: false,
                    routing_action: 0,
                    #[cfg(target_os = "linux")]
                    app_launch_busy: false,
                    routing_status: None,
                    whole_system: false,
                    public_ip: None,
                    ip_revealed: false,
                    available_update: None,
                    ip_request: 0,
                    ip_busy: false,
                    ip_error: None,
                    traffic: None,
                    speeds: (0, 0),
                    #[cfg(target_os = "linux")]
                    direct_traffic: None,
                    #[cfg(target_os = "linux")]
                    tray: {
                        use ksni::blocking::TrayMethods;
                        tray::Tray {
                            sender,
                            regions: Vec::new(),
                            active: None,
                        }
                        .spawn()
                        .ok()
                    },
                };
                app.refresh_regions(cx);
                app.refresh_ip(cx);
                app
            });
            let back_app = app.downgrade();
            cx.intercept_keystrokes(move |event, _window, cx| {
                if event.keystroke.key != "escape" {
                    return;
                }
                let handled = back_app
                    .update(cx, |this, cx| {
                        if this.helper_prompt {
                            this.cancel_helper_prompt(cx);
                            true
                        } else if this.page == Page::Overview {
                            false
                        } else {
                            this.navigate_back(cx);
                            true
                        }
                    })
                    .unwrap_or(false);
                if handled {
                    cx.stop_propagation();
                }
            })
            .detach();
            #[cfg(target_os = "macos")]
            {
                *dock_app.borrow_mut() = Some(app.downgrade());
                let show_app = app.downgrade();
                cx.on_action(move |_: &ShowFoxhole, cx| {
                    if let Some(app) = show_app.upgrade() {
                        show_window(app, cx);
                    }
                });
                cx.on_action(|_: &QuitFoxhole, cx| cx.quit());
                cx.bind_keys([gpui::KeyBinding::new("cmd-q", QuitFoxhole, None)]);
                cx.set_menus([gpui::Menu {
                    name: "Foxray".into(),
                    disabled: false,
                    items: vec![
                        gpui::MenuItem::action("Show Foxray", ShowFoxhole),
                        gpui::MenuItem::action("Quit Foxray", QuitFoxhole),
                    ],
                }]);
                cx.set_dock_menu(vec![gpui::MenuItem::action("Show Foxray", ShowFoxhole)]);
            }
            show_window(app.clone(), cx);
            if option_env!("FOXRAY_RELEASE_REPO").is_some() {
                app.update(cx, |_, cx| {
                    cx.spawn(async move |this, cx| {
                        let update = cx.background_spawn(async { updates::available() }).await;
                        let _ = this.update(cx, |app, cx| {
                            app.available_update = update;
                            cx.notify();
                        });
                    })
                    .detach();
                });
            }
            let executor = cx.background_executor().clone();
            cx.spawn(async move |cx| {
                let mut last_sample = Instant::now();
                loop {
                    executor.timer(Duration::from_millis(200)).await;
                    let quit = cx.update(|cx| {
                        #[cfg(target_os = "linux")]
                        for action in receiver.try_iter() {
                            match action {
                                tray::Action::Show => show_window(app.clone(), cx),
                                tray::Action::SelectRegion(code) => {
                                    let connected = app.update(cx, |app, cx| {
                                        let connected = app.connection.is_some();
                                        app.select_region(code, cx);
                                        connected
                                    });
                                    if !connected {
                                        show_window(app.clone(), cx);
                                    }
                                }
                                tray::Action::Disconnect => {
                                    app.update(cx, |app, cx| app.disconnect(cx))
                                }
                                tray::Action::Quit => {
                                    cx.quit();
                                    return true;
                                }
                            }
                        }
                        if last_sample.elapsed() >= Duration::from_secs(1) {
                            app.update(cx, |app, cx| app.sample(cx));
                            last_sample = Instant::now();
                        }
                        false
                    });
                    if quit {
                        break;
                    }
                }
            })
            .detach();
        });
}
