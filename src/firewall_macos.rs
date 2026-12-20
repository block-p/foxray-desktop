// The default macOS PF ruleset evaluates children of com.apple/*.
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const ANCHOR: &str = "com.apple/foxray";
pub const TOKEN: &str = "/var/run/foxray/pf-token";

fn pf(args: &[&str], rules: Option<&str>) -> Result<String, String> {
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if rules.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start pfctl: {e}"))?;
    if let Some(rules) = rules {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(rules.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let message = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(message)
    } else {
        Err(format!("pfctl failed: {}", message.trim()))
    }
}

pub fn install(tun: &str, bypass: &[cidr::IpCidr]) -> Result<(), String> {
    if !pf(&["-sr"], None)?
        .lines()
        .any(|line| line.starts_with("anchor \"com.apple/*\""))
    {
        return Err(
            "The system PF configuration does not evaluate the macOS filter anchor.".into(),
        );
    }
    let mut rules =
        format!("pass out quick on lo0 all no state\npass out quick on {tun} all no state\n");
    for network in bypass {
        rules.push_str(&format!("pass out quick to {network:#} no state\n"));
    }
    rules.push_str("pass out quick inet6 proto icmp6 icmp6-type { routersol, neighbrsol, neighbradv } no state\nblock drop out quick all\n");
    pf(&["-a", ANCHOR, "-f", "-"], Some(&rules))?;
    let result = pf(&["-E"], None);
    let result = result.and_then(|out| {
        let token = out
            .lines()
            .find_map(|line| line.trim().strip_prefix("Token :"))
            .map(str::trim)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or("Could not read the PF enable token.")?;
        if let Err(error) = fs::write(TOKEN, token.to_string()) {
            let _ = pf(&["-X", &token.to_string()], None);
            return Err(error.to_string());
        }
        Ok(())
    });
    if result.is_err() {
        let _ = pf(&["-a", ANCHOR, "-F", "rules"], None);
    }
    result
}

pub fn remove() -> Result<(), String> {
    if !Path::new(TOKEN).exists() {
        return Ok(());
    }
    let token = fs::read_to_string(TOKEN).map_err(|e| e.to_string())?;
    pf(&["-a", ANCHOR, "-F", "rules"], None)?;
    pf(&["-X", &token], None)?;
    fs::remove_file(TOKEN).map_err(|e| e.to_string())
}
