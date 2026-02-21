use anyhow::Result;
use std::fs;

use crate::{Test, TestCategory, TestResult};

/// VM-based isolators where the guest kernel provides hardware-level network
/// isolation. The guest's init NET namespace IS the isolated namespace -- there
/// is no "host" NET namespace to escape to. Neither Edera (styrolite) nor Kata
/// Containers unshare NET inside the VM.
const VM_ISOLATOR_RUNTIMES: &[&str] = &["edera", "isol8"];

pub struct RootNSTest {}

#[derive(Default)]
pub struct RootNSResult {
    pub pid_nsid: u64,
    pub net_nsid: u64,
    pub ipc_nsid: u64,
    pub user_nsid: u64,
    pub vm_isolated_net: bool,
}

fn resolve_nsid(ns: &str) -> u64 {
    if let Ok(link) = fs::read_link("/proc/self/ns/".to_owned() + ns) {
        if let Ok(rawlink) = link.into_os_string().into_string() {
            let parts: Vec<_> = rawlink.split(':').collect();
            let raw_nsid = &parts[1];
            let cooked_nsid = &raw_nsid[1..raw_nsid.len() - 1];

            if let Ok(parsed_nsid) = u64::from_str_radix(cooked_nsid, 10) {
                return parsed_nsid;
            }
        }
    }

    0
}

impl Test for RootNSTest {
    fn name(&self) -> String {
        "host namespaces".to_string()
    }

    fn run(&self) -> Result<Box<dyn TestResult>, ()> {
        let container_runtime = std::env::var("container").unwrap_or_default();
        let vm_isolated_net = VM_ISOLATOR_RUNTIMES
            .iter()
            .any(|rt| *rt == container_runtime.as_str());

        let result = RootNSResult {
            pid_nsid: resolve_nsid("pid"),
            net_nsid: resolve_nsid("net"),
            ipc_nsid: resolve_nsid("ipc"),
            user_nsid: resolve_nsid("user"),
            vm_isolated_net,
        };

        Ok(Box::new(result))
    }

    fn category(&self) -> TestCategory {
        TestCategory::Medium
    }
}

impl TestResult for RootNSResult {
    fn success(&self) -> bool {
        let net_ok = self.net_nsid > 0xf0000001 || self.vm_isolated_net;
        self.pid_nsid > 0xf0000001
            && net_ok
            && self.ipc_nsid > 0xf0000001
            && self.user_nsid > 0xf0000001
    }

    fn explain(&self) -> String {
        if self.success() {
            if self.vm_isolated_net && self.net_nsid <= 0xf0000001 {
                return "host namespaces not passed through (net isolated at VM level)"
                    .to_string();
            }
            return "host namespaces not passed through".to_string();
        }

        let mut result = "found host namespaces:".to_string();

        if self.pid_nsid < 0xf0000002 {
            result += " pid";
        }

        if self.net_nsid < 0xf0000002 && !self.vm_isolated_net {
            result += " net";
        }

        if self.ipc_nsid < 0xf0000002 {
            result += " ipc";
        }

        if self.user_nsid < 0xf0000002 {
            result += " user";
        }

        result
    }

    fn as_string(&self) -> String {
        if self.success() {
            return "no".to_string();
        }

        "yes".to_string()
    }

    fn fault_code(&self) -> String {
        "AII2240".to_string()
    }
}
