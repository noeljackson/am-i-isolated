use anyhow::Result;

use crate::util::read_file_as_lines;
use crate::{Test, TestCategory, TestResult};

pub struct YamaTest {}

#[derive(Default)]
pub struct YamaResult {
    pub present: bool,
}

impl Test for YamaTest {
    fn name(&self) -> String {
        "Yama LSM".to_string()
    }

    fn run(&self) -> Result<Box<dyn TestResult>, ()> {
        let mut result = YamaResult { present: false };

        // Method 1: Check /sys/kernel/security/lsm for active LSM list.
        // This is the canonical Linux interface for querying loaded LSMs.
        // It works with any kernel that has CONFIG_SECURITY=y and securityfs
        // mounted, regardless of CONFIG_KALLSYMS_ALL (which requires
        // CONFIG_DEBUG_KERNEL — impractical for minimal PV guest kernels).
        // The file contains a comma-separated list like "capability,yama".
        if let Ok(lines) = read_file_as_lines("/sys/kernel/security/lsm") {
            for line in lines {
                if line.contains("yama") {
                    result.present = true;
                }
            }
        }

        // Method 2 (fallback): Check /proc/sys/kernel/yama/ptrace_scope.
        // This sysctl file is created by the Yama LSM when it initializes,
        // regardless of securityfs or kallsyms availability. Its existence
        // alone proves Yama is loaded and active. This is the most reliable
        // check for minimal/PV guest kernels where securityfs may not be
        // mounted (e.g. Xen PV guests where mounting securityfs crashes the
        // domain due to a kernel bug).
        if !result.present {
            if std::path::Path::new("/proc/sys/kernel/yama/ptrace_scope").exists() {
                result.present = true;
            }
        }

        // Method 3 (fallback): Check /proc/kallsyms for yama_lsmid symbol.
        // Only works when CONFIG_KALLSYMS_ALL=y, which exports data symbols.
        // CONFIG_KALLSYMS alone only exports function symbols (text), not
        // data symbols like yama_lsmid. CONFIG_KALLSYMS_ALL depends on
        // CONFIG_DEBUG_KERNEL, making it unsuitable as the primary check.
        if !result.present {
            if let Ok(lines) = read_file_as_lines("/proc/kallsyms") {
                for line in lines {
                    if line.contains("yama_lsmid") {
                        result.present = true;
                    }
                }
            }
        }

        Ok(Box::new(result))
    }

    fn category(&self) -> TestCategory {
        TestCategory::Low
    }
}

impl TestResult for YamaResult {
    fn success(&self) -> bool {
        self.present
    }

    fn explain(&self) -> String {
        if self.present {
            return "".to_string();
        }

        "Yama LSM not present, enabling it would prevent several ptrace-based escape attacks"
            .to_string()
    }

    fn as_string(&self) -> String {
        if self.present {
            return "present".to_string();
        }

        "not present".to_string()
    }

    fn fault_code(&self) -> String {
        "AII2270".to_string()
    }
}
