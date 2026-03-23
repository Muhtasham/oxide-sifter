use oxide_sifter_core::{ExecutionStatus, InstructionBytes};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    DryRun,
    Host,
}

pub trait Executor {
    fn observe(&self, bytes: &InstructionBytes) -> Result<ExecutionStatus, ExecutorError>;
}

#[derive(Debug, Default)]
pub struct DryRunExecutor;

impl Executor for DryRunExecutor {
    fn observe(&self, _bytes: &InstructionBytes) -> Result<ExecutionStatus, ExecutorError> {
        Ok(ExecutionStatus::DryRun)
    }
}

#[derive(Debug, Default)]
pub struct HostExecutor;

impl Executor for HostExecutor {
    fn observe(&self, bytes: &InstructionBytes) -> Result<ExecutionStatus, ExecutorError> {
        host_executor_observe(bytes)
    }
}

pub fn build_executor(mode: ExecutionMode) -> Box<dyn Executor> {
    match mode {
        ExecutionMode::DryRun => Box::new(DryRunExecutor),
        ExecutionMode::Host => Box::new(HostExecutor),
    }
}

#[derive(Debug, Error)]
pub enum ExecutorError {
    #[error("executor setup failed: {0}")]
    Setup(String),
    #[error("executor runtime failure: {0}")]
    Runtime(String),
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn host_executor_observe(bytes: &InstructionBytes) -> Result<ExecutionStatus, ExecutorError> {
    linux_x86_64::observe(bytes)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn host_executor_observe(_bytes: &InstructionBytes) -> Result<ExecutionStatus, ExecutorError> {
    Ok(ExecutionStatus::Unsupported {
        reason:
            "Host execution currently requires Linux x86_64. This machine can still use dry-run analysis, replay, fixtures, and summarization."
                .to_owned(),
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64 {
    use std::arch::asm;
    use std::ffi::c_void;
    use std::mem::{MaybeUninit, size_of};
    use std::ptr::{copy_nonoverlapping, null_mut};
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    use libc::{
        _exit, MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE,
        SA_SIGINFO, SIGALRM, SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGSYS, SIGTRAP, WEXITSTATUS,
        WIFEXITED, WIFSIGNALED, WTERMSIG, alarm, c_int, close, fork, mmap, munmap, pid_t, pipe,
        read, sigaction, sigemptyset, siginfo_t, waitpid, write,
    };
    use oxide_sifter_core::MAX_INSTRUCTION_LEN;

    use super::{ExecutionStatus, ExecutorError, InstructionBytes};

    const CODE_REGION_SIZE: usize = 4096;
    const STACK_REGION_SIZE: usize = 64 * 1024;
    const REPORT_KIND_RETIRED: u8 = 1;
    const REPORT_KIND_FAULT: u8 = 2;
    const REPORT_KIND_UNSUPPORTED: u8 = 3;

    static REPORT_FD: AtomicI32 = AtomicI32::new(-1);
    static CODE_START: AtomicUsize = AtomicUsize::new(0);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RawExecutionReport {
        kind: u8,
        retired_len: u8,
        signal: i32,
        si_code: i32,
        fault_addr: u64,
    }

    pub fn observe(bytes: &InstructionBytes) -> Result<ExecutionStatus, ExecutorError> {
        if let Some(reason) = denylisted_reason(bytes.as_slice()) {
            return Ok(ExecutionStatus::Unsupported { reason });
        }

        if bytes.len() > MAX_INSTRUCTION_LEN {
            return Ok(ExecutionStatus::Unsupported {
                reason: "instruction exceeds the x86 architectural maximum length".to_owned(),
            });
        }

        run_probe(bytes.as_slice())
    }

    fn run_probe(bytes: &[u8]) -> Result<ExecutionStatus, ExecutorError> {
        let mut pipe_fds = [0; 2];
        if unsafe { pipe(pipe_fds.as_mut_ptr()) } != 0 {
            return Err(ExecutorError::Setup("pipe() failed".to_owned()));
        }

        let pid = unsafe { fork() };
        if pid < 0 {
            unsafe {
                close(pipe_fds[0]);
                close(pipe_fds[1]);
            }
            return Err(ExecutorError::Setup("fork() failed".to_owned()));
        }

        if pid == 0 {
            unsafe {
                close(pipe_fds[0]);
            }
            child_probe(pipe_fds[1], bytes);
        }

        unsafe {
            close(pipe_fds[1]);
        }
        let status = parent_collect(pid, pipe_fds[0])?;
        unsafe {
            close(pipe_fds[0]);
        }
        Ok(status)
    }

    fn parent_collect(pid: pid_t, read_fd: c_int) -> Result<ExecutionStatus, ExecutorError> {
        let mut report = MaybeUninit::<RawExecutionReport>::zeroed();
        let mut total_read = 0usize;
        let expected = size_of::<RawExecutionReport>();

        while total_read < expected {
            let buffer_ptr =
                unsafe { (report.as_mut_ptr() as *mut u8).add(total_read) } as *mut c_void;
            let read_result = unsafe { read(read_fd, buffer_ptr, expected - total_read) };

            if read_result < 0 {
                return Err(ExecutorError::Runtime("read() failed".to_owned()));
            }

            if read_result == 0 {
                break;
            }

            total_read += read_result as usize;
        }

        let mut wait_status = 0;
        if unsafe { waitpid(pid, &mut wait_status, 0) } < 0 {
            return Err(ExecutorError::Runtime("waitpid() failed".to_owned()));
        }

        if total_read == expected {
            let report = unsafe { report.assume_init() };
            return Ok(map_report(report));
        }

        if WIFSIGNALED(wait_status) {
            return Ok(ExecutionStatus::Fault {
                signal: signal_name(WTERMSIG(wait_status)).to_owned(),
            });
        }

        if WIFEXITED(wait_status) {
            return Ok(ExecutionStatus::Unsupported {
                reason: format!(
                    "child exited without producing a report (exit status {})",
                    WEXITSTATUS(wait_status)
                ),
            });
        }

        Err(ExecutorError::Runtime(
            "child process finished in an unexpected state".to_owned(),
        ))
    }

    fn child_probe(write_fd: c_int, bytes: &[u8]) -> ! {
        REPORT_FD.store(write_fd, Ordering::Relaxed);
        install_signal_handlers();
        let code_region = allocate_code_region(bytes);
        let stack_region = allocate_stack_region();
        CODE_START.store(code_region as usize, Ordering::Relaxed);
        unsafe {
            alarm(1);
        }
        let stack_top = unsafe { stack_region.add(STACK_REGION_SIZE - 16) };
        jump_to_code(code_region, stack_top);
    }

    fn allocate_code_region(bytes: &[u8]) -> *mut u8 {
        let region = unsafe {
            mmap(
                null_mut(),
                CODE_REGION_SIZE,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            ) as *mut u8
        };

        if region as *mut c_void == MAP_FAILED {
            emit_and_exit(RawExecutionReport {
                kind: REPORT_KIND_UNSUPPORTED,
                retired_len: 0,
                signal: 0,
                si_code: 0,
                fault_addr: 0,
            });
        }

        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), region, bytes.len());
            *region.add(bytes.len()) = 0xcc;
        }
        region
    }

    fn allocate_stack_region() -> *mut u8 {
        let region = unsafe {
            mmap(
                null_mut(),
                STACK_REGION_SIZE,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            ) as *mut u8
        };

        if region as *mut c_void == MAP_FAILED {
            emit_and_exit(RawExecutionReport {
                kind: REPORT_KIND_UNSUPPORTED,
                retired_len: 0,
                signal: 0,
                si_code: 0,
                fault_addr: 0,
            });
        }

        region
    }

    fn install_signal_handlers() {
        let mut action: sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            sigemptyset(&mut action.sa_mask);
        }
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = signal_handler as *const () as usize;

        for signal in [SIGILL, SIGSEGV, SIGFPE, SIGBUS, SIGTRAP, SIGSYS, SIGALRM] {
            unsafe {
                sigaction(signal, &action, null_mut());
            }
        }
    }

    extern "C" fn signal_handler(signum: c_int, info: *mut siginfo_t, context: *mut c_void) {
        let report = if signum == SIGTRAP {
            let retired_len = retired_len_from_context(context);
            RawExecutionReport {
                kind: REPORT_KIND_RETIRED,
                retired_len,
                signal: signum,
                si_code: signal_si_code(info),
                fault_addr: signal_addr(info),
            }
        } else {
            RawExecutionReport {
                kind: REPORT_KIND_FAULT,
                retired_len: 0,
                signal: signum,
                si_code: signal_si_code(info),
                fault_addr: signal_addr(info),
            }
        };

        emit_and_exit(report);
    }

    fn jump_to_code(code: *mut u8, stack_top: *mut u8) -> ! {
        unsafe {
            asm!(
                "mov rsp, {stack_top}",
                "xor rbp, rbp",
                "jmp {target}",
                stack_top = in(reg) stack_top,
                target = in(reg) code,
                options(noreturn)
            );
        }
    }

    fn emit_and_exit(report: RawExecutionReport) -> ! {
        let report_fd = REPORT_FD.load(Ordering::Relaxed);
        unsafe {
            let _ = write(
                report_fd,
                &report as *const RawExecutionReport as *const c_void,
                size_of::<RawExecutionReport>(),
            );
        }
        let code_start = CODE_START.load(Ordering::Relaxed);
        if code_start != 0 {
            unsafe {
                let _ = munmap(code_start as *mut c_void, CODE_REGION_SIZE);
            }
        }
        unsafe {
            _exit(0);
        }
    }

    fn retired_len_from_context(context: *mut c_void) -> u8 {
        let ucontext = unsafe { &*(context as *const libc::ucontext_t) };
        let rip = ucontext.uc_mcontext.gregs[libc::REG_RIP as usize] as usize;
        let code_start = CODE_START.load(Ordering::Relaxed);
        rip.saturating_sub(code_start).saturating_sub(1).min(255) as u8
    }

    fn signal_si_code(info: *mut siginfo_t) -> i32 {
        if info.is_null() {
            0
        } else {
            unsafe { (*info).si_code }
        }
    }

    fn signal_addr(info: *mut siginfo_t) -> u64 {
        if info.is_null() {
            0
        } else {
            #[allow(clippy::useless_conversion)]
            {
                unsafe { (*info).si_addr() as usize as u64 }
            }
        }
    }

    fn map_report(report: RawExecutionReport) -> ExecutionStatus {
        match report.kind {
            REPORT_KIND_RETIRED => ExecutionStatus::Retired {
                len: report.retired_len as usize,
            },
            REPORT_KIND_FAULT => ExecutionStatus::Fault {
                signal: signal_name(report.signal).to_owned(),
            },
            REPORT_KIND_UNSUPPORTED => ExecutionStatus::Unsupported {
                reason: "child process could not allocate execution buffers".to_owned(),
            },
            _ => ExecutionStatus::Unsupported {
                reason: "child process emitted an unknown report kind".to_owned(),
            },
        }
    }

    fn denylisted_reason(bytes: &[u8]) -> Option<String> {
        let starts_with = |prefix: &[u8]| bytes.starts_with(prefix);

        if bytes.is_empty() {
            return Some("instruction bytes cannot be empty".to_owned());
        }

        if starts_with(&[0x0f, 0x05]) || starts_with(&[0xcd, 0x80]) || starts_with(&[0x0f, 0x34]) {
            return Some(
                "safety filter blocked a system-entry instruction (syscall/int80/sysenter)"
                    .to_owned(),
            );
        }

        if starts_with(&[0xf4]) || starts_with(&[0xfa]) || starts_with(&[0xfb]) {
            return Some("safety filter blocked a privileged control instruction".to_owned());
        }

        if starts_with(&[0xcc]) || starts_with(&[0xf1]) {
            return Some(
                "safety filter blocked a trap instruction used by the executor".to_owned(),
            );
        }

        if matches!(
            bytes[0],
            0xc2 | 0xc3 | 0xca | 0xcb | 0xcf | 0xe8 | 0xe9 | 0xea | 0xeb
        ) || matches!(bytes[0], 0x70..=0x7f | 0xe0..=0xe3)
            || (bytes.len() >= 2 && bytes[0] == 0x0f && matches!(bytes[1], 0x80..=0x8f))
        {
            return Some(
                "safety filter blocked a control-transfer instruction that would bypass the trap sentinel"
                    .to_owned(),
            );
        }

        None
    }

    fn signal_name(signum: i32) -> &'static str {
        match signum {
            SIGILL => "SIGILL",
            SIGSEGV => "SIGSEGV",
            SIGFPE => "SIGFPE",
            SIGBUS => "SIGBUS",
            SIGTRAP => "SIGTRAP",
            SIGSYS => "SIGSYS",
            SIGALRM => "SIGALRM",
            _ => "UNKNOWN",
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn host_executor_retires_nop() {
            let status = observe(&"90".parse().expect("bytes should parse"))
                .expect("host executor should run");
            assert_eq!(status, ExecutionStatus::Retired { len: 1 });
        }

        #[test]
        fn host_executor_faults_ud2() {
            let status = observe(&"0f0b".parse().expect("bytes should parse"))
                .expect("host executor should run");
            assert_eq!(
                status,
                ExecutionStatus::Fault {
                    signal: "SIGILL".to_owned()
                }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    #[test]
    fn host_executor_is_explicitly_unsupported_on_non_linux_hosts() {
        use super::{ExecutionStatus, Executor, HostExecutor};

        let status = HostExecutor
            .observe(&"90".parse().expect("bytes should parse"))
            .expect("host executor should not hard fail");

        assert!(matches!(status, ExecutionStatus::Unsupported { .. }));
    }
}
