//! The SCM side of the service: the dispatcher, the status the service
//! reports, its control handler, the Application log and the run itself
//! (SPEC-024 §Operational §3 and its second Amendment 2026-11-01).
//!
//! The control handler only records the stop: it sets a flag, wakes the
//! status thread and signals the run, and takes no lock, so it never
//! blocks. A suspend alone holds it, for the request that says so and 1.5
//! seconds at most (SPEC-036 Amendment 2026-12-25, `crate::power`); while it
//! is held Windows gives the service no other control. The status thread
//! reports `STOP_PENDING` and advances the checkpoint of a pending state every
//! 5 seconds with a 15-second wait hint (item 3: at least every 10 seconds,
//! at most 30), up to a cap past which a pending state that hangs shows as
//! hung. The run is a task of its own; a watchdog beside it ends the service
//! at the stop's deadline, 60 seconds after the control or 9 after a
//! `PRESHUTDOWN` (Amendment 2026-12-25), whatever the run is doing. `STOPPED`
//! is reported last, after the Application-log entry: the process can end as
//! soon as it is.

use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    ERROR_SERVICE_SPECIFIC_ERROR, HANDLE, NO_ERROR,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
    EVENTLOG_INFORMATION_TYPE,
};
use windows_sys::Win32::System::Power::{
    RegisterPowerSettingNotification, UnregisterPowerSettingNotification, HPOWERNOTIFY,
    POWERBROADCAST_SETTING,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_POWEREVENT,
    SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::SystemServices::GUID_CONSOLE_DISPLAY_STATE;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_SERVICE_HANDLE, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMECRITICAL,
    PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, PBT_POWERSETTINGCHANGE,
};

use super::adoption;
use super::command_key;
use super::migration::{self, Environment, Injected, Point, Prepared, Start, Stop, Watch};
use super::purge;
use super::{
    check_config_path, check_installed_config, config_error_line, identity_rounds_until_stopped,
    log_file, running_entry, stderr_service_log, stop_overdue, stop_requested,
    stop_requested_within, Entry, InstalledPaths, ServiceExit, StopCause, StopSignal,
    ENROLLMENT_ROUND_WAIT, EVENT_SOURCE, EXIT_NOT_STARTED_BY_SCM, EXIT_SERVICE_LOG,
    PENDING_UNKNOWN, STDERR_NOT_STARTED_BY_SCM, STDERR_RELATIVE_CONFIG,
};
use crate::config::AgentConfig;
use crate::custody::{self, Kind, Policy};
use crate::errors::{ConfigError, TlsError};
use crate::host_state;
use crate::identity::installed::{self as installed_identity, InstalledCustody};
use crate::instance_lock::{self, stderr_lock_failed, LockOutcome};
use crate::power::{Power, PowerEvent};
use crate::response::acts::InstalledActs;
use crate::response::state::{State, StateFile};
use crate::response::Setup;
use crate::Capture;

/// How often a pending state's checkpoint advances.
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(5);
/// How often the status thread looks for a stop the handler recorded.
const STOP_POLL: Duration = Duration::from_millis(250);
/// The wait hint of a pending state, in milliseconds.
const WAIT_HINT_MS: u32 = 15_000;
/// How long `START_PENDING` may advance its checkpoint without news of the
/// start: past it the SCM sees no progress, which shows a start that hangs.
/// An adoption's steps renew it, each being bounded by its 30-second wait
/// (SPEC-024 Amendment 2026-11-05, item 1).
const START_PENDING_CAP: Duration = Duration::from_secs(120);
/// The same for `STOP_PENDING`, past the stop deadline.
const STOP_PENDING_CAP: Duration = Duration::from_secs(75);

/// The `--config` path, for the service's main function.
static CONFIG: OnceLock<PathBuf> = OnceLock::new();
/// The status, the stop signal and the computer's sleep, which the control
/// handler reaches.
static SHARED: OnceLock<Shared> = OnceLock::new();
/// Why the file log stopped writing, once it has (install_ac_010).
static LOG_FAILURE: OnceLock<String> = OnceLock::new();

struct Shared {
    status: Status,
    stop: watch::Sender<Option<StopCause>>,
    power: Arc<Power>,
}

impl Shared {
    /// Record a stop: the status thread reports `STOP_PENDING`, the run
    /// sees the watch channel. Takes no lock of the service's.
    fn request_stop(&self, cause: StopCause) {
        self.status.request_stop();
        super::request_stop(&self.stop, cause);
    }
}

/// Hand the process to the SCM's dispatcher; without a start by the SCM,
/// exit 11 (item 2).
pub(super) fn run(config_path: PathBuf) -> ExitCode {
    let _ = CONFIG.set(config_path);
    // An own-process service's name in the table is ignored but may not be
    // null; an empty string is allowed.
    let mut name = [0u16; 1];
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
    // SAFETY: a null-terminated table that outlives the call, which
    // returns when the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        // SAFETY: reads the calling thread's last-error value.
        let error = unsafe { GetLastError() };
        if error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            eprintln!("{STDERR_NOT_STARTED_BY_SCM}");
            return ExitCode::from(EXIT_NOT_STARTED_BY_SCM);
        }
        eprintln!("cg-agent: the service dispatcher failed: Win32 error {error}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// The service's main function, on a thread of the dispatcher's.
unsafe extern "system" fn service_main(argc: u32, argv: *mut PWSTR) {
    // argv[0] is the service's name, which an own-process service may
    // register its handler under.
    let name: Vec<u16> = if argc > 0 && !argv.is_null() && !(*argv).is_null() {
        let first = *argv;
        let len = (0..).take_while(|&i| *first.add(i) != 0).count();
        std::slice::from_raw_parts(first, len)
            .iter()
            .copied()
            .chain(std::iter::once(0))
            .collect()
    } else {
        vec![0]
    };
    let events = Arc::new(EventLog::open());
    let (stop_tx, stop_rx) = watch::channel(None);
    let handle =
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), std::ptr::null());
    if handle.is_null() {
        // Without a status handle nothing can be reported to the SCM: say
        // why in the Application log, and end the process.
        let error = GetLastError();
        events.write(
            &ServiceExit::Failed {
                code: 1,
                line: format!(
                    "cg-agent: the service could not register its control handler: Win32 error {error}"
                ),
            }
            .entry(),
        );
        std::process::exit(1);
    }
    let shared = SHARED.get_or_init(|| Shared {
        status: Status::new(handle),
        stop: stop_tx,
        power: Arc::default(),
    });
    shared.status.start_pending();
    let ticker = std::thread::Builder::new()
        .name("cg-service-status".to_string())
        .spawn(|| SHARED.get().expect("set").status.tick_while_pending());

    let config_path = CONFIG.get().cloned().unwrap_or_default();
    // The SCM start arguments follow the service's name (SPEC-024 Amendment
    // 2026-11-05, item 1); it does not keep them.
    let arguments: Vec<String> = (1..argc as usize)
        .map(|index| wide_argument(*argv.add(index)))
        .collect();
    let exit = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => {
            let exit = runtime.block_on(supervise(
                config_path,
                arguments,
                stop_rx,
                Arc::clone(&events),
            ));
            // Blocking teardown work cut off by the deadline is not waited for.
            runtime.shutdown_background();
            exit
        }
        Err(e) => ServiceExit::Failed {
            code: 1,
            line: format!("cg-agent: the service runtime failed: {e}"),
        },
    };
    let entry = exit.entry();
    if entry.error {
        tracing::error!(exit_code = exit.specific_code(), "{}", entry.text);
    } else {
        tracing::info!("{}", entry.text);
    }
    events.write(&entry);
    drop(events);
    shared.status.stopped(exit.specific_code());
    if let Ok(ticker) = ticker {
        let _ = ticker.join();
    }
}

/// A start argument's text; one that is not valid Unicode is refused by
/// `parse_start` for what it then holds.
unsafe fn wide_argument(argument: PWSTR) -> String {
    if argument.is_null() {
        return String::new();
    }
    let len = (0..).take_while(|&i| *argument.add(i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(argument, len))
}

/// STOP, SHUTDOWN and PRESHUTDOWN record the stop; the status thread reports
/// `STOP_PENDING` and the run sees the watch channel. Nothing here blocks but
/// a suspend, for the time `Power::told` holds it.
unsafe extern "system" fn control_handler(
    control: u32,
    event_type: u32,
    event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    if let Some(cause) = stop_cause(control) {
        if let Some(shared) = SHARED.get() {
            shared.request_stop(cause);
        }
        return NO_ERROR;
    }
    match control {
        SERVICE_CONTROL_POWEREVENT => {
            let event = power_event(event_type, event_data.cast());
            if let (Some(event), Some(shared)) = (event, SHARED.get()) {
                shared.power.told(event);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// What a power event says of the computer's sleep, if anything: the other
/// ones, a battery's or a charger's, are nothing of the agent's (SPEC-036
/// Amendment 2026-12-25, §1).
///
/// # Safety
///
/// `setting` is what Windows gives with `PBT_POWERSETTINGCHANGE`: a valid
/// `POWERBROADCAST_SETTING` whose data is of its `DataLength`.
unsafe fn power_event(
    event_type: u32,
    setting: *const POWERBROADCAST_SETTING,
) -> Option<PowerEvent> {
    match event_type {
        PBT_APMSUSPEND => Some(PowerEvent::Suspend),
        PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND | PBT_APMRESUMECRITICAL => {
            Some(PowerEvent::Resume)
        }
        PBT_POWERSETTINGCHANGE => display_event(setting),
        _ => None,
    }
}

/// The console display's state: 0 is off, 1 on and 2 dimmed.
///
/// # Safety
///
/// As [`power_event`]'s.
unsafe fn display_event(setting: *const POWERBROADCAST_SETTING) -> Option<PowerEvent> {
    if setting.is_null() {
        return None;
    }
    let guid = (*setting).PowerSetting;
    let display = GUID_CONSOLE_DISPLAY_STATE;
    let is_display = (guid.data1, guid.data2, guid.data3, guid.data4)
        == (display.data1, display.data2, display.data3, display.data4);
    if !is_display || (*setting).DataLength as usize != std::mem::size_of::<u32>() {
        return None;
    }
    let state = std::ptr::addr_of!((*setting).Data)
        .cast::<u32>()
        .read_unaligned();
    match state {
        0 => Some(PowerEvent::DisplayOff),
        1 | 2 => Some(PowerEvent::DisplayOn),
        _ => None,
    }
}

/// The registration for the console display's state, released when it drops:
/// at the end of the run, whatever ended it.
struct DisplayState(HPOWERNOTIFY);

impl DisplayState {
    /// Register on a computer with Modern Standby, which announces no
    /// suspend; none elsewhere. A failure is one line: without the display's
    /// state such a computer goes to sleep without a word.
    fn register(status: &Status) -> Option<Self> {
        let refused = |what: &str, code: u32| {
            tracing::warn!(
                win32_code = code,
                "{what}; a sleep by Modern Standby is not announced"
            );
            None
        };
        match host_state::modern_standby() {
            Ok(true) => {}
            Ok(false) => return None,
            Err(code) => return refused("the power capabilities could not be read", code),
        }
        // SAFETY: the service's status handle, valid until it stops, and a
        // GUID that outlives the call; the handler that gets the
        // notifications is the one registered with that handle.
        let registration = unsafe {
            RegisterPowerSettingNotification(
                status.handle.0,
                &GUID_CONSOLE_DISPLAY_STATE,
                DEVICE_NOTIFY_SERVICE_HANDLE,
            )
        };
        if registration == 0 {
            // SAFETY: reads the calling thread's last-error value.
            let code = unsafe { GetLastError() };
            return refused("the display's state could not be registered for", code);
        }
        Some(DisplayState(registration))
    }
}

impl Drop for DisplayState {
    fn drop(&mut self) {
        // SAFETY: the registration made above, released once.
        unsafe { UnregisterPowerSettingNotification(self.0) };
    }
}

/// The stop a control asks for, if it asks for one.
fn stop_cause(control: u32) -> Option<StopCause> {
    match control {
        SERVICE_CONTROL_STOP => Some(StopCause::Stop),
        SERVICE_CONTROL_SHUTDOWN => Some(StopCause::Shutdown),
        SERVICE_CONTROL_PRESHUTDOWN => Some(StopCause::Preshutdown),
        _ => None,
    }
}

/// Run the service as a task of its own, beside a watchdog that ends it at
/// the stop's deadline, whatever the run is doing; a run that panics is a
/// failure with code 1. A file log that keeps failing stops the service
/// like STOP, and a stop that then ends cleanly is code 13 (item 3; a
/// failure of its own keeps its code).
async fn supervise(
    config_path: PathBuf,
    arguments: Vec<String>,
    stop: StopSignal,
    events: Arc<EventLog>,
) -> ServiceExit {
    let mut run = tokio::spawn(serve(config_path, arguments, stop.clone(), events));
    // The computer's sleep is logged beside the run, which may be enrolling,
    // and apart from the watchdog, which no log's write may hold.
    let power = Arc::clone(&SHARED.get().expect("set before the run").power);
    let sleeps = tokio::spawn(async move { power.log_changes().await });
    let exit = tokio::select! {
        biased;
        joined = &mut run => joined.unwrap_or_else(|e| ServiceExit::Failed {
            code: 1,
            line: format!(
                "cg-agent: the service run ended abnormally ({})",
                if e.is_panic() { "panic" } else { "cancelled" }
            ),
        }),
        deadline = stop_overdue(stop) => {
            run.abort();
            ServiceExit::DeadlineExpired {
                deadline,
                pending: PENDING_UNKNOWN,
                undelivered: None,
            }
        }
    };
    sleeps.abort();
    super::with_log_failure(exit, LOG_FAILURE.get().map(String::as_str))
}

/// The console's secure runtime under the states of item 3.
async fn serve(
    config_path: PathBuf,
    arguments: Vec<String>,
    stop: StopSignal,
    events: Arc<EventLog>,
) -> ServiceExit {
    let status = &SHARED.get().expect("set before the run").status;
    if !config_path.is_absolute() {
        return failed(2, STDERR_RELATIVE_CONFIG.to_string());
    }
    // SPEC-024 Amendment 2026-11-04, items 1 to 3: the fixed paths, and
    // the custody of each before it is read.
    let paths = match custody::program_data() {
        Ok(program_data) => InstalledPaths::under(&program_data),
        Err(reason) => return failed(1, format!("cg-agent: {reason}")),
    };
    if let Err(line) = check_config_path(&paths, &config_path) {
        return failed(2, line);
    }
    // SPEC-024 Amendment 2026-11-05, as the Amendment 2026-11-20, point 2,
    // leaves it: the start arguments, the migration's refused; which
    // directories exist, a staging or legacy directory that counts refused
    // before any change; and then item 3's check of the data root and its
    // parent, as the file log checks them (code 13); absent, `agent.toml` is
    // absent too. The Amendment 2026-11-09, item 6: an adoption asked for
    // comes first, under the lock, and the start goes on from what it
    // committed. SPEC-024's second Amendment 2026-12-25, point 3: a command
    // key comes next, under the lock too.
    let (start, key) = match command_key::parse_start(&arguments) {
        Ok(asked) => asked,
        Err(line) => return failed(2, line),
    };
    // SPEC-024 Amendment 2026-11-15, point 4: the purge reads no
    // configuration, opens no file log, ETW session or subscription, and
    // never reports RUNNING.
    if start == Start::Purge {
        return tokio::task::block_in_place(|| purge_start(paths));
    }
    let mut _instance_lock = None;
    let mut given = None;
    let prepared = {
        let environment = Environment::service(paths.clone(), &SERVICE_WATCH);
        let mut lock = || {
            if _instance_lock.is_some() {
                return Ok(());
            }
            match instance_lock::acquire() {
                LockOutcome::Acquired(lock) => {
                    _instance_lock = Some(lock);
                    Ok(())
                }
                // The adoption and the key change the host only under the
                // lock.
                LockOutcome::Unprivileged => Err(Stop::Refused {
                    code: 1,
                    line: stderr_lock_failed("the start's token cannot create the lock", 5),
                }),
                outcome => Err(Stop::Refused {
                    code: outcome.exit_code().unwrap_or(1),
                    line: outcome.stderr_line().unwrap_or_default(),
                }),
            }
        };
        tokio::task::block_in_place(|| {
            if let Start::Adopt(fingerprints) = &start {
                adoption::adopt(&environment, fingerprints, &mut lock)?;
            }
            if let Some(key) = &key {
                let file = StateFile::installed(&environment.paths);
                given = Some(command_key::prepare_start(
                    &environment,
                    file,
                    key,
                    &mut lock,
                )?);
                return Ok(Prepared::Plain);
            }
            migration::prepare_start(&environment)
        })
    };
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(Stop::Refused { code, line }) => return failed(code, line),
        Err(Stop::Crashed) => return failed(1, "cg-agent: the start ended abnormally".to_string()),
    };
    // Item 6: on a console layout each refusal adds why.
    let console = prepared == Prepared::ConsoleLayout;
    let refused = |line: String| {
        failed(
            2,
            if console {
                format!("{line}; {}", migration::DEFAULT_REFUSAL)
            } else {
                line
            },
        )
    };
    let mut config = match read_installed_config(&paths.config, &config_path) {
        Ok(config) => config,
        Err(line) => return refused(line),
    };
    // The installed service runs the secure path alone, at the fixed paths
    // (SPEC-024 §Data contracts §2): no plain HTTP.
    if let Err(line) = check_installed_config(&paths, &config_path, &config) {
        return refused(line);
    }
    // The configured spellings equal the fixed paths but for ASCII case;
    // from here on the service uses the fixed ones alone.
    canonicalize(&mut config, &paths);
    let config_path = paths.config.clone();

    // Item 1: the lock before the file log, so before RUNNING.
    if _instance_lock.is_none() {
        match instance_lock::acquire() {
            LockOutcome::Acquired(lock) => _instance_lock = Some(lock),
            LockOutcome::Unprivileged => {}
            outcome => {
                return failed(
                    outcome.exit_code().unwrap_or(1),
                    outcome.stderr_line().unwrap_or_default(),
                )
            }
        }
    }
    let holds_lock = _instance_lock.is_some();

    let mut log = match log_file::open() {
        Ok(log) => log,
        Err(reason) => return failed(EXIT_SERVICE_LOG, stderr_service_log(&reason)),
    };
    // A write failure that persists stops the service like STOP; nothing
    // here logs, since it runs inside the log's own write.
    log.on_failure(Box::new(|reason| {
        let _ = LOG_FAILURE.set(reason);
        if let Some(shared) = SHARED.get() {
            shared.request_stop(StopCause::LogFailure);
        }
    }));
    if let Err(e) = crate::init_logger_with_writer(&config.log.level, log) {
        return failed(EXIT_SERVICE_LOG, stderr_service_log(&e.to_string()));
    }
    crate::log_agent_starting(&config);
    tracing::info!(component = "service", "running as the Windows service");
    if let Some(given) = &given {
        given.log();
    }

    let _display = if status.running() {
        events.write(&running_entry());
        DisplayState::register(status)
    } else {
        None
    };
    // SPEC-024 Amendment 2026-11-04, item 3: once per start, after RUNNING
    // and before the first round, the trust anchor's custody (code 6); then
    // the identity's, and (SPEC-002 Amendment 2026-10-27) only an absent
    // identity set starts enrollment; an incomplete or insecure one fails
    // closed.
    if let Err(reason) = custody::check(&paths.trust_anchor, Kind::File, &Policy::configuration()) {
        return failed(6, TlsError::ClientConfig(reason).stderr_line());
    }
    let identity_custody = InstalledCustody::system(&paths);
    if let Err(e) = installed_identity::check(&config, &identity_custody) {
        return failed(e.exit_code(), e.stderr_line());
    }
    let identity = {
        let stop_signal = pin!(stop_requested(stop.clone()));
        match identity_rounds_until_stopped(
            || installed_identity::ensure_identity(&config, &config_path, &identity_custody),
            ENROLLMENT_ROUND_WAIT,
            stop_signal,
        )
        .await
        {
            None => return ServiceExit::Clean { undelivered: 0 },
            Some(Err(e)) => return failed(e.exit_code(), e.stderr_line()),
            Some(Ok(identity)) => identity,
        }
    };
    if stop.borrow().is_some() {
        // The stop arrived as the identity step ended: no capture starts.
        stop_requested(stop).await;
        return ServiceExit::Clean { undelivered: 0 };
    }
    crate::log_identity_ready(&identity.agent_id);
    config.agent.id = identity.agent_id.clone();
    // SPEC-024 Amendment 2026-11-30: the service's identity sets, in its
    // custody, for SPEC-025's renewal.
    let sets = crate::identity::sets::IdentitySets::installed(&config, &identity_custody);
    // SPEC-037 §Operational §7: the response channel on its own state, in
    // SYSTEM's custody, the one a key given to this start was written in.
    let response = tokio::task::block_in_place(|| {
        let state = given.map_or_else(
            || State::open(StateFile::installed(&paths)),
            |given| given.state,
        );
        Setup::service(state, Arc::new(InstalledActs::new()))
    });
    let options = crate::SecureOptions {
        sets,
        response,
        power: Arc::clone(&SHARED.get().expect("set before the run").power),
    };
    let outcome = crate::run_secure_with(
        config,
        identity,
        Capture::Platform { holds_lock },
        stop_requested_within(stop.clone()),
        options,
    )
    .await;
    ServiceExit::of_run(outcome, &stop)
}

/// The purge start (SPEC-024 Amendment 2026-11-15, point 4): the lock first,
/// as on the migration's route, held until the purge ends; `START_PENDING`
/// advances with each of its steps; 0 is entry 1001, any other code 1002.
fn purge_start(paths: InstalledPaths) -> ServiceExit {
    let environment = Environment::service(paths, &SERVICE_WATCH);
    let mut _instance_lock = None;
    let mut lock = || match instance_lock::acquire() {
        LockOutcome::Acquired(lock) => {
            _instance_lock = Some(lock);
            Ok(())
        }
        LockOutcome::Unprivileged => Err(Stop::Refused {
            code: 1,
            line: stderr_lock_failed("the purge's token cannot create the lock", 5),
        }),
        outcome => Err(Stop::Refused {
            code: outcome.exit_code().unwrap_or(1),
            line: outcome.stderr_line().unwrap_or_default(),
        }),
    };
    match purge::start(&environment, purge::BOUND, &mut lock) {
        Ok(()) => ServiceExit::Purged,
        Err(Stop::Refused { code, line }) => failed(code, line),
        Err(Stop::Crashed) => failed(super::EXIT_PURGE_LEFT, purge::ABNORMAL.to_string()),
    }
}

/// Item 3 for the configuration: `agent.toml` is read from a handle its
/// custody check passed. Its parents are checked when the file log opens.
/// The error is code 2's line, naming the file and no line of it.
fn read_installed_config(fixed: &Path, config_path: &Path) -> Result<AgentConfig, String> {
    let not_found = || {
        config_error_line(
            config_path,
            &ConfigError::NotFound(config_path.display().to_string()),
        )
    };
    let refused = |reason: String| {
        format!(
            "cg-agent: invalid config {}: {reason}",
            config_path.display()
        )
    };
    let bytes = match custody::read_checked(fixed, &Policy::configuration()) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err(not_found()),
        Err(reason) => return Err(refused(reason)),
    };
    let text =
        String::from_utf8(bytes).map_err(|_| refused("the file is not UTF-8".to_string()))?;
    crate::config::load_from_str(&text).map_err(|e| config_error_line(config_path, &e))
}

/// Put the fixed paths in place of their configured spellings.
fn canonicalize(config: &mut AgentConfig, paths: &InstalledPaths) {
    let text = |path: &Path| path.display().to_string();
    config.server.trust_anchor_path = Some(text(&paths.trust_anchor));
    if let Some(enrollment) = config.enrollment.as_mut() {
        enrollment.cert_path = text(&paths.cert);
        enrollment.key_path = text(&paths.key);
        enrollment.identity_path = text(&paths.identity);
    }
}

fn failed(code: u8, line: String) -> ServiceExit {
    ServiceExit::Failed { code, line }
}

/// A migration's and an adoption's steps keep `START_PENDING` advancing.
struct ServiceWatch;

impl Watch for ServiceWatch {
    fn at(&self, _point: Point) -> Result<(), Injected> {
        if let Some(shared) = SHARED.get() {
            shared.status.progress();
        }
        Ok(())
    }
}

static SERVICE_WATCH: ServiceWatch = ServiceWatch;

/// The status the service reports to the SCM.
struct Status {
    handle: StatusHandle,
    current: Mutex<Current>,
    changed: Condvar,
    stop_requested: AtomicBool,
}

/// The reported status, when its state began and when its checkpoint
/// last advanced.
struct Current {
    status: SERVICE_STATUS,
    since: Instant,
    ticked: Instant,
}

/// The SCM's status handle, which any thread of the service may use.
struct StatusHandle(SERVICE_STATUS_HANDLE);

// SAFETY: a service status handle is usable from any thread of the process.
unsafe impl Send for StatusHandle {}
// SAFETY: as above; SetServiceStatus calls are serialized by `current`.
unsafe impl Sync for StatusHandle {}

impl Status {
    fn new(handle: SERVICE_STATUS_HANDLE) -> Self {
        Status {
            handle: StatusHandle(handle),
            current: Mutex::new(Current {
                status: SERVICE_STATUS {
                    dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                    dwCurrentState: SERVICE_START_PENDING,
                    dwControlsAccepted: 0,
                    dwWin32ExitCode: 0,
                    dwServiceSpecificExitCode: 0,
                    dwCheckPoint: 0,
                    dwWaitHint: 0,
                },
                since: Instant::now(),
                ticked: Instant::now(),
            }),
            changed: Condvar::new(),
            stop_requested: AtomicBool::new(false),
        }
    }

    fn report(&self, status: &SERVICE_STATUS) {
        // SAFETY: the handle RegisterServiceCtrlHandlerExW returned.
        unsafe { SetServiceStatus(self.handle.0, status) };
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Current> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Move to `state`, accepting `accepted`, and report it.
    fn enter(&self, current: &mut Current, state: u32, accepted: u32) {
        let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
        current.status.dwCurrentState = state;
        current.status.dwControlsAccepted = accepted;
        current.status.dwCheckPoint = u32::from(pending);
        current.status.dwWaitHint = if pending { WAIT_HINT_MS } else { 0 };
        current.since = Instant::now();
        current.ticked = current.since;
        self.report(&current.status);
        self.changed.notify_all();
    }

    fn start_pending(&self) {
        let mut current = self.lock();
        self.enter(&mut current, SERVICE_START_PENDING, 0);
    }

    /// A step of a migration or an adoption began: `START_PENDING`'s cap
    /// counts from here.
    fn progress(&self) {
        let mut current = self.lock();
        if current.status.dwCurrentState == SERVICE_START_PENDING {
            current.since = Instant::now();
        }
    }

    /// `RUNNING`, accepting STOP, SHUTDOWN, PRESHUTDOWN and the power events
    /// alone; never after a stop. Whether it was reported.
    fn running(&self) -> bool {
        let mut current = self.lock();
        if current.status.dwCurrentState == SERVICE_START_PENDING
            && !self.stop_requested.load(Ordering::SeqCst)
        {
            self.enter(
                &mut current,
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP
                    | SERVICE_ACCEPT_SHUTDOWN
                    | SERVICE_ACCEPT_PRESHUTDOWN
                    | SERVICE_ACCEPT_POWEREVENT,
            );
            return true;
        }
        false
    }

    /// Called by the control handler: set the flag and wake the status
    /// thread, without taking the lock.
    fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }

    /// `STOPPED`: code 0 after a clean stop, else
    /// `ERROR_SERVICE_SPECIFIC_ERROR` with the cause's code.
    fn stopped(&self, specific: Option<u8>) {
        let mut current = self.lock();
        current.status.dwWin32ExitCode = specific.map_or(0, |_| ERROR_SERVICE_SPECIFIC_ERROR);
        current.status.dwServiceSpecificExitCode = specific.map_or(0, u32::from);
        self.enter(&mut current, SERVICE_STOPPED, 0);
    }

    /// The status thread: report `STOP_PENDING` once a stop is requested,
    /// and advance a pending state's checkpoint every `CHECKPOINT_INTERVAL`
    /// until its cap, until the service has stopped.
    fn tick_while_pending(&self) {
        let mut current = self.lock();
        loop {
            let state = current.status.dwCurrentState;
            if state == SERVICE_STOPPED {
                return;
            }
            if self.stop_requested.load(Ordering::SeqCst)
                && (state == SERVICE_START_PENDING || state == SERVICE_RUNNING)
            {
                self.enter(&mut current, SERVICE_STOP_PENDING, 0);
                continue;
            }
            // The handler sets its flag without the lock, so a wake-up can
            // be missed: the thread also looks every STOP_POLL.
            let (guard, _) = self
                .changed
                .wait_timeout(current, STOP_POLL)
                .unwrap_or_else(|e| e.into_inner());
            current = guard;
            let cap = match current.status.dwCurrentState {
                SERVICE_START_PENDING => START_PENDING_CAP,
                SERVICE_STOP_PENDING => STOP_PENDING_CAP,
                _ => continue,
            };
            if current.ticked.elapsed() >= CHECKPOINT_INTERVAL && current.since.elapsed() < cap {
                current.status.dwCheckPoint += 1;
                current.ticked = Instant::now();
                self.report(&current.status);
            }
        }
    }
}

/// The Application log under the source `CyberGuardAgent` (item 4). An
/// entry it cannot write, because the source did not open or Windows
/// refused it, is a line of the file log (SPEC-024 Amendment 2026-12-24,
/// point 2): the SCM status still carries the outcome.
struct EventLog {
    source: HANDLE,
    /// Why the source did not open; 0 when it did.
    open_error: u32,
}

// SAFETY: an event source handle may be used from any thread; ReportEventW
// is thread-safe.
unsafe impl Send for EventLog {}
// SAFETY: as above.
unsafe impl Sync for EventLog {}

impl EventLog {
    fn open() -> Self {
        Self::open_source(EVENT_SOURCE)
    }

    fn open_source(name: &str) -> Self {
        let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: the local computer and a NUL-terminated source name.
        let source = unsafe { RegisterEventSourceW(std::ptr::null(), name.as_ptr()) };
        let open_error = if source.is_null() {
            // SAFETY: reads the calling thread's last-error value.
            unsafe { GetLastError() }
        } else {
            NO_ERROR
        };
        EventLog { source, open_error }
    }

    fn write(&self, entry: &Entry) {
        if let Err(code) = self.report(entry) {
            tracing::warn!(
                event_id = entry.id,
                win32_code = code,
                "Application log entry not written"
            );
        }
    }

    /// Hand `entry` to Windows; else the Win32 code.
    fn report(&self, entry: &Entry) -> Result<(), u32> {
        if self.source.is_null() {
            return Err(self.open_error);
        }
        let text: Vec<u16> = entry
            .text
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let strings = [text.as_ptr()];
        let kind = if entry.error {
            EVENTLOG_ERROR_TYPE
        } else {
            EVENTLOG_INFORMATION_TYPE
        };
        // SAFETY: one NUL-terminated string that outlives the call; no SID,
        // no binary data.
        let written = unsafe {
            ReportEventW(
                self.source,
                kind,
                0,
                entry.id,
                std::ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            )
        };
        if written == 0 {
            // SAFETY: reads the calling thread's last-error value.
            return Err(unsafe { GetLastError() });
        }
        Ok(())
    }
}

impl Drop for EventLog {
    fn drop(&mut self) {
        if !self.source.is_null() {
            // SAFETY: the handle RegisterEventSourceW returned, closed once.
            unsafe { DeregisterEventSource(self.source) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SPEC-024 install_ac_018 (Amendments 2026-12-24 and 2026-12-25): the
    /// control handler tells the three stops apart, and no other control stops
    /// the service.
    #[test]
    fn install_ac_018_each_control_has_its_own_cause() {
        assert_eq!(stop_cause(SERVICE_CONTROL_STOP), Some(StopCause::Stop));
        assert_eq!(
            stop_cause(SERVICE_CONTROL_SHUTDOWN),
            Some(StopCause::Shutdown)
        );
        assert_eq!(
            stop_cause(SERVICE_CONTROL_PRESHUTDOWN),
            Some(StopCause::Preshutdown)
        );
        assert_eq!(stop_cause(SERVICE_CONTROL_INTERROGATE), None);
        assert_eq!(stop_cause(SERVICE_CONTROL_POWEREVENT), None);
    }

    /// SPEC-036 silent_ac_016: what the handler makes of each power event
    /// Windows can give. No test sends the computer to sleep; what each event
    /// then does is `tests/silent_ac_016_suspend.rs`'s and
    /// `tests/silent_ac_016_display.rs`'s.
    #[test]
    fn silent_ac_016_each_power_event_is_read_for_what_it_says() {
        use windows_sys::Win32::System::SystemServices::GUID_MONITOR_POWER_ON;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            PBT_APMBATTERYLOW, PBT_APMPOWERSTATUSCHANGE,
        };

        // SAFETY: an event of these types comes with no data.
        let plain = |event_type| unsafe { power_event(event_type, std::ptr::null()) };
        assert_eq!(plain(PBT_APMSUSPEND), Some(PowerEvent::Suspend));
        for resume in [
            PBT_APMRESUMEAUTOMATIC,
            PBT_APMRESUMESUSPEND,
            PBT_APMRESUMECRITICAL,
        ] {
            assert_eq!(plain(resume), Some(PowerEvent::Resume));
        }
        for other in [PBT_APMPOWERSTATUSCHANGE, PBT_APMBATTERYLOW] {
            assert_eq!(plain(other), None);
        }
        assert_eq!(plain(PBT_POWERSETTINGCHANGE), None, "without its data");

        /// The structure as Windows gives it, four bytes of data behind it.
        #[repr(C)]
        struct Setting {
            guid: windows_sys::core::GUID,
            length: u32,
            data: [u8; 4],
        }
        let setting = |guid, length, state: u32| {
            let setting = Setting {
                guid,
                length,
                data: state.to_ne_bytes(),
            };
            // SAFETY: laid out as POWERBROADCAST_SETTING with its data, and
            // alive for the call.
            unsafe { power_event(PBT_POWERSETTINGCHANGE, std::ptr::from_ref(&setting).cast()) }
        };
        for (state, event) in [
            (0, Some(PowerEvent::DisplayOff)),
            (1, Some(PowerEvent::DisplayOn)),
            (2, Some(PowerEvent::DisplayOn)),
            (3, None),
        ] {
            assert_eq!(setting(GUID_CONSOLE_DISPLAY_STATE, 4, state), event);
        }
        assert_eq!(setting(GUID_MONITOR_POWER_ON, 4, 0), None, "another one");
        assert_eq!(setting(GUID_CONSOLE_DISPLAY_STATE, 1, 0), None, "cut short");
    }

    /// SPEC-024 install_ac_019 (Amendment 2026-12-24): an entry whose source
    /// did not open leaves one `warn` line with its id and the code that
    /// opening the source gave, and its caller goes on.
    #[test]
    fn install_ac_019_an_entry_not_written_leaves_a_warning() {
        // Windows keeps this source's name for itself.
        let events = EventLog::open_source("Security");
        assert!(events.source.is_null(), "the source does not open");
        assert_ne!(events.open_error, NO_ERROR, "and says why");
        let ((), lines) = crate::test_log::capture(|| events.write(&running_entry()));
        assert_eq!(lines.len(), 1, "one line: {lines:#?}");
        assert_eq!(lines[0]["level"], "WARN");
        let fields = &lines[0]["fields"];
        assert_eq!(fields["message"], "Application log entry not written");
        assert_eq!(fields["event_id"], running_entry().id);
        assert_eq!(fields["win32_code"], events.open_error);
    }
}
