//! Lightweight Task Scheduler metadata & trigger bindings over raw `windows-sys` COM vtables.
//! Used directly by `maintd-user` without pulling the heavy `windows` COM codegen crates,
//! and shared by `maint-win32::tasks` when `win32-tasks` is enabled.

use maint_core::error::{MaintError, Result};
use std::collections::HashMap;
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{
    SYSTEMTIME, SysAllocStringLen, SysFreeString, SysStringLen, VARIANT_BOOL, VARIANT_TRUE,
};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Variant::{VARIANT, VariantTimeToSystemTime};
use windows_sys::core::{BSTR, GUID, HRESULT, IUnknown_Vtbl};

const CLSID_TASK_SCHEDULER: GUID = GUID::from_u128(0x0f87369f_a4e5_4cfc_bd3e_73e6154572dd);
const IID_ITASK_SERVICE: GUID = GUID::from_u128(0x2faba4c7_4da9_4013_9697_20cc3fd40f85);
const RPC_E_CHANGED_MODE_I32: i32 = 0x8001_0106_u32 as i32;
const E_POINTER_U32: u32 = 0x8000_4003;
const HRESULT_PATH_NOT_FOUND_U32: u32 = 0x8007_0003;

const TASK_STATE_DISABLED_VAL: i32 = 1;
const TASK_STATE_QUEUED_VAL: i32 = 2;
const TASK_STATE_READY_VAL: i32 = 3;
const TASK_STATE_RUNNING_VAL: i32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskRunState {
    Unknown,
    Disabled,
    Queued,
    Ready,
    Running,
}

#[derive(Debug, Clone)]
pub struct ScheduledTaskInfo {
    pub uri: String,
    pub name: String,
    pub enabled: bool,
    pub highest_run_level: bool,
    pub state: TaskRunState,
    pub last_run_time: Option<String>,
    pub next_run_time: Option<String>,
    pub last_task_result: Option<i32>,
    pub missed_runs: Option<u32>,
    pub exec_command: Option<String>,
    pub exec_arguments: Option<String>,
}

#[inline]
const fn map_task_state_raw(st: i32) -> TaskRunState {
    match st {
        TASK_STATE_DISABLED_VAL => TaskRunState::Disabled,
        TASK_STATE_QUEUED_VAL => TaskRunState::Queued,
        TASK_STATE_READY_VAL => TaskRunState::Ready,
        TASK_STATE_RUNNING_VAL => TaskRunState::Running,
        _ => TaskRunState::Unknown,
    }
}

/// Convert a COM OLE Automation `DATE` (`f64` local timestamp) to RFC3339, filtering Task Scheduler
/// "never ran" sentinel dates (`<= 1900-01-01` and COM variant zero-epoch sentinel `1999-11-30`).
#[must_use]
pub fn ole_date_to_rfc3339(ole_days: f64) -> Option<String> {
    if !ole_days.is_finite() || ole_days <= 2.0 {
        return None;
    }
    let mut st = SYSTEMTIME::default();
    // SAFETY: `st` is an initialized stack out-struct and `VariantTimeToSystemTime` returns 0 on error.
    let ok = unsafe { VariantTimeToSystemTime(ole_days, &mut st) };
    if ok == 0 || st.wYear <= 1900 || (st.wYear == 1999 && st.wMonth == 11 && st.wDay == 30) {
        return None;
    }
    let bias_min = crate::tz_lookup::query_current_tz_utc_bias_minutes().unwrap_or(0);
    maint_core::format_local_rfc3339_from_civil(
        i32::from(st.wYear),
        u32::from(st.wMonth),
        u32::from(st.wDay),
        u32::from(st.wHour),
        u32::from(st.wMinute),
        u32::from(st.wSecond),
        bias_min,
    )
}

pub(crate) fn split_task_path(raw: &str) -> (&str, &str) {
    let trimmed = raw.trim();
    if let Some(pos) = trimmed.rfind('\\') {
        let dir = &trimmed[..pos];
        let leaf = &trimmed[pos + 1..];
        (if dir.is_empty() { "\\" } else { dir }, leaf)
    } else {
        ("\\", trimmed)
    }
}

/// Resolve the effective merged template list (`specs` + `custom_specs` merged by `task_path`).
#[must_use]
pub fn resolve_catalog_templates(
    policy: &maint_core::config::Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
) -> Vec<maint_core::config::ScheduledTaskTemplateSpec> {
    let mut templates = if policy.tasks_catalog.specs.is_empty() {
        maint_core::config::TasksCatalogCfg::default().specs
    } else {
        policy.tasks_catalog.specs.clone()
    };
    for custom in &policy.tasks_catalog.custom_specs {
        let cpath = custom.task_path.trim();
        if cpath.is_empty() {
            continue;
        }
        if let Some(pos) = templates
            .iter()
            .position(|t| t.task_path.trim().eq_ignore_ascii_case(cpath))
        {
            templates[pos] = custom.clone();
        } else {
            templates.push(custom.clone());
        }
    }
    for tpl in &mut templates {
        let binding = tpl.path_binding.or_else(|| {
            if tpl.id == maint_core::config::catalog::TASK_ID_RUNTIME_GOVERNOR {
                Some(maint_core::config::TaskPathBinding::UserDaemon)
            } else if tpl.id == maint_core::config::catalog::TASK_ID_PROXY_SUPERVISOR {
                Some(maint_core::config::TaskPathBinding::ProxySupervisor)
            } else {
                None
            }
        });
        match binding {
            Some(maint_core::config::TaskPathBinding::UserDaemon) => {
                tpl.task_path = policy
                    .daemon_schedule
                    .resolved_user_daemon_task_name()
                    .to_owned();
            }
            Some(maint_core::config::TaskPathBinding::ProxySupervisor) => {
                tpl.task_path = net_profile.resolved_supervisor_task_name().to_owned();
            }
            None => {}
        }
    }
    templates
}

#[repr(C)]
struct IDispatchVtbl {
    base: IUnknown_Vtbl,
    get_type_info_count: usize,
    get_type_info: usize,
    get_ids_of_names: usize,
    invoke: usize,
}

#[repr(C)]
struct ITaskServiceVtbl {
    base: IDispatchVtbl,
    get_folder: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HRESULT,
    get_running_tasks: usize,
    new_task: usize,
    connect: unsafe extern "system" fn(*mut c_void, VARIANT, VARIANT, VARIANT, VARIANT) -> HRESULT,
}

#[repr(C)]
struct ITaskFolderVtbl {
    base: IDispatchVtbl,
    name: usize,
    path: usize,
    get_folder: usize,
    get_folders: usize,
    create_folder: usize,
    delete_folder: usize,
    get_task: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IRegisteredTaskVtbl {
    base: IDispatchVtbl,
    name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    path: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    enabled: unsafe extern "system" fn(*mut c_void, *mut VARIANT_BOOL) -> HRESULT,
    set_enabled: usize,
    run: unsafe extern "system" fn(*mut c_void, VARIANT, *mut *mut c_void) -> HRESULT,
    run_ex: usize,
    get_instances: usize,
    last_run_time: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT,
    last_task_result: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    number_of_missed_runs: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    next_run_time: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT,
}

struct SysComGuard(bool);

impl SysComGuard {
    fn init_multithreaded() -> Result<Self> {
        // SAFETY: initializes multithreaded COM apartment on current thread (`COINIT_MULTITHREADED`); `Drop` calls `CoUninitialize` only if `hr >= 0`.
        let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) };
        if hr < 0 && hr != RPC_E_CHANGED_MODE_I32 {
            return Err(MaintError::Win32 {
                api: "CoInitializeEx",
                code: hr as u32,
                detail: "TaskScheduler COM init failed".to_owned(),
            });
        }
        Ok(Self(hr >= 0))
    }
}

impl Drop for SysComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: pairs successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

struct ComPtr(std::ptr::NonNull<c_void>);

impl ComPtr {
    #[inline]
    fn from_raw(raw: *mut c_void) -> Option<Self> {
        std::ptr::NonNull::new(raw).map(Self)
    }

    #[inline]
    const fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }

    /// Borrow the COM interface primary vtable after verifying slot & vtable pointer alignment and non-nullness.
    ///
    /// # Safety
    /// Caller must guarantee `self.0` points to a live COM object whose primary vtable matches layout `V`.
    #[inline]
    unsafe fn vtable<V>(&self) -> Option<&V> {
        let obj_ptr = self.0.as_ptr() as *const *const V;
        if !obj_ptr.is_aligned() {
            return None;
        }
        // SAFETY: `obj_ptr` is non-null and aligned; COM objects store the vtable pointer at offset 0.
        let vtbl_ptr = unsafe { *obj_ptr };
        if vtbl_ptr.is_null() || !vtbl_ptr.is_aligned() {
            return None;
        }
        // SAFETY: `vtbl_ptr` is verified non-null and aligned for static vtable `V`.
        Some(unsafe { &*vtbl_ptr })
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null `IUnknown`-derived COM pointer owned by `ComPtr`.
        if let Some(vtbl) = unsafe { self.vtable::<IUnknown_Vtbl>() } {
            // SAFETY: `Release` decrements the refcount of this owned COM pointer exactly once.
            unsafe { (vtbl.Release)(self.0.as_ptr()) };
        }
    }
}

struct OwnedBstr(BSTR);

impl OwnedBstr {
    fn from_str(s: &str) -> Self {
        let utf16: Vec<u16> = s.encode_utf16().collect();
        let len = u32::try_from(utf16.len()).unwrap_or(u32::MAX);
        // SAFETY: `utf16` stays alive for `SysAllocStringLen`, allocating a NUL-terminated COM BSTR.
        let ptr = unsafe { SysAllocStringLen(utf16.as_ptr(), len) };
        Self(ptr)
    }

    #[inline]
    fn as_abi(&self) -> *mut c_void {
        self.0 as *mut c_void
    }

    fn into_string_and_free(b: BSTR) -> String {
        if b.is_null() {
            return String::new();
        }
        // SAFETY: `b` is a valid COM BSTR returned by callee (`SysStringLen` measures UTF-16 code units).
        let out = unsafe {
            let len = SysStringLen(b) as usize;
            let slice = std::slice::from_raw_parts(b, len);
            String::from_utf16_lossy(slice)
        };
        // SAFETY: frees COM-allocated BSTR exactly once.
        unsafe { SysFreeString(b) };
        out
    }
}

impl Drop for OwnedBstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owns `BSTR` allocated by `SysAllocStringLen`.
            unsafe { SysFreeString(self.0) };
        }
    }
}

fn connect_task_service_lite() -> Result<(SysComGuard, ComPtr)> {
    let guard = SysComGuard::init_multithreaded()?;
    let mut raw_svc: *mut c_void = std::ptr::null_mut();
    // SAFETY: local in-proc COM creation for documented `CLSID_TASK_SCHEDULER` / `IID_ITASK_SERVICE`.
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_TASK_SCHEDULER,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ITASK_SERVICE,
            &mut raw_svc,
        )
    };
    let Some(svc) = (if hr >= 0 {
        ComPtr::from_raw(raw_svc)
    } else {
        None
    }) else {
        return Err(MaintError::Win32 {
            api: "CoCreateInstance(TaskScheduler)",
            code: hr as u32,
            detail: format!("HRESULT 0x{:08X}", hr as u32),
        });
    };
    let empty = VARIANT::default();
    // SAFETY: `svc` is a live `ITaskService` COM object returned by `CoCreateInstance`.
    let Some(vtbl) = (unsafe { svc.vtable::<ITaskServiceVtbl>() }) else {
        return Err(MaintError::Win32 {
            api: "ITaskService::Connect",
            code: E_POINTER_U32,
            detail: "null or misaligned COM vtable".to_owned(),
        });
    };
    // SAFETY: `svc.as_ptr()` matches `ITaskServiceVtbl`; empty `VARIANT` connects to local host.
    let conn_hr = unsafe { (vtbl.connect)(svc.as_ptr(), empty, empty, empty, empty) };
    if conn_hr < 0 {
        return Err(MaintError::Win32 {
            api: "ITaskService::Connect",
            code: conn_hr as u32,
            detail: format!("HRESULT 0x{:08X}", conn_hr as u32),
        });
    }
    Ok((guard, svc))
}

fn get_task_folder_lite(svc: &ComPtr, dir: &str) -> Option<ComPtr> {
    let b_dir = OwnedBstr::from_str(dir);
    let mut raw_folder: *mut c_void = std::ptr::null_mut();
    // SAFETY: `svc` is a valid `ITaskService` COM interface pointer.
    let vtbl = unsafe { svc.vtable::<ITaskServiceVtbl>() }?;
    // SAFETY: `svc.as_ptr()` is valid `ITaskService` and `b_dir` is a valid COM BSTR.
    let hr = unsafe { (vtbl.get_folder)(svc.as_ptr(), b_dir.as_abi(), &mut raw_folder) };
    if hr >= 0 {
        ComPtr::from_raw(raw_folder)
    } else {
        None
    }
}

fn get_task_in_folder_lite(folder: &ComPtr, leaf: &str) -> std::result::Result<ComPtr, HRESULT> {
    let b_leaf = OwnedBstr::from_str(leaf);
    let mut raw_task: *mut c_void = std::ptr::null_mut();
    // SAFETY: `folder` is a valid `ITaskFolder` COM interface pointer.
    let Some(vtbl) = (unsafe { folder.vtable::<ITaskFolderVtbl>() }) else {
        return Err(E_POINTER_U32 as HRESULT);
    };
    // SAFETY: `folder.as_ptr()` is valid `ITaskFolder` and `b_leaf` is a valid COM BSTR.
    let hr = unsafe { (vtbl.get_task)(folder.as_ptr(), b_leaf.as_abi(), &mut raw_task) };
    if hr >= 0 {
        ComPtr::from_raw(raw_task).ok_or(E_POINTER_U32 as HRESULT)
    } else {
        Err(hr)
    }
}

fn extract_task_info_lite(task: &ComPtr) -> Option<ScheduledTaskInfo> {
    // SAFETY: `task` is a valid `IRegisteredTask` COM interface pointer.
    let vtbl = unsafe { task.vtable::<IRegisteredTaskVtbl>() }?;
    let raw_task = task.as_ptr();
    // SAFETY: `raw_task` matches `IRegisteredTaskVtbl` and receives initialized out-parameters.
    unsafe {
        let mut b_name: BSTR = std::ptr::null();
        let name = if (vtbl.name)(raw_task, &mut b_name) >= 0 {
            OwnedBstr::into_string_and_free(b_name)
        } else {
            String::new()
        };
        let mut b_path: BSTR = std::ptr::null();
        let uri = if (vtbl.path)(raw_task, &mut b_path) >= 0 {
            OwnedBstr::into_string_and_free(b_path)
        } else {
            name.clone()
        };
        if uri.is_empty() {
            return None;
        }
        let mut vb_enabled: VARIANT_BOOL = 0;
        let enabled = (vtbl.enabled)(raw_task, &mut vb_enabled) >= 0 && vb_enabled == VARIANT_TRUE;
        let mut raw_state: i32 = 0;
        let state = if (vtbl.state)(raw_task, &mut raw_state) >= 0 {
            map_task_state_raw(raw_state)
        } else {
            TaskRunState::Unknown
        };
        let mut last_ole: f64 = 0.0;
        let last_run_time = if (vtbl.last_run_time)(raw_task, &mut last_ole) >= 0 {
            ole_date_to_rfc3339(last_ole)
        } else {
            None
        };
        let mut next_ole: f64 = 0.0;
        let next_run_time = if (vtbl.next_run_time)(raw_task, &mut next_ole) >= 0 {
            ole_date_to_rfc3339(next_ole)
        } else {
            None
        };
        let mut rc: i32 = 0;
        let last_task_result = ((vtbl.last_task_result)(raw_task, &mut rc) >= 0).then_some(rc);
        let mut missed: i32 = 0;
        let missed_runs = if (vtbl.number_of_missed_runs)(raw_task, &mut missed) >= 0 {
            u32::try_from(missed).ok()
        } else {
            None
        };
        Some(ScheduledTaskInfo {
            uri,
            name,
            enabled,
            highest_run_level: false,
            state,
            last_run_time,
            next_run_time,
            last_task_result,
            missed_runs,
            exec_command: None,
            exec_arguments: None,
        })
    }
}

/// Lightweight batch scheduled-task probe over ONE COM session without pulling the `windows` crate.
pub fn query_tasks_batch(
    task_paths: &[&str],
    _read_xml: bool,
) -> Result<Vec<Option<ScheduledTaskInfo>>> {
    if task_paths.is_empty() {
        return Ok(Vec::new());
    }
    let (_guard, svc) = connect_task_service_lite()?;
    let mut folder_cache: HashMap<String, Option<ComPtr>> = HashMap::new();
    let mut out = Vec::with_capacity(task_paths.len());
    for &raw_path in task_paths {
        let (dir, leaf) = split_task_path(raw_path);
        let dir_key = dir.to_ascii_lowercase();
        let folder_opt = folder_cache
            .entry(dir_key)
            .or_insert_with(|| get_task_folder_lite(&svc, dir));
        let Some(ref folder) = *folder_opt else {
            out.push(None);
            continue;
        };
        let info = get_task_in_folder_lite(folder, leaf)
            .ok()
            .and_then(|t| extract_task_info_lite(&t));
        out.push(info);
    }
    Ok(out)
}

/// Lightweight scheduled-task trigger (`IRegisteredTask::Run`) without pulling the `windows` crate.
pub fn run_scheduled_task(task_path: &str) -> Result<()> {
    let (_guard, svc) = connect_task_service_lite()?;
    let (dir, leaf) = split_task_path(task_path);
    let folder = get_task_folder_lite(&svc, dir).ok_or_else(|| MaintError::Win32 {
        api: "ITaskService::GetFolder",
        code: HRESULT_PATH_NOT_FOUND_U32,
        detail: dir.to_owned(),
    })?;
    let task = get_task_in_folder_lite(&folder, leaf).map_err(|hr| MaintError::Win32 {
        api: "ITaskFolder::GetTask",
        code: hr as u32,
        detail: task_path.to_owned(),
    })?;
    let empty = VARIANT::default();
    let mut running: *mut c_void = std::ptr::null_mut();
    // SAFETY: `task` is a live `IRegisteredTask` COM interface pointer.
    let Some(vtbl) = (unsafe { task.vtable::<IRegisteredTaskVtbl>() }) else {
        return Err(MaintError::Win32 {
            api: "IRegisteredTask::Run",
            code: E_POINTER_U32,
            detail: "null or misaligned COM vtable".to_owned(),
        });
    };
    // SAFETY: `task.as_ptr()` is valid `IRegisteredTask` and `empty` passes empty parameter variant to `Run`.
    let hr = unsafe { (vtbl.run)(task.as_ptr(), empty, &mut running) };
    let _drop_running = ComPtr::from_raw(running);
    if hr < 0 {
        return Err(MaintError::Win32 {
            api: "IRegisteredTask::Run",
            code: hr as u32,
            detail: format!("{task_path}: HRESULT 0x{:08X}", hr as u32),
        });
    }
    Ok(())
}
