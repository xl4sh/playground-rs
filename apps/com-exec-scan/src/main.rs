use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::thread;
use std::time::Duration;

use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, MouseButton,
    MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Text};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Terminal;
use serde::Deserialize;
use windows::core::{IUnknown, PCWSTR, Result as WinResult};
use windows::Win32::Foundation::BOOL;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
    CLSIDFromString,
};
use windows::Win32::Security::{
    GetAce, GetSecurityDescriptorDacl, IsValidSecurityDescriptor, IsWellKnownSid,
    ACCESS_ALLOWED_ACE, ACL, PSECURITY_DESCRIPTOR, PSID, WinAnonymousSid,
    WinAuthenticatedUserSid, WinInteractiveSid, WinNetworkSid, WinWorldSid,
};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::{RegKey, RegValue};
use wmi::WMIConnection;

#[derive(Debug, Clone)]
struct AppIdInfo {
    app_name: String,
    matched_sids: String,
    matched_perm: String,
    identity: String,
}

#[derive(Debug, Clone)]
struct ScanResult {
    app_id: String,
    clsid: String,
    app_name: String,
    identity: String,
    server_type: String,
    matched_sids: String,
    matched_perm: String,
    file_path: String,
    trace_executable_name: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
struct ProcessInfo {
    name: Option<String>,
    command_line: Option<String>,
    process_id: Option<u32>,
    creation_date: Option<String>,
}

fn main() -> anyhow::Result<()> {
    println!("[*] scanning...");
    let results = scan_registry()?;

    if results.is_empty() {
        println!("[!] no matching DCOM targets found.");
        return Ok(());
    }

    let selected = match prompt_selection_tui(results)? {
        Some(selected) => selected,
        None => {
            println!("[!] selection cancelled.");
            return Ok(());
        }
    };

    println!("\n[+] target selected: {}", selected.app_name);
    println!("[*] calling CoCreateInstance... (CLSID: {})", selected.clsid);

    let hr = trigger_com_object(&selected.clsid);
    if hr.is_ok() {
        println!("[+] object creation succeeded.\n");
        thread::sleep(Duration::from_millis(500));

        match trace_pid(&selected)? {
            Some((proc_name, pid)) => {
                println!("==========================================");
                println!("Runtime trace result");
                println!(" - Process Name : {proc_name}");
                println!(" - Process ID   : {pid}");
                println!(" - Identity     : {}", selected.identity);
                println!("==========================================");
            }
            None => {
                println!(
                    "[!] object was instantiated, but no matching live PID was found \
                     (it may have already exited or may be in-proc)."
                );
            }
        }
    } else {
        let code = hr.unwrap_err().code().0 as u32;
        println!("[-] CoCreateInstance failed (HRESULT: 0x{code:08X})");
        println!("    (permission issue, missing session, or system protection)");
    }

    Ok(())
}

fn scan_registry() -> anyhow::Result<Vec<ScanResult>> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let app_id_base = hklm.open_subkey("SOFTWARE\\Classes\\AppID")?;
    let clsid_base = hklm.open_subkey("SOFTWARE\\Classes\\CLSID")?;

    let mut vulnerable_app_ids = std::collections::HashMap::<String, AppIdInfo>::new();

    for app_id in app_id_base.enum_keys().flatten() {
        let Ok(key) = app_id_base.open_subkey(&app_id) else {
            continue;
        };

        let launch_permission = key.get_raw_value("LaunchPermission").ok();
        let Some(launch_permission) = launch_permission else {
            continue;
        };

        let Some((matched, perm)) = scan_launch_permission(&launch_permission) else {
            continue;
        };

        let app_name = key
            .get_value::<String, _>("")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Unknown".to_string());

        let run_as = key.get_value::<String, _>("RunAs").ok();
        let local_service = key.get_value::<String, _>("LocalService").ok();
        let identity = if let Some(run_as) = run_as {
            if run_as == "Interactive User" {
                "Interactive User".to_string()
            } else {
                format!("User: {run_as}")
            }
        } else if let Some(local_service) = local_service {
            format!("Service: {local_service}")
        } else {
            "Launching User".to_string()
        };

        vulnerable_app_ids.insert(
            app_id.to_ascii_lowercase(),
            AppIdInfo {
                app_name,
                matched_sids: matched.join(","),
                matched_perm: perm,
                identity,
            },
        );
    }

    let mut results = Vec::new();
    for clsid in clsid_base.enum_keys().flatten() {
        let Ok(key) = clsid_base.open_subkey(&clsid) else {
            continue;
        };

        let app_id = key.get_value::<String, _>("AppID").ok();
        let Some(app_id) = app_id else {
            continue;
        };

        let normalized_app_id = app_id.to_ascii_lowercase();
        let Some(info) = vulnerable_app_ids.get(&normalized_app_id) else {
            continue;
        };

        let resolved_path = resolve_server_path(&hklm, &app_id_base, &key, &app_id);

        results.push(ScanResult {
            app_id,
            clsid,
            app_name: info.app_name.clone(),
            identity: info.identity.clone(),
            server_type: resolved_path.server_type.label().to_string(),
            matched_sids: info.matched_sids.clone(),
            matched_perm: info.matched_perm.clone(),
            file_path: resolved_path.display,
            trace_executable_name: resolved_path.trace_executable_name,
        });
    }

    results.sort_by(|a, b| a.app_name.cmp(&b.app_name).then(a.clsid.cmp(&b.clsid)));
    Ok(results)
}

fn scan_launch_permission(value: &RegValue) -> Option<(Vec<String>, String)> {
    let descriptor = PSECURITY_DESCRIPTOR(value.bytes.as_ptr() as *mut c_void);

    unsafe {
        if !IsValidSecurityDescriptor(descriptor).as_bool() {
            return None;
        }
    }

    let mut dacl_present = BOOL(0);
    let mut dacl_defaulted = BOOL(0);
    let mut dacl_ptr: *mut ACL = std::ptr::null_mut();

    unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &mut dacl_present,
            &mut dacl_ptr,
            &mut dacl_defaulted,
        )
        .ok()?;
    }

    if !dacl_present.as_bool() || dacl_ptr.is_null() {
        return None;
    }

    let ace_count = unsafe { (*dacl_ptr).AceCount as u32 };
    let mut matched = Vec::new();
    let mut perm = None::<String>;

    for index in 0..ace_count {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        unsafe {
            GetAce(dacl_ptr as *const ACL, index, &mut ace_ptr).ok()?;
        }

        let allowed_ace = ace_ptr as *const ACCESS_ALLOWED_ACE;
        let ace_header = unsafe { (*allowed_ace).Header };
        if ace_header.AceType != 0 {
            continue;
        }

        let sid = unsafe { PSID(std::ptr::addr_of!((*allowed_ace).SidStart) as *mut c_void) };
        let Some(alias) = well_known_sid_alias(sid) else {
            continue;
        };

        matched.push(alias.to_string());
        perm.get_or_insert_with(|| format!("0x{:X}", unsafe { (*allowed_ace).Mask }));
    }

    if matched.is_empty() {
        return None;
    }

    matched.sort();
    matched.dedup();
    Some((matched, perm.unwrap_or_default()))
}

fn open_default_subkey_value(key: &RegKey, child: &str) -> Option<String> {
    let child = key.open_subkey(child).ok()?;
    child.get_value("").ok()
}

#[derive(Debug, Clone)]
struct ResolvedServerPath {
    display: String,
    trace_executable_name: Option<String>,
    server_type: ServerType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerType {
    LocalExe,
    InprocDll,
    Service,
    DllSurrogate,
    Unknown,
}

impl ServerType {
    fn label(self) -> &'static str {
        match self {
            Self::LocalExe => "Local EXE",
            Self::InprocDll => "Inproc DLL",
            Self::Service => "Service",
            Self::DllSurrogate => "DllSurrogate",
            Self::Unknown => "Unknown",
        }
    }
}

fn resolve_server_path(
    hklm: &RegKey,
    app_id_base: &RegKey,
    clsid_key: &RegKey,
    app_id: &str,
) -> ResolvedServerPath {
    if let Some(local_server) = open_default_subkey_value(clsid_key, "LocalServer32") {
        return ResolvedServerPath {
            trace_executable_name: extract_executable_name(&local_server),
            display: local_server,
            server_type: ServerType::LocalExe,
        };
    }

    let inproc_server = open_default_subkey_value(clsid_key, "InprocServer32");

    if let Ok(app_id_key) = app_id_base.open_subkey(app_id) {
        if let Some(local_service) = read_string_value(&app_id_key, "LocalService") {
            if let Some(service_path) = resolve_service_path(hklm, &local_service) {
                return service_path;
            }
        }

        if let Some(inproc_server) = inproc_server.as_deref() {
            if let Some(dll_surrogate) = read_string_value(&app_id_key, "DllSurrogate") {
                let surrogate = if dll_surrogate.trim().is_empty() {
                    "dllhost.exe".to_string()
                } else {
                    dll_surrogate
                };

                return ResolvedServerPath {
                    display: format!(
                        "{surrogate} /Processid:{app_id} [InprocServer32={inproc_server}]"
                    ),
                    trace_executable_name: None,
                    server_type: ServerType::DllSurrogate,
                };
            }
        }
    }

    if let Some(inproc_server) = inproc_server {
        return ResolvedServerPath {
            display: inproc_server,
            trace_executable_name: None,
            server_type: ServerType::InprocDll,
        };
    }

    ResolvedServerPath {
        display: "No File Path Found".to_string(),
        trace_executable_name: None,
        server_type: ServerType::Unknown,
    }
}

fn resolve_service_path(hklm: &RegKey, service_name: &str) -> Option<ResolvedServerPath> {
    let service_key = hklm
        .open_subkey(format!(
            "SYSTEM\\CurrentControlSet\\Services\\{service_name}"
        ))
        .ok()?;

    let image_path = read_string_value(&service_key, "ImagePath");
    let service_dll = read_nested_string_value(&service_key, "Parameters", "ServiceDll")
        .or_else(|| read_nested_string_value(&service_key, "ServiceParameters", "ServiceDll"))
        .or_else(|| read_string_value(&service_key, "ServiceDll"));

    let display = match (image_path.as_deref(), service_dll.as_deref()) {
        (Some(image_path), Some(service_dll)) => {
            format!("{image_path} [Service={service_name}, ServiceDll={service_dll}]")
        }
        (Some(image_path), None) => format!("{image_path} [Service={service_name}]"),
        (None, Some(service_dll)) => {
            format!("ServiceDll={service_dll} [Service={service_name}]")
        }
        (None, None) => return None,
    };

    let trace_executable_name = image_path
        .as_deref()
        .and_then(extract_executable_name)
        .filter(|name| !name.eq_ignore_ascii_case("svchost.exe"));

    Some(ResolvedServerPath {
        display,
        trace_executable_name,
        server_type: ServerType::Service,
    })
}

fn read_string_value(key: &RegKey, value_name: &str) -> Option<String> {
    key.get_value::<String, _>(value_name).ok()
}

fn read_nested_string_value(key: &RegKey, child: &str, value_name: &str) -> Option<String> {
    let child = key.open_subkey(child).ok()?;
    child.get_value::<String, _>(value_name).ok()
}

fn extract_executable_name(path_or_command: &str) -> Option<String> {
    let trimmed = path_or_command.trim();
    if trimmed.is_empty() {
        return None;
    }

    let command = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or_default()
    } else {
        trimmed.split_whitespace().next().unwrap_or_default()
    };

    if command.is_empty() {
        return None;
    }

    Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.to_string())
}

fn prompt_selection_tui(results: Vec<ScanResult>) -> anyhow::Result<Option<ScanResult>> {
    let mut terminal = setup_terminal()?;
    let mut app = SelectionApp::new(results);
    let selected = run_selection_loop(&mut terminal, &mut app);
    restore_terminal(&mut terminal)?;
    selected
}

fn trigger_com_object(clsid: &str) -> WinResult<IUnknown> {
    let _com = ComGuard::new()?;
    let clsid_w = to_utf16_null_terminated(clsid);

    unsafe {
        let parsed = CLSIDFromString(PCWSTR(clsid_w.as_ptr()))?;
        CoCreateInstance(&parsed, None, CLSCTX_ALL)
    }
}

fn trace_pid(selected: &ScanResult) -> anyhow::Result<Option<(String, u32)>> {
    let wmi = WMIConnection::new()?;
    let processes: Vec<ProcessInfo> = wmi.raw_query(
        "SELECT Name, CommandLine, ProcessId, CreationDate FROM Win32_Process",
    )?;

    if let Some(proc) = processes.iter().find(|proc| {
        proc.name.as_deref() == Some("dllhost.exe")
            && proc
                .command_line
                .as_deref()
                .map(|line| line.contains(&selected.app_id))
                .unwrap_or(false)
    }) {
        if let Some(pid) = proc.process_id {
            return Ok(Some(("dllhost.exe (COM Surrogate)".to_string(), pid)));
        }
    }

    let exe_name = selected.trace_executable_name.as_deref();

    let Some(exe_name) = exe_name else {
        return Ok(None);
    };

    let latest = processes
        .into_iter()
        .filter(|proc| proc.name.as_deref() == Some(exe_name))
        .filter_map(|proc| {
            let pid = proc.process_id?;
            Some((
                proc.creation_date.unwrap_or_default(),
                proc.name.unwrap_or_else(|| exe_name.to_string()),
                pid,
            ))
        })
        .max_by(|a, b| a.0.cmp(&b.0));

    Ok(latest.map(|(_, name, pid)| (name, pid)))
}

struct ComGuard;

impl ComGuard {
    fn new() -> WinResult<Self> {
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        }
        Ok(Self)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

fn to_utf16_null_terminated(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn well_known_sid_alias(sid: PSID) -> Option<&'static str> {
    unsafe {
        if IsWellKnownSid(sid, WinWorldSid).as_bool() {
            return Some("WD");
        }
        if IsWellKnownSid(sid, WinAuthenticatedUserSid).as_bool() {
            return Some("AU");
        }
        if IsWellKnownSid(sid, WinAnonymousSid).as_bool() {
            return Some("AN");
        }
        if IsWellKnownSid(sid, WinInteractiveSid).as_bool() {
            return Some("IU");
        }
        if IsWellKnownSid(sid, WinNetworkSid).as_bool() {
            return Some("NU");
        }
    }

    None
}

struct SelectionApp {
    items: Vec<ScanResult>,
    filtered_indices: Vec<usize>,
    state: TableState,
    search_query: String,
    search_mode: bool,
    sort_column: SortColumn,
    sort_descending: bool,
    show_details: bool,
    column_mode: bool,
    last_visible_rows: usize,
    last_header_cells: Vec<HeaderCellHitbox>,
    last_table_area: Rect,
    columns: Vec<ColumnConfig>,
}

impl SelectionApp {
    fn new(items: Vec<ScanResult>) -> Self {
        let mut app = Self {
            items,
            filtered_indices: Vec::new(),
            state: TableState::default(),
            search_query: String::new(),
            search_mode: false,
            sort_column: SortColumn::AppName,
            sort_descending: false,
            show_details: false,
            column_mode: false,
            last_visible_rows: 1,
            last_header_cells: Vec::new(),
            last_table_area: Rect::default(),
            columns: default_columns(),
        };
        app.refresh_filter();
        app
    }

    fn next(&mut self) {
        if self.filtered_indices.is_empty() {
            return;
        }

        let index = self.state.selected().unwrap_or(0);
        let next = if index + 1 >= self.filtered_indices.len() {
            0
        } else {
            index + 1
        };
        self.state.select(Some(next));
    }

    fn previous(&mut self) {
        if self.filtered_indices.is_empty() {
            return;
        }

        let index = self.state.selected().unwrap_or(0);
        let previous = if index == 0 {
            self.filtered_indices.len() - 1
        } else {
            index - 1
        };
        self.state.select(Some(previous));
    }

    fn selected(&self) -> Option<&ScanResult> {
        let selected = self.state.selected()?;
        let item_index = *self.filtered_indices.get(selected)?;
        self.items.get(item_index)
    }

    fn filtered_items(&self) -> impl Iterator<Item = &ScanResult> {
        self.filtered_indices
            .iter()
            .filter_map(|index| self.items.get(*index))
    }

    fn enter_search_mode(&mut self) {
        self.search_mode = true;
    }

    fn exit_search_mode(&mut self) {
        self.search_mode = false;
    }

    fn clear_search(&mut self) {
        self.search_query.clear();
        self.refresh_filter();
    }

    fn push_search_char(&mut self, ch: char) {
        self.search_query.push(ch);
        self.refresh_filter();
    }

    fn pop_search_char(&mut self) {
        self.search_query.pop();
        self.refresh_filter();
    }

    fn refresh_filter(&mut self) {
        let selected_clsid = self.selected().map(|item| item.clsid.clone());
        let query = self.search_query.trim().to_ascii_lowercase();
        self.filtered_indices = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| query.is_empty() || item.matches_query(&query))
            .map(|(index, _)| index)
            .collect();

        self.filtered_indices.sort_by(|left, right| {
            let left_item = &self.items[*left];
            let right_item = &self.items[*right];
            self.sort_column.compare(left_item, right_item)
        });

        if self.sort_descending {
            self.filtered_indices.reverse();
        }

        if self.filtered_indices.is_empty() {
            self.state.select(None);
        } else {
            let selected = selected_clsid.and_then(|clsid| {
                self.filtered_indices.iter().position(|index| self.items[*index].clsid == clsid)
            });
            let selected = selected.unwrap_or(0).min(self.filtered_indices.len() - 1);
            self.state.select(Some(selected));
        }
    }

    fn set_sort_column(&mut self, column: SortColumn) {
        if self.sort_column == column {
            self.sort_descending = !self.sort_descending;
        } else {
            self.sort_column = column;
            self.sort_descending = false;
        }
        self.refresh_filter();
    }

    fn toggle_details(&mut self) {
        self.show_details = !self.show_details;
    }

    fn toggle_column_mode(&mut self) {
        self.column_mode = !self.column_mode;
    }

    fn exit_column_mode(&mut self) {
        self.column_mode = false;
    }

    fn page_up(&mut self) {
        if self.filtered_indices.is_empty() {
            return;
        }

        let amount = self.last_visible_rows.max(1);
        let index = self.state.selected().unwrap_or(0);
        self.state.select(Some(index.saturating_sub(amount)));
    }

    fn page_down(&mut self) {
        if self.filtered_indices.is_empty() {
            return;
        }

        let amount = self.last_visible_rows.max(1);
        let index = self.state.selected().unwrap_or(0);
        let next = (index + amount).min(self.filtered_indices.len().saturating_sub(1));
        self.state.select(Some(next));
    }

    fn go_home(&mut self) {
        if self.filtered_indices.is_empty() {
            self.state.select(None);
        } else {
            self.state.select(Some(0));
        }
    }

    fn go_end(&mut self) {
        if self.filtered_indices.is_empty() {
            self.state.select(None);
        } else {
            self.state
                .select(Some(self.filtered_indices.len().saturating_sub(1)));
        }
    }

    fn set_selected_row(&mut self, row_index: usize) {
        if self.filtered_indices.is_empty() {
            self.state.select(None);
            return;
        }

        self.state
            .select(Some(row_index.min(self.filtered_indices.len().saturating_sub(1))));
    }

    fn visible_columns(&self) -> Vec<ColumnConfig> {
        self.columns
            .iter()
            .filter(|column| column.visible)
            .cloned()
            .collect()
    }

    fn toggle_column_by_key(&mut self, key: char) {
        let visible_count = self.columns.iter().filter(|column| column.visible).count();
        let Some(index) = self.columns.iter().position(|column| column.hotkey == key) else {
            return;
        };

        if self.columns[index].visible && visible_count == 1 {
            return;
        }

        self.columns[index].visible = !self.columns[index].visible;
    }
}

impl ScanResult {
    fn matches_query(&self, query: &str) -> bool {
        [
            self.app_name.as_str(),
            self.app_id.as_str(),
            self.clsid.as_str(),
            self.identity.as_str(),
            self.server_type.as_str(),
            self.file_path.as_str(),
            self.matched_sids.as_str(),
            self.matched_perm.as_str(),
        ]
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(query))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    AppName,
    Identity,
    Type,
    Clsid,
    AppId,
    FilePath,
}

#[derive(Debug, Clone, Copy)]
struct HeaderCellHitbox {
    column: SortColumn,
    rect: Rect,
}

#[derive(Debug, Clone)]
struct ColumnConfig {
    hotkey: char,
    label: &'static str,
    weight: u32,
    visible: bool,
    sort_column: SortColumn,
}

impl SortColumn {
    fn compare(&self, left: &ScanResult, right: &ScanResult) -> std::cmp::Ordering {
        match self {
            Self::AppName => left
                .app_name
                .cmp(&right.app_name)
                .then(left.clsid.cmp(&right.clsid)),
            Self::Identity => left
                .identity
                .cmp(&right.identity)
                .then(left.app_name.cmp(&right.app_name))
                .then(left.clsid.cmp(&right.clsid)),
            Self::Type => left
                .server_type
                .cmp(&right.server_type)
                .then(left.app_name.cmp(&right.app_name))
                .then(left.clsid.cmp(&right.clsid)),
            Self::Clsid => left.clsid.cmp(&right.clsid),
            Self::AppId => left
                .app_id
                .cmp(&right.app_id)
                .then(left.clsid.cmp(&right.clsid)),
            Self::FilePath => left
                .file_path
                .cmp(&right.file_path)
                .then(left.app_name.cmp(&right.app_name))
                .then(left.clsid.cmp(&right.clsid)),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::AppName => "App Name",
            Self::Identity => "Identity",
            Self::Type => "Type",
            Self::Clsid => "CLSID",
            Self::AppId => "AppID",
            Self::FilePath => "File Path",
        }
    }
}

fn default_columns() -> Vec<ColumnConfig> {
    vec![
        ColumnConfig {
            hotkey: '1',
            label: "App Name",
            weight: 18,
            visible: true,
            sort_column: SortColumn::AppName,
        },
        ColumnConfig {
            hotkey: '2',
            label: "Identity",
            weight: 15,
            visible: true,
            sort_column: SortColumn::Identity,
        },
        ColumnConfig {
            hotkey: '3',
            label: "Type",
            weight: 12,
            visible: true,
            sort_column: SortColumn::Type,
        },
        ColumnConfig {
            hotkey: '4',
            label: "CLSID",
            weight: 22,
            visible: true,
            sort_column: SortColumn::Clsid,
        },
        ColumnConfig {
            hotkey: '5',
            label: "AppID",
            weight: 13,
            visible: true,
            sort_column: SortColumn::AppId,
        },
        ColumnConfig {
            hotkey: '6',
            label: "Path",
            weight: 20,
            visible: true,
            sort_column: SortColumn::FilePath,
        },
    ]
}

fn setup_terminal() -> anyhow::Result<Terminal<CrosstermBackend<io::Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    Ok(Terminal::new(backend)?)
}

fn restore_terminal(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
) -> anyhow::Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;
    Ok(())
}

fn run_selection_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut SelectionApp,
) -> anyhow::Result<Option<ScanResult>> {
    loop {
        terminal.draw(|frame| draw_selection_ui(frame, app))?;

        if !event::poll(Duration::from_millis(100))? {
            continue;
        }

        match event::read()? {
            Event::Key(key) => {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                if app.search_mode {
                    match key.code {
                        KeyCode::Esc => {
                            app.clear_search();
                            app.exit_search_mode();
                        }
                        KeyCode::Enter => app.exit_search_mode(),
                        KeyCode::Backspace => app.pop_search_char(),
                        KeyCode::Char(ch) => app.push_search_char(ch),
                        _ => {}
                    }
                    continue;
                }

                if app.column_mode {
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('c') => app.exit_column_mode(),
                        KeyCode::Char(ch) => app.toggle_column_by_key(ch),
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('/') => app.enter_search_mode(),
                    KeyCode::Char('c') => app.toggle_column_mode(),
                    KeyCode::Char('1') => app.set_sort_column(SortColumn::AppName),
                    KeyCode::Char('2') => app.set_sort_column(SortColumn::Identity),
                    KeyCode::Char('3') => app.set_sort_column(SortColumn::Type),
                    KeyCode::Char('4') => app.set_sort_column(SortColumn::Clsid),
                    KeyCode::Char('5') => app.set_sort_column(SortColumn::AppId),
                    KeyCode::Char('6') => app.set_sort_column(SortColumn::FilePath),
                    KeyCode::Up | KeyCode::Char('k') => app.previous(),
                    KeyCode::Down | KeyCode::Char('j') => app.next(),
                    KeyCode::Home => app.go_home(),
                    KeyCode::End => app.go_end(),
                    KeyCode::PageUp => app.page_up(),
                    KeyCode::PageDown => app.page_down(),
                    KeyCode::Enter => app.toggle_details(),
                    KeyCode::Char(' ') => return Ok(app.selected().cloned()),
                    KeyCode::Esc | KeyCode::Char('q') => return Ok(None),
                    _ => {}
                }
            }
            Event::Mouse(mouse) => {
                if mouse.kind == MouseEventKind::Down(MouseButton::Left) {
                    if let Some(column) = app
                        .last_header_cells
                        .iter()
                        .find(|cell| rect_contains(cell.rect, mouse.column, mouse.row))
                        .map(|cell| cell.column)
                    {
                        app.set_sort_column(column);
                        continue;
                    }

                    if let Some(row_index) = row_index_from_mouse(app, mouse.column, mouse.row) {
                        app.set_selected_row(row_index);
                    }
                }
            }
            _ => {}
        }
    }
}

fn draw_selection_ui(frame: &mut ratatui::Frame<'_>, app: &mut SelectionApp) {
    let area = frame.area();
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0)])
        .split(area);

    let search_title = if app.search_mode {
        "Search (/ typing, Enter finish, Esc clear)"
    } else if app.column_mode {
        "Columns (1-6 toggle, c/Esc finish)"
    } else {
        "Search (/ start, 1-6 sort, c columns, Enter details, Space run)"
    };

    let search = Paragraph::new(app.search_query.as_str())
        .block(Block::default().title(search_title).borders(Borders::ALL))
        .style(if app.search_mode {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default()
        });

    frame.render_widget(search, layout[0]);

    if app.search_mode {
        let cursor_x = layout[0]
            .x
            .saturating_add(app.search_query.chars().count() as u16 + 1);
        let cursor_y = layout[0].y.saturating_add(1);
        frame.set_cursor_position((cursor_x, cursor_y));
    }

    if app.show_details {
        draw_with_details(frame, app, layout[1]);
    } else {
        draw_with_help_below(frame, app, layout[1]);
    }
}

fn draw_with_help_below(frame: &mut ratatui::Frame<'_>, app: &mut SelectionApp, area: ratatui::layout::Rect) {
    let content = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(7)])
        .split(area);

    render_results_table(frame, app, content[0]);

    let help = if app.filtered_indices.is_empty() {
        Text::from(vec![
            Line::from("No results match the current search."),
            Line::from("Search: App Name / Identity / Type / CLSID / AppID / Path"),
            Line::from("Sort: 1 Name, 2 Identity, 3 Type, 4 CLSID, 5 AppID, 6 Path"),
        ])
    } else if app.column_mode {
        Text::from(
            app.columns
                .iter()
                .map(|column| {
                    Line::from(format!(
                        "{} [{}] {}",
                        column.hotkey,
                        if column.visible { "x" } else { " " },
                        column.label
                    ))
                })
                .collect::<Vec<_>>(),
        )
    } else {
        Text::from(vec![
            Line::from("Enter: details   Space: run   / : search   c: columns"),
            Line::from("1-6: sort columns   q/Esc: quit"),
            Line::from("Tip: open details if you want the full path and metadata."),
        ])
    };

    let help = Paragraph::new(help)
        .block(Block::default().title("Help").borders(Borders::ALL))
        .wrap(Wrap { trim: false });

    frame.render_widget(help, content[1]);
}

fn draw_with_details(frame: &mut ratatui::Frame<'_>, app: &mut SelectionApp, area: ratatui::layout::Rect) {
    let content = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(area);

    render_results_table(frame, app, content[0]);

    let details = if let Some(selected) = app.selected() {
        Text::from(vec![
            Line::from(format!("App Name : {}", selected.app_name)),
            Line::from(format!("AppID    : {}", selected.app_id)),
            Line::from(format!("CLSID    : {}", selected.clsid)),
            Line::from(format!("Identity : {}", selected.identity)),
            Line::from(format!("Type     : {}", selected.server_type)),
            Line::from(format!("SIDs     : {}", selected.matched_sids)),
            Line::from(format!("Perm     : {}", selected.matched_perm)),
            Line::from(format!(
                "Sort     : {} ({})",
                app.sort_column.label(),
                if app.sort_descending { "desc" } else { "asc" }
            )),
            Line::from(""),
            Line::from("File Path"),
            Line::from(selected.file_path.clone()),
        ])
    } else {
        Text::from("No selection")
    };

    let details = Paragraph::new(details)
        .block(Block::default().title("Details").borders(Borders::ALL))
        .wrap(Wrap { trim: false });

    frame.render_widget(details, content[1]);
}

fn render_results_table(
    frame: &mut ratatui::Frame<'_>,
    app: &mut SelectionApp,
    area: ratatui::layout::Rect,
) {
    app.last_table_area = area;
    app.last_visible_rows = area.height.saturating_sub(4) as usize;

    let visible_columns = app.visible_columns();
    let total_weight = visible_columns
        .iter()
        .map(|column| column.weight)
        .sum::<u32>()
        .max(1);
    let column_constraints = visible_columns
        .iter()
        .map(|column| Constraint::Ratio(column.weight, total_weight))
        .collect::<Vec<_>>();

    let header_area = Rect::new(
        area.x.saturating_add(1),
        area.y.saturating_add(1),
        area.width.saturating_sub(2),
        1,
    );
    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(&column_constraints)
        .split(header_area);
    app.last_header_cells = visible_columns
        .iter()
        .zip(header_chunks.iter())
        .map(|(column, rect)| HeaderCellHitbox {
            column: column.sort_column,
            rect: *rect,
        })
        .collect();
    
    let rows = app
        .filtered_items()
        .map(|item| {
            Row::new(
                visible_columns
                    .iter()
                    .map(|column| match column.sort_column {
                        SortColumn::AppName => Cell::from(item.app_name.clone()),
                        SortColumn::Identity => Cell::from(item.identity.clone()),
                        SortColumn::Type => Cell::from(item.server_type.clone()),
                        SortColumn::Clsid => Cell::from(item.clsid.clone()),
                        SortColumn::AppId => Cell::from(item.app_id.clone()),
                        SortColumn::FilePath => Cell::from(item.file_path.clone()),
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();

    let sort_arrow = if app.sort_descending { "desc" } else { "asc" };
    let table = Table::new(
        rows,
        column_constraints.clone(),
    )
        .header(
            Row::new(
                visible_columns
                    .iter()
                    .map(|column| {
                        header_label(
                            &column.hotkey.to_string(),
                            column.label,
                            app.sort_column == column.sort_column,
                            app.sort_descending,
                        )
                    })
                    .collect::<Vec<_>>(),
            )
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        )
        .block(
            Block::default()
                .title(format!(
                    "DCOM Targets ({}/{} shown, sort={} {}, c=columns, Enter details, Space run, q/Esc cancel)",
                    app.filtered_indices.len(),
                    app.items.len(),
                    app.sort_column.label(),
                    sort_arrow,
                ))
                .borders(Borders::ALL),
        )
        .row_highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        )
        .highlight_symbol(">> ");

    frame.render_stateful_widget(table, area, &mut app.state);
}

fn header_label(key: &str, label: &str, active: bool, descending: bool) -> Cell<'static> {
    let suffix = if active {
        if descending { " v" } else { " ^" }
    } else {
        ""
    };
    Cell::from(format!("{key}:{label}{suffix}"))
}

fn rect_contains(rect: Rect, column: u16, row: u16) -> bool {
    column >= rect.x
        && column < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

fn row_index_from_mouse(app: &SelectionApp, column: u16, row: u16) -> Option<usize> {
    let area = app.last_table_area;
    if area.width < 3 || area.height < 5 {
        return None;
    }

    let inner_x = area.x.saturating_add(1);
    let inner_y = area.y.saturating_add(2);
    let inner_width = area.width.saturating_sub(2);
    let visible_rows = app.last_visible_rows as u16;

    if column < inner_x || column >= inner_x.saturating_add(inner_width) {
        return None;
    }
    if row < inner_y || row >= inner_y.saturating_add(visible_rows) {
        return None;
    }

    let offset = app.state.offset();
    let clicked_row = (row - inner_y) as usize + offset;
    if clicked_row < app.filtered_indices.len() {
        Some(clicked_row)
    } else {
        None
    }
}
