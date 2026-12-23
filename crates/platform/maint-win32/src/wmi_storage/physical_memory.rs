//! Safe read-only Win32_PhysicalMemory model label query for desktop hardware summaries.

use super::com_helpers::{connect_wmi_namespace, get_prop_str, init_com_security_guard};
use windows::Win32::System::Wmi::{
    IWbemClassObject, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
};
use windows::core::BSTR;

/// Return the installed memory module manufacturer/part labels, deduplicated and bounded.
///
/// Returns `None` when WMI is unavailable or exposes no usable model strings.
#[must_use]
pub fn query_memory_hardware_name() -> Option<String> {
    let _com = init_com_security_guard()?;
    let service = connect_wmi_namespace("root\\cimv2").ok()?;
    let mut labels: Vec<String> = Vec::new();
    // SAFETY: scoped read-only WMI enumeration with bounded loop and valid BSTR values.
    unsafe {
        let language = BSTR::from("WQL");
        let query = BSTR::from("SELECT Manufacturer, PartNumber FROM Win32_PhysicalMemory");
        let enumerator = service
            .ExecQuery(
                &language,
                &query,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .ok()?;
        loop {
            let mut objects: [Option<IWbemClassObject>; 1] = [None];
            let mut returned = 0u32;
            if enumerator
                .Next(
                    crate::constants::WMI_NEXT_TIMEOUT_MS,
                    &mut objects,
                    &mut returned,
                )
                .is_err()
                || returned == 0
            {
                break;
            }
            let Some(object) = &objects[0] else {
                break;
            };
            let manufacturer = get_prop_str(object, "Manufacturer").trim().to_owned();
            let part = get_prop_str(object, "PartNumber").trim().to_owned();
            let label = match (manufacturer.is_empty(), part.is_empty()) {
                (true, true) => continue,
                (true, false) => part,
                (false, true) => manufacturer,
                (false, false)
                    if part
                        .to_ascii_lowercase()
                        .contains(&manufacturer.to_ascii_lowercase()) =>
                {
                    part
                }
                (false, false) => format!("{manufacturer} {part}"),
            };
            if !labels
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&label))
            {
                labels.push(label);
            }
            if labels.len() >= 3 {
                break;
            }
        }
    }
    (!labels.is_empty()).then(|| labels.join(" / "))
}
