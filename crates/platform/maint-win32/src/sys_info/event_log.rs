use serde::Serialize;
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogSample {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub level: u32,
    pub time_created: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReliabilityEventSummary {
    pub lookback_hours: u32,
    pub defender_threat_count: usize,
    pub app_crash_count: usize,
    pub kernel_power_count: usize,
    pub whea_error_count: usize,
    pub samples: Vec<EventLogSample>,
}

fn xml_attr_or_tag(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let Some(pos) = xml.find(&open) else {
        return String::new();
    };
    let rest = &xml[pos + open.len()..];
    if let Some(gt) = rest.find('>') {
        let end_tag = format!("</{tag}>");
        if let Some(close) = rest[gt + 1..].find(&end_tag) {
            return rest[gt + 1..gt + 1 + close].trim().to_owned();
        }
    }
    String::new()
}

fn xml_attr_val(xml: &str, element: &str, attr: &str) -> String {
    let open = format!("<{element}");
    let Some(pos) = xml.find(&open) else {
        return String::new();
    };
    let tail = &xml[pos..];
    let Some(gt) = tail.find('>') else {
        return String::new();
    };
    let header = &tail[..gt];
    for quote in ['\'', '"'] {
        let pat = format!("{attr}={quote}");
        if let Some(p) = header.find(&pat) {
            let s = &header[p + pat.len()..];
            if let Some(e) = s.find(quote) {
                return s[..e].to_owned();
            }
        }
    }
    String::new()
}

fn query_channel_events_xml(channel: &str, xpath: &str, limit: usize) -> Vec<String> {
    let mut w_ch: Vec<u16> = channel.encode_utf16().collect();
    w_ch.push(0);
    let mut w_q: Vec<u16> = xpath.encode_utf16().collect();
    w_q.push(0);

    // SAFETY: NUL-terminated UTF-16 channel and XPath query strings.
    let h_query = unsafe {
        EvtQuery(
            0,
            w_ch.as_ptr(),
            w_q.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if h_query == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut batch = [0isize; 16];
    let mut buf = maint_core::global_u16_scratch_pool().acquire();
    if buf.len() < 8192 {
        buf.resize(8192, 0);
    }
    while out.len() < limit {
        let want = (limit - out.len()).min(batch.len()) as u32;
        let mut returned = 0u32;
        // SAFETY: valid `h_query` handle and properly sized output slice.
        let ok = unsafe { EvtNext(h_query, want, batch.as_mut_ptr(), 400, 0, &mut returned) };
        if ok == 0 || returned == 0 {
            break;
        }
        for &h_ev in batch.iter().take(returned as usize) {
            if h_ev != 0 {
                let mut used = 0u32;
                let mut prop_cnt = 0u32;
                // SAFETY: renders UTF-16 event XML into `buf` (ignoring truncated events cleanly).
                let r_ok = unsafe {
                    EvtRender(
                        0,
                        h_ev,
                        EvtRenderEventXml,
                        (buf.len() * 2) as u32,
                        buf.as_mut_ptr().cast(),
                        &mut used,
                        &mut prop_cnt,
                    )
                };
                if r_ok != 0 && used >= 2 {
                    let units = ((used as usize) / 2).min(buf.len());
                    let s = String::from_utf16_lossy(&buf[..units]);
                    out.push(s.trim_end_matches('\0').to_owned());
                }
                // SAFETY: closes event handle yielded by `EvtNext`.
                unsafe {
                    let _ = EvtClose(h_ev);
                }
            }
        }
    }
    // SAFETY: closes `h_query` handle opened by `EvtQuery`.
    unsafe {
        let _ = EvtClose(h_query);
    }
    out
}

/// Parameterized Windows EventLog query descriptor for `query_system_events_with`.
#[derive(Debug, Clone)]
pub struct EventChannelQuerySpec<'a> {
    pub tag: &'a str,
    pub channel: &'a str,
    pub query_xpath: String,
}

/// Native Win32 EventLog reliability & Defender threat detector (`C1` + crash/reboot diagnostics) without spawning PowerShell.
#[must_use]
pub fn query_recent_system_events(
    lookback_hours: u32,
    max_samples: usize,
) -> ReliabilityEventSummary {
    let hrs = lookback_hours.clamp(1, 24 * 30);
    let ms_window = u64::from(hrs) * 3_600_000;
    let specs = [
        EventChannelQuerySpec {
            tag: "Defender",
            channel: "Microsoft-Windows-Windows Defender/Operational",
            query_xpath: format!(
                "*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
            ),
        },
        EventChannelQuerySpec {
            tag: "Application",
            channel: "Application",
            query_xpath: format!(
                "*[System[Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
            ),
        },
        EventChannelQuerySpec {
            tag: "System",
            channel: "System",
            query_xpath: format!(
                "*[System[((Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (Level=1 or Level=2))) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
            ),
        },
    ];
    query_system_events_with(&specs, lookback_hours, max_samples)
}

/// Query arbitrary Windows EventLog channels/XPath predicates safely with bounded sampling and redaction.
#[must_use]
pub fn query_system_events_with(
    specs: &[EventChannelQuerySpec<'_>],
    lookback_hours: u32,
    max_samples: usize,
) -> ReliabilityEventSummary {
    let hrs = lookback_hours.clamp(1, 24 * 30);
    let mut sum = ReliabilityEventSummary {
        lookback_hours: hrs,
        ..Default::default()
    };

    for spec in specs {
        let xmls = query_channel_events_xml(
            spec.channel,
            &spec.query_xpath,
            crate::constants::EVENTLOG_PER_CHANNEL_LIMIT,
        );
        for xml in xmls {
            let ev_id = xml_attr_or_tag(&xml, "EventID").parse::<u32>().unwrap_or(0);
            let lvl = xml_attr_or_tag(&xml, "Level").parse::<u32>().unwrap_or(0);
            let provider = xml_attr_val(&xml, "Provider", "Name");
            let time_created = xml_attr_val(&xml, "TimeCreated", "SystemTime");
            match spec.tag {
                "Defender" => sum.defender_threat_count += 1,
                "Application" => sum.app_crash_count += 1,
                "System" => {
                    if provider.contains("WHEA") {
                        sum.whea_error_count += 1;
                    } else {
                        sum.kernel_power_count += 1;
                    }
                }
                _ => {}
            }
            if sum.samples.len() < max_samples {
                let raw_data = xml_attr_or_tag(&xml, "EventData");
                let cleaned: String = raw_data
                    .split('<')
                    .filter_map(|seg| seg.split_once('>').map(|(_, body)| body.trim()))
                    .filter(|s| !s.is_empty())
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" | ");
                let redacted = maint_core::redact_text(&cleaned);
                let preview = if redacted.chars().count() > 160 {
                    format!("{}...", redacted.chars().take(157).collect::<String>())
                } else {
                    redacted
                };
                sum.samples.push(EventLogSample {
                    channel: spec.tag.to_owned(),
                    provider,
                    event_id: ev_id,
                    level: lvl,
                    time_created,
                    summary: preview,
                });
            }
        }
    }
    sum
}
