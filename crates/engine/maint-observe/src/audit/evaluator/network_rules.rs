use serde_json::Value;

#[doc(hidden)]
pub fn evaluate_network_constraints<F>(nv_val: &Value, mut emit: F)
where
    F: FnMut(&str, bool, Option<&str>, String),
{
    let hygiene_ok = nv_val
        .pointer("/proxyHygiene/ok")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let hygiene_issues: Vec<&str> = nv_val
        .pointer("/proxyHygiene/issues")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let tz_conflict_active = nv_val
        .pointer("/toolchainTzProbe/baselineOverrideActive")
        .and_then(Value::as_bool)
        == Some(true)
        && nv_val
            .pointer("/toolchainTzProbe/conflictDetected")
            .and_then(Value::as_bool)
            == Some(true);
    let tz_reasons: Vec<&str> = if tz_conflict_active {
        nv_val
            .pointer("/toolchainTzProbe/conflictReasons")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let tz_ok = !tz_conflict_active;
    if nv_val.get("quickHygieneOnly").and_then(Value::as_bool) == Some(true) {
        let detail = if hygiene_ok && tz_ok {
            "proxyHygiene=OK (scope=Quick)".to_owned()
        } else if !hygiene_ok && !tz_ok {
            format!(
                "proxyHygiene=[{}] tzConflict=[{}] (scope=Quick)",
                hygiene_issues.join(", "),
                tz_reasons.join(", ")
            )
        } else if !tz_ok {
            format!(
                "proxyHygiene=OK tzConflict=[{}] (scope=Quick)",
                tz_reasons.join(", ")
            )
        } else {
            format!("proxyHygiene=[{}] (scope=Quick)", hygiene_issues.join(", "))
        };
        emit(
            "network.proxy_supervision",
            hygiene_ok && tz_ok,
            None,
            detail,
        );
        return;
    }
    if nv_val.get("skipped").and_then(Value::as_bool) == Some(true) {
        let reason = nv_val
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("network profile disabled or ports.json missing");
        for id in [
            "network.port_bands_disjoint",
            "network.port_exclusions_clear",
            "network.loopback_binding",
        ] {
            emit(id, true, None, format!("SKIPPED: {reason}"));
        }
        if hygiene_ok && tz_ok {
            emit(
                "network.proxy_supervision",
                true,
                None,
                format!("SKIPPED: {reason} (proxyHygiene=OK)"),
            );
        } else {
            emit(
                "network.proxy_supervision",
                false,
                None,
                format!(
                    "proxyHygiene=[{}] tzConflict=[{}] ({reason})",
                    hygiene_issues.join(", "),
                    tz_reasons.join(", ")
                ),
            );
        }
        return;
    }

    let checks_arr = nv_val
        .pointer("/verifyPorts/checks")
        .and_then(Value::as_array);
    let mut port_plan_ok = nv_val
        .pointer("/verifyPorts/failedCount")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        == 0;
    let mut excl_ok = true;
    if let Some(items) = checks_arr {
        let mut non_excl_ok = true;
        for item in items {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let ok = item.get("ok").and_then(Value::as_bool).unwrap_or(true);
            if name.contains("excluded range") || name.contains("clear of exclusions") {
                excl_ok &= ok;
            } else {
                non_excl_ok &= ok;
            }
        }
        port_plan_ok = non_excl_ok;
    }
    emit(
        "network.port_bands_disjoint",
        port_plan_ok,
        None,
        format!("verifyPorts={port_plan_ok}"),
    );
    emit(
        "network.port_exclusions_clear",
        excl_ok,
        None,
        format!("excludedPortRangesClear={excl_ok}"),
    );
    let wild_ok = nv_val
        .get("wildcardViolations")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    emit(
        "network.loopback_binding",
        wild_ok,
        None,
        format!("wildcardViolationsEmpty={wild_ok}"),
    );
    let proxy_on = nv_val
        .get("proxyOnline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let bridge_expected = nv_val
        .get("proxyBridgeExpected")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let pb_ok = !bridge_expected
        || !proxy_on
        || (nv_val
            .get("supervisorMutexAlive")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && nv_val
                .get("winDivertRunning")
                .and_then(Value::as_bool)
                .unwrap_or(false));
    let tz_suffix = if tz_ok {
        String::new()
    } else {
        format!(" tzConflict=[{}]", tz_reasons.join(", "))
    };
    let detail = if hygiene_ok {
        format!(
            "upstreamProxy={proxy_on} bridgeExpected={bridge_expected} supervisorAlive={} winDivert={} proxyHygiene=OK{tz_suffix}",
            nv_val["supervisorMutexAlive"], nv_val["winDivertRunning"]
        )
    } else {
        format!(
            "upstreamProxy={proxy_on} bridgeExpected={bridge_expected} supervisorAlive={} winDivert={} proxyHygiene=[{}]{tz_suffix}",
            nv_val["supervisorMutexAlive"],
            nv_val["winDivertRunning"],
            hygiene_issues.join(", ")
        )
    };
    emit(
        "network.proxy_supervision",
        pb_ok && hygiene_ok && tz_ok,
        None,
        detail,
    );
}
