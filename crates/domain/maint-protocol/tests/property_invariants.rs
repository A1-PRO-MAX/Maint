//! Zero-dependency randomized property-based invariant tests for `maint-protocol`.

use maint_protocol::{
    AuditMetricBag, CompareOp, DeclarativeConstraintRule, bound_mcp_response_payload,
    evaluate_declarative_rule, paginate_mcp_array,
};
use serde_json::{Value, json};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

#[test]
fn prop_bound_mcp_response_payload_enforces_ceiling_and_valid_json() {
    let mut rng = SplitMix64::new(0xA11C_E001);
    for _ in 0..128 {
        let arr_len = 5 + rng.gen_range(260);
        let items: Vec<Value> = (0..arr_len)
            .map(|i| json!({ "idx": i, "blob": "x".repeat(16 + rng.gen_range(48)) }))
            .collect();
        let payload = json!({
            "ok": true,
            "items": items,
            "nested": { "rows": vec!["payload-row"; 10 + rng.gen_range(80)] }
        });
        let max_bytes = 512 + rng.gen_range(4096);
        let (bounded, _truncated) =
            bound_mcp_response_payload(payload, max_bytes, Some("maint://reports/logs"));
        let serialized = serde_json::to_string(&bounded);
        assert!(serialized.is_ok(), "bounded payload must serialize cleanly");
        if let Ok(text) = serialized {
            assert!(
                text.len() <= max_bytes,
                "bounded payload {} exceeded ceiling {max_bytes}",
                text.len()
            );
        }
    }
}

#[test]
fn prop_paginate_mcp_array_covers_every_element_exactly_once() {
    let mut rng = SplitMix64::new(0xA11C_E002);
    for _ in 0..256 {
        let total = rng.gen_range(65);
        let page_size = 1 + rng.gen_range(20);
        let input: Vec<Value> = (0..total).map(|i| json!(i)).collect();
        let full = Value::Array(input.clone());

        let mut collected: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut guard_steps = 0usize;
        loop {
            guard_steps += 1;
            assert!(guard_steps <= total + 2, "pagination did not terminate");
            let res = paginate_mcp_array(full.clone(), cursor.as_deref(), page_size);
            assert!(res.is_ok(), "pagination failed: {res:?}");
            let Ok((Value::Array(page), next)) = res else {
                break;
            };
            assert!(page.len() <= page_size);
            collected.extend(page);
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(collected, input);
    }
}

#[test]
fn prop_declarative_rule_eval_matches_compare_op_semantics() {
    let mut rng = SplitMix64::new(0xA11C_E003);
    let ops = [
        CompareOp::Lt,
        CompareOp::Lte,
        CompareOp::Gt,
        CompareOp::Gte,
        CompareOp::Eq,
        CompareOp::Ne,
    ];
    for _ in 0..256 {
        let actual = (rng.gen_range(200) as f64) - 100.0;
        let thresh = (rng.gen_range(200) as f64) - 100.0;
        let op = ops[rng.gen_range(ops.len())];
        let mut bag = AuditMetricBag::default();
        bag.insert("probe.val", actual);
        let rule = DeclarativeConstraintRule {
            id: "CON-PROP-1".to_owned(),
            metric_key: "probe.val".to_owned(),
            op,
            warn_threshold: None,
            fail_threshold: thresh,
            severity: "S2_MEDIUM".to_owned(),
            action_tier: "T0_READONLY".to_owned(),
            remediation_op_id: None,
            description: String::new(),
        };
        let eval = evaluate_declarative_rule(&bag, &rule);
        assert!(eval.is_some());
        if let Some((pass, sev, _)) = eval {
            assert_eq!(pass, op.eval(actual, thresh));
            assert_eq!(sev.is_none(), pass);
        }
    }
}
