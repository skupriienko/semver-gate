#![forbid(unsafe_code)]

//! Pure safe Rust $O(N)$ UTF-8 scanner for Python & C-ABI contract telemetry.

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SourceTelemetry {
    pub bytes: usize,
    pub lines: usize,
    pub py_defs: usize,
    pub py_classes: usize,
    pub slots_hits: usize,
    pub getattr_hits: usize,
    pub all_exports: usize,
    pub mock_patch_hits: usize,
    pub extern_c_fns: usize,
    pub no_mangle_hits: usize,
    pub secret_hits: usize,
}

pub fn scan_source(input: &str) -> SourceTelemetry {
    let mut out = SourceTelemetry {
        bytes: input.len(),
        lines: input.lines().count(),
        ..SourceTelemetry::default()
    };

    for raw_line in input.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
            out.py_defs += 1;
        }
        if trimmed.starts_with("class ") {
            out.py_classes += 1;
        }
        if raw_line.contains("__slots__") {
            out.slots_hits += 1;
        }
        if trimmed.starts_with("def __getattr__") {
            out.getattr_hits += 1;
        }
        if trimmed.starts_with("__all__") {
            out.all_exports += 1;
        }
        if raw_line.contains("mock.patch") || raw_line.contains("patch(") {
            out.mock_patch_hits += 1;
        }
        if raw_line.contains("extern \"C\" fn ") {
            out.extern_c_fns += 1;
        }
        if raw_line.contains("#[no_mangle]") {
            out.no_mangle_hits += 1;
        }
        if raw_line.contains("AKIA")
            || raw_line.contains("ghp_")
            || raw_line.contains("BEGIN PRIVATE KEY")
            || raw_line.contains("BEGIN RSA PRIVATE KEY")
        {
            out.secret_hits += 1;
        }
    }

    out
}

pub fn to_json(t: &SourceTelemetry) -> String {
    format!(
        "{{\"backend\":\"rust\",\"bytes\":{},\"lines\":{},\"py_defs\":{},\"py_classes\":{},\"slots_hits\":{},\"getattr_hits\":{},\"all_exports\":{},\"mock_patch_hits\":{},\"extern_c_fns\":{},\"no_mangle_hits\":{},\"secret_hits\":{}}}",
        t.bytes,
        t.lines,
        t.py_defs,
        t.py_classes,
        t.slots_hits,
        t.getattr_hits,
        t.all_exports,
        t.mock_patch_hits,
        t.extern_c_fns,
        t.no_mangle_hits,
        t.secret_hits
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_python_and_rust_abi() {
        let sample = "#[no_mangle]\npub extern \"C\" fn gate_eval() -> i32 { 1 }\ndef helper():\n    pass\n";
        let res = scan_source(sample);
        assert_eq!(res.extern_c_fns, 1);
        assert_eq!(res.no_mangle_hits, 1);
        assert_eq!(res.py_defs, 1);
        assert_eq!(res.secret_hits, 0);
    }
}
