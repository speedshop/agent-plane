use ap_catalog::inspect::inspect_catalog;
use ap_catalog::{Request, handle_request, starlark_policy};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve-stdio") => run_serve_stdio(),
        Some("validate") => {
            let dir = args.get(1).map(String::as_str).unwrap_or(".");
            run_validate(Path::new(dir))
        }
        Some("check") => run_check(&args[1..]),
        Some("policy") => match starlark_policy::PolicyCommand::parse(&args[1..]) {
            Ok(cmd) => match starlark_policy::run(cmd) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!(
                "Usage: ap-catalog serve-stdio\n       ap-catalog validate [DIR]\n       ap-catalog check [--catalog PATH] [--json]\n       ap-catalog policy ..."
            );
            ExitCode::FAILURE
        }
    }
}

fn run_serve_stdio() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Request>(trimmed) {
            Ok(req) => handle_request(req),
            Err(e) => ap_catalog::Response {
                ok: false,
                result: None,
                error: Some(ap_catalog::types::CatalogError::invalid_catalog(format!(
                    "Invalid JSON request: {e}"
                ))),
            },
        };
        if serde_json::to_writer(&mut out, &response).is_err()
            || out.write_all(b"\n").is_err()
            || out.flush().is_err()
        {
            break;
        }
    }
    ExitCode::SUCCESS
}

fn run_validate(dir: &Path) -> ExitCode {
    let report = match inspect_catalog(dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };
    if report.ok {
        if report.validated_files.is_empty() {
            println!("Validated {} templates.", report.templates_checked);
        } else {
            println!(
                "Validated {}, and {} templates.",
                report.validated_files.join(", "),
                report.templates_checked
            );
        }
        ExitCode::SUCCESS
    } else {
        for err in &report.errors {
            eprintln!("ERROR: {err}");
        }
        for v in &report.violations {
            eprintln!(
                "FAIL template {:?} violated rule {:?}: {}",
                v.template, v.rule, v.message
            );
        }
        eprintln!(
            "Catalog validation failed with {} error(s).",
            report.errors.len() + report.violations.len()
        );
        ExitCode::FAILURE
    }
}

fn run_check(args: &[String]) -> ExitCode {
    let mut dir = ".".to_owned();
    let mut json = false;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => {
                json = true;
                idx += 1;
            }
            "--catalog" => {
                if let Some(p) = args.get(idx + 1) {
                    dir = p.clone();
                    idx += 2;
                } else {
                    eprintln!("ERROR: --catalog requires a directory path");
                    return ExitCode::FAILURE;
                }
            }
            arg if !arg.starts_with('-') => {
                dir = arg.to_owned();
                idx += 1;
            }
            other => {
                eprintln!("ERROR: unexpected argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let report = match inspect_catalog(Path::new(&dir)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        let payload = serde_json::json!({
            "ok": report.ok,
            "templates_checked": report.templates_checked,
            "rules_loaded": report.rules_loaded,
            "violations": report.violations,
            "errors": report.errors,
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    if report.ok {
        println!(
            "OK: checked {} template(s) against {} rule(s).",
            report.templates_checked, report.rules_loaded
        );
        ExitCode::SUCCESS
    } else {
        for err in &report.errors {
            eprintln!("ERROR: {err}");
        }
        for v in &report.violations {
            if let Some(field) = &v.field {
                eprintln!(
                    "FAIL template {:?} violated rule {:?} (field {field}): {}",
                    v.template, v.rule, v.message
                );
            } else {
                eprintln!(
                    "FAIL template {:?} violated rule {:?}: {}",
                    v.template, v.rule, v.message
                );
            }
        }
        ExitCode::FAILURE
    }
}
