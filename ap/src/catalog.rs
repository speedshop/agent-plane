use anyhow::{Result, bail};
use ap_catalog::inspect::inspect_catalog;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

pub enum CatalogCommand {
    Validate { dir: PathBuf },
    Check { dir: PathBuf, json: bool },
}

pub fn run(command: CatalogCommand) -> Result<ExitCode> {
    match command {
        CatalogCommand::Validate { dir } => run_validate(&dir),
        CatalogCommand::Check { dir, json } => run_check(&dir, json),
    }
}

fn run_validate(dir: &Path) -> Result<ExitCode> {
    let report = inspect_catalog(dir)?;

    if report.ok {
        let summary = if report.validated_files.is_empty() {
            format!("Validated {} templates.\n", report.templates_checked)
        } else {
            format!(
                "Validated {}, and {} templates.\n",
                report.validated_files.join(", "),
                report.templates_checked
            )
        };
        let mut stdout = io::stdout().lock();
        stdout.write_all(summary.as_bytes())?;
        Ok(ExitCode::SUCCESS)
    } else {
        let mut stderr = io::stderr().lock();
        for err in &report.errors {
            writeln!(stderr, "ERROR: {err}")?;
        }
        for v in &report.violations {
            writeln!(
                stderr,
                "FAIL template {:?} violated rule {:?}: {}",
                v.template, v.rule, v.message
            )?;
        }
        writeln!(
            stderr,
            "Catalog validation failed with {} error(s).",
            report.errors.len() + report.violations.len()
        )?;
        Ok(ExitCode::FAILURE)
    }
}

fn run_check(dir: &Path, json: bool) -> Result<ExitCode> {
    let report = inspect_catalog(dir)?;

    if json {
        let payload = serde_json::json!({
            "ok": report.ok,
            "templates_checked": report.templates_checked,
            "rules_loaded": report.rules_loaded,
            "violations": report.violations,
            "errors": report.errors,
        });
        let mut stdout = io::stdout().lock();
        serde_json::to_writer_pretty(&mut stdout, &payload)?;
        stdout.write_all(b"\n")?;
        return Ok(if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if report.ok {
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "OK: checked {} template(s) against {} rule(s).",
            report.templates_checked, report.rules_loaded
        )?;
        Ok(ExitCode::SUCCESS)
    } else {
        let mut stderr = io::stderr().lock();
        for err in &report.errors {
            writeln!(stderr, "ERROR: {err}")?;
        }
        for v in &report.violations {
            if let Some(field) = &v.field {
                writeln!(
                    stderr,
                    "FAIL template {:?} violated rule {:?} (field {}): {}",
                    v.template, v.rule, field, v.message
                )?;
            } else {
                writeln!(
                    stderr,
                    "FAIL template {:?} violated rule {:?}: {}",
                    v.template, v.rule, v.message
                )?;
            }
        }
        Ok(ExitCode::FAILURE)
    }
}
