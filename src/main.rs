use colossus_audit::{audit, report, Options};
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::atomic::Ordering,
};
fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("colossus: {e}");
            std::process::exit(1);
        }
    }
}
fn print_help() {
    println!("Colossus - Windows workspace storage\n\nUsage: colossus audit --root ABSOLUTE_PATH\n\n  audit    Inspect storage without deleting files\n  cleanup  Plan, review or permanently delete exact files with approval\n\nSee colossus audit --help or colossus cleanup --help.\nUse colossus --version to check the installed version.");
}

fn print_audit_help() {
    print!(include_str!("audit-help.txt"));
}

fn run() -> Result<i32, String> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") => {
            println!("colossus {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        Some("--help") | Some("-h") | None => {
            print_help();
            return Ok(0);
        }
        Some("cleanup") => {
            let args: Vec<_> = args.collect();
            match args.as_slice() {
                [flag] if flag == "-h" || flag == "--help" => {}
                [action, flag]
                    if matches!(action.as_str(), "plan" | "review" | "execute")
                        && (flag == "-h" || flag == "--help") => {}
                _ => return colossus_audit::cleanup::cli(args.into_iter()),
            }
            print!(include_str!("cleanup-help.txt"));
            return Ok(0);
        }
        Some("audit") => {}
        _ => return Err("use audit or cleanup; see --help".into()),
    }
    let mut options = Options::new(vec![]);
    options.progress = true;
    let mut format = "text".to_string();
    let mut output = None;
    while let Some(a) = args.next() {
        if a == "--help" || a == "-h" {
            print_audit_help();
            return Ok(0);
        }
        if a == "--version" {
            println!("colossus {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        if a == "--quiet" {
            options.progress = false;
            continue;
        }
        if a == "--provenance" {
            options.provenance = true;
            continue;
        }
        if !matches!(
            a.as_str(),
            "--root"
                | "--format"
                | "--output"
                | "--hash-file"
                | "--cargo-lockfile"
                | "--statement-file"
                | "--trusted-key"
                | "--max-content-bytes"
                | "--max-entries"
                | "--max-depth"
                | "--deadline-ms"
        ) {
            return Err(format!("unknown option {a}"));
        }
        let v = args
            .next()
            .ok_or_else(|| format!("missing value for {a}"))?;
        match a.as_str() {
            "--root" => options.roots.push(PathBuf::from(v)),
            "--format" => format = v,
            "--output" => output = Some(PathBuf::from(v)),
            "--hash-file" => options.hash_files.push(PathBuf::from(v)),
            "--cargo-lockfile" => {
                let lockfile_path = args
                    .next()
                    .ok_or("--cargo-lockfile requires manifest and lockfile paths")?;
                options
                    .cargo_lockfiles
                    .push(colossus_audit::model::CargoLockfileSelection {
                        manifest_path: v,
                        lockfile_path,
                    });
            }
            "--statement-file" => options.statement_files.push(PathBuf::from(v)),
            "--trusted-key" => options
                .trusted_keys
                .push(colossus_audit::authentication::parse_key(&v)?),
            "--max-content-bytes" => {
                options.max_content_bytes = v.parse().map_err(|_| "invalid content byte budget")?
            }
            "--max-entries" => {
                options.max_entries = v.parse().map_err(|_| "invalid entry limit")?
            }
            "--max-depth" => options.max_depth = v.parse().map_err(|_| "invalid depth")?,
            "--deadline-ms" => {
                options.deadline_ms = Some(v.parse().map_err(|_| "invalid deadline")?)
            }
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if format != "text" && format != "json" {
        return Err("format must be json or text".into());
    }
    let cancel = options.cancel.clone();
    ctrlc::set_handler(move || cancel.store(true, Ordering::Relaxed)).map_err(|e| e.to_string())?;
    let r = audit(&options)?;
    let bytes = if format == "json" {
        serde_json::to_vec_pretty(&r).map_err(|e| e.to_string())?
    } else {
        report::human(&r).into_bytes()
    };
    if let Some(path) = output {
        report::write_new(&path, &bytes, &r)
            .map_err(|e| format!("report write failed (a partial new file may remain): {e}"))?;
    } else {
        io::stdout()
            .lock()
            .write_all(&bytes)
            .map_err(|e| e.to_string())?;
    }
    Ok(if r.cancelled {
        130
    } else if !r.complete {
        2
    } else {
        0
    })
}
