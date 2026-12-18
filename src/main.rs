use certwatch::certinfo::{self, Level, Thresholds};
use certwatch::targets::{self, Target};
use certwatch::tls::{self, CheckResult};
use certwatch::{filescan, report};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;

/// Never let a TLS certificate expire by surprise.
///
/// Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN (bad arguments or input).
#[derive(Parser, Debug)]
#[command(version, about, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    check: CheckArgs,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Check TLS servers (the default when no subcommand is given)
    Check(CheckArgs),
    /// Check servers and write a static HTML status page
    Report {
        /// Output HTML file
        #[arg(short, long)]
        output: PathBuf,
        #[command(flatten)]
        check: CheckArgs,
    },
    /// Scan local certificate and key files or folders (PEM/DER)
    File {
        /// Files or folders (folders are scanned recursively)
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[command(flatten)]
        th: ThresholdArgs,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug, Clone)]
struct ThresholdArgs {
    /// Warn when a certificate expires within this many days
    #[arg(long, default_value_t = 30)]
    warn: i64,
    /// Critical when a certificate expires within this many days
    #[arg(long, default_value_t = 7)]
    crit: i64,
}

#[derive(Args, Debug, Clone)]
struct CheckArgs {
    /// Targets: host, host:port, https://host/path, host:port@address
    targets: Vec<String>,
    /// Hosts file (.toml, .yaml/.yml, or a plain list)
    #[arg(short = 'f', long)]
    hosts_file: Option<PathBuf>,
    #[command(flatten)]
    th: ThresholdArgs,
    /// Extra trusted CA certificate file (PEM or DER), e.g. an internal CA
    #[arg(long)]
    ca: Vec<PathBuf>,
    /// Do not trust the operating system's CA store
    #[arg(long)]
    no_system_roots: bool,
    /// Connection timeout in seconds
    #[arg(short, long, default_value_t = 10)]
    timeout: u64,
    /// Number of hosts to check in parallel
    #[arg(short = 'j', long, default_value_t = 8)]
    parallel: usize,
    /// Print JSON
    #[arg(long)]
    json: bool,
    /// Show every certificate in the chain
    #[arg(long)]
    chain: bool,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 3 } else { 0 });
        }
    };
    match run(cli) {
        Ok(level) => ExitCode::from(level.exit_code()),
        Err(e) => {
            eprintln!("certwatch: {e}");
            ExitCode::from(3)
        }
    }
}

fn run(cli: Cli) -> Result<Level, String> {
    match cli.cmd {
        None => check_cmd(&cli.check, None),
        Some(Cmd::Check(a)) => check_cmd(&a, None),
        Some(Cmd::Report { output, check }) => check_cmd(&check, Some(output)),
        Some(Cmd::File { paths, th, json }) => {
            let t = Thresholds { warn_days: th.warn, crit_days: th.crit };
            let res = filescan::scan(&paths, t, certinfo::now_unix());
            if res.certificates.is_empty() && res.keys.is_empty() && !res.errors.is_empty() {
                for (p, e) in &res.errors {
                    eprintln!("{p}: {e}");
                }
                return Err("nothing to check".into());
            }
            let levels: Vec<Level> = res.levels().collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?);
            } else {
                print!("{}", report::text_scan(&res));
                println!("{}", report::summary_line(&res.certificates.iter().map(|c| c.level).collect::<Vec<_>>()));
            }
            Ok(certinfo::overall(levels))
        }
    }
}

fn gather_targets(a: &CheckArgs) -> Result<Vec<Target>, String> {
    let t = Thresholds { warn_days: a.th.warn, crit_days: a.th.crit };
    let mut list = Vec::new();
    if let Some(f) = &a.hosts_file {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        list.extend(targets::parse_hosts_file(&f.to_string_lossy(), &text, t)?);
    }
    for s in &a.targets {
        list.push(targets::parse_target(s, t)?);
    }
    if list.is_empty() {
        return Err("no targets: give host names or --hosts-file (see --help)".into());
    }
    Ok(list)
}

fn check_cmd(a: &CheckArgs, html: Option<PathBuf>) -> Result<Level, String> {
    let list = gather_targets(a)?;
    let mut extra = Vec::new();
    for p in &a.ca {
        let data = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        extra.extend(certwatch::load_certs(&data));
    }
    let (roots, notes) = tls::root_store(!a.no_system_roots, &extra);
    for n in notes {
        eprintln!("note: {n}");
    }
    let now = certinfo::now_unix();
    let timeout = Duration::from_secs(a.timeout.max(1));
    let next = Mutex::new(0usize);
    let results: Mutex<Vec<(usize, CheckResult)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..a.parallel.clamp(1, 64).min(list.len()) {
            s.spawn(|| loop {
                let i = {
                    let mut g = next.lock().unwrap_or_else(|e| e.into_inner());
                    let i = *g;
                    *g += 1;
                    i
                };
                let Some(t) = list.get(i) else { break };
                let r = tls::check(t, &roots, timeout, now);
                results.lock().unwrap_or_else(|e| e.into_inner()).push((i, r));
            });
        }
    });
    let mut results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    results.sort_by_key(|(i, _)| *i);
    let mut results: Vec<CheckResult> = results.into_iter().map(|(_, r)| r).collect();
    let levels: Vec<Level> = results.iter().map(|r| r.level).collect();

    if let Some(path) = html {
        std::fs::write(&path, report::html_status(&results, now)).map_err(|e| format!("{}: {e}", path.display()))?;
        eprintln!("Status page written to {}", path.display());
    }
    if a.json {
        println!("{}", serde_json::to_string_pretty(&results).map_err(|e| e.to_string())?);
    } else {
        report::sort_by_expiry(&mut results);
        for r in &results {
            print!("{}", report::text_check(r, a.chain));
        }
        println!("{}", report::summary_line(&levels));
    }
    Ok(certinfo::overall(levels))
}
