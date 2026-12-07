//! stark-reserves command-line prover and verifier. Run without arguments for help.

use std::collections::HashMap;
use std::process::exit;
use std::time::Instant;

use serde_json::Value;
use stark_reserves_core::{self as core, rescue, sample, tree};

fn usage() -> ! {
    eprintln!("{}", include_str!("usage.txt"));
    exit(2)
}

struct Args {
    flags: HashMap<String, String>,
    switches: Vec<String>,
}

const SWITCHES: [&str; 2] = ["sample", "allow-legacy-v1"];

impl Args {
    fn parse(rest: &[String]) -> Args {
        let mut flags = HashMap::new();
        let mut switches = Vec::new();
        let mut i = 0;
        while i < rest.len() {
            let k = rest[i].strip_prefix("--").unwrap_or_else(|| {
                eprintln!("unexpected argument '{}'", rest[i]);
                usage()
            });
            if SWITCHES.contains(&k) {
                switches.push(k.to_string());
                i += 1;
                continue;
            }
            let v = rest.get(i + 1).cloned().unwrap_or_else(|| {
                eprintln!("--{k} needs a value");
                usage()
            });
            flags.insert(k.to_string(), v);
            i += 2;
        }
        Args { flags, switches }
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(String::as_str)
    }
    fn has(&self, k: &str) -> bool {
        self.switches.iter().any(|s| s == k)
    }
    fn req(&self, k: &str) -> &str {
        self.get(k).unwrap_or_else(|| {
            eprintln!("missing --{k}");
            usage()
        })
    }
    fn num(&self, k: &str, default: u64) -> u64 {
        match self.get(k) {
            None => default,
            Some(v) => v.parse().unwrap_or_else(|_| {
                eprintln!("--{k} must be a non-negative integer");
                exit(2)
            }),
        }
    }
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| fail(format!("cannot read {path}: {e}")))
}

fn read_json(path: &str) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| fail(format!("{path} is not valid JSON: {e}")))
}

fn read_as<T: serde::de::DeserializeOwned>(path: &str) -> T {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| fail(format!("{path}: {e}")))
}

fn write_json<T: serde::Serialize>(path: &str, v: &T) {
    let s = serde_json::to_string_pretty(v).unwrap() + "\n";
    if let Some(dir) = std::path::Path::new(path).parent() {
        if !dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(dir);
        }
    }
    std::fs::write(path, s).unwrap_or_else(|e| fail(format!("cannot write {path}: {e}")));
}

fn fail(msg: String) -> ! {
    eprintln!("error: {msg}");
    exit(1)
}

/// Two uniformly random Goldilocks elements from the OS (rejection sampling).
fn os_salt() -> [u64; 2] {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").unwrap_or_else(|e| fail(format!("no OS randomness: {e}")));
    let mut out = [0u64; 2];
    for o in out.iter_mut() {
        loop {
            let mut b = [0u8; 8];
            f.read_exact(&mut b).unwrap_or_else(|e| fail(format!("no OS randomness: {e}")));
            let w = u64::from_le_bytes(b);
            if w < rescue::P {
                *o = w;
                break;
            }
        }
    }
    out
}

fn now() -> String {
    core::common::now_iso()
}

fn verify_cmd(a: &Args) {
    let proof = read(a.req("proof"));
    let stmt = a.get("statement").map(read);
    let t = Instant::now();
    let opts = core::VerifyOptions { allow_legacy_v1: a.has("allow-legacy-v1") };
    let r = core::verify_json_with(&proof, stmt.as_deref(), opts);
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("{}", serde_json::to_string_pretty(&r).unwrap());
    eprintln!("verified in {ms:.1} ms");
    exit(if r.ok { 0 } else { 1 });
}

fn prove_tree_cmd(tf: &tree::TreeFile, st: &Value, out: &str) {
    let t = Instant::now();
    let pf = core::prove_tree(tf, st).unwrap_or_else(|e| fail(e));
    let s = t.elapsed().as_secs_f64();
    write_json(out, &pf);
    eprintln!(
        "{} proof: {} bytes, trace {}x{}, {} bits proven security, proved in {s:.2} s -> {out}",
        pf.kind, pf.proof_bytes, pf.trace.width, pf.trace.length, pf.security.proven_bits
    );
}

/// Writes the three sample proofs (and two sample inclusion files) into `dir`.
fn sample_all(dir: &str, seed: u64) {
    let mut rng = sample::Rng::new(seed);
    // a) reserves
    let st = sample::reserves_statement(10, seed, 0);
    let pf = core::prove_reserves(&st).unwrap_or_else(|e| fail(e));
    write_json(&format!("{dir}/reserves.sample.proof.json"), &pf);
    // b) card float: 180 users, float = cards + 4.2 %
    let b = sample::card_balances(180, seed);
    let tf = tree::card_tree(&b, 0, &mut || rng.salt()).unwrap_or_else(|e| fail(e));
    let total = sample::card_total(&b);
    let st = tree::card_statement(
        &tf,
        sample::float_wallet(total + total / 24),
        "USD",
        "2026-12-07T12:00:00Z",
        true,
        Some(sample::SAMPLE_NOTE.into()),
    )
    .unwrap_or_else(|e| fail(e));
    let pf = core::prove_tree(&tf, &st).unwrap_or_else(|e| fail(e));
    write_json(&format!("{dir}/card-float.sample.proof.json"), &pf);
    let inc = tf.inclusion(tf.find("sample-user-0042").unwrap()).unwrap();
    write_json(&format!("{dir}/card-float.sample.inclusion.json"), &inc);
    // c) vault totals: 10 chains
    let vb = sample::vault_balances(6, seed);
    let tf = tree::vault_tree(&vb, 0, &mut || rng.salt()).unwrap_or_else(|e| fail(e));
    let st = tree::vault_statement(&tf, "2026-12-07T12:00:00Z", true, Some(sample::SAMPLE_NOTE.into()))
        .unwrap_or_else(|e| fail(e));
    let pf = core::prove_tree(&tf, &st).unwrap_or_else(|e| fail(e));
    write_json(&format!("{dir}/vault-totals.sample.proof.json"), &pf);
    let inc = tf.inclusion(1).unwrap();
    write_json(&format!("{dir}/vault-totals.sample.inclusion.json"), &inc);
    eprintln!("sample proofs written to {dir}/");
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        usage();
    }
    let (cmd, sub, rest) = match argv[0].as_str() {
        "verify" | "sample" => (argv[0].as_str(), "", &argv[1..]),
        _ if argv.len() >= 2 => (argv[0].as_str(), argv[1].as_str(), &argv[2..]),
        _ => usage(),
    };
    let a = Args::parse(rest);
    match (cmd, sub) {
        ("verify", _) => verify_cmd(&a),
        ("sample", _) => sample_all(a.get("out-dir").unwrap_or("examples"), a.num("seed", 1)),

        ("reserves", "prove") => {
            let st = read_json(a.req("input"));
            let t = Instant::now();
            let pf = core::prove_reserves(&st).unwrap_or_else(|e| fail(e));
            let s = t.elapsed().as_secs_f64();
            write_json(a.req("out"), &pf);
            eprintln!(
                "reserves proof: {} bytes, {} bits proven security, proved in {s:.2} s",
                pf.proof_bytes, pf.security.proven_bits
            );
        }
        ("reserves", "sample") => {
            let st = sample::reserves_statement(
                a.num("spokes", 10) as usize,
                a.num("seed", 1),
                a.num("short-by", 0),
            );
            write_json(a.req("out"), &st);
        }

        ("card", "tree") => {
            let b: tree::CardBalances = read_as(a.req("balances"));
            let tf = tree::card_tree(&b, a.num("min-depth", 0) as usize, &mut os_salt)
                .unwrap_or_else(|e| fail(e));
            write_json(a.req("out"), &tf);
            eprintln!("card tree: {} users, depth {}, root {}", b.users.len(), tf.depth, tf.root);
            eprintln!("keep this file private: it holds every balance and salt");
        }
        ("card", "statement") => {
            let tf: tree::TreeFile = read_as(a.req("tree"));
            let fw: tree::FloatWallet = read_as(a.req("float"));
            let st = tree::card_statement(
                &tf,
                fw,
                a.get("currency").unwrap_or("USD"),
                a.get("observed-at").map(String::from).unwrap_or_else(now).as_str(),
                a.has("sample"),
                a.get("note").map(String::from),
            )
            .unwrap_or_else(|e| fail(e));
            write_json(a.req("out"), &st);
        }
        ("vaults", "tree") => {
            let b: tree::VaultBalances = read_as(a.req("vaults"));
            let tf = tree::vault_tree(&b, a.num("min-depth", 0) as usize, &mut os_salt)
                .unwrap_or_else(|e| fail(e));
            write_json(a.req("out"), &tf);
            eprintln!("vault tree: {} vaults, depth {}, root {}", b.vaults.len(), tf.depth, tf.root);
        }
        ("vaults", "statement") => {
            let tf: tree::TreeFile = read_as(a.req("tree"));
            let st = tree::vault_statement(
                &tf,
                a.get("observed-at").map(String::from).unwrap_or_else(now).as_str(),
                a.has("sample"),
                a.get("note").map(String::from),
            )
            .unwrap_or_else(|e| fail(e));
            write_json(a.req("out"), &st);
        }
        ("card", "prove") | ("vaults", "prove") | ("tree", "prove") => {
            let tf: tree::TreeFile = read_as(a.req("tree"));
            let st = read_json(a.req("statement"));
            prove_tree_cmd(&tf, &st, a.req("out"));
        }

        ("inclusion", "make") => {
            let tf: tree::TreeFile = read_as(a.req("tree"));
            let id = a.req("id");
            let i = tf.find(id).unwrap_or_else(|| fail(format!("no leaf with id '{id}'")));
            write_json(a.req("out"), &tf.inclusion(i).unwrap_or_else(|e| fail(e)));
        }
        ("inclusion", "check") => {
            let r = core::check_inclusion_json(&read(a.req("proof")), &read(a.req("inclusion")));
            println!("{}", serde_json::to_string_pretty(&r).unwrap());
            exit(if r.ok { 0 } else { 1 });
        }
        _ => usage(),
    }
}
