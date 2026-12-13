use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use wf_api_rust::ApiError;

mod debug_log;
mod server;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

static KEY: [u8; 16] = [76, 69, 79, 45, 65, 76, 69, 67, 9, 69, 79, 45, 65, 76, 69, 67];
static IV: [u8; 16] = [49, 50, 70, 71, 66, 51, 54, 45, 76, 69, 51, 45, 113, 61, 57, 0];

const USAGE: &str = "usage: wf-api-rust            save inventory.json & lastData.dat in the working directory
       wf-api-rust serve [ADDR]  serve GET /inventory, /health and /log over HTTP (default 127.0.0.1:8742)";

fn pause() {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "pause > nul"])
            .status();
    }
}

fn fail(e: &ApiError) -> ExitCode {
    println!(" {e}.");
    pause();
    ExitCode::from(e.exit_code())
}

/// The original one-shot tool: scan, download, write the files WFHelper reads.
fn save_files() -> ExitCode {
    print!("Gruzzling");
    let _ = std::io::stdout().flush();
    let authz = match wf_api_rust::open_game().and_then(|mut h| wf_api_rust::find_authz(&mut h)) {
        Ok(authz) => authz,
        Err(e) => return fail(&e),
    };
    println!(" The crumbs have been gruzzled.\n{}", authz.0);

    print!("Downloading inventory...");
    let _ = std::io::stdout().flush();
    let inventory = match wf_api_rust::download_inventory(&authz) {
        Ok(text) => text,
        Err(e) => return fail(&e),
    };

    // download_inventory already checked it parses.
    let parsed: serde_json::Value = serde_json::from_str(&inventory).unwrap_or_default();
    let _ = std::fs::write("inventory.json", serde_json::to_string_pretty(&parsed).unwrap());
    let ciphertext =
        Aes128CbcEnc::new(&KEY.into(), &IV.into()).encrypt_padded_vec::<Pkcs7>(inventory.as_bytes());
    let _ = std::fs::write("lastData.dat", ciphertext);

    println!(" Saved to inventory.json & lastData.dat in working directory.");
    pause();
    ExitCode::SUCCESS
}

fn serve(addr: Option<&str>) -> ExitCode {
    let addr = addr.unwrap_or(server::DEFAULT_ADDR);
    let Ok(addr) = addr.parse::<SocketAddr>() else {
        eprintln!("invalid address `{addr}` (expected IP:PORT)\n{USAGE}");
        return ExitCode::from(64);
    };
    match server::run(addr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("could not serve on {addr}: {e}");
            ExitCode::from(7)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => save_files(),
        ["serve"] => serve(None),
        ["serve", addr] => serve(Some(addr)),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(64)
        }
    }
}
