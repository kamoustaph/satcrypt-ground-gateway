//! Outil CLI : lit un fichier de trame et affiche son contenu.
//! Usage : decode_frame <fichier>

use std::process::ExitCode;

use satcrypt_frame::parse;

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: decode_frame <file>");
        return ExitCode::FAILURE;
    };

    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    match parse(&bytes) {
        Ok(frame) => {
            println!("SPI     : {:#06x}", frame.spi);
            println!("seq     : {}", frame.seq);
            println!("payload : {:?}", String::from_utf8_lossy(&frame.payload));
            println!("tag     : {}", hex(&frame.tag));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rejected: {e}");
            ExitCode::FAILURE
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
