use std::env;
use std::fs;
use std::process::ExitCode;

use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use dpapi_offline::crypto::{CipherAlgo, HashAlgo};
use dpapi_offline::{unlock_masterkey, DpapiBlob};
use hmac::{Hmac, Mac};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha512;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let clean: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err("hex com tamanho impar".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for index in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[index..index + 2], 16)
            .map_err(|_| "hex invalido".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

fn usage() -> ExitCode {
    eprintln!("Uso:");
    eprintln!("  dpapi_offline mk <masterkey_file> <password> <SID>");
    eprintln!("    Imprime o masterkey de 64 bytes em hex.");
    eprintln!("  dpapi_offline blob <blob_file> <masterkey_hex> [entropy_hex]");
    eprintln!("    Decripta um DPAPI_BLOB; imprime texto UTF-8 ou hex.");
    ExitCode::from(2)
}

fn decrypt_blob(blob: &DpapiBlob, masterkey: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>, String> {
    // DPAPI deriva a session key de SHA1(masterkey), nao do masterkey cru.
    let key_hash = Sha1::digest(masterkey);
    let mut msg = blob.salt.clone();
    if let Some(extra) = entropy {
        msg.extend_from_slice(extra);
    }
    let session = match blob.hash_algo {
        HashAlgo::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(&key_hash)
                .map_err(|_| "hmac: chave invalida".to_string())?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        HashAlgo::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(&key_hash)
                .map_err(|_| "hmac: chave invalida".to_string())?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    };
    // No blob DPAPI o IV e zero; a chave AES-256 e a primeira metade da session key.
    if !matches!(blob.cipher_algo, CipherAlgo::Aes256) {
        return Err("cipher do blob nao suportado (somente AES-256)".into());
    }
    if session.len() < 32 {
        return Err("session key curta para AES-256".into());
    }
    let key = &session[..32];
    let iv = [0u8; 16];
    let mut buffer = blob.data.clone();
    let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(key, &iv)
        .map_err(|_| "aes: parametros invalidos".to_string())?;
    let clear = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buffer)
        .map_err(|_| "AES-CBC/PKCS7 invalido".to_string())?;
    Ok(clear.to_vec())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        return usage();
    }
    match args[1].as_str() {
        "mk" => {
            if args.len() != 5 {
                return usage();
            }
            let data = match fs::read(&args[2]) {
                Ok(data) => data,
                Err(error) => {
                    eprintln!("erro lendo masterkey: {error}");
                    return ExitCode::from(1);
                }
            };
            match unlock_masterkey(&data, &args[3], &args[4]) {
                Ok(masterkey) => {
                    println!("{}", hex(&masterkey));
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("falha ao abrir masterkey: {error}");
                    ExitCode::from(1)
                }
            }
        }
        "blob" => {
            if args.len() < 4 || args.len() > 5 {
                return usage();
            }
            let data = match fs::read(&args[2]) {
                Ok(data) => data,
                Err(error) => {
                    eprintln!("erro lendo blob: {error}");
                    return ExitCode::from(1);
                }
            };
            let masterkey = match unhex(&args[3]) {
                Ok(value) if value.len() == 64 => value,
                Ok(_) => {
                    eprintln!("masterkey precisa ter 64 bytes");
                    return ExitCode::from(1);
                }
                Err(error) => {
                    eprintln!("{error}");
                    return ExitCode::from(1);
                }
            };
            let entropy = if args.len() == 5 {
                match unhex(&args[4]) {
                    Ok(value) => Some(value),
                    Err(error) => {
                        eprintln!("{error}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                None
            };
            let blob = match DpapiBlob::parse(&data) {
                Ok(blob) => blob,
                Err(error) => {
                    eprintln!("falha parseando blob: {error}");
                    return ExitCode::from(1);
                }
            };
            match decrypt_blob(&blob, &masterkey, entropy.as_deref()) {
                Ok(plain) => {
                    if let Ok(text) = std::str::from_utf8(&plain) {
                        if text.chars().all(|ch| !ch.is_control() || ch == '\n' || ch == '\r' || ch == '\t') {
                            println!("{text}");
                            return ExitCode::SUCCESS;
                        }
                    }
                    println!("{}", hex(&plain));
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("falha decriptando blob: {error}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}
