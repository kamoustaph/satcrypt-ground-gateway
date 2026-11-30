//! Parseur de trames SatCrypt, format v1 (voir `docs/FRAME_FORMAT.md`).
//!
//! Ce module analyse des octets venant d'un réseau hostile : il ne doit
//! jamais paniquer, quelle que soit l'entrée.

#![forbid(unsafe_code)]

use std::fmt;

// --- Constantes du format (identiques au C++) ------------------------------
pub const FRAME_VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 14;
pub const TAG_SIZE: usize = 16;
pub const MAX_PAYLOAD: usize = 1024;
pub const MIN_FRAME_SIZE: usize = HEADER_SIZE + TAG_SIZE;

/// Une trame décodée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub spi: u16,
    pub seq: u64,
    pub payload: Vec<u8>,
    pub tag: [u8; TAG_SIZE],
}

/// Raisons possibles de rejet d'une trame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    TooShort,
    BadVersion(u8),
    BadReserved(u8),
    PayloadTooLarge(usize),
    LengthMismatch { expected: usize, actual: usize },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "frame too short"),
            Self::BadVersion(v) => write!(f, "unsupported version {v}"),
            Self::BadReserved(r) => write!(f, "reserved byte not zero ({r:#04x})"),
            Self::PayloadTooLarge(n) => write!(f, "payload too large ({n} bytes)"),
            Self::LengthMismatch { expected, actual } => {
                write!(f, "length mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Analyse une trame. Toutes les vérifications sont faites avant toute copie.
///
/// # Errors
/// Retourne une [`FrameError`] si l'entrée ne respecte pas le format v1.
pub fn parse(bytes: &[u8]) -> Result<Frame, FrameError> {
    // Règle 1 : découpe sûre de l'en-tête. `split_first_chunk` renvoie None
    // si la tranche est trop courte : impossible de lire hors limites.
    if bytes.len() < MIN_FRAME_SIZE {
        return Err(FrameError::TooShort);
    }
    let (header, rest) = bytes
        .split_first_chunk::<HEADER_SIZE>()
        .ok_or(FrameError::TooShort)?;

    // Règles 2 et 3
    if header[0] != FRAME_VERSION {
        return Err(FrameError::BadVersion(header[0]));
    }
    if header[1] != 0 {
        return Err(FrameError::BadReserved(header[1]));
    }

    let spi = u16::from_be_bytes([header[2], header[3]]);
    let seq = u64::from_be_bytes([
        header[4], header[5], header[6], header[7], header[8], header[9], header[10], header[11],
    ]);
    let len = usize::from(u16::from_be_bytes([header[12], header[13]]));

    // Règle 4
    if len > MAX_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(len));
    }
    // Règle 5
    let expected = HEADER_SIZE + len + TAG_SIZE;
    if bytes.len() != expected {
        return Err(FrameError::LengthMismatch {
            expected,
            actual: bytes.len(),
        });
    }

    let (payload, tag) = rest.split_at(len);
    let tag: [u8; TAG_SIZE] = tag.try_into().map_err(|_| FrameError::LengthMismatch {
        expected,
        actual: bytes.len(),
    })?;

    Ok(Frame {
        spi,
        seq,
        payload: payload.to_vec(),
        tag,
    })
}

/// Sérialise une trame (utile pour les tests et le simulateur satellite).
///
/// # Errors
/// Retourne [`FrameError::PayloadTooLarge`] si la charge utile dépasse 1024 octets.
pub fn encode(frame: &Frame) -> Result<Vec<u8>, FrameError> {
    let len = frame.payload.len();
    if len > MAX_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(len));
    }
    // `len <= 1024` donc la conversion en u16 ne peut pas échouer.
    let len16 = u16::try_from(len).map_err(|_| FrameError::PayloadTooLarge(len))?;

    let mut out = Vec::with_capacity(HEADER_SIZE + len + TAG_SIZE);
    out.push(FRAME_VERSION);
    out.push(0);
    out.extend_from_slice(&frame.spi.to_be_bytes());
    out.extend_from_slice(&frame.seq.to_be_bytes());
    out.extend_from_slice(&len16.to_be_bytes());
    out.extend_from_slice(&frame.payload);
    out.extend_from_slice(&frame.tag);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vecteur de référence de `docs/FRAME_FORMAT.md`.
    const PING_FRAME: [u8; 34] = [
        0x01, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, b'P',
        b'I', b'N', b'G', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    fn ping() -> Frame {
        Frame {
            spi: 0x0042,
            seq: 1,
            payload: b"PING".to_vec(),
            tag: [0; TAG_SIZE],
        }
    }

    #[test]
    fn parses_reference_vector() {
        assert_eq!(parse(&PING_FRAME), Ok(ping()));
    }

    #[test]
    fn encodes_reference_vector() {
        assert_eq!(encode(&ping()).unwrap(), PING_FRAME.to_vec());
    }

    #[test]
    fn round_trip_max_values() {
        let f = Frame {
            spi: u16::MAX,
            seq: u64::MAX,
            payload: vec![0x5A; MAX_PAYLOAD],
            tag: [0xEE; TAG_SIZE],
        };
        assert_eq!(parse(&encode(&f).unwrap()), Ok(f));
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(parse(&[]), Err(FrameError::TooShort));
    }

    #[test]
    fn rejects_truncated_and_trailing() {
        assert!(matches!(
            parse(&PING_FRAME[..33]),
            Err(FrameError::LengthMismatch { .. })
        ));
        let mut long = PING_FRAME.to_vec();
        long.push(0);
        assert!(matches!(
            parse(&long),
            Err(FrameError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn rejects_bad_version_and_reserved() {
        let mut b = PING_FRAME;
        b[0] = 2;
        assert_eq!(parse(&b), Err(FrameError::BadVersion(2)));
        let mut b = PING_FRAME;
        b[1] = 0x80;
        assert_eq!(parse(&b), Err(FrameError::BadReserved(0x80)));
    }

    #[test]
    fn rejects_huge_length_field() {
        let mut b = PING_FRAME;
        b[12] = 0xFF;
        assert_eq!(parse(&b), Err(FrameError::PayloadTooLarge(0xFF04)));
    }

    #[test]
    fn never_panics_on_any_prefix() {
        // Mini « fuzzing » : chaque préfixe et chaque octet modifié doit
        // donner Ok ou Err, jamais un panic.
        for n in 0..=PING_FRAME.len() {
            let _ = parse(&PING_FRAME[..n]);
        }
        for i in 0..PING_FRAME.len() {
            for v in [0x00, 0x01, 0x7F, 0xFF] {
                let mut b = PING_FRAME;
                b[i] = v;
                let _ = parse(&b);
            }
        }
    }
}
