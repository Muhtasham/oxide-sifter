use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use oxide_sifter_core::{DecodeResult, InstructionBytes};
use yaxpeax_arch::LengthedInstruction;
use yaxpeax_x86::{amd64, protected_mode, real_mode};

pub trait Oracle {
    fn name(&self) -> &'static str;
    fn decode(&self, bytes: &InstructionBytes) -> DecodeResult;
}

#[derive(Debug, Clone, Copy)]
pub struct IcedOracle {
    bitness: u32,
}

impl IcedOracle {
    pub fn new(bitness: u32) -> Self {
        Self { bitness }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct YaxpeaxOracle {
    bitness: u32,
}

impl YaxpeaxOracle {
    pub fn new(bitness: u32) -> Self {
        Self { bitness }
    }
}

impl Oracle for IcedOracle {
    fn name(&self) -> &'static str {
        "iced-x86"
    }

    fn decode(&self, bytes: &InstructionBytes) -> DecodeResult {
        let mut decoder = Decoder::with_ip(self.bitness, bytes.as_slice(), 0, DecoderOptions::NONE);
        let instruction = decoder.decode();

        if instruction.is_invalid() {
            return DecodeResult {
                oracle: self.name().to_owned(),
                text: None,
                len: 0,
                is_known: false,
            };
        }

        let mut formatter = IntelFormatter::new();
        let mut text = String::new();
        formatter.format(&instruction, &mut text);

        DecodeResult {
            oracle: self.name().to_owned(),
            text: Some(text),
            len: instruction.len(),
            is_known: true,
        }
    }
}

impl Oracle for YaxpeaxOracle {
    fn name(&self) -> &'static str {
        "yaxpeax-x86"
    }

    fn decode(&self, bytes: &InstructionBytes) -> DecodeResult {
        match self.bitness {
            64 => decode_yaxpeax_amd64(bytes, self.name()),
            32 => decode_yaxpeax_32(bytes, self.name()),
            16 => decode_yaxpeax_16(bytes, self.name()),
            _ => DecodeResult {
                oracle: self.name().to_owned(),
                text: None,
                len: 0,
                is_known: false,
            },
        }
    }
}

pub fn default_oracles(bitness: u32) -> Vec<Box<dyn Oracle>> {
    vec![
        Box::new(IcedOracle::new(bitness)),
        Box::new(YaxpeaxOracle::new(bitness)),
    ]
}

pub fn decode_all(oracles: &[Box<dyn Oracle>], bytes: &InstructionBytes) -> Vec<DecodeResult> {
    oracles
        .iter()
        .map(|oracle| oracle.decode(bytes))
        .collect::<Vec<_>>()
}

fn decode_yaxpeax_amd64(bytes: &InstructionBytes, oracle_name: &str) -> DecodeResult {
    let decoder = amd64::InstDecoder::default();
    match decoder.decode_slice(bytes.as_slice()) {
        Ok(instruction) => DecodeResult {
            oracle: oracle_name.to_owned(),
            text: Some(instruction.to_string()),
            len: instruction.len().to_const() as usize,
            is_known: true,
        },
        Err(_) => DecodeResult {
            oracle: oracle_name.to_owned(),
            text: None,
            len: 0,
            is_known: false,
        },
    }
}

fn decode_yaxpeax_32(bytes: &InstructionBytes, oracle_name: &str) -> DecodeResult {
    let decoder = protected_mode::InstDecoder::default();
    match decoder.decode_slice(bytes.as_slice()) {
        Ok(instruction) => DecodeResult {
            oracle: oracle_name.to_owned(),
            text: Some(instruction.to_string()),
            len: instruction.len().to_const() as usize,
            is_known: true,
        },
        Err(_) => DecodeResult {
            oracle: oracle_name.to_owned(),
            text: None,
            len: 0,
            is_known: false,
        },
    }
}

fn decode_yaxpeax_16(bytes: &InstructionBytes, oracle_name: &str) -> DecodeResult {
    let decoder = real_mode::InstDecoder::default();
    match decoder.decode_slice(bytes.as_slice()) {
        Ok(instruction) => DecodeResult {
            oracle: oracle_name.to_owned(),
            text: Some(instruction.to_string()),
            len: instruction.len().to_const() as usize,
            is_known: true,
        },
        Err(_) => DecodeResult {
            oracle: oracle_name.to_owned(),
            text: None,
            len: 0,
            is_known: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iced_oracle_decodes_simple_instruction() {
        let bytes: InstructionBytes = "90".parse().expect("instruction should parse");
        let decode = IcedOracle::new(64).decode(&bytes);

        assert!(decode.is_known);
        assert_eq!(decode.len, 1);
        assert_eq!(decode.text.as_deref(), Some("nop"));
    }

    #[test]
    fn yaxpeax_oracle_decodes_simple_instruction() {
        let bytes: InstructionBytes = "90".parse().expect("instruction should parse");
        let decode = YaxpeaxOracle::new(64).decode(&bytes);

        assert!(decode.is_known);
        assert_eq!(decode.len, 1);
        assert_eq!(decode.text.as_deref(), Some("nop"));
    }
}
