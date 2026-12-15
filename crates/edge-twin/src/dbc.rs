//! Minimal DBC parser and CAN signal decoder.
//!
//! Supports `BO_` messages and `SG_` signals with Intel (`@1`) and Motorola
//! (`@0`) byte order, signed/unsigned values, factor/offset, min/max, unit, and
//! simple multiplexing (`M` selector + `mN` signals), and `VAL_` value
//! descriptions ("Gear = Park"). Everything else in a DBC file (`CM_`, `BA_`,
//! `VAL_TABLE_`, ...) is ignored.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    pub name: String,
    pub start_bit: u16,
    pub length: u16,
    /// `@1` Intel / little endian when true, `@0` Motorola / big endian when false.
    pub little_endian: bool,
    pub signed: bool,
    pub factor: f64,
    pub offset: f64,
    pub min: f64,
    pub max: f64,
    pub unit: String,
    pub mux: Mux,
    /// `VAL_` descriptions: raw value -> label.
    #[serde(default)]
    pub values: BTreeMap<i64, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mux {
    None,
    /// This signal selects which multiplexed signals are present.
    Selector,
    /// Only present when the selector equals this value.
    Value(u64),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// DBC message id: bit 31 set for 29-bit extended ids.
    pub id: u32,
    pub name: String,
    pub dlc: u8,
    pub signals: Vec<Signal>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Dbc {
    pub messages: BTreeMap<u32, Message>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
#[error("DBC line {line}: {msg}")]
pub struct DbcError {
    pub line: usize,
    pub msg: String,
}

impl Dbc {
    pub fn parse(text: &str) -> Result<Self, DbcError> {
        let mut dbc = Dbc::default();
        let mut current: Option<u32> = None;
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            let err = |msg: &str| DbcError { line: i + 1, msg: msg.to_string() };
            if let Some(rest) = line.strip_prefix("BO_ ") {
                // BO_ <id> <name>: <dlc> <transmitter>
                let (head, tail) = rest.split_once(':').ok_or_else(|| err("BO_ missing ':'"))?;
                let mut h = head.split_whitespace();
                let id: u32 = h
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| err("bad message id"))?;
                let name = h.next().ok_or_else(|| err("missing message name"))?.to_string();
                let dlc: u8 = tail
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| err("bad DLC"))?;
                dbc.messages.insert(id, Message { id, name, dlc, signals: Vec::new() });
                current = Some(id);
            } else if let Some(rest) = line.strip_prefix("SG_ ") {
                let id = current.ok_or_else(|| err("SG_ outside of a BO_ block"))?;
                let sig = parse_signal(rest).map_err(|m| err(&m))?;
                dbc.messages.get_mut(&id).unwrap().signals.push(sig);
            } else if let Some(rest) = line.strip_prefix("VAL_ ") {
                current = None;
                let (id, sig, values) = parse_values(rest).map_err(|m| err(&m))?;
                let s = dbc
                    .messages
                    .get_mut(&id)
                    .and_then(|m| m.signals.iter_mut().find(|s| s.name == sig))
                    .ok_or_else(|| err(&format!("VAL_ for unknown signal {id} {sig}")))?;
                s.values = values;
            } else if line.is_empty() || !raw.starts_with(char::is_whitespace) {
                // Blank line or any other top-level keyword ends the BO_ block.
                current = None;
            }
        }
        Ok(dbc)
    }

    pub fn message(&self, can_key: u32) -> Option<&Message> {
        self.messages.get(&can_key)
    }
}

fn parse_signal(rest: &str) -> Result<Signal, String> {
    // <name> [M|mN] : <start>|<len>@<order><sign> (<factor>,<offset>) [<min>|<max>] "<unit>" <rx>
    let (head, tail) = rest.split_once(':').ok_or("SG_ missing ':'")?;
    let mut h = head.split_whitespace();
    let name = h.next().ok_or("missing signal name")?.to_string();
    let mux = match h.next() {
        None => Mux::None,
        Some("M") => Mux::Selector,
        Some(m) if m.starts_with('m') => {
            Mux::Value(m[1..].trim_end_matches('M').parse().map_err(|_| format!("bad mux '{m}'"))?)
        }
        Some(other) => return Err(format!("unexpected token '{other}'")),
    };
    let tail = tail.trim();
    let (layout, tail) = tail.split_once(' ').ok_or("missing layout")?;
    let (start, rest) = layout.split_once('|').ok_or("bad layout")?;
    let (len, order_sign) = rest.split_once('@').ok_or("bad layout")?;
    let start_bit: u16 = start.parse().map_err(|_| "bad start bit")?;
    let length: u16 = len.parse().map_err(|_| "bad length")?;
    if length == 0 || length > 64 {
        return Err(format!("signal length {length} out of range"));
    }
    let mut os = order_sign.chars();
    let little_endian = match os.next() {
        Some('1') => true,
        Some('0') => false,
        _ => return Err("bad byte order".into()),
    };
    let signed = match os.next() {
        Some('-') => true,
        Some('+') => false,
        _ => return Err("bad sign".into()),
    };

    let tail = tail.trim();
    let fo = between(tail, '(', ')').ok_or("missing (factor,offset)")?;
    let (f, o) = fo.split_once(',').ok_or("bad (factor,offset)")?;
    let factor: f64 = f.trim().parse().map_err(|_| "bad factor")?;
    let offset: f64 = o.trim().parse().map_err(|_| "bad offset")?;
    let (min, max) = match between(tail, '[', ']') {
        Some(mm) => {
            let (a, b) = mm.split_once('|').ok_or("bad [min|max]")?;
            (a.trim().parse().map_err(|_| "bad min")?, b.trim().parse().map_err(|_| "bad max")?)
        }
        None => (0.0, 0.0),
    };
    let unit = between(tail, '"', '"').unwrap_or("").to_string();
    Ok(Signal { name, start_bit, length, little_endian, signed, factor, offset, min, max, unit, mux, values: BTreeMap::new() })
}

/// `VAL_ <message id> <signal> <raw> "<label>" ... ;`
fn parse_values(rest: &str) -> Result<(u32, String, BTreeMap<i64, String>), String> {
    let rest = rest.trim().trim_end_matches(';');
    let (id, rest) = rest.trim().split_once(char::is_whitespace).ok_or("VAL_ missing signal")?;
    let id: u32 = id.parse().map_err(|_| format!("bad message id '{id}'"))?;
    let (sig, mut rest) = rest.trim().split_once(char::is_whitespace).ok_or("VAL_ missing values")?;
    let mut values = BTreeMap::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let (raw, tail) = rest.split_once('"').ok_or("VAL_ expects <value> \"<label>\" pairs")?;
        let raw: i64 = raw.trim().parse().map_err(|_| format!("bad VAL_ value '{}'", raw.trim()))?;
        let (label, tail) = tail.split_once('"').ok_or("unterminated VAL_ label")?;
        values.insert(raw, label.to_string());
        rest = tail;
    }
    Ok((id, sig.to_string(), values))
}

fn between(s: &str, open: char, close: char) -> Option<&str> {
    let a = s.find(open)? + open.len_utf8();
    let b = s[a..].find(close)? + a;
    Some(&s[a..b])
}

impl Signal {
    /// Raw (unscaled) bits of the signal, or `None` if the frame is too short.
    pub fn raw(&self, data: &[u8]) -> Option<u64> {
        let len = self.length as u32;
        let mut raw: u64 = 0;
        if self.little_endian {
            for i in 0..len {
                let bit = self.start_bit as u32 + i;
                let byte = *data.get((bit / 8) as usize)?;
                raw |= (((byte >> (bit % 8)) & 1) as u64) << i;
            }
        } else {
            // Motorola: start bit is the MSB in DBC "sawtooth" numbering.
            let mut pos = self.start_bit as u32;
            for _ in 0..len {
                let byte = *data.get((pos / 8) as usize)?;
                raw = (raw << 1) | ((byte >> (pos % 8)) & 1) as u64;
                pos = if pos.is_multiple_of(8) { pos + 15 } else { pos - 1 };
            }
        }
        Some(raw)
    }

    /// Physical value: `raw * factor + offset`, sign extended when signed.
    pub fn decode(&self, data: &[u8]) -> Option<f64> {
        let raw = self.raw(data)?;
        let v = if self.signed && self.length < 64 && raw & (1 << (self.length - 1)) != 0 {
            (raw as i64 - (1i64 << self.length)) as f64
        } else if self.signed {
            raw as i64 as f64
        } else {
            raw as f64
        };
        Some(v * self.factor + self.offset)
    }

    /// `VAL_` label for the signal's raw value in `data`, if one is defined.
    pub fn label(&self, data: &[u8]) -> Option<&str> {
        if self.values.is_empty() {
            return None;
        }
        let raw = self.raw(data)?;
        let v = if self.signed && self.length < 64 && raw & (1 << (self.length - 1)) != 0 {
            raw as i64 - (1i64 << self.length)
        } else {
            raw as i64
        };
        self.values.get(&v).map(String::as_str)
    }

    /// True if DBC declares a usable physical range for this signal.
    pub fn has_range(&self) -> bool {
        self.max > self.min
    }
}

impl Message {
    /// Decode every signal present in `data`, honouring multiplexing.
    pub fn decode<'a>(&'a self, data: &'a [u8]) -> impl Iterator<Item = (&'a Signal, f64)> + 'a {
        let selector = self
            .signals
            .iter()
            .find(|s| s.mux == Mux::Selector)
            .and_then(|s| s.raw(data));
        self.signals.iter().filter_map(move |s| {
            if let Mux::Value(v) = s.mux {
                if selector != Some(v) {
                    return None;
                }
            }
            s.decode(data).map(|v| (s, v))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
VERSION ""

BO_ 291 EngineData: 8 ECU
 SG_ EngineSpeed : 0|16@1+ (0.25,0) [0|16383.75] "rpm" Gateway
 SG_ CoolantTemp : 16|8@1- (1,-40) [-40|87] "degC" Gateway
 SG_ Throttle : 31|12@0+ (0.1,0) [0|100] "%" Gateway

BO_ 2566848766 ExtStatus: 8 BMS
 SG_ Page M : 0|8@1+ (1,0) [0|255] "" Gateway
 SG_ CellV m0 : 8|16@1+ (0.001,0) [0|5] "V" Gateway
 SG_ PackI m1 : 8|16@1- (0.1,0) [-500|500] "A" Gateway

CM_ SG_ 291 EngineSpeed "comment";
VAL_ 2566848766 Page 0 "Cells" 1 "Pack" ;
"#;

    #[test]
    fn parses_messages_and_signals() {
        let dbc = Dbc::parse(SAMPLE).unwrap();
        assert_eq!(dbc.messages.len(), 2);
        let m = dbc.message(291).unwrap();
        assert_eq!(m.name, "EngineData");
        assert_eq!(m.dlc, 8);
        assert_eq!(m.signals.len(), 3);
        let s = &m.signals[0];
        assert_eq!((s.start_bit, s.length, s.little_endian, s.signed), (0, 16, true, false));
        assert_eq!((s.factor, s.offset, s.min, s.max), (0.25, 0.0, 0.0, 16383.75));
        assert_eq!(s.unit, "rpm");
        // 2566848766 = 0x98FF_00FE: extended id with bit 31 set
        let ext = dbc.message(0x98FF_00FE).unwrap();
        assert_eq!(ext.signals[0].mux, Mux::Selector);
        assert_eq!(ext.signals[1].mux, Mux::Value(0));
        assert_eq!(ext.signals[2].mux, Mux::Value(1));
    }

    #[test]
    fn decodes_intel_signed_and_scaled() {
        let dbc = Dbc::parse(SAMPLE).unwrap();
        let m = dbc.message(291).unwrap();
        // EngineSpeed raw 0x1F40 = 8000 -> 2000 rpm; CoolantTemp raw 0xFB = -5 -> -45
        let data = [0x40, 0x1F, 0xFB, 0x00, 0x00, 0, 0, 0];
        let vals: Vec<_> = m.decode(&data).map(|(s, v)| (s.name.as_str(), v)).collect();
        assert_eq!(vals[0], ("EngineSpeed", 2000.0));
        assert_eq!(vals[1], ("CoolantTemp", -45.0));
    }

    #[test]
    fn decodes_motorola() {
        // 12-bit big endian signal, MSB at bit 31 (byte 3 bit 7), spills into byte 4.
        let dbc = Dbc::parse(SAMPLE).unwrap();
        let s = &dbc.message(291).unwrap().signals[2];
        // raw 0x3E8 = 1000 -> 100.0 %. Bits: byte3 = 0x3E, byte4 high nibble = 0x8
        let data = [0, 0, 0, 0x3E, 0x80, 0, 0, 0];
        assert_eq!(s.raw(&data), Some(0x3E8));
        assert!((s.decode(&data).unwrap() - 100.0).abs() < 1e-9);

        // Classic 16-bit Motorola at start bit 7 = bytes [0x12, 0x34] -> 0x1234
        let sig = parse_signal("X : 7|16@0+ (1,0) [0|65535] \"\" R").unwrap();
        assert_eq!(sig.raw(&[0x12, 0x34]), Some(0x1234));
    }

    #[test]
    fn multiplexed_signals_follow_selector() {
        let dbc = Dbc::parse(SAMPLE).unwrap();
        let m = dbc.message(0x98FF_00FE).unwrap();
        let page0 = [0u8, 0xB8, 0x0B, 0, 0, 0, 0, 0]; // CellV raw 3000 -> 3.0 V
        let names: Vec<_> = m.decode(&page0).map(|(s, _)| s.name.clone()).collect();
        assert_eq!(names, ["Page", "CellV"]);
        let page1 = [1u8, 0x18, 0xFC, 0, 0, 0, 0, 0]; // PackI raw -1000 -> -100.0 A
        let v: Vec<_> = m.decode(&page1).collect();
        assert_eq!(v[1].0.name, "PackI");
        assert!((v[1].1 + 100.0).abs() < 1e-9);
    }

    #[test]
    fn value_descriptions() {
        let dbc = Dbc::parse(SAMPLE).unwrap();
        let m = dbc.message(0x98FF_00FE).unwrap();
        assert_eq!(m.signals[0].label(&[1u8, 0, 0]), Some("Pack"));
        assert_eq!(m.signals[0].label(&[7u8, 0, 0]), None);
        assert_eq!(m.signals[1].label(&[0u8, 0, 0]), None);
        let (id, sig, v) = parse_values(r#"291 Gear -1 "Fault" 0 "Park" 3 "D ; rive" ;"#).unwrap();
        assert_eq!((id, sig.as_str()), (291, "Gear"));
        assert_eq!(v.get(&-1).map(String::as_str), Some("Fault"));
        assert_eq!(v.get(&3).map(String::as_str), Some("D ; rive"));
        assert!(Dbc::parse("VAL_ 9 Nope 0 \"x\" ;").is_err());
    }

    #[test]
    fn short_frames_skip_signals() {
        let dbc = Dbc::parse(SAMPLE).unwrap();
        let m = dbc.message(291).unwrap();
        assert_eq!(m.decode(&[0x40, 0x1F]).count(), 1);
    }

    #[test]
    fn full_64_bit_signals() {
        let s = parse_signal("Big : 0|64@1- (1,0) [0|0] \"\" R").unwrap();
        assert_eq!(s.decode(&[0xFF; 8]), Some(-1.0));
        let u = parse_signal("Big : 0|64@1+ (1,0) [0|0] \"\" R").unwrap();
        assert_eq!(u.raw(&[0xFF; 8]), Some(u64::MAX));
    }

    #[test]
    fn errors_point_at_line() {
        let e = Dbc::parse("BO_ 1 A: 8 X\n SG_ broken").unwrap_err();
        assert_eq!(e.line, 2);
        assert!(Dbc::parse(" SG_ S : 0|8@1+ (1,0) [0|1] \"\" X").is_err());
    }
}
