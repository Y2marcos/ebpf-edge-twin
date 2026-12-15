//! Minimal BTF reader: resolves kernel struct member offsets and enum values
//! from `/sys/kernel/btf/vmlinux`.
//!
//! The Rust eBPF toolchain cannot emit CO-RE field relocations for
//! hand-written kernel structs, so the agent performs the relocation itself:
//! it reads the running kernel's BTF at start-up and writes the offsets the
//! drop probe needs into the `SKB_LAYOUT` map. One probe binary therefore runs
//! on any kernel built with `CONFIG_DEBUG_INFO_BTF=y`.

use std::collections::HashMap;

const BTF_MAGIC: u16 = 0xEB9F;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum BtfError {
    #[error("not a BTF blob")]
    BadMagic,
    #[error("BTF truncated")]
    Truncated,
    #[error("unknown BTF kind {0}")]
    UnknownKind(u32),
    #[error("type '{0}' not found")]
    NoType(String),
    #[error("member '{1}' not found in '{0}'")]
    NoMember(String, String),
    #[error("member '{1}' of '{0}' is a bitfield")]
    Bitfield(String, String),
}

#[derive(Clone, Debug)]
struct Member {
    name_off: u32,
    type_id: u32,
    /// Bit offset (bitfield size in the top 8 bits when the struct's kind_flag is set).
    offset: u32,
}

#[derive(Clone, Debug)]
struct Type {
    name_off: u32,
    kind: u32,
    kind_flag: bool,
    /// size for INT/STRUCT/UNION/ENUM, referenced type for PTR/TYPEDEF/...
    size_or_type: u32,
    members: Vec<Member>,
    enum_values: Vec<(u32, i64)>,
}

pub struct Btf {
    types: Vec<Type>, // index = type id (0 = void)
    strings: Vec<u8>,
    by_name: HashMap<(u32, String), u32>,
}

fn rd32(b: &[u8], o: usize) -> Result<u32, BtfError> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap())).ok_or(BtfError::Truncated)
}

impl Btf {
    pub fn from_sys_fs() -> std::io::Result<Self> {
        let data = std::fs::read("/sys/kernel/btf/vmlinux")?;
        Self::parse(&data).map_err(std::io::Error::other)
    }

    pub fn parse(data: &[u8]) -> Result<Self, BtfError> {
        if data.len() < 24 {
            return Err(BtfError::Truncated);
        }
        if u16::from_le_bytes([data[0], data[1]]) != BTF_MAGIC {
            return Err(BtfError::BadMagic);
        }
        let hdr_len = rd32(data, 4)? as usize;
        let type_off = rd32(data, 8)? as usize;
        let type_len = rd32(data, 12)? as usize;
        let str_off = rd32(data, 16)? as usize;
        let str_len = rd32(data, 20)? as usize;
        let tsec = data.get(hdr_len + type_off..hdr_len + type_off + type_len).ok_or(BtfError::Truncated)?;
        let strings = data.get(hdr_len + str_off..hdr_len + str_off + str_len).ok_or(BtfError::Truncated)?.to_vec();

        let mut types = vec![Type { name_off: 0, kind: 0, kind_flag: false, size_or_type: 0, members: vec![], enum_values: vec![] }];
        let mut o = 0;
        while o < tsec.len() {
            let name_off = rd32(tsec, o)?;
            let info = rd32(tsec, o + 4)?;
            let size_or_type = rd32(tsec, o + 8)?;
            o += 12;
            let vlen = (info & 0xFFFF) as usize;
            let kind = (info >> 24) & 0x1F;
            let kind_flag = info >> 31 == 1;
            let mut t = Type { name_off, kind, kind_flag, size_or_type, members: vec![], enum_values: vec![] };
            match kind {
                KIND_INT => o += 4,
                KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_FUNC
                | KIND_FLOAT | KIND_TYPE_TAG => {}
                KIND_ARRAY => o += 12,
                KIND_STRUCT | KIND_UNION => {
                    for i in 0..vlen {
                        let m = o + i * 12;
                        t.members.push(Member { name_off: rd32(tsec, m)?, type_id: rd32(tsec, m + 4)?, offset: rd32(tsec, m + 8)? });
                    }
                    o += vlen * 12;
                }
                KIND_ENUM => {
                    for i in 0..vlen {
                        let m = o + i * 8;
                        t.enum_values.push((rd32(tsec, m)?, rd32(tsec, m + 4)? as i32 as i64));
                    }
                    o += vlen * 8;
                }
                KIND_ENUM64 => {
                    for i in 0..vlen {
                        let m = o + i * 12;
                        let v = rd32(tsec, m + 4)? as u64 | (rd32(tsec, m + 8)? as u64) << 32;
                        t.enum_values.push((rd32(tsec, m)?, v as i64));
                    }
                    o += vlen * 12;
                }
                KIND_FUNC_PROTO => o += vlen * 8,
                KIND_VAR => o += 4,
                KIND_DATASEC => o += vlen * 12,
                KIND_DECL_TAG => o += 4,
                k => return Err(BtfError::UnknownKind(k)),
            }
            types.push(t);
        }
        let mut btf = Self { types, strings, by_name: HashMap::new() };
        for (id, t) in btf.types.iter().enumerate().skip(1) {
            if t.name_off != 0 {
                let name = btf.str_at(t.name_off).to_string();
                btf.by_name.entry((t.kind, name)).or_insert(id as u32);
            }
        }
        Ok(btf)
    }

    fn str_at(&self, off: u32) -> &str {
        let s = &self.strings[(off as usize).min(self.strings.len())..];
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        std::str::from_utf8(&s[..end]).unwrap_or("")
    }

    /// Follow typedef/const/volatile/restrict/type_tag to the underlying type.
    fn resolve(&self, mut id: u32) -> u32 {
        for _ in 0..32 {
            match self.types.get(id as usize).map(|t| t.kind) {
                Some(KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG) => {
                    id = self.types[id as usize].size_or_type
                }
                _ => break,
            }
        }
        id
    }

    /// Byte offset of `member` inside `struct name`, searching through
    /// anonymous struct/union members (e.g. `struct_group()` in sk_buff).
    pub fn member_offset(&self, name: &str, member: &str) -> Result<u32, BtfError> {
        let id = self
            .by_name
            .get(&(KIND_STRUCT, name.to_string()))
            .or_else(|| self.by_name.get(&(KIND_UNION, name.to_string())))
            .ok_or_else(|| BtfError::NoType(name.to_string()))?;
        match self.find_member(*id, member, 0, 0)? {
            Some(bits) => Ok(bits / 8),
            None => Err(BtfError::NoMember(name.to_string(), member.to_string())),
        }
    }

    fn find_member(&self, id: u32, member: &str, base_bits: u32, depth: u32) -> Result<Option<u32>, BtfError> {
        if depth > 8 {
            return Ok(None);
        }
        let t = &self.types[id as usize];
        for m in &t.members {
            let (bits, bitfield) = if t.kind_flag { (m.offset & 0xFF_FFFF, m.offset >> 24 != 0) } else { (m.offset, false) };
            if m.name_off != 0 {
                if self.str_at(m.name_off) == member {
                    if bitfield || bits % 8 != 0 {
                        return Err(BtfError::Bitfield(self.str_at(t.name_off).to_string(), member.to_string()));
                    }
                    return Ok(Some(base_bits + bits));
                }
            } else {
                let inner = self.resolve(m.type_id);
                if matches!(self.types[inner as usize].kind, KIND_STRUCT | KIND_UNION) {
                    if let Some(found) = self.find_member(inner, member, base_bits + bits, depth + 1)? {
                        return Ok(Some(found));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Values of `enum name`, e.g. `skb_drop_reason`.
    pub fn enum_values(&self, name: &str) -> Option<Vec<(String, i64)>> {
        let id = self
            .by_name
            .get(&(KIND_ENUM, name.to_string()))
            .or_else(|| self.by_name.get(&(KIND_ENUM64, name.to_string())))?;
        Some(self.types[*id as usize].enum_values.iter().map(|(n, v)| (self.str_at(*n).to_string(), *v)).collect())
    }
}

/// Resolve everything the kfree_skb probe needs.
pub fn skb_layout(btf: &Btf) -> Result<edge_common::SkbLayout, BtfError> {
    Ok(edge_common::SkbLayout {
        valid: 1,
        skb_dev: btf.member_offset("sk_buff", "dev")?,
        skb_iif: btf.member_offset("sk_buff", "skb_iif")?,
        skb_protocol: btf.member_offset("sk_buff", "protocol")?,
        skb_head: btf.member_offset("sk_buff", "head")?,
        skb_network_header: btf.member_offset("sk_buff", "network_header")?,
        skb_len: btf.member_offset("sk_buff", "len")?,
        netdev_ifindex: btf.member_offset("net_device", "ifindex")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a BTF blob by hand:
    /// struct outer { int a; union { struct { int b; char c; }; long d; }; int e; }
    fn synthetic() -> Vec<u8> {
        let strings = b"\0int\0outer\0a\0b\0c\0d\0e\0long\0char\0color\0RED\0BLUE\0".to_vec();
        let s = |name: &str| -> u32 {
            let needle = format!("\0{name}\0");
            strings.windows(needle.len()).position(|w| w == needle.as_bytes()).unwrap() as u32 + 1
        };
        let mut t = Vec::new();
        let ty = |t: &mut Vec<u8>, name: u32, kind: u32, vlen: u32, flag: bool, sz: u32| {
            t.extend_from_slice(&name.to_le_bytes());
            t.extend_from_slice(&(vlen | kind << 24 | (flag as u32) << 31).to_le_bytes());
            t.extend_from_slice(&sz.to_le_bytes());
        };
        let mem = |t: &mut Vec<u8>, name: u32, tid: u32, off: u32| {
            for v in [name, tid, off] {
                t.extend_from_slice(&v.to_le_bytes());
            }
        };
        // 1: int
        ty(&mut t, s("int"), KIND_INT, 0, false, 4);
        t.extend_from_slice(&(32u32).to_le_bytes());
        // 2: char
        ty(&mut t, s("char"), KIND_INT, 0, false, 1);
        t.extend_from_slice(&(8u32).to_le_bytes());
        // 3: long
        ty(&mut t, s("long"), KIND_INT, 0, false, 8);
        t.extend_from_slice(&(64u32).to_le_bytes());
        // 4: anon struct { int b; char c; }
        ty(&mut t, 0, KIND_STRUCT, 2, false, 8);
        mem(&mut t, s("b"), 1, 0);
        mem(&mut t, s("c"), 2, 32);
        // 5: const -> 4 (anonymous members can be qualified)
        ty(&mut t, 0, KIND_CONST, 0, false, 4);
        // 6: anon union { <5>; long d; }
        ty(&mut t, 0, KIND_UNION, 2, false, 8);
        mem(&mut t, 0, 5, 0);
        mem(&mut t, s("d"), 3, 0);
        // 7: struct outer, kind_flag set (bitfield encoding of offsets)
        ty(&mut t, s("outer"), KIND_STRUCT, 3, true, 24);
        mem(&mut t, s("a"), 1, 0);
        mem(&mut t, 0, 6, 64);
        mem(&mut t, s("e"), 1, 128);
        // 8: enum color { RED = 1, BLUE = -2 }
        ty(&mut t, s("color"), KIND_ENUM, 2, false, 4);
        for (n, v) in [(s("RED"), 1i32), (s("BLUE"), -2)] {
            t.extend_from_slice(&n.to_le_bytes());
            t.extend_from_slice(&v.to_le_bytes());
        }

        let mut out = Vec::new();
        out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        out.push(1);
        out.push(0);
        for v in [24u32, 0, t.len() as u32, t.len() as u32, strings.len() as u32] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&t);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn resolves_members_through_anonymous_unions() {
        let btf = Btf::parse(&synthetic()).unwrap();
        assert_eq!(btf.member_offset("outer", "a"), Ok(0));
        assert_eq!(btf.member_offset("outer", "b"), Ok(8));
        assert_eq!(btf.member_offset("outer", "c"), Ok(12));
        assert_eq!(btf.member_offset("outer", "d"), Ok(8));
        assert_eq!(btf.member_offset("outer", "e"), Ok(16));
        assert!(matches!(btf.member_offset("outer", "zz"), Err(BtfError::NoMember(..))));
        assert!(matches!(btf.member_offset("nope", "a"), Err(BtfError::NoType(..))));
        assert_eq!(btf.enum_values("color").unwrap(), vec![("RED".into(), 1), ("BLUE".into(), -2)]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(Btf::parse(&[0u8; 30]), Err(BtfError::BadMagic)));
        assert!(matches!(Btf::parse(&[0u8; 3]), Err(BtfError::Truncated)));
    }

    /// Runs against the build host's kernel when it exposes BTF.
    #[test]
    fn running_kernel_sk_buff_layout() {
        let Ok(btf) = Btf::from_sys_fs() else {
            eprintln!("no /sys/kernel/btf/vmlinux, skipping");
            return;
        };
        let l = skb_layout(&btf).unwrap();
        assert_eq!(l.valid, 1);
        // `dev` lives in the first anonymous union of sk_buff on every kernel since 4.x.
        assert!(l.skb_dev < 32, "{l:?}");
        assert!(l.skb_head > l.skb_dev && l.skb_network_header > 0 && l.netdev_ifindex > 0, "{l:?}");
        let reasons = btf.enum_values("skb_drop_reason").expect("kernel >= 5.17");
        assert!(reasons.iter().any(|(n, v)| n == "SKB_DROP_REASON_NOT_SPECIFIED" && *v == 2));
    }
}
