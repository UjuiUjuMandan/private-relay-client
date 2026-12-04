//! Minimal Apple binary plist (bplist00) reader + writer, scoped to
//! what the NSPConfiguration / NSPSignatureInfo NSKeyedArchiver
//! archives contain: dict, array, string, int, real, date, data, uid,
//! bool, null. Reader validates against the live NSP export; writer
//! verified by roundtrip (examples/bp_test).

use anyhow::{anyhow, bail, Context, Result};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(String),
    Data(Vec<u8>),
    Uid(u64),
    Date(f64), // core data epoch (2001-01-01), seconds
    Array(Vec<Val>),
    Dict(HashMap<String, Val>),
    /// Writer-side dict with explicit object refs for keys and values
    /// (bplist dicts reference both by object index).
    VDict {
        keyrefs: Vec<u64>,
        valrefs: Vec<u64>,
    },
}

impl Val {
    pub fn as_dict(&self) -> Option<&HashMap<String, Val>> {
        match self {
            Val::Dict(d) => Some(d),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Val::Data(d) => Some(d),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Val::Int(i) => Some(*i),
            _ => None,
        }
    }
    /// Resolve a UID reference against the $objects array.
    pub fn deref<'a>(&'a self, objs: &'a [Val]) -> &'a Val {
        match self {
            Val::Uid(u) => objs.get(*u as usize).unwrap_or(&Val::Null),
            other => other,
        }
    }
}

pub fn parse(buf: &[u8]) -> Result<Val> {
    if buf.len() < 32 + 8 || &buf[0..6] != b"bplist" {
        bail!("not a binary plist");
    }
    let tr = &buf[buf.len() - 32..];
    let off_size = tr[6] as usize;
    let ref_size = tr[7] as usize;
    let n_obj = be_u64(&tr[8..16]) as usize;
    let top = be_u64(&tr[16..24]) as usize;
    let off_table = be_u64(&tr[24..32]) as usize;

    let mut offsets = Vec::with_capacity(n_obj);
    for i in 0..n_obj {
        let p = off_table + i * off_size;
        offsets.push(be_uint(buf, p, off_size)? as usize);
    }

    let ctx = Ctx {
        buf,
        ref_size,
        seen: std::sync::Mutex::new(std::collections::HashSet::new()),
        memo: std::sync::Mutex::new(HashMap::new()),
    };
    ctx.obj(offsets[top], &offsets)
}

struct Ctx<'a> {
    buf: &'a [u8],
    ref_size: usize,
    /// cycle guard: offsets currently being expanded. NSKeyedArchiver
    /// graphs may contain cycles (parent pointers); we only ever READ
    /// these plists, so a revisit returns Null.
    seen: std::sync::Mutex<std::collections::HashSet<usize>>,
    /// memoized results — shared subgraphs are parsed once (the NSP
    /// config is a DAG; without this, parse cost explodes)
    memo: std::sync::Mutex<HashMap<usize, Val>>,
}

fn be_uint(buf: &[u8], at: usize, n: usize) -> Result<u64> {
    if at + n > buf.len() {
        bail!("oob read {at}+{n}");
    }
    let mut v = 0u64;
    for b in &buf[at..at + n] {
        v = (v << 8) | *b as u64;
    }
    Ok(v)
}
fn be_u64(b: &[u8]) -> u64 {
    let mut v = 0u64;
    for x in b {
        v = (v << 8) | *x as u64;
    }
    v
}

impl<'a> Ctx<'a> {
    fn refs(&self, at: usize, n: usize) -> Result<Vec<usize>> {
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(be_uint(self.buf, at + i * self.ref_size, self.ref_size)? as usize);
        }
        Ok(out)
    }

    fn obj(&self, off: usize, offsets: &[usize]) -> Result<Val> {
        if off >= self.buf.len() {
            bail!("object offset {off} oob");
        }
        if let Some(v) = self.memo.lock().unwrap().get(&off) {
            return Ok(v.clone());
        }
        if !self.seen.lock().unwrap().insert(off) {
            return Ok(Val::Null); // cycle: revisit truncated
        }
        let r = self.obj_inner(off, offsets);
        self.seen.lock().unwrap().remove(&off);
        if let Ok(v) = &r {
            self.memo.lock().unwrap().insert(off, v.clone());
        }
        r
    }

    fn obj_inner(&self, off: usize, offsets: &[usize]) -> Result<Val> {
        static DEPTH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let d = DEPTH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if std::env::var("BP_DEBUG").is_ok() && d < 40 {
            eprintln!("obj off={off} depth={d}");
        }
        let marker = self.buf[off];
        let kind = marker >> 4;
        let size = (marker & 0x0f) as usize;
        let body = off + 1;
        Ok(match kind {
            0x0 => match size {
                0x0 => Val::Null,
                0x8 => Val::Bool(false),
                0x9 => Val::Bool(true),
                0xf => Val::Null, // fill byte
                _ => bail!("marker {marker:#04x}"),
            },
            0x1 => {
                // int width = 2^n bytes (0x10=1, 0x11=2, 0x12=4, 0x13=8);
                // 0x1f = long form (next object declares the width)
                let n = if size == 0xf {
                    let (w, after) = self.int_size(body)?;
                    be_uint(self.buf, after, w)?
                } else {
                    be_uint(self.buf, body, 1usize << size)?
                };
                Val::Int(n as i64)
            }
            0x2 => {
                let n = 1 << size;
                let mut b = [0u8; 8];
                b.copy_from_slice(
                    self.buf.get(body..body + n).context("real oob")?,
                );
                Val::Real(match n {
                    4 => f32::from_be_bytes(b[..4].try_into().unwrap()) as f64,
                    _ => f64::from_be_bytes(b),
                })
            }
            0x3 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(self.buf.get(body..body + 8).context("date oob")?);
                Val::Date(f64::from_be_bytes(b))
            }
            0x4 => {
                let n = self.len(size, body)?;
                let at = body + self.lenbytes(size, body)?;
                if at + n > self.buf.len() {
                    bail!("data oob: marker {marker:#04x} at {off} n={n} at={at}");
                }
                Val::Data(self.buf[at..at + n].to_vec())
            }
            0x5 => {
                let n = self.len(size, body)?;
                let at = body + self.lenbytes(size, body)?;
                Val::Str(
                    String::from_utf8_lossy(&self.buf[at..at + n]).into_owned(),
                )
            }
            0x6 => {
                let n = self.len(size, body)?;
                let at = body + self.lenbytes(size, body)?;
                let bytes = &self.buf[at..at + n * 2];
                let u16s: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                Val::Str(String::from_utf16(&u16s).context("utf16")?)
            }
            0x8 => Val::Uid(be_uint(self.buf, body, size + 1)?),
            0xa => {
                let n = self.len(size, body)?;
                if std::env::var("BP_DEBUG").is_ok() {
                    eprintln!("arr at {off}: marker={marker:#04x} n={n}");
                }
                let at = body + self.lenbytes(size, body)?;
                let idx = self.refs(at, n)?;
                let mut out = Vec::with_capacity(n);
                for i in idx {
                    out.push(self.obj(offsets[i], offsets)?);
                }
                Val::Array(out)
            }
            0xd => {
                let n = self.len(size, body)?;
                if std::env::var("BP_DEBUG").is_ok() {
                    eprintln!("dict at {off}: marker={marker:#04x} n={n} body={body}");
                }
                let at = body + self.lenbytes(size, body)?;
                // bplist dicts store ALL key refs first, then ALL value refs
                let idx = self.refs(at, n * 2)?;
                let (kidx, vidx) = idx.split_at(n);
                let mut d = HashMap::with_capacity(n);
                for (ki, vi) in kidx.iter().zip(vidx.iter()) {
                    let k = self.obj(offsets[*ki], offsets)?;
                    let v = self.obj(offsets[*vi], offsets)?;
                    if let Val::Str(s) = k {
                        d.insert(s, v);
                    }
                }
                Val::Dict(d)
            }
            _ => bail!("unknown marker {marker:#04x}"),
        })
    }

    fn int_size(&self, at: usize) -> Result<(usize, usize)> {
        let marker = self.buf[at];
        Ok((1usize << (marker & 0x0f), at + 1))
    }

    /// element count: inline in the marker, or a following int object.
    fn len(&self, size: usize, body: usize) -> Result<usize> {
        if size != 0xf {
            return Ok(size);
        }
        let marker = self.buf[body];
        if marker >> 4 != 0x1 {
            bail!("len marker {marker:#04x} at {body}");
        }
        let n = 1usize << (marker & 0x0f);
        Ok(be_uint(self.buf, body + 1, n)? as usize)
    }

    /// how many bytes the length field consumed (0 if inline).
    fn lenbytes(&self, size: usize, body: usize) -> Result<usize> {
        if size != 0xf {
            return Ok(0);
        }
        let marker = self.buf[body];
        Ok((1usize << (marker & 0x0f)) + 1)
    }
}

/// Archive helpers: pull the NSKeyedArchiver graph out of a parsed blob.
pub fn archive(v: &Val) -> Result<(&HashMap<String, Val>, &[Val])> {
    let d = v.as_dict().ok_or_else(|| anyhow!("not a dict"))?;
    let top = d.get("$top").context("no $top")?.as_dict().context("$top")?;
    let objs = match d.get("$objects") {
        Some(Val::Array(a)) => a.as_slice(),
        _ => bail!("no $objects"),
    };
    Ok((top, objs))
}

// ---------------------------------------------------------------------------
// WRITER — explicit object table
// ---------------------------------------------------------------------------

/// Transform a parsed graph (Uid = index into `objs`) into an explicit
/// object table for `write`: strings deduped, Dicts become VDict with
/// refs, Uid refs resolved. Returns (table, root_index).
pub fn to_table(root: u64, objs: &[Val]) -> (Vec<Val>, usize) {
    let mut table: Vec<Val> = Vec::new();
    let mut str_ids: HashMap<String, usize> = HashMap::new();
    let mut done: HashMap<u64, usize> = HashMap::new(); // obj idx → table idx

    #[derive(Default)]
    struct Depth(std::sync::atomic::AtomicUsize);
    fn walk(
        v: &Val,
        objs: &[Val],
        table: &mut Vec<Val>,
        str_ids: &mut HashMap<String, usize>,
        done: &mut HashMap<u64, usize>,
    ) -> usize {
        static DEPTH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let d = DEPTH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if std::env::var("BP_DEBUG").is_ok() && d < 60 {
            eprintln!("walk depth={d}");
        }
        match v {
            Val::Str(s) => {
                if let Some(i) = str_ids.get(s) {
                    return *i;
                }
                table.push(Val::Str(s.clone()));
                let i = table.len() - 1;
                str_ids.insert(s.clone(), i);
                i
            }
            Val::Uid(u) => {
                if let Some(i) = done.get(u) {
                    return *i; // memoized — breaks cycles too
                }
                let target = objs.get(*u as usize).cloned().unwrap_or(Val::Null);
                let mut t = target;
                rewrite(&mut t, objs, table, str_ids, done);
                table.push(t);
                let i = table.len() - 1;
                done.insert(*u, i);
                if std::env::var("BP_DEBUG").is_ok() {
                    eprintln!("uid {} → tbl {} (tbl len {})", u, i, table.len());
                }
                i
            }
            other => {
                let mut t = other.clone();
                rewrite(&mut t, objs, table, str_ids, done);
                table.push(t);
                if table.len() % 1000 == 0 && std::env::var("BP_DEBUG").is_ok() {
                    eprintln!("table len {}", table.len());
                }
                table.len() - 1
            }
        }
    }

    /// Rewrite containers in place: Dict → VDict with refs, nested Uids
    /// resolved. `done` is updated as we go so cycles terminate.
    fn rewrite(
        t: &mut Val,
        objs: &[Val],
        table: &mut Vec<Val>,
        str_ids: &mut HashMap<String, usize>,
        done: &mut HashMap<u64, usize>,
    ) {
        match t {
            Val::Dict(d) => {
                let mut keys: Vec<&String> = d.keys().collect();
                keys.sort();
                let mut keyrefs = Vec::with_capacity(keys.len());
                let mut valrefs = Vec::with_capacity(keys.len());
                for k in keys {
                    let ki = walk(&Val::Str(k.clone()), objs, table, str_ids, done);
                    keyrefs.push(ki as u64);
                    let vi = walk(&d[k], objs, table, str_ids, done);
                    valrefs.push(vi as u64);
                }
                *t = Val::VDict { keyrefs, valrefs };
            }
            Val::Array(a) => {
                for e in a.iter_mut() {
                    if let Val::Uid(u) = e {
                        if let Some(i) = done.get(u) {
                            *e = Val::Uid(*i as u64);
                        } else {
                            let idx = walk(
                                &objs.get(*u as usize).cloned().unwrap_or(Val::Null),
                                objs,
                                table,
                                str_ids,
                                done,
                            );
                            *e = Val::Uid(idx as u64);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let r = walk(&objs.get(root as usize).cloned().unwrap_or(Val::Null), objs, &mut table, &mut str_ids, &mut done);
    (table, r)
}

/// Serialize an EXPLICIT object table to bplist00. `objs[0]` is the
/// file root; a `Val::Uid(n)` inside a container is a reference to
/// object `n` (the NSKeyedArchiver convention: $objects holds every
/// node, containers point at children by Uid).
pub fn write(objs: &[Val], root: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"bplist00");

    // container refs are fixed-width: every ref in an array/dict is
    // exactly ref_w bytes (the trailer declares it once)
    let ref_w = width(objs.len());
    let mut offsets = Vec::with_capacity(objs.len());
    for v in objs {
        offsets.push(out.len());
        enc_obj(&mut out, v, ref_w);
    }

    let off_table_at = out.len();
    // offset table entries are BYTE offsets — width must fit the
    // whole file size, not the object count
    let off_size = width(off_table_at).max(1);
    for o in offsets {
        push_uint(&mut out, o as u64, off_size);
    }
    for _ in 0..6 {
        out.push(0);
    }
    out.push(off_size as u8);
    out.push(ref_w as u8); // object ref size
    push_uint(&mut out, objs.len() as u64, 8);
    push_uint(&mut out, root as u64, 8);
    push_uint(&mut out, off_table_at as u64, 8);
    out
}

fn width(n: usize) -> usize {
    match n {
        0..=0xff => 1,
        0x100..=0xffff => 2,
        0x10000..=0xff_ffff => 3,
        _ => 4,
    }
}

fn push_uint(out: &mut Vec<u8>, v: u64, n: usize) {
    for i in (0..n).rev() {
        out.push((v >> (i * 8)) as u8);
    }
}

fn enc_uid(out: &mut Vec<u8>, v: u64) {
    if v <= 0xff {
        out.push(0x80);
        out.push(v as u8);
    } else if v <= 0xffff {
        out.push(0x81);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.extend_from_slice(&(v as u32).to_be_bytes());
    }
}

fn enc_str(out: &mut Vec<u8>, s: &str) {
    if s.is_ascii() {
        let b = s.as_bytes();
        if b.len() < 0x0f {
            out.push(0x50 | b.len() as u8);
        } else {
            out.push(0x5f);
            push_len(out, b.len());
        }
        out.extend_from_slice(b);
    } else {
        let u: Vec<u16> = s.encode_utf16().collect();
        if u.len() < 0x0f {
            out.push(0x60 | u.len() as u8);
        } else {
            out.push(0x6f);
            push_len(out, u.len());
        }
        for c in u {
            out.extend_from_slice(&c.to_be_bytes());
        }
    }
}

fn push_len(out: &mut Vec<u8>, n: usize) {
    if n <= 0xff {
        out.push(0x10);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0x11);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0x12); // 2^2 = 4-byte int
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(0x13); // 2^3 = 8-byte int
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
}

fn enc_data(out: &mut Vec<u8>, d: &[u8]) {
    if d.len() < 0x0f {
        out.push(0x40 | d.len() as u8);
    } else {
        out.push(0x4f);
        push_len(out, d.len());
    }
    out.extend_from_slice(d);
}

fn enc_obj(out: &mut Vec<u8>, v: &Val, ref_w: usize) {
    match v {
        Val::Null => out.push(0x00),
        Val::Bool(b) => out.push(if *b { 0x09 } else { 0x08 }),
        Val::Int(i) => {
            if (0..=0xff).contains(i) {
                out.push(0x10);
                out.push(*i as u8);
            } else if (0..=0xffff).contains(i) {
                out.push(0x11);
                out.extend_from_slice(&(*i as u16).to_be_bytes());
            } else if (0..=0xffff_ffff).contains(i) {
                out.push(0x12);
                out.extend_from_slice(&(*i as u32).to_be_bytes());
            } else {
                out.push(0x13);
                out.extend_from_slice(&(*i as i64).to_be_bytes());
            }
        }
        Val::Real(f) => {
            out.push(0x23);
            out.extend_from_slice(&f.to_be_bytes());
        }
        Val::Date(f) => {
            out.push(0x33);
            out.extend_from_slice(&f.to_be_bytes());
        }
        Val::Str(s) => enc_str(out, s),
        Val::Data(d) => enc_data(out, d),
        Val::Uid(u) => enc_uid(out, *u),
        Val::Array(a) => {
            if a.len() < 0x0f {
                out.push(0xa0 | a.len() as u8);
            } else {
                out.push(0xaf);
                push_len(out, a.len());
            }
            for e in a {
                match e {
                    Val::Uid(r) => push_uint(out, *r, ref_w),
                    _ => out.push(0),
                }
            }
        }
        Val::Dict(_) => unreachable!("parser dicts must go through to_table"),
        Val::VDict { keyrefs, valrefs } => {
            let n = keyrefs.len();
            if n < 0x0f {
                out.push(0xd0 | n as u8);
            } else {
                out.push(0xdf);
                push_len(out, n);
            }
            for r in keyrefs {
                push_uint(out, *r, ref_w);
            }
            for r in valrefs {
                push_uint(out, *r, ref_w);
            }
        }
    }
}

