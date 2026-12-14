#![allow(static_mut_refs)]
#![allow(dead_code)]
//! CIPHERLAB engine — единый модуль.
//! Арена и экспортный API, корпуса, лексикон, n-граммы, токенизаторы,
//! сеть (RMSNorm/RoPE/линейное внимание/SwiGLU/top-k MoE/AdamW/EMA),
//! все решатели, оркестратор, интроспекция, батарея.
//! Все pointer-аргументы — смещения внутри арены. Абсолют = arena_ptr() + off.

// ═══════════════ АРЕНА ═══════════════

const ARENA_SIZE: usize = 32 * 1024 * 1024;
const MAX_ATTACK_LEN: usize = 16_384;
const MAX_CRIB_LEN: usize = 128;

pub const RAW: usize = 0;
pub const CT: usize = 40_960;
pub const T1: usize = 106_496;
pub const T2: usize = 139_264;
pub const SEG: usize = 204_800;
pub const KEY: usize = 237_568;
pub const MAP: usize = 238_592;
pub const EVAL: usize = 370_000;
pub const LEXB: usize = 405_000;
pub const LEXB_CAP: usize = 1_000_000;
pub const COLA: usize = 1_500_000;
pub const FRO: usize = 1_510_000;
pub const HASH: usize = 1_520_000;
pub const TBL_TEN: usize = 3_100_000;
pub const TBL_TRU: usize = 3_200_000;
pub const TBL_QEN: usize = 3_400_000;
pub const TBL_QRU: usize = 5_300_000;
pub const TXT_EN: usize = 9_600_000;
pub const TXT_RU: usize = 10_700_000;
pub const IDX_EN: usize = 11_900_000;
pub const IDX_RU: usize = 13_000_000;
pub const META: usize = 14_100_000;
pub const SCRATCH: usize = 14_200_000;
pub const NET_BASE: usize = 15_300_000;

const HASH_SLOTS: usize = 1 << 17;
const NEN: usize = 26;
const NRU: usize = 32;
const QEN_LEN: usize = NEN * NEN * NEN * NEN;
const QRU_LEN: usize = NRU * NRU * NRU * NRU;
const TEN_LEN: usize = NEN * NEN * NEN;
const TRU_LEN: usize = NRU * NRU * NRU;

const EN_A: &[u8; 26] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const PF_A: &[u8; 25] = b"ABCDEFGHIKLMNOPQRSTUVWXYZ";
const RU_A: [char; 32] = [
    'А','Б','В','Г','Д','Е','Ж','З','И','Й','К','Л','М','Н','О','П',
    'Р','С','Т','У','Ф','Х','Ц','Ч','Ш','Щ','Ъ','Ы','Ь','Э','Ю','Я',
];
const ENF: [f64; 26] = [8.167,1.492,2.782,4.253,12.702,2.228,2.015,6.094,6.966,0.153,0.772,4.025,2.406,6.749,7.507,1.929,0.095,5.987,6.327,9.056,2.758,0.978,2.360,0.150,1.974,0.074];
const RUF: [f64; 32] = [8.01,1.59,4.54,1.70,2.98,8.45,0.94,1.65,7.35,1.21,3.49,4.40,3.21,6.70,10.97,2.81,4.73,5.47,6.26,2.62,0.26,0.97,0.48,1.44,0.73,0.36,0.04,1.90,1.74,0.32,0.64,2.01];

static mut ARENA: [u8; ARENA_SIZE] = [0; ARENA_SIZE];
static mut STATE: [i32; 64] = [0; 64];
static mut RNG: u32 = 20_261_210;
static mut LEX_USED: usize = 0;
static mut LEX_WORDS: [u32; 2] = [0; 2];
static mut IDX_LEN: [u32; 2] = [0; 2];
static mut TXT_LEN: [u32; 2] = [0; 2];
static mut FLOOR_Q: [f64; 2] = [-13.0; 2];
static mut FLOOR_T: [f64; 2] = [-9.0; 2];
static mut REF_T: [f64; 2] = [-7.6; 2];
static mut REF_Q: [f64; 2] = [-9.0; 2];
static mut NQ: [u32; 2] = [0; 2];

#[inline] unsafe fn ap() -> *mut u8 { ARENA.as_mut_ptr() }
#[inline] unsafe fn cp() -> *const u8 { ARENA.as_ptr() }
#[inline] unsafe fn rd8(o: usize) -> u8 { *cp().add(o) }
#[inline] unsafe fn wr8(o: usize, v: u8) { *ap().add(o) = v; }
#[inline] unsafe fn rd16(o: usize) -> u16 { (cp().add(o) as *const u16).read_unaligned() }
#[inline] unsafe fn wr16(o: usize, v: u16) { (ap().add(o) as *mut u16).write_unaligned(v); }
#[inline] unsafe fn rd32(o: usize) -> u32 { (cp().add(o) as *const u32).read_unaligned() }
#[inline] unsafe fn wr32(o: usize, v: u32) { (ap().add(o) as *mut u32).write_unaligned(v); }
#[inline] unsafe fn fg(o: usize) -> f32 { (cp().add(o) as *const f32).read_unaligned() }
#[inline] unsafe fn fs(o: usize, v: f32) { (ap().add(o) as *mut f32).write_unaligned(v); }
#[inline] unsafe fn rd64(o: usize) -> f64 { (cp().add(o) as *const f64).read_unaligned() }
#[inline] unsafe fn wr64(o: usize, v: f64) { (ap().add(o) as *mut f64).write_unaligned(v); }
#[inline] fn arena_range(off: u32, len: usize) -> bool {
    let start = off as usize;
    start <= ARENA_SIZE && len <= ARENA_SIZE - start
}

#[inline] fn az(l: i32) -> usize { if l == 1 { NRU } else { NEN } }
#[inline] fn tbl_t(l: i32) -> usize { if l == 1 { TBL_TRU } else { TBL_TEN } }
#[inline] fn tbl_q(l: i32) -> usize { if l == 1 { TBL_QRU } else { TBL_QEN } }
#[inline] fn idx_off(l: i32) -> usize { if l == 1 { IDX_RU } else { IDX_EN } }
#[inline] fn txt_off(l: i32) -> usize { if l == 1 { TXT_RU } else { TXT_EN } }
#[inline] fn clamp01(x: f64) -> f64 { if x < 0.0 { 0.0 } else if x > 1.0 { 1.0 } else { x } }
#[inline] fn imod(a: i32, n: i32) -> i32 { if n == 0 { 0 } else { ((a % n) + n) % n } }
#[inline] fn score_cmp_desc(a: f64, b: f64) -> std::cmp::Ordering {
    match (a.is_finite(), b.is_finite()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ if a.is_nan() && !b.is_nan() => std::cmp::Ordering::Greater,
        _ if !a.is_nan() && b.is_nan() => std::cmp::Ordering::Less,
        _ => b.total_cmp(&a),
    }
}

fn lower_char(c: char, lang: i32) -> i32 {
    if lang == 1 {
        let l = if c == 'Ё' || c == 'ё' { 'е' } else { c.to_lowercase().next().unwrap_or(c) };
        for i in 0..NRU {
            if RU_A[i].to_lowercase().next().unwrap_or(RU_A[i]) == l { return i as i32; }
        }
        -1
    } else {
        let l = c.to_ascii_lowercase();
        if l.is_ascii_lowercase() { (l as u8 - b'a') as i32 } else { -1 }
    }
}

fn utf8_decode(bytes: &[u8]) -> Vec<char> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let (cpv, adv) = if b < 0x80 { (b as u32, 1) }
        else if b >> 5 == 0b110 && i + 1 < bytes.len() {
            (((b as u32 & 0x1F) << 6) | (bytes[i+1] as u32 & 0x3F), 2)
        } else if b >> 4 == 0b1110 && i + 2 < bytes.len() {
            (((b as u32 & 0x0F) << 12) | ((bytes[i+1] as u32 & 0x3F) << 6) | (bytes[i+2] as u32 & 0x3F), 3)
        } else if b >> 3 == 0b11110 && i + 3 < bytes.len() {
            (((b as u32 & 0x07) << 18) | ((bytes[i+1] as u32 & 0x3F) << 12)
             | ((bytes[i+2] as u32 & 0x3F) << 6) | (bytes[i+3] as u32 & 0x3F), 4)
        } else { (0xFFFD, 1) };
        if let Some(c) = char::from_u32(cpv) { out.push(c); }
        i += adv;
    }
    out
}

fn fnv(lang: u8, data: &[u8]) -> u32 {
    let mut h: u32 = 2_166_136_261;
    h = (h ^ lang as u32).wrapping_mul(16_777_619);
    for &b in data { h = (h ^ b as u32).wrapping_mul(16_777_619); }
    if h == 0 { h = 1; }
    h
}

unsafe fn hash_clear() { for s in 0..HASH_SLOTS { wr32(HASH + s * 12, 0); } }

unsafe fn hash_put(h: u32, len: u32, off: u32) -> bool {
    let mut s = (h as usize) & (HASH_SLOTS - 1);
    for _ in 0..HASH_SLOTS {
        let k = rd32(HASH + s * 12);
        if k == 0 {
            wr32(HASH + s * 12, h);
            wr32(HASH + s * 12 + 4, len);
            wr32(HASH + s * 12 + 8, off);
            return true;
        }
        if k == h && rd32(HASH + s * 12 + 4) == len { return false; }
        s = (s + 1) & (HASH_SLOTS - 1);
    }
    false
}

unsafe fn hash_get(h: u32, len: u32) -> i32 {
    let mut s = (h as usize) & (HASH_SLOTS - 1);
    for _ in 0..64 {
        let k = rd32(HASH + s * 12);
        if k == 0 { return -1; }
        if k == h && rd32(HASH + s * 12 + 4) == len { return rd32(HASH + s * 12 + 8) as i32; }
        s = (s + 1) & (HASH_SLOTS - 1);
    }
    -1
}

unsafe fn lex_add(lang: i32, word: &[u8]) {
    if word.len() < 2 || word.len() > 18 { return; }
    if LEX_USED + word.len() > LEXB_CAP { return; }
    let h = fnv(lang as u8, word);
    let off = LEX_USED as u32;
    if hash_put(h, word.len() as u32, off) {
        for (i, &b) in word.iter().enumerate() { wr8(LEXB + LEX_USED + i, b); }
        LEX_USED += word.len();
        LEX_WORDS[lang as usize] += 1;
    }
}

// ═══════════════ СЛУЖЕБНЫЕ ═══════════════

#[no_mangle] pub extern "C" fn arena_ptr() -> u32 { unsafe { cp() as u32 } }
#[no_mangle] pub extern "C" fn arena_size() -> u32 { ARENA_SIZE as u32 }
#[no_mangle] pub extern "C" fn abi_version() -> u32 { 2 }

#[no_mangle]
pub extern "C" fn engine_init() {
    unsafe {
        LEX_USED = 0; LEX_WORDS = [0; 2]; IDX_LEN = [0; 2]; TXT_LEN = [0; 2];
        hash_clear();
        for i in 0..TEN_LEN { fs(TBL_TEN + i * 4, 0.0); }
        for i in 0..TRU_LEN { fs(TBL_TRU + i * 4, 0.0); }
        for i in 0..QEN_LEN { fs(TBL_QEN + i * 4, 0.0); }
        for i in 0..QRU_LEN { fs(TBL_QRU + i * 4, 0.0); }
        STATE = [0; 64];
        RNG = 20_261_210;
    }
}

#[no_mangle]
pub extern "C" fn load_corpus(lang: i32, off: u32, len: u32) -> i32 {
    if lang != 0 && lang != 1 { return -1; }
    unsafe {
        let src = core::slice::from_raw_parts(cp().add(off as usize), len as usize);
        let chars = utf8_decode(src);
        let dst = txt_off(lang);
        let mut n = 0usize;
        for &c in &chars {
            let mut buf = [0u8; 4];
            let s = c.encode_utf8(&mut buf);
            if n + s.len() < 1_000_000 {
                for &b in s.as_bytes() { wr8(dst + n, b); n += 1; }
            }
        }
        TXT_LEN[lang as usize] = n as u32;
        let mut idxn = 0usize;
        let mut word: Vec<u8> = Vec::with_capacity(24);
        let io = idx_off(lang);
        for &c in &chars {
            let v = lower_char(c, lang);
            if v >= 0 {
                if idxn < 1_000_000 { wr8(io + idxn, v as u8); idxn += 1; }
                word.push(v as u8);
            } else if !word.is_empty() { lex_add(lang, &word); word.clear(); }
        }
        if !word.is_empty() { lex_add(lang, &word); }
        IDX_LEN[lang as usize] = idxn as u32;
        idxn as i32
    }
}

#[no_mangle]
pub extern "C" fn lex_load(off: u32, len: u32) -> i32 {
    unsafe {
        let mut i = 0usize;
        let end = len as usize;
        while i < end {
            let lang = rd8(off as usize + i);
            if lang == 255 { break; }
            if i + 2 > end { return -1; }
            let n = rd8(off as usize + i + 1) as usize;
            i += 2;
            if i + n > end { return -1; }
            if lang <= 1 && (2..=18).contains(&n) {
                let word = core::slice::from_raw_parts(cp().add(off as usize + i), n);
                if word.iter().all(|&c| (c as usize) < az(lang as i32)) { lex_add(lang as i32, word); }
            }
            i += n;
        }
        (LEX_WORDS[0] + LEX_WORDS[1]) as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn lex_count(lang: i32) -> i32 {
    unsafe { if lang == 0 || lang == 1 { LEX_WORDS[lang as usize] as i32 }
             else { (LEX_WORDS[0] + LEX_WORDS[1]) as i32 } }
}
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn lex_bytes() -> i32 { unsafe { LEX_USED as i32 } }
#[no_mangle] pub extern "C" fn set_ref(lang: i32, t: f64, q: f64) {
    if lang == 0 || lang == 1 { unsafe { REF_T[lang as usize] = t; REF_Q[lang as usize] = q; } }
}

// ═══════════════ 43 ЭКСПОРТА ═══════════════

#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn md(a: i32, b: i32) -> i32 { imod(a, b) }

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn minv(a: i32, n: i32) -> i32 {
    if n <= 0 { return 0; }
    let a = imod(a, n);
    for i in 1..n { if (a * i) % n == 1 { return i; } }
    0
}

#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn st(i: i32) -> i32 { unsafe { if i >= 0 && (i as usize) < 64 { STATE[i as usize] } else { 0 } } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn sst(i: i32, v: i32) { unsafe { if i >= 0 && (i as usize) < 64 { STATE[i as usize] = v; } } }
#[no_mangle] pub extern "C" fn srand(s: i32) { unsafe { RNG = if s == 0 { 1 } else { s as u32 }; } }

#[no_mangle]
pub extern "C" fn rnd() -> i32 {
    unsafe { let mut x = RNG; x ^= x << 13; x ^= x >> 17; x ^= x << 5; RNG = x; (x & 0x7FFF_FFFF) as i32 }
}
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn rndn(n: i32) -> i32 { if n <= 0 { 0 } else { rnd() % n } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn rndf() -> f64 { (rnd() as f64) / 2_147_483_648.0 }
#[no_mangle] pub extern "C" fn langN(l: i32) -> i32 { az(l) as i32 }
#[cfg_attr(not(feature = "mini"), no_mangle)]
#[cfg_attr(feature = "mini", allow(non_snake_case))]
pub extern "C" fn triB(l: i32) -> i32 { tbl_t(l) as i32 }

#[no_mangle] pub extern "C" fn zero(off: i32, n: i32) { unsafe { for i in 0..n as usize { wr8(off as usize + i, 0); } } }
#[no_mangle] pub extern "C" fn cpy(dst: i32, src: i32, n: i32) { unsafe { core::ptr::copy(cp().add(src as usize), ap().add(dst as usize), n as usize); } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn fact(n: i32) -> i32 { let mut r = 1i32; for i in 2..=n { r = r.saturating_mul(i); } r }
#[no_mangle] pub extern "C" fn eqbuf(a: i32, b: i32, n: i32) -> i32 {
    unsafe { for i in 0..n as usize { if rd8(a as usize + i) != rd8(b as usize + i) { return 0; } } } 1
}
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn lnf(x: f64) -> f64 { if x <= 0.0 { -700.0 } else { x.ln() } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn exp64(x: f64) -> f64 { if x < -700.0 { 0.0 } else if x > 700.0 { f64::MAX } else { x.exp() } }

#[no_mangle]
pub extern "C" fn ioc(ptr: i32, n: i32, nn: i32) -> f64 {
    if n < 2 { return 0.0; }
    let mut cnt = vec![0u32; nn as usize];
    unsafe { for i in 0..n as usize { let v = rd8(ptr as usize + i) as usize; if v < cnt.len() { cnt[v] += 1; } } }
    let mut s = 0f64;
    for &c in &cnt { s += (c as f64) * (c as f64 - 1.0); }
    s / ((n as f64) * (n as f64 - 1.0))
}

#[no_mangle]
pub extern "C" fn chi(ptr: i32, n: i32, lang: i32) -> f64 {
    if n < 1 { return 0.0; }
    let nn = az(lang);
    let mut cnt = vec![0u32; nn];
    unsafe { for i in 0..n as usize { let v = rd8(ptr as usize + i) as usize; if v < nn { cnt[v] += 1; } } }
    let mut s = 0f64;
    for i in 0..nn {
        let f = if lang == 1 { RUF[i] } else { ENF[i] } / 100.0;
        let e = f * n as f64;
        if e > 0.0 { let d = cnt[i] as f64 - e; s += d * d / e; }
    }
    s / n as f64
}

#[no_mangle]
pub extern "C" fn ent(ptr: i32, n: i32, nn: i32) -> f64 {
    if n < 1 { return 0.0; }
    let mut cnt = vec![0u32; nn as usize];
    unsafe { for i in 0..n as usize { let v = rd8(ptr as usize + i) as usize; if v < cnt.len() { cnt[v] += 1; } } }
    let mut h = 0f64;
    for &c in &cnt { if c > 0 { let p = c as f64 / n as f64; h -= p * p.log2(); } }
    h
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn colioc(ptr: i32, n: i32, l: i32, out: i32, nn: i32) -> f64 {
    if l < 1 || n < 2 { return 0.0; }
    let mut best = 0f64;
    for c in 0..l as usize {
        let mut cnt = vec![0u32; nn as usize];
        let mut k = 0u32;
        let mut i = c;
        while i < n as usize {
            unsafe { let v = rd8(ptr as usize + i) as usize; if v < cnt.len() { cnt[v] += 1; } }
            k += 1; i += l as usize;
        }
        let v = if k > 1 {
            let mut s = 0f64;
            for &x in &cnt { s += (x as f64) * (x as f64 - 1.0); }
            s / ((k as f64) * (k as f64 - 1.0))
        } else { 0.0 };
        unsafe { wr64(out as usize + c * 8, v); }
        if v > best { best = v; }
    }
    best
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn fried(ptr: i32, n: i32, lang: i32, out: i32) -> f64 {
    let nn = az(lang);
    let ic = ioc(ptr, n, nn as i32);
    let nf = n as f64;
    let den = (nf - 1.0) * ic - 0.0385 * nf + 0.0655;
    let l = if den.abs() < 1e-9 { 1.0 } else { (0.0265 * nf) / den };
    let v = l.max(1.0).min(24.0);
    unsafe { wr64(out as usize, v); }
    v
}

#[no_mangle]
pub extern "C" fn caesar(src: i32, n: i32, dst: i32, sh: i32, dir: i32, nn: i32) {
    unsafe { for i in 0..n as usize {
        let c = rd8(src as usize + i) as i32;
        wr8(dst as usize + i, imod(if dir != 0 { c - sh } else { c + sh }, nn) as u8);
    } }
}

#[no_mangle]
pub extern "C" fn affine(src: i32, n: i32, dst: i32, a: i32, b: i32, dir: i32, nn: i32) {
    let iv = if dir != 0 { minv(a, nn) } else { 1 };
    unsafe { for i in 0..n as usize {
        let c = rd8(src as usize + i) as i32;
        let v = if dir != 0 { imod(iv * (c - b), nn) } else { imod(a * c + b, nn) };
        wr8(dst as usize + i, v as u8);
    } }
}

#[no_mangle]
pub extern "C" fn subst(src: i32, n: i32, dst: i32, map: i32, dir: i32, nn: i32) {
    let nn = nn as usize;
    let mut inv = vec![0u8; nn];
    unsafe {
        if dir != 0 { for i in 0..nn { let m = rd8(map as usize + i) as usize; if m < nn { inv[m] = i as u8; } } }
        for i in 0..n as usize {
            let c = (rd8(src as usize + i) as usize).min(nn - 1);
            let v = if dir != 0 { inv[c] } else { rd8(map as usize + c) };
            wr8(dst as usize + i, v);
        }
    }
}

#[no_mangle]
pub extern "C" fn poly(src: i32, n: i32, dst: i32, key: i32, kl: i32, mode: i32, dir: i32, nn: i32, step: i32) {
    if kl < 1 { return; }
    let half = nn / 2;
    let mut st: Vec<i32> = Vec::with_capacity(n as usize + kl as usize);
    unsafe {
        for j in 0..kl as usize { st.push(rd8(key as usize + j) as i32); }
        for i in 0..n as usize {
            let c = rd8(src as usize + i) as i32;
            let mut k = if mode == 4 || mode == 5 { if i < st.len() { st[i] } else { 0 } } else { st[i % kl as usize] };
            if mode == 7 { k = imod(k + (i / kl as usize) as i32 * step, nn); }
            if mode == 8 { k = imod(i as i32, nn); }
            let r = match mode {
                0 | 6 | 7 | 8 => imod(if dir != 0 { c - k } else { c + k }, nn),
                1 => imod(k - c, nn),
                2 => imod(if dir != 0 { c + k } else { c - k }, nn),
                3 => { let j = k / 2;
                    if c < half { imod(c + if dir != 0 { -j } else { j }, half) + half }
                    else { imod(c - half + if dir != 0 { -j } else { j }, half) } }
                _ => { let r = imod(if dir != 0 { c - k } else { c + k }, nn);
                    while st.len() <= i + kl as usize { st.push(0); }
                    st[i + kl as usize] = if mode == 4 { if dir != 0 { r } else { c } } else { if dir != 0 { c } else { r } };
                    r }
            };
            wr8(dst as usize + i, r as u8);
        }
    }
}

#[no_mangle]
pub extern "C" fn hill2(src: i32, n: i32, dst: i32, a: i32, b: i32, c: i32, d: i32, dir: i32, nn: i32) {
    let iv = minv(imod(a * d - b * c, nn), nn);
    if iv == 0 { return; }
    let m = if dir != 0 { [imod(iv*d,nn), imod(-iv*b,nn), imod(-iv*c,nn), imod(iv*a,nn)] } else { [a,b,c,d] };
    unsafe {
        let mut i = 0usize;
        while i + 1 < n as usize {
            let x = rd8(src as usize + i) as i32;
            let y = rd8(src as usize + i + 1) as i32;
            wr8(dst as usize + i, imod(m[0]*x + m[1]*y, nn) as u8);
            wr8(dst as usize + i + 1, imod(m[2]*x + m[3]*y, nn) as u8);
            i += 2;
        }
        if n % 2 == 1 { wr8(dst as usize + n as usize - 1, rd8(src as usize + n as usize - 1)); }
    }
}

#[no_mangle]
pub extern "C" fn rail(src: i32, n: i32, dst: i32, r: i32, dir: i32) {
    if r < 2 { cpy(dst, src, n); return; }
    let cy = 2 * (r - 1) as usize;
    let mut k = 0usize;
    unsafe {
        for row in 0..r as usize {
            for i in 0..n as usize {
                let ph = i % cy;
                if ph == row || ph == cy - row {
                    if dir != 0 { wr8(dst as usize + i, rd8(src as usize + k)); }
                    else { wr8(dst as usize + k, rd8(src as usize + i)); }
                    k += 1;
                }
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn scyt(src: i32, n: i32, dst: i32, w: i32, dir: i32) {
    if w < 2 { cpy(dst, src, n); return; }
    let mut k = 0usize;
    unsafe {
        for c in 0..w as usize {
            let mut i = c;
            while i < n as usize {
                if dir != 0 { wr8(dst as usize + i, rd8(src as usize + k)); }
                else { wr8(dst as usize + k, rd8(src as usize + i)); }
                k += 1; i += w as usize;
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn coltr(src: i32, n: i32, dst: i32, key: i32, kl: i32, dir: i32) {
    if kl < 2 { cpy(dst, src, n); return; }
    let mut ord: Vec<usize> = (0..kl as usize).collect();
    unsafe { ord.sort_by_key(|&x| (rd8(key as usize + x), x)); }
    let mut k = 0usize;
    unsafe {
        for &c in &ord {
            let mut i = c;
            while i < n as usize {
                if dir != 0 { wr8(dst as usize + i, rd8(src as usize + k)); }
                else { wr8(dst as usize + k, rd8(src as usize + i)); }
                k += 1; i += kl as usize;
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn xorb(src: i32, n: i32, dst: i32, key: i32, kl: i32, nn: i32) {
    if kl < 1 { return; }
    unsafe { for i in 0..n as usize {
        let c = rd8(src as usize + i) as i32;
        let k = rd8(key as usize + i % kl as usize) as i32;
        wr8(dst as usize + i, imod(c ^ k, nn) as u8);
    } }
}

#[no_mangle]
pub extern "C" fn rev(src: i32, n: i32, dst: i32) {
    unsafe { for i in 0..n as usize { wr8(dst as usize + i, rd8(src as usize + n as usize - 1 - i)); } }
}

#[no_mangle]
pub extern "C" fn train() -> i32 {
    unsafe {
        for lang in 0..2i32 {
            let nn = az(lang);
            let tb = tbl_t(lang); let qb = tbl_q(lang);
            let tlen = if lang == 1 { TRU_LEN } else { TEN_LEN };
            let qlen = if lang == 1 { QRU_LEN } else { QEN_LEN };
            for i in 0..tlen { fs(tb + i * 4, 0.0); }
            for i in 0..qlen { fs(qb + i * 4, 0.0); }
            let mut tot3 = 0f64; let mut tot4 = 0f64;
            let io = idx_off(lang);
            let cn = IDX_LEN[lang as usize] as usize;
            if cn >= 4 {
                for i in 0..cn - 2 {
                    let k = (rd8(io+i) as usize * nn + rd8(io+i+1) as usize) * nn + rd8(io+i+2) as usize;
                    fs(tb + k*4, fg(tb + k*4) + 1.0); tot3 += 1.0;
                }
                for i in 0..cn - 3 {
                    let k = ((rd8(io+i) as usize * nn + rd8(io+i+1) as usize) * nn + rd8(io+i+2) as usize) * nn + rd8(io+i+3) as usize;
                    fs(qb + k*4, fg(qb + k*4) + 1.0); tot4 += 1.0;
                }
            }
            let mut widx = 0u32;
            for s in 0..HASH_SLOTS {
                let h = rd32(HASH + s * 12);
                if h == 0 { continue; }
                let len = rd32(HASH + s * 12 + 4) as usize;
                let off = rd32(HASH + s * 12 + 8) as usize;
                let w = (7.0f32 / (1.0 + (widx as f32) / 200.0)).max(0.5);
                if len >= 3 {
                    for i in 0..len - 2 {
                        let k = (rd8(LEXB+off+i) as usize * nn + rd8(LEXB+off+i+1) as usize) * nn + rd8(LEXB+off+i+2) as usize;
                        fs(tb + k*4, fg(tb + k*4) + w); tot3 += w as f64;
                    }
                }
                if len >= 4 {
                    for i in 0..len - 3 {
                        let k = ((rd8(LEXB+off+i) as usize * nn + rd8(LEXB+off+i+1) as usize) * nn + rd8(LEXB+off+i+2) as usize) * nn + rd8(LEXB+off+i+3) as usize;
                        fs(qb + k*4, fg(qb + k*4) + w); tot4 += w as f64;
                    }
                }
                widx += 1;
            }
            let f3_ = (0.5f64 / tot3.max(1.0)).ln();
            let f4_ = (0.01f64 / tot4.max(1.0)).ln();
            let mut nz = 0u32;
            for i in 0..tlen {
                let c = fg(tb + i*4);
                fs(tb + i*4, if c > 0.0 { ((c as f64)/tot3).ln() as f32 } else { f3_ as f32 });
            }
            for i in 0..qlen {
                let c = fg(qb + i*4);
                if c > 0.0 { fs(qb + i*4, ((c as f64)/tot4).ln() as f32); nz += 1; }
                else { fs(qb + i*4, f4_ as f32); }
            }
            FLOOR_T[lang as usize] = f3_;
            FLOOR_Q[lang as usize] = f4_;
            NQ[lang as usize] = nz;
        }
        (LEX_WORDS[0] + LEX_WORDS[1]) as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn nq_count(l: i32) -> i32 { unsafe { NQ[l as usize] as i32 } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn floor_t(l: i32) -> f64 { unsafe { FLOOR_T[l as usize] } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn floor_q(l: i32) -> f64 { unsafe { FLOOR_Q[l as usize] } }

#[no_mangle]
pub extern "C" fn score(ptr: i32, n: i32, lang: i32) -> f64 {
    if n < 3 { return unsafe { FLOOR_T[lang as usize] * (n.max(1) as f64) }; }
    let nn = az(lang); let tb = tbl_t(lang);
    let mut s = 0f64;
    unsafe {
        for i in 0..n as usize - 2 {
            let k = (rd8(ptr as usize+i) as usize * nn + rd8(ptr as usize+i+1) as usize) * nn + rd8(ptr as usize+i+2) as usize;
            s += fg(tb + k*4) as f64;
        }
    }
    s
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn nscore(avg: f64) -> f64 {
    unsafe { let f = FLOOR_T[0]; let r = REF_T[0];
        let d = if r - f > 0.4 { r - f } else { 0.4 };
        clamp01((avg - f) / d) }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn confc(avg: f64, refr: f64, n: i32) -> f64 {
    unsafe { let f = FLOOR_T[0];
        let d = if refr - f > 0.4 { refr - f } else { 0.4 };
        let base = clamp01((avg - f) / d);
        let lenf = (n as f64 / 60.0).min(1.0).max(0.35);
        (100.0 * base * lenf).max(0.0).min(100.0) }
}

#[no_mangle]
pub extern "C" fn findw(ptr: i32, len: i32, lang: i32) -> i32 {
    if len < 2 || len > 18 { return -1; }
    unsafe { let w = core::slice::from_raw_parts(cp().add(ptr as usize), len as usize);
        hash_get(fnv(lang as u8, w), len as u32) }
}

#[no_mangle]
pub extern "C" fn mlen(ptr: i32, from: i32, n: i32, lang: i32) -> i32 {
    let mut best = 0i32;
    let nn = n as usize;
    unsafe {
        let mut i = from.max(0) as usize;
        while i < nn {
            let mx = (nn - i).min(18);
            let mut hit = 0usize;
            for l in (2..=mx).rev() {
                let w = core::slice::from_raw_parts(cp().add(ptr as usize + i), l);
                if hash_get(fnv(lang as u8, w), l as u32) >= 0 { hit = l; break; }
            }
            if hit > 0 { if hit as i32 > best { best = hit as i32; } i += hit; } else { i += 1; }
        }
    }
    best
}

unsafe fn dp_table(b: &[u8], lang: i32) -> (Vec<f64>, Vec<u8>) {
    let n = b.len();
    let mut best = vec![0f64; n + 1];
    let mut pick = vec![0u8; n + 1];
    for i in (0..n).rev() {
        best[i] = best[i + 1];
        let mx = (n - i).min(18);
        for l in 2..=mx {
            if hash_get(fnv(lang as u8, &b[i..i+l]), l as u32) >= 0 {
                let g = l as f64 + best[i + l];
                if g > best[i] { best[i] = g; pick[i] = l as u8; }
            }
        }
    }
    (best, pick)
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn cover(ptr: i32, n: i32, lang: i32) -> f64 {
    if n < 1 { return 0.0; }
    unsafe {
        let b = core::slice::from_raw_parts(cp().add(ptr as usize), n as usize);
        let (best, _) = dp_table(b, lang);
        best[0] / n as f64
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn seg(ptr: i32, n: i32, lang: i32, out: i32) -> i32 {
    if n < 1 { return 0; }
    unsafe {
        let b = core::slice::from_raw_parts(cp().add(ptr as usize), n as usize);
        let (_, pick) = dp_table(b, lang);
        let mut i = 0usize; let mut cnt = 0i32;
        while i < n as usize {
            let l = pick[i] as usize;
            if l > 0 { wr8(out as usize + cnt as usize, l as u8); cnt += 1; i += l; } else { i += 1; }
        }
        cnt
    }
}

#[no_mangle]
pub extern "C" fn detect(n: i32) -> i32 {
    let mut letters = 0; let mut digits = 0; let mut ab = 0; let mut hash_mark = 0; let mut other = 0; let mut total = 0;
    unsafe {
        for i in 0..n as usize {
            let c = rd16(RAW + i * 2);
            if c <= 32 { continue; }
            total += 1;
            let ch = char::from_u32(c as u32).unwrap_or(' ');
            if ch == '#' { hash_mark += 1; }
            if ch.is_ascii_alphabetic() || (ch >= 'А' && ch <= 'я') || ch == 'Ё' || ch == 'ё' {
                letters += 1;
                if ch == 'A' || ch == 'B' || ch == 'a' || ch == 'b' { ab += 1; }
            } else if ch.is_ascii_digit() { digits += 1; } else { other += 1; }
        }
    }
    if total == 0 { return 0; }
    if hash_mark > 0 && letters > 0 { return 6; }
    if ab == total { return 5; }
    if letters * 10 >= total * 8 { return 0; }
    if digits * 10 >= total * 7 { return 1; }
    if other * 10 >= total * 5 { return 2; }
    0
}

#[no_mangle]
pub extern "C" fn normL(n: i32, lang: i32) -> i32 {
    let mut k = 0usize;
    unsafe {
        for i in 0..n as usize {
            let c = rd16(RAW + i * 2);
            let ch = char::from_u32(c as u32).unwrap_or(' ');
            let v = lower_char(ch, lang);
            if v >= 0 { wr8(CT + k, v as u8); k += 1; }
        }
    }
    k as i32
}

#[no_mangle]
pub extern "C" fn tonum(src: i32, n: i32, dst: i32, mode: i32, nn: i32) -> i32 {
    unsafe { for i in 0..n as usize {
        let v = rd8(src as usize + i) as i32;
        let x = if mode == 0 { imod(v, nn) + 1 } else { imod(v, nn) };
        wr8(dst as usize + i, x as u8);
    } }
    n
}

#[no_mangle]
pub extern "C" fn tosym(src: i32, n: i32, dst: i32, alpha: i32, nn: i32) -> i32 {
    unsafe { for i in 0..n as usize {
        let v = imod(rd8(src as usize + i) as i32, nn) as usize;
        wr16(dst as usize + i * 2, rd16(alpha as usize + v * 2));
    } }
    n
}

// ═══════════════ БАЛЛЫ ═══════════════

unsafe fn qsum_buf(b: &[u8], lang: i32) -> f64 {
    let n = b.len();
    if n < 4 { return FLOOR_Q[lang as usize] * (n.max(1) as f64); }
    let nn = az(lang); let qb = tbl_q(lang);
    let mut s = 0f64;
    for i in 0..n - 3 {
        let k = ((b[i] as usize * nn + b[i+1] as usize) * nn + b[i+2] as usize) * nn + b[i+3] as usize;
        s += fg(qb + k*4) as f64;
    }
    s
}
unsafe fn tavg_buf(b: &[u8], lang: i32) -> f64 {
    let n = b.len();
    if n < 3 { return FLOOR_T[lang as usize]; }
    let nn = az(lang); let tb = tbl_t(lang);
    let mut s = 0f64;
    for i in 0..n - 2 {
        let k = (b[i] as usize * nn + b[i+1] as usize) * nn + b[i+2] as usize;
        s += fg(tb + k*4) as f64;
    }
    s / (n - 2) as f64
}
unsafe fn tnorm_buf(b: &[u8], lang: i32) -> f64 {
    let f = FLOOR_T[lang as usize]; let r = REF_T[lang as usize];
    let d = if r - f > 0.4 { r - f } else { 0.4 };
    clamp01((tavg_buf(b, lang) - f) / d)
}
unsafe fn wsum_buf(b: &[u8], lang: i32) -> f64 {
    let n = b.len(); let mut i = 0usize; let mut w = 0f64;
    while i < n {
        let mx = (n - i).min(18); let mut hit = 0usize;
        for l in (2..=mx).rev() {
            if hash_get(fnv(lang as u8, &b[i..i+l]), l as u32) >= 0 { hit = l; break; }
        }
        if hit > 0 { w += ((hit as f64) - 2.0).powf(1.6); i += hit; } else { i += 1; }
    }
    w
}
/// cov, long, words, gap → 4 f64 по smещению.
unsafe fn judge_buf(b: &[u8], lang: i32, out: usize) {
    let n = b.len();
    if n == 0 { for i in 0..4 { wr64(out + i*8, 0.0); } return; }
    let (best, pick) = dp_table(b, lang);
    let mut i = 0usize; let mut long = 0usize; let mut cnt = 0usize;
    let mut cov = vec![0u8; n];
    while i < n {
        let l = pick[i] as usize;
        if l > 0 {
            for j in 0..l { cov[i+j] = 1; }
            if l >= 4 { long += l; }
            if l >= 3 { cnt += 1; }
            i += l;
        } else { i += 1; }
    }
    let mut mg = 0usize; let mut g = 0usize;
    for k in 0..n { if cov[k] == 0 { g += 1; if g > mg { mg = g; } } else { g = 0; } }
    wr64(out, best[0] / n as f64);
    wr64(out + 8, long as f64 / n as f64);
    wr64(out + 16, cnt as f64);
    wr64(out + 24, mg as f64);
}

// ═══════════════ ТОКЕНИЗАТОР ═══════════════

#[cfg(not(feature = "mini"))]
mod tokenization {
use super::*;

struct Tok { kind: i32, bytes: Vec<u8>, off: Vec<u32>, len: Vec<u32>, map: Vec<(u64,u32)>, ma: Vec<u32>, mb: Vec<u32> }
static mut TOK: Option<Tok> = None;

fn tkey(s: &[u8]) -> u64 {
    let mut h = 1469598103934665603u64;
    for &b in s { h = (h ^ b as u64).wrapping_mul(1099511628211); }
    h
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn tok_reset(kind: i32) {
    unsafe {
        let mut t = Tok { kind, bytes: Vec::new(), off: Vec::new(), len: Vec::new(), map: Vec::new(), ma: Vec::new(), mb: Vec::new() };
        t.off.push(0); t.len.push(0); t.map.push((tkey(b""), 0));
        TOK = Some(t);
    }
}

unsafe fn tok_find(t: &Tok, s: &[u8]) -> i32 {
    let k = tkey(s);
    for &(kk, id) in t.map.iter() { if kk == k { return id as i32; } }
    -1
}

unsafe fn tok_push(t: &mut Tok, s: &[u8]) -> u32 {
    let ex = tok_find(t, s);
    if ex >= 0 { return ex as u32; }
    let id = t.off.len() as u32;
    let o = t.bytes.len() as u32;
    t.bytes.extend_from_slice(s);
    t.off.push(o); t.len.push(s.len() as u32);
    t.map.push((tkey(s), id));
    id
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn tok_add(off: u32, len: u32) -> i32 {
    unsafe {
        let s = core::slice::from_raw_parts(cp().add(off as usize), len as usize).to_vec();
        if TOK.is_none() { tok_reset(2); }
        let t = TOK.as_mut().unwrap();
        tok_push(t, &s) as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn tok_merge(a: u32, b: u32) -> i32 {
    unsafe {
        if TOK.is_none() { return -1; }
        let t = TOK.as_mut().unwrap();
        if a as usize >= t.off.len() || b as usize >= t.off.len() { return -1; }
        let oa = t.off[a as usize] as usize; let la = t.len[a as usize] as usize;
        let ob = t.off[b as usize] as usize; let lb = t.len[b as usize] as usize;
        let mut s = Vec::with_capacity(la + lb);
        s.extend_from_slice(&t.bytes[oa..oa+la]);
        s.extend_from_slice(&t.bytes[ob..ob+lb]);
        let id = tok_push(t, &s);
        t.ma.push(a); t.mb.push(b);
        id as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn tok_vocab() -> i32 { unsafe { TOK.as_ref().map(|t| t.off.len() as i32).unwrap_or(0) } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn tok_merges() -> i32 { unsafe { TOK.as_ref().map(|t| t.ma.len() as i32).unwrap_or(0) } }

/// Кодирование потока букв (без пробелов) в токены. Пишет i32, возвращает count.
#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn tok_encode(ptr: u32, n: u32, out: u32) -> i32 {
    unsafe {
        let t = match TOK.as_mut() { Some(x) => x, None => return 0 };
        let b = core::slice::from_raw_parts(cp().add(ptr as usize), n as usize);
        let mut ids: Vec<i32> = Vec::new();
        if t.kind == 0 {
            for &c in b { let id = tok_find(t, &[c]); ids.push(if id >= 0 { id } else { 0 }); }
        } else if t.kind == 1 || t.ma.is_empty() {
            let id = tok_find(t, b); ids.push(if id >= 0 { id } else { 0 });
        } else {
            let mut sym: Vec<i32> = Vec::with_capacity(b.len() + 1);
            for &c in b { let id = tok_find(t, &[c]); sym.push(if id >= 0 { id } else { 0 }); }
            let end = tok_find(t, b"</w>");
            if end >= 0 { sym.push(end); }
            for m in 0..t.ma.len() {
                let a = t.ma[m] as i32; let bb = t.mb[m] as i32;
                let oa = t.off[a as usize] as usize; let la = t.len[a as usize] as usize;
                let ob = t.off[bb as usize] as usize; let lb = t.len[bb as usize] as usize;
                let mut mg = Vec::with_capacity(la + lb);
                mg.extend_from_slice(&t.bytes[oa..oa+la]);
                mg.extend_from_slice(&t.bytes[ob..ob+lb]);
                let mid = tok_find(t, &mg);
                if mid < 0 { continue; }
                let mut nxt = Vec::with_capacity(sym.len());
                let mut i = 0usize;
                while i < sym.len() {
                    if i+1 < sym.len() && sym[i] == a && sym[i+1] == bb { nxt.push(mid); i += 2; }
                    else { nxt.push(sym[i]); i += 1; }
                }
                sym = nxt;
            }
            ids = sym;
        }
        for (i, &id) in ids.iter().enumerate() { wr32(out as usize + i*4, id as u32); }
        ids.len() as i32
    }
}
}

// ═══════════════ СЕТЬ ═══════════════

#[cfg(not(feature = "mini"))]
mod neural {
use super::*;

const P_EMB: usize = 0; const P_G1: usize = 1; const P_G2: usize = 2;
const P_WQ: usize = 3; const P_WK: usize = 4; const P_WV: usize = 5; const P_WO: usize = 6;
const P_W1: usize = 7; const P_W3: usize = 8; const P_W2: usize = 9;
const P_WG: usize = 10; const P_WE: usize = 11; const P_WOUT: usize = 12;
const P_BO: usize = 13; const P_WF: usize = 14; const P_N: usize = 15;

#[derive(Clone, Copy)]
pub(super) struct NetMeta {
    pub(super) built: bool, d: usize, v: usize, e: usize, k: usize, ff: usize, f: usize, dc: usize, cap: usize,
    params: usize, pbase: usize, gbase: usize, m1base: usize, m2base: usize, embase: usize,
    poff: [usize; P_N],
    xs: usize, hs: usize, us: usize, ys: usize, ns: usize, os: usize,
    qs: usize, ks: usize, vs: usize, af: usize, bf: usize, nums: usize, zs: usize, ss: usize,
    aa: usize, bb: usize, sb: usize, hh: usize, cats: usize,
    pp: usize, gs: usize, eo: usize, pr: usize, lg: usize, idx: usize,
    den: usize, r1: usize, r2: usize, lse: usize, ssel: usize,
    cos: usize, sin: usize, pub(super) feat: usize,
    s: usize, z: usize, ds: usize, dz: usize, gsum: usize, balg: usize,
    qq: usize, kk: usize, vv: usize, zl: usize, dp: usize, dzl: usize, dcv: usize,
    dl: usize, tmpv: usize, dy: usize, dn: usize, du: usize, dx: usize, dov: usize,
    dnum: usize, da: usize, db: usize, dv: usize, dq: usize, dk: usize, dh: usize,
    dhh: usize, da2: usize, db2: usize, dgs: usize,
    t: u32,
    use_rope: bool, use_ffn: bool, sparse: bool, pub(super) use_feat: bool, use_ema: bool,
    lam: f32, bal: f32, zlc: f32, clip: f32, wd: f32,
}

pub(super) static mut NM: NetMeta = NetMeta {
    built: false, d: 0, v: 0, e: 0, k: 0, ff: 0, f: 16, dc: 0, cap: 0, params: 0,
    pbase: 0, gbase: 0, m1base: 0, m2base: 0, embase: 0, poff: [0; P_N],
    xs: 0, hs: 0, us: 0, ys: 0, ns: 0, os: 0, qs: 0, ks: 0, vs: 0, af: 0, bf: 0,
    nums: 0, zs: 0, ss: 0, aa: 0, bb: 0, sb: 0, hh: 0, cats: 0, pp: 0, gs: 0, eo: 0,
    pr: 0, lg: 0, idx: 0, den: 0, r1: 0, r2: 0, lse: 0, ssel: 0, cos: 0, sin: 0, feat: 0,
    s: 0, z: 0, ds: 0, dz: 0, gsum: 0, balg: 0, qq: 0, kk: 0, vv: 0, zl: 0, dp: 0, dzl: 0,
    dcv: 0, dl: 0, tmpv: 0, dy: 0, dn: 0, du: 0, dx: 0, dov: 0, dnum: 0, da: 0, db: 0,
    dv: 0, dq: 0, dk: 0, dh: 0, dhh: 0, da2: 0, db2: 0, dgs: 0, t: 0,
    use_rope: true, use_ffn: true, sparse: true, use_feat: true, use_ema: true,
    lam: 1.0, bal: 0.9, zlc: 0.02, clip: 1.0, wd: 0.02,
};
static mut NN_EPOCHS: u32 = 0;
static mut NN_STEPS: u32 = 0;
static mut NN_TOKENS: u64 = 0;
static mut NN_GNORM: f64 = 0.0;
static mut NN_AUX: f64 = 0.0;
static mut NN_LR: f64 = 0.0;
static mut NN_TRAINED: bool = false;
static mut NN_MICRO: i32 = 0;
static mut HIST: Vec<f64> = Vec::new();
static mut CAL: [f64; 8] = [0.0; 8];

#[inline] unsafe fn po(i: usize) -> usize { NM.pbase + NM.poff[i] * 4 }
#[inline] unsafe fn go_(i: usize) -> usize { NM.gbase + NM.poff[i] * 4 }

unsafe fn mv(dst: usize, w: usize, x: usize, r: usize, c: usize) {
    let wp = cp().add(w) as *const f32;
    let xp = cp().add(x) as *const f32;
    let dp = ap().add(dst) as *mut f32;
    for i in 0..r {
        let row = wp.add(i * c);
        let mut s0 = 0f32; let mut s1 = 0f32; let mut s2 = 0f32; let mut s3 = 0f32;
        let mut j = 0usize;
        while j + 3 < c {
            s0 += *row.add(j) * *xp.add(j);
            s1 += *row.add(j+1) * *xp.add(j+1);
            s2 += *row.add(j+2) * *xp.add(j+2);
            s3 += *row.add(j+3) * *xp.add(j+3);
            j += 4;
        }
        let mut s = s0 + s1 + s2 + s3;
        while j < c { s += *row.add(j) * *xp.add(j); j += 1; }
        *dp.add(i) = s;
    }
}
unsafe fn mv_add(dst: usize, w: usize, x: usize, r: usize, c: usize) {
    let wp = cp().add(w) as *const f32;
    let xp = cp().add(x) as *const f32;
    let dp = ap().add(dst) as *mut f32;
    for i in 0..r {
        let row = wp.add(i * c);
        let mut s = 0f32; let mut j = 0usize;
        while j + 3 < c {
            s += *row.add(j)*(*xp.add(j)) + *row.add(j+1)*(*xp.add(j+1))
               + *row.add(j+2)*(*xp.add(j+2)) + *row.add(j+3)*(*xp.add(j+3));
            j += 4;
        }
        while j < c { s += *row.add(j) * *xp.add(j); j += 1; }
        *dp.add(i) += s;
    }
}
unsafe fn mvt(dst: usize, w: usize, x: usize, r: usize, c: usize, add: bool) {
    let wp = cp().add(w) as *const f32;
    let xp = cp().add(x) as *const f32;
    let dp = ap().add(dst) as *mut f32;
    if !add { for j in 0..c { *dp.add(j) = 0.0; } }
    for i in 0..r {
        let row = wp.add(i * c); let v = *xp.add(i);
        let mut j = 0usize;
        while j + 3 < c {
            *dp.add(j) += *row.add(j)*v;
            *dp.add(j+1) += *row.add(j+1)*v;
            *dp.add(j+2) += *row.add(j+2)*v;
            *dp.add(j+3) += *row.add(j+3)*v;
            j += 4;
        }
        while j < c { *dp.add(j) += *row.add(j)*v; j += 1; }
    }
}
unsafe fn outer(g: usize, dy: usize, x: usize, r: usize, c: usize, s: f32) {
    let gp = ap().add(g) as *mut f32;
    let dyp = cp().add(dy) as *const f32;
    let xp = cp().add(x) as *const f32;
    for i in 0..r {
        let v = *dyp.add(i) * s;
        if v == 0.0 { continue; }
        let row = gp.add(i * c);
        let mut j = 0usize;
        while j + 3 < c {
            *row.add(j) += v * *xp.add(j);
            *row.add(j+1) += v * *xp.add(j+1);
            *row.add(j+2) += v * *xp.add(j+2);
            *row.add(j+3) += v * *xp.add(j+3);
            j += 4;
        }
        while j < c { *row.add(j) += v * *xp.add(j); j += 1; }
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_build(d: i32, v: i32, e: i32, k: i32, cap: i32) -> i32 {
    unsafe {
        let d = d as usize; let v = v as usize; let e = e as usize;
        let k = (k as usize).min(e).max(1); let cap = cap as usize;
        let ff = 2 * d; let f = 16usize; let dc = d + f;
        let sizes = [v*d, d, d, d*d, d*d, d*d, d*d, ff*d, ff*d, d*ff, e*dc, e*v*d, v*d, v, v*f];
        let mut poff = [0usize; P_N];
        let mut acc = 0usize;
        for i in 0..P_N { poff[i] = acc; acc += sizes[i]; }
        let params = acc;
        let mut cur = NET_BASE;
        let pbase = cur; cur += params * 4;
        let gbase = cur; cur += params * 4;
        let m1base = cur; cur += params * 4;
        let m2base = cur; cur += params * 4;
        let embase = cur; cur += params * 4;
        let mut al = |n: usize| -> usize { let o = cur; cur += ((n * 4) + 3) & !3; o };
        let cd = cap * d;
        let xs = al(cd); let hs = al(cd); let us = al(cd); let ys = al(cd);
        let ns = al(cd); let os = al(cd); let qs = al(cd); let ks = al(cd);
        let vs = al(cd); let af = al(cd); let bf = al(cd); let nums = al(cd); let zs = al(cd);
        let ss = al(cap * d * d);
        let cff = cap * ff;
        let aa = al(cff); let bb = al(cff); let sb = al(cff); let hh = al(cff);
        let cats = al(cap * dc);
        let pp = al(cap * e); let gs = al(cap * k); let eo = al(cap * k * v);
        let pr = al(cap * v); let lg = al(cap * v); let idx = al(cap * k);
        let den = al(cap); let r1 = al(cap); let r2 = al(cap); let lse = al(cap); let ssel = al(cap);
        let cos = al(cap * (d/2)); let sin = al(cap * (d/2)); let feat = al(f);
        let s = al(d*d); let z = al(d); let ds = al(d*d); let dz = al(d);
        let gsum = al(e); let balg = al(e);
        let qq = al(d); let kk = al(d); let vv = al(d); let zl = al(e);
        let dp = al(e); let dzl = al(e); let dcv = al(dc);
        let dl = al(v); let tmpv = al(v); let dy = al(d); let dn = al(d); let du = al(d);
        let dx = al(d); let dov = al(d); let dnum = al(d); let da = al(d); let db = al(d);
        let dv = al(d); let dq = al(d); let dk = al(d); let dh = al(d);
        let dhh = al(ff); let da2 = al(ff); let db2 = al(ff); let dgs = al(k);
        if cur > ARENA_SIZE { return -1; }
        NM = NetMeta {
            built: true, d, v, e, k, ff, f, dc, cap, params, pbase, gbase, m1base, m2base, embase, poff,
            xs, hs, us, ys, ns, os, qs, ks, vs, af, bf, nums, zs, ss,
            aa, bb, sb, hh, cats, pp, gs, eo, pr, lg, idx, den, r1, r2, lse, ssel,
            cos, sin, feat, s, z, ds, dz, gsum, balg, qq, kk, vv, zl, dp, dzl, dcv,
            dl, tmpv, dy, dn, du, dx, dov, dnum, da, db, dv, dq, dk, dh, dhh, da2, db2, dgs,
            t: 0, use_rope: true, use_ffn: true, sparse: true, use_feat: true, use_ema: true,
            lam: 1.0, bal: 0.9, zlc: 0.02, clip: 1.0, wd: 0.02,
        };
        let mut rng = 20261210u32;
        for i in 0..P_N {
            let n = sizes[i];
            let scale = match i {
                P_EMB => 0.3f32, P_G1 | P_G2 => 0.0, P_BO => 0.0,
                P_WG => 0.25, P_WE => 0.2, P_WF => 0.15,
                P_W1 | P_W3 => 1.0 / (d as f32).sqrt(),
                P_W2 => 1.0 / (ff as f32).sqrt(),
                P_WOUT => 1.0 / (d as f32).sqrt(),
                _ => 1.0 / (d as f32).sqrt(),
            };
            for j in 0..n {
                rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
                let r = (rng as f64 / 4294967296.0 * 2.0 - 1.0) as f32;
                let val = if i == P_G1 || i == P_G2 { 1.0 } else if i == P_BO { 0.0 } else { r * scale };
                fs(pbase + poff[i]*4 + j*4, val);
                fs(gbase + poff[i]*4 + j*4, 0.0);
                fs(m1base + poff[i]*4 + j*4, 0.0);
                fs(m2base + poff[i]*4 + j*4, 0.0);
                fs(embase + poff[i]*4 + j*4, val);
            }
        }
        for t in 0..cap { for i in 0..d/2 {
            let ang = t as f32 / 10000f32.powf(2.0 * i as f32 / d as f32);
            fs(cos + (t*(d/2)+i)*4, ang.cos());
            fs(sin + (t*(d/2)+i)*4, ang.sin());
        } }
        for i in 0..f { fs(feat + i*4, 0.0); }
        NN_EPOCHS = 0; NN_STEPS = 0; NN_TOKENS = 0; NN_TRAINED = false; NN_MICRO = 0;
        HIST = Vec::new();
        params as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_params() -> i32 { unsafe { if NM.built { NM.params as i32 } else { 0 } } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_epochs() -> i32 { unsafe { NN_EPOCHS as i32 } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_steps() -> i32 { unsafe { NN_STEPS as i32 } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_tokens() -> f64 { unsafe { NN_TOKENS as f64 } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_gnorm() -> f64 { unsafe { NN_GNORM } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_loss_aux() -> f64 { unsafe { NN_AUX } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_lr() -> f64 { unsafe { NN_LR } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_trained() -> i32 { unsafe { if NN_TRAINED {1} else {0} } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_hot_alloc() -> i32 { 0 }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_bytes() -> i32 { unsafe { if NM.built { (NM.params * 20) as i32 } else { 0 } } }

#[no_mangle]
pub(super) extern "C" fn net_cfg(rope: i32, ffn: i32, sparse: i32, feat: i32, ema: i32,
                         lam: f64, bal: f64, zl: f64, clip: f64, wd: f64) {
    unsafe {
        NM.use_rope = rope != 0; NM.use_ffn = ffn != 0; NM.sparse = sparse != 0;
        NM.use_feat = feat != 0; NM.use_ema = ema != 0;
        NM.lam = lam as f32; NM.bal = bal as f32; NM.zlc = zl as f32;
        NM.clip = clip as f32; NM.wd = wd as f32;
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_feat(off: u32) {
    unsafe { if NM.built { for i in 0..NM.f { fs(NM.feat + i*4, fg(off as usize + i*4)); } } }
}

#[no_mangle]
pub(super) extern "C" fn net_pass(ids_off: u32, n: i32, train: i32, sur_off: u32) -> f64 {
    unsafe {
        if !NM.built { return -1.0; }
        let n = n as usize;
        if n < 3 || n + 1 > NM.cap { return -1.0; }
        let m = n - 1;
        let d = NM.d; let v = NM.v; let e = NM.e; let k = NM.k;
        let ff = NM.ff; let f = NM.f; let dc = NM.dc; let half = d / 2;
        let lam = NM.lam; let eps = 1e-4f32;
        let ids = ids_off as usize;
        let id = |i: usize| rd32(ids + i*4) as usize;
        if !NM.use_feat { for i in 0..f { fs(NM.feat + i*4, 0.0); } }
        for i in 0..d*d { fs(NM.s + i*4, 0.0); }
        for i in 0..d { fs(NM.z + i*4, 0.0); }
        for i in 0..e { fs(NM.gsum + i*4, 0.0); }
        if train != 0 && NN_MICRO == 0 { for i in 0..P_N { let b = go_(i); let len = if i+1 < P_N { NM.poff[i+1] } else { NM.params }; for j in NM.poff[i]..len { fs(b + j*4, 0.0); } } }
        let mut ce = 0f32; let mut lse_s = 0f32;
        for t in 0..m {
            let ob = t*d; let sb = t*d*d; let fb = t*ff; let cb = t*dc; let xb = t*half;
            let eb = id(t)*d;
            for i in 0..d { fs(NM.xs + (ob+i)*4, fg(po(P_EMB) + (eb+i)*4)); }
            let mut ss = 0f32;
            for i in 0..d { let x = fg(NM.xs + (ob+i)*4); ss += x*x; }
            let r1 = (ss/d as f32 + 1e-6).sqrt(); fs(NM.r1 + t*4, r1);
            for i in 0..d { fs(NM.hs + (ob+i)*4, fg(NM.xs + (ob+i)*4) * fg(po(P_G1)+i*4) / r1); }
            mv(NM.qq, po(P_WQ), NM.hs + ob*4, d, d);
            mv(NM.kk, po(P_WK), NM.hs + ob*4, d, d);
            mv(NM.vv, po(P_WV), NM.hs + ob*4, d, d);
            if NM.use_rope {
                for i in 0..half {
                    let c = fg(NM.cos + (xb+i)*4); let s = fg(NM.sin + (xb+i)*4);
                    let a = fg(NM.qq + 2*i*4); let b = fg(NM.qq + (2*i+1)*4);
                    fs(NM.qs + (ob+2*i)*4, a*c - b*s);
                    fs(NM.qs + (ob+2*i+1)*4, a*s + b*c);
                    let a2 = fg(NM.kk + 2*i*4); let b2 = fg(NM.kk + (2*i+1)*4);
                    fs(NM.ks + (ob+2*i)*4, a2*c - b2*s);
                    fs(NM.ks + (ob+2*i+1)*4, a2*s + b2*c);
                }
            } else {
                for i in 0..d { fs(NM.qs + (ob+i)*4, fg(NM.qq+i*4)); fs(NM.ks + (ob+i)*4, fg(NM.kk+i*4)); }
            }
            for i in 0..d {
                fs(NM.vs + (ob+i)*4, fg(NM.vv + i*4));
                let a = fg(NM.qs + (ob+i)*4); let b = fg(NM.ks + (ob+i)*4);
                fs(NM.af + (ob+i)*4, if a > 0.0 { a+1.0 } else { (a as f64).exp() as f32 });
                fs(NM.bf + (ob+i)*4, if b > 0.0 { b+1.0 } else { (b as f64).exp() as f32 });
            }
            for i in 0..d {
                let bv = fg(NM.bf + (ob+i)*4);
                for j in 0..d {
                    let o = NM.s + (i*d+j)*4;
                    fs(o, lam*fg(o) + bv*fg(NM.vs + (ob+j)*4));
                }
                let zo = NM.z + i*4; fs(zo, lam*fg(zo) + bv);
            }
            for i in 0..d*d { fs(NM.ss + (sb+i)*4, fg(NM.s + i*4)); }
            for i in 0..d { fs(NM.zs + (ob+i)*4, fg(NM.z + i*4)); }
            let mut den = eps;
            for i in 0..d { den += fg(NM.af + (ob+i)*4) * fg(NM.z + i*4); }
            fs(NM.den + t*4, den);
            for j in 0..d {
                let mut s = 0f32;
                for i in 0..d { s += fg(NM.af + (ob+i)*4) * fg(NM.ss + (sb+i*d+j)*4); }
                fs(NM.nums + (ob+j)*4, s);
                fs(NM.os + (ob+j)*4, s/den);
            }
            for i in 0..d { fs(NM.us + (ob+i)*4, fg(NM.xs + (ob+i)*4)); }
            mv_add(NM.us + ob*4, po(P_WO), NM.os + ob*4, d, d);
            let mut ss2 = 0f32;
            for i in 0..d { let x = fg(NM.us + (ob+i)*4); ss2 += x*x; }
            let r2 = (ss2/d as f32 + 1e-6).sqrt(); fs(NM.r2 + t*4, r2);
            for i in 0..d { fs(NM.ns + (ob+i)*4, fg(NM.us + (ob+i)*4) * fg(po(P_G2)+i*4) / r2); }
            for i in 0..d { fs(NM.ys + (ob+i)*4, fg(NM.us + (ob+i)*4)); }
            if NM.use_ffn {
                mv(NM.aa + fb*4, po(P_W1), NM.ns + ob*4, ff, d);
                mv(NM.bb + fb*4, po(P_W3), NM.ns + ob*4, ff, d);
                for i in 0..ff {
                    let bx = fg(NM.bb + (fb+i)*4);
                    let ex = (-(bx as f64)).exp() as f32;
                    fs(NM.sb + (fb+i)*4, bx/(1.0+ex));
                    fs(NM.hh + (fb+i)*4, fg(NM.aa + (fb+i)*4) * fg(NM.sb + (fb+i)*4));
                }
                mv_add(NM.ys + ob*4, po(P_W2), NM.hh + fb*4, d, ff);
            }
            for i in 0..d { fs(NM.cats + (cb+i)*4, fg(NM.ys + (ob+i)*4)); }
            for i in 0..f { fs(NM.cats + (cb+d+i)*4, fg(NM.feat + i*4)); }
            mv(NM.zl, po(P_WG), NM.cats + cb*4, e, dc);
            let mut zm = f32::NEG_INFINITY;
            for j in 0..e { let x = fg(NM.zl + j*4); if x > zm { zm = x; } }
            let mut ps = 0f32;
            for j in 0..e { let x = ((fg(NM.zl + j*4) - zm) as f64).exp() as f32; fs(NM.pp + (t*e+j)*4, x); ps += x; }
            for j in 0..e {
                let o = NM.pp + (t*e+j)*4;
                fs(o, fg(o)/ps);
                fs(NM.gsum + j*4, fg(NM.gsum + j*4) + fg(o));
            }
            let lse = zm + ps.ln(); fs(NM.lse + t*4, lse); lse_s += lse*lse;
            for j in 0..k {
                let mut bi = 0usize; let mut bv = -1f32;
                for x in 0..e {
                    let mut taken = false;
                    for q in 0..j { if rd32(NM.idx + (t*k+q)*4) as usize == x { taken = true; break; } }
                    let pv = fg(NM.pp + (t*e+x)*4);
                    if !taken && pv > bv { bv = pv; bi = x; }
                }
                wr32(NM.idx + (t*k+j)*4, bi as u32);
            }
            let mut ssel = 0f32;
            for j in 0..k { ssel += fg(NM.pp + (t*e + rd32(NM.idx+(t*k+j)*4) as usize)*4); }
            fs(NM.ssel + t*4, ssel);
            for j in 0..k {
                let ex = rd32(NM.idx + (t*k+j)*4) as usize;
                fs(NM.gs + (t*k+j)*4, fg(NM.pp + (t*e+ex)*4)/ssel);
            }
            mv(NM.lg + t*v*4, po(P_WOUT), NM.ys + ob*4, v, d);
            for x in 0..v { let o = NM.lg + (t*v+x)*4; fs(o, fg(o) + fg(po(P_BO)+x*4)); }
            mv_add(NM.lg + t*v*4, po(P_WF), NM.feat, v, f);
            if NM.sparse {
                for j in 0..k {
                    let ex = rd32(NM.idx + (t*k+j)*4) as usize;
                    let o2 = (t*k+j)*v;
                    mv(NM.eo + o2*4, po(P_WE) + ex*v*d*4, NM.ys + ob*4, v, d);
                    let w = fg(NM.gs + (t*k+j)*4);
                    for x in 0..v { let o = NM.lg + (t*v+x)*4; fs(o, fg(o) + w*fg(NM.eo + (o2+x)*4)); }
                }
            } else {
                for ex in 0..e {
                    mv(NM.tmpv, po(P_WE) + ex*v*d*4, NM.ys + ob*4, v, d);
                    let w = fg(NM.pp + (t*e+ex)*4);
                    for x in 0..v { let o = NM.lg + (t*v+x)*4; fs(o, fg(o) + w*fg(NM.tmpv + x*4)); }
                }
            }
            let mut mx = f32::NEG_INFINITY;
            for x in 0..v { let o = fg(NM.lg + (t*v+x)*4); if o > mx { mx = o; } }
            let mut sm = 0f32;
            for x in 0..v { let el = ((fg(NM.lg + (t*v+x)*4) - mx) as f64).exp() as f32; fs(NM.pr + (t*v+x)*4, el); sm += el; }
            let iv = 1.0/sm;
            for x in 0..v { let o = NM.pr + (t*v+x)*4; fs(o, fg(o)*iv); }
            let tgt = id(t+1);
            let lp = fg(NM.lg + (t*v+tgt)*4) - mx - sm.ln();
            ce += -lp;
            if sur_off != 0 { fs(sur_off as usize + t*4, -lp); }
        }
        ce /= m as f32;
        let mut bal = 0f32;
        for j in 0..e {
            let p = fg(NM.gsum + j*4)/m as f32;
            let dd = p - 1.0/e as f32;
            bal += dd*dd;
            fs(NM.balg + j*4, 2.0*NM.bal*e as f32*dd/m as f32);
        }
        bal *= NM.bal*e as f32;
        let zlv = NM.zlc * lse_s / m as f32;
        NN_AUX = (bal + zlv) as f64;
        if train == 0 { return ce as f64; }
        for i in 0..d*d { fs(NM.ds + i*4, 0.0); }
        for i in 0..d { fs(NM.dz + i*4, 0.0); }
        for t in (0..m).rev() {
            let ob = t*d; let sb = t*d*d; let fb = t*ff; let cb = t*dc; let xb = t*half;
            let tgt = id(t+1);
            for x in 0..v {
                fs(NM.dl + x*4, (fg(NM.pr + (t*v+x)*4) - if x == tgt {1.0} else {0.0})/m as f32);
            }
            outer(go_(P_WOUT), NM.dl, NM.ys + ob*4, v, d, 1.0);
            for x in 0..v { let o = go_(P_BO)+x*4; fs(o, fg(o) + fg(NM.dl + x*4)); }
            outer(go_(P_WF), NM.dl, NM.feat, v, f, 1.0);
            mvt(NM.dy, po(P_WOUT), NM.dl, v, d, false);
            if NM.sparse {
                for j in 0..k {
                    let o2 = (t*k+j)*v;
                    let mut s = 0f32;
                    for x in 0..v { s += fg(NM.eo + (o2+x)*4) * fg(NM.dl + x*4); }
                    fs(NM.dgs + j*4, s);
                }
                for j in 0..k {
                    let ex = rd32(NM.idx + (t*k+j)*4) as usize;
                    let base = ex*v*d;
                    outer(go_(P_WE) + base*4, NM.dl, NM.ys + ob*4, v, d, fg(NM.gs + (t*k+j)*4));
                    mvt(NM.dh, po(P_WE) + base*4, NM.dl, v, d, false);
                    let w = fg(NM.gs + (t*k+j)*4);
                    for i in 0..d { let o = NM.dy+i*4; fs(o, fg(o) + w*fg(NM.dh+i*4)); }
                }
            } else {
                for j in 0..k { fs(NM.dgs + j*4, 0.0); }
                for ex in 0..e {
                    let base = ex*v*d; let w = fg(NM.pp + (t*e+ex)*4);
                    outer(go_(P_WE) + base*4, NM.dl, NM.ys + ob*4, v, d, w);
                    mvt(NM.dh, po(P_WE) + base*4, NM.dl, v, d, false);
                    for i in 0..d { let o = NM.dy+i*4; fs(o, fg(o) + w*fg(NM.dh+i*4)); }
                }
            }
            let mut dot = 0f32;
            for j in 0..k { dot += fg(NM.gs + (t*k+j)*4) * fg(NM.dgs + j*4); }
            for j in 0..e { fs(NM.dp + j*4, fg(NM.balg + j*4)); }
            if NM.sparse {
                for j in 0..k {
                    let ex = rd32(NM.idx + (t*k+j)*4) as usize;
                    let o = NM.dp + ex*4;
                    fs(o, fg(o) + (fg(NM.dgs + j*4) - dot)/fg(NM.ssel + t*4));
                }
            }
            let mut pd = 0f32;
            for j in 0..e { pd += fg(NM.pp + (t*e+j)*4) * fg(NM.dp + j*4); }
            for j in 0..e {
                let pv = fg(NM.pp + (t*e+j)*4);
                fs(NM.dzl + j*4, pv*(fg(NM.dp + j*4) - pd) + 2.0*NM.zlc*fg(NM.lse + t*4)/m as f32*pv);
            }
            outer(go_(P_WG), NM.dzl, NM.cats + cb*4, e, dc, 1.0);
            mvt(NM.dcv, po(P_WG), NM.dzl, e, dc, false);
            for i in 0..d { let o = NM.dy+i*4; fs(o, fg(o) + fg(NM.dcv + i*4)); }
            if NM.use_ffn {
                mvt(NM.dhh, po(P_W2), NM.dy, d, ff, false);
                outer(go_(P_W2), NM.dy, NM.hh + fb*4, d, ff, 1.0);
                for i in 0..ff {
                    let bx = fg(NM.bb + (fb+i)*4);
                    let ex = (-(bx as f64)).exp() as f32;
                    let ds = (1.0 + ex*(1.0+bx))/((1.0+ex)*(1.0+ex));
                    fs(NM.da2 + i*4, fg(NM.dhh + i*4) * fg(NM.sb + (fb+i)*4));
                    fs(NM.db2 + i*4, fg(NM.dhh + i*4) * fg(NM.aa + (fb+i)*4) * ds);
                }
                outer(go_(P_W1), NM.da2, NM.ns + ob*4, ff, d, 1.0);
                outer(go_(P_W3), NM.db2, NM.ns + ob*4, ff, d, 1.0);
                mvt(NM.dn, po(P_W1), NM.da2, ff, d, false);
                mvt(NM.dn, po(P_W3), NM.db2, ff, d, true);
                let r2 = fg(NM.r2 + t*4);
                let mut s2 = 0f32;
                for i in 0..d { s2 += fg(NM.dn+i*4)*fg(po(P_G2)+i*4)*fg(NM.us+(ob+i)*4); }
                let c2 = s2/(d as f32*r2*r2*r2);
                for i in 0..d {
                    let ux = fg(NM.us + (ob+i)*4);
                    fs(NM.du + i*4, fg(NM.dy+i*4) + fg(po(P_G2)+i*4)*fg(NM.dn+i*4)/r2 - ux*c2);
                    let o = go_(P_G2)+i*4; fs(o, fg(o) + fg(NM.dn+i*4)*ux/r2);
                }
            } else { for i in 0..d { fs(NM.du + i*4, fg(NM.dy + i*4)); } }
            mvt(NM.dov, po(P_WO), NM.du, d, d, false);
            outer(go_(P_WO), NM.du, NM.os + ob*4, d, d, 1.0);
            for i in 0..d { fs(NM.dx + i*4, fg(NM.du + i*4)); }
            let den = fg(NM.den + t*4);
            let mut dden = 0f32;
            for j in 0..d {
                let dv = fg(NM.dov + j*4)/den;
                fs(NM.dnum + j*4, dv);
                dden -= dv*fg(NM.nums + (ob+j)*4)/den;
            }
            for i in 0..d {
                let a = fg(NM.af + (ob+i)*4);
                for j in 0..d {
                    let o = NM.ds + (i*d+j)*4;
                    fs(o, fg(o) + a*fg(NM.dnum + j*4));
                }
                let o = NM.dz + i*4; fs(o, fg(o) + a*dden);
            }
            for i in 0..d {
                let mut s = dden*fg(NM.zs + (ob+i)*4);
                for j in 0..d { s += fg(NM.ss + (sb+i*d+j)*4) * fg(NM.dnum + j*4); }
                fs(NM.da + i*4, s);
            }
            for i in 0..d {
                let mut s = fg(NM.dz + i*4);
                for j in 0..d { s += fg(NM.ds + (i*d+j)*4) * fg(NM.vs + (ob+j)*4); }
                fs(NM.db + i*4, s);
            }
            for j in 0..d {
                let mut s = 0f32;
                for i in 0..d { s += fg(NM.bf + (ob+i)*4) * fg(NM.ds + (i*d+j)*4); }
                fs(NM.dv + j*4, s);
            }
            for i in 0..d {
                let a = fg(NM.qs + (ob+i)*4); let b = fg(NM.ks + (ob+i)*4);
                let oa = NM.da + i*4; fs(oa, fg(oa) * if a > 0.0 {1.0} else {(a as f64).exp() as f32});
                let ob2 = NM.db + i*4; fs(ob2, fg(ob2) * if b > 0.0 {1.0} else {(b as f64).exp() as f32});
            }
            if NM.use_rope {
                for i in 0..half {
                    let c = fg(NM.cos + (xb+i)*4); let s = fg(NM.sin + (xb+i)*4);
                    let a = fg(NM.da + 2*i*4); let b = fg(NM.da + (2*i+1)*4);
                    fs(NM.dq + 2*i*4, a*c + b*s);
                    fs(NM.dq + (2*i+1)*4, -a*s + b*c);
                    let a2 = fg(NM.db + 2*i*4); let b2 = fg(NM.db + (2*i+1)*4);
                    fs(NM.dk + 2*i*4, a2*c + b2*s);
                    fs(NM.dk + (2*i+1)*4, -a2*s + b2*c);
                }
            } else { for i in 0..d { fs(NM.dq+i*4, fg(NM.da+i*4)); fs(NM.dk+i*4, fg(NM.db+i*4)); } }
            outer(go_(P_WQ), NM.dq, NM.hs + ob*4, d, d, 1.0);
            outer(go_(P_WK), NM.dk, NM.hs + ob*4, d, d, 1.0);
            outer(go_(P_WV), NM.dv, NM.hs + ob*4, d, d, 1.0);
            mvt(NM.dh, po(P_WQ), NM.dq, d, d, false);
            mvt(NM.dh, po(P_WK), NM.dk, d, d, true);
            mvt(NM.dh, po(P_WV), NM.dv, d, d, true);
            let r1 = fg(NM.r1 + t*4);
            let mut s1 = 0f32;
            for i in 0..d { s1 += fg(NM.dh+i*4)*fg(po(P_G1)+i*4)*fg(NM.xs+(ob+i)*4); }
            let c1 = s1/(d as f32*r1*r1*r1);
            let eb = id(t)*d;
            for i in 0..d {
                let xx = fg(NM.xs + (ob+i)*4);
                let o = NM.dx + i*4;
                fs(o, fg(o) + fg(po(P_G1)+i*4)*fg(NM.dh+i*4)/r1 - xx*c1);
                let g1o = go_(P_G1)+i*4; fs(g1o, fg(g1o) + fg(NM.dh+i*4)*xx/r1);
                let eo = go_(P_EMB) + (eb+i)*4; fs(eo, fg(eo) + fg(o));
            }
            for i in 0..d*d { let o = NM.ds+i*4; fs(o, fg(o)*lam); }
            for i in 0..d { let o = NM.dz+i*4; fs(o, fg(o)*lam); }
        }
        let mut gn = 0f64;
        for i in 0..P_N {
            let b = go_(i);
            let len = if i+1 < P_N { NM.poff[i+1] } else { NM.params };
            for j in NM.poff[i]..len { let x = fg(b + j*4) as f64; gn += x*x; }
        }
        NN_GNORM = gn.sqrt();
        ce as f64
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_probe(gate_out: u32, top_out: u32, n: i32) -> i32 {
    unsafe {
        if !NM.built || n < 3 || n as usize > NM.cap { return -1; }
        let m = n as usize - 1;
        for t in 0..m {
            for e in 0..NM.e {
                fs(gate_out as usize + (t*NM.e+e)*4, fg(NM.pp + (t*NM.e+e)*4));
            }
            for j in 0..3 {
                let mut bi = 0usize;
                let mut bv = -1.0f32;
                for x in 0..NM.v {
                    let mut taken = false;
                    for q in 0..j {
                        if rd32(top_out as usize + (t*3+q)*8) as usize == x { taken = true; break; }
                    }
                    let p = fg(NM.pr + (t*NM.v+x)*4);
                    if !taken && p > bv { bv = p; bi = x; }
                }
                let o = top_out as usize + (t*3+j)*8;
                wr32(o, bi as u32);
                fs(o+4, bv);
            }
        }
        m as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_adamw(lr: f64) -> i32 {
    unsafe {
        if !NM.built { return -1; }
        NM.t += 1;
        let t = NM.t as i32;
        let c1 = 1.0 - 0.9f64.powi(t); let c2 = 1.0 - 0.999f64.powi(t);
        let mut gn = 0f64;
        for j in 0..NM.params { let x = fg(NM.gbase + j*4) as f64; gn += x*x; }
        gn = gn.sqrt(); NN_GNORM = gn;
        let sc = (NM.clip as f64/(gn + 1e-6)).min(1.0) as f32;
        let lr = lr as f32; let wd = NM.wd;
        for j in 0..NM.params {
            let gi = fg(NM.gbase + j*4)*sc;
            let m1o = NM.m1base + j*4; let m2o = NM.m2base + j*4;
            fs(m1o, 0.9*fg(m1o) + 0.1*gi);
            fs(m2o, 0.999*fg(m2o) + 0.001*gi*gi);
            let mh = (fg(m1o) as f64/c1) as f32;
            let vh = (fg(m2o) as f64/c2) as f32;
            let po_ = NM.pbase + j*4;
            let nv = fg(po_) - lr*(mh/(vh.sqrt() + 1e-8) + wd*fg(po_));
            fs(po_, nv);
            let eo = NM.embase + j*4;
            fs(eo, if NM.use_ema { 0.999*fg(eo) + 0.001*nv } else { nv });
        }
        NN_STEPS += 1; NN_LR = lr as f64;
        (gn*1000.0) as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_train_window(ids_off: u32, n: i32, lr: f64, accum: i32) -> f64 {
    let ce = net_pass(ids_off, n, 1, 0);
    if ce < 0.0 { return ce; }
    unsafe {
        NN_TOKENS += (n-1).max(0) as u64;
        NN_MICRO += 1;
        if NN_MICRO >= accum.max(1) {
            net_adamw(lr);
            NN_MICRO = 0;
            for j in 0..NM.params { fs(NM.gbase + j*4, 0.0); }
        }
    }
    ce
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_flush(lr: f64) -> i32 {
    unsafe {
        if !NM.built || NN_MICRO == 0 { return 0; }
        let gn = net_adamw(lr);
        NN_MICRO = 0;
        for j in 0..NM.params { fs(NM.gbase + j*4, 0.0); }
        gn
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_epoch_done(tr0: f64, va0: f64, tr1: f64, va1: f64, bal: f64) {
    unsafe {
        NN_EPOCHS += 1; NN_TRAINED = true;
        HIST.extend_from_slice(&[NN_EPOCHS as f64, tr0, va0, tr1, va1, bal, NN_GNORM]);
    }
}
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_hist_len() -> i32 { unsafe { HIST.len() as i32 } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_hist_at(i: i32) -> f64 { unsafe { HIST[i as usize] } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_set_cal(lang: i32, refr: f64, salad: f64, shuf: f64, rnd: f64) {
    unsafe { let b = (lang as usize)*4; CAL[b]=refr; CAL[b+1]=salad; CAL[b+2]=shuf; CAL[b+3]=rnd; }
}
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_cal(lang: i32, i: i32) -> f64 { unsafe { CAL[(lang as usize)*4 + i as usize] } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_gate_ready(lang: i32) -> i32 {
    unsafe { if !NN_TRAINED { return 0; } let b = (lang as usize)*4;
        if CAL[b+3] - CAL[b] > 0.3 { 1 } else { 0 } }
}
#[no_mangle] pub(super) extern "C" fn net_pct(ce: f64, lang: i32) -> f64 {
    unsafe { let b = (lang as usize)*4;
        let span = (CAL[b+3] - CAL[b]).max(0.4);
        clamp01((CAL[b+3] - ce)/span) }
}
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_export(out: u32) -> i32 {
    unsafe { if !NM.built { return 0; }
        for j in 0..NM.params { fs(out as usize + j*4, fg(NM.pbase + j*4)); }
        NM.params as i32 }
}
#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_export_range(start: i32, count: i32, out: u32) -> i32 {
    unsafe {
        if !NM.built || start < 0 || count < 0 { return -1; }
        let start = start as usize; let count = count as usize;
        if start.saturating_add(count) > NM.params { return -1; }
        for j in 0..count { fs(out as usize + j*4, fg(NM.pbase + (start+j)*4)); }
        count as i32
    }
}
#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_grad_export_range(start: i32, count: i32, out: u32) -> i32 {
    unsafe {
        if !NM.built || start < 0 || count < 0 { return -1; }
        let start = start as usize; let count = count as usize;
        if start.saturating_add(count) > NM.params { return -1; }
        for j in 0..count { fs(out as usize + j*4, fg(NM.gbase + (start+j)*4)); }
        count as i32
    }
}
#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn net_param_set(index: i32, value: f32) -> i32 {
    unsafe {
        if !NM.built || index < 0 || index as usize >= NM.params { return -1; }
        fs(NM.pbase + index as usize*4, value);
        0
    }
}
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn net_reset() { unsafe { NM.built = false; NN_TRAINED = false; NN_EPOCHS = 0; NN_MICRO = 0; NN_STEPS = 0; NN_TOKENS = 0; HIST = Vec::new(); } }
}

// ═══════════════ ПРИМИТИВЫ ШИФРОВ ═══════════════

#[inline] fn en2pf(x: u8) -> u8 { if x <= 8 { x } else if x == 9 { 8 } else { x - 1 } }
#[inline] fn pf2en(p: u8) -> u8 { if p <= 8 { p } else { p + 1 } }

fn mk_square(kw: &[u8], n: usize) -> Vec<u8> {
    let alpha: Vec<u8> = if n == 25 { PF_A.to_vec() } else { (0..n as u8).collect() };
    let mut seen: Vec<u8> = Vec::with_capacity(n);
    for &c in kw.iter().chain(alpha.iter()) {
        let c = if c == b'J' { b'I' } else { c };
        let v = if n == 25 { match PF_A.iter().position(|&x| x == c) { Some(p) => p as u8, None => continue } } else { c };
        if (v as usize) < n && !seen.contains(&v) { seen.push(v); }
        if seen.len() == n { break; }
    }
    for &v in alpha.iter() { if seen.len() == n { break; } if !seen.contains(&v) { seen.push(v); } }
    seen.truncate(n); seen
}

fn mk_square36(kw: &[u8]) -> Vec<u8> {
    let mut seen = Vec::with_capacity(36);
    for &c in kw {
        let upper = c.to_ascii_uppercase();
        let value = if upper.is_ascii_uppercase() { Some(upper - b'A') }
                    else if upper.is_ascii_digit() { Some(26 + upper - b'0') }
                    else { None };
        if let Some(value) = value {
            if !seen.contains(&value) { seen.push(value); }
        }
    }
    for value in 0..36u8 {
        if !seen.contains(&value) { seen.push(value); }
    }
    seen
}

fn pf_prep(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 8);
    let mut i = 0usize;
    while i < s.len() {
        let a = s[i];
        let b = if i+1 < s.len() { s[i+1] } else { b'X' };
        if a == b { out.push(a); out.push(b'X'); i += 1; }
        else { out.push(a); out.push(b); i += 2; }
    }
    if out.len() % 2 == 1 { out.push(b'X'); }
    out
}

fn pf_trans(ct: &[u8], sq: &[u8], dir: i32, out: &mut [u8]) {
    let mut pos = [0u8; 25];
    for i in 0..25 { pos[sq[i] as usize] = i as u8; }
    let mut i = 0usize;
    while i + 1 < ct.len() {
        let p1 = pos[ct[i] as usize] as usize;
        let p2 = pos[ct[i+1] as usize] as usize;
        let (r1,c1) = (p1/5, p1%5); let (r2,c2) = (p2/5, p2%5);
        let (q1,q2) = if r1 == r2 {
            (r1*5 + ((c1 as i32 + dir).rem_euclid(5)) as usize,
             r2*5 + ((c2 as i32 + dir).rem_euclid(5)) as usize)
        } else if c1 == c2 {
            (((r1 as i32 + dir).rem_euclid(5)) as usize*5 + c1,
             ((r2 as i32 + dir).rem_euclid(5)) as usize*5 + c2)
        } else { (r1*5+c2, r2*5+c1) };
        out[i] = sq[q1]; out[i+1] = sq[q2];
        i += 2;
    }
    if ct.len() % 2 == 1 { out[ct.len()-1] = ct[ct.len()-1]; }
}

fn two_sq(t: &[u8], s1: &[u8], s2: &[u8], out: &mut [u8]) {
    let mut p1 = [0u8;25]; let mut p2 = [0u8;25];
    for i in 0..25 { p1[s1[i] as usize] = i as u8; p2[s2[i] as usize] = i as u8; }
    let mut i = 0usize;
    while i + 1 < t.len() {
        let a = p1[t[i] as usize] as usize; let b = p2[t[i+1] as usize] as usize;
        let (r1,c1) = (a/5,a%5); let (r2,c2) = (b/5,b%5);
        out[i] = s1[r1*5+c2]; out[i+1] = s2[r2*5+c1];
        i += 2;
    }
    if t.len()%2==1 { out[t.len()-1] = t[t.len()-1]; }
}

fn four_sq_dec(t: &[u8], tr: &[u8], bl: &[u8], out: &mut [u8]) {
    let mut pt = [0u8;25]; let mut pb = [0u8;25];
    for i in 0..25 { pt[tr[i] as usize] = i as u8; pb[bl[i] as usize] = i as u8; }
    let mut i = 0usize;
    while i + 1 < t.len() {
        let a = pt[t[i] as usize] as usize; let b = pb[t[i+1] as usize] as usize;
        let (r1,c2) = (a/5,a%5); let (r2,c1) = (b/5,b%5);
        out[i] = (r1*5+c1) as u8; out[i+1] = (r2*5+c2) as u8;
        i += 2;
    }
    if t.len()%2==1 { out[t.len()-1] = t[t.len()-1]; }
}
fn four_sq_enc(p: &[u8], tr: &[u8], bl: &[u8], out: &mut [u8]) {
    let mut i = 0usize;
    while i + 1 < p.len() {
        let a = p[i] as usize; let b = p[i+1] as usize;
        let (r1,c1) = (a/5,a%5); let (r2,c2) = (b/5,b%5);
        out[i] = tr[r1*5+c2]; out[i+1] = bl[r2*5+c1];
        i += 2;
    }
    if p.len()%2==1 { out[p.len()-1] = p[p.len()-1]; }
}

fn bifid(t: &[u8], sq: &[u8], per: usize, dir: i32, out: &mut [u8]) {
    let mut pos = [0u8;25];
    for i in 0..25 { pos[sq[i] as usize] = i as u8; }
    let mut o = 0usize; let mut i = 0usize;
    let mut q: Vec<u8> = Vec::with_capacity(per*2);
    while i < t.len() {
        let len = per.min(t.len()-i);
        q.clear();
        if dir > 0 {
            for j in 0..len { q.push(pos[t[i+j] as usize]/5); }
            for j in 0..len { q.push(pos[t[i+j] as usize]%5); }
            let mut j = 0usize;
            while j+1 < q.len() { out[o] = sq[(q[j]*5+q[j+1]) as usize]; o += 1; j += 2; }
        } else {
            for j in 0..len { let p = pos[t[i+j] as usize]; q.push(p/5); q.push(p%5); }
            for j in 0..len { out[o] = sq[(q[j]*5+q[len+j]) as usize]; o += 1; }
        }
        i += per;
    }
}

fn trifid(t: &[u8], cube: &[u8], per: usize, dir: i32, out: &mut [u8]) {
    let mut pos = [0u8;27];
    for i in 0..27 { pos[cube[i] as usize] = i as u8; }
    let mut o = 0usize; let mut i = 0usize;
    let mut q: Vec<u8> = Vec::with_capacity(per*3);
    while i < t.len() {
        let len = per.min(t.len()-i);
        q.clear();
        if dir > 0 {
            for j in 0..len { q.push(pos[t[i+j] as usize]/9); }
            for j in 0..len { q.push((pos[t[i+j] as usize]/3)%3); }
            for j in 0..len { q.push(pos[t[i+j] as usize]%3); }
            let mut j = 0usize;
            while j+2 < q.len() { out[o] = cube[(q[j]*9+q[j+1]*3+q[j+2]) as usize]; o += 1; j += 3; }
        } else {
            for j in 0..len { let p = pos[t[i+j] as usize]; q.push(p/9); q.push((p/3)%3); q.push(p%3); }
            for j in 0..len { out[o] = cube[(q[j]*9+q[len+j]*3+q[2*len+j]) as usize]; o += 1; }
        }
        i += per;
    }
}

fn mysz(t: &[u8], key: &[u8], dir: i32, out: &mut [u8]) {
    let kl = key.len(); let n = t.len();
    if kl < 2 { out.copy_from_slice(t); return; }
    let rows = (n + kl - 1)/kl;
    let mut digits: Vec<u8> = key.to_vec(); digits.sort(); digits.dedup();
    let mut k = 0usize;
    for &dg in digits.iter() {
        let cols: Vec<usize> = (0..kl).filter(|&c| key[c]==dg).collect();
        for r in 0..rows {
            for &c in cols.iter() {
                let idx = r*kl + c;
                if idx < n {
                    if dir != 0 { out[idx] = t[k]; } else { out[k] = t[idx]; }
                    k += 1;
                }
            }
        }
    }
}

fn rail_b(t: &[u8], r: usize, dir: i32, out: &mut [u8]) {
    let n = t.len();
    if r < 2 { out.copy_from_slice(t); return; }
    let cy = 2*(r-1); let mut k = 0usize;
    for row in 0..r { for i in 0..n {
        let ph = i % cy;
        if ph == row || ph == cy-row {
            if dir != 0 { out[i] = t[k]; } else { out[k] = t[i]; }
            k += 1;
        }
    } }
}
fn scyt_b(t: &[u8], w: usize, dir: i32, out: &mut [u8]) {
    let n = t.len(); if w < 2 { out.copy_from_slice(t); return; }
    let mut k = 0usize;
    for c in 0..w { let mut i = c; while i < n {
        if dir != 0 { out[i] = t[k]; } else { out[k] = t[i]; }
        k += 1; i += w;
    } }
}
fn col_b(t: &[u8], key: &[u8], dir: i32, out: &mut [u8]) {
    let n = t.len(); let kl = key.len();
    if kl < 2 { out.copy_from_slice(t); return; }
    let mut ord: Vec<usize> = (0..kl).collect();
    ord.sort_by_key(|&x| (key[x], x));
    let mut k = 0usize;
    for &c in ord.iter() { let mut i = c; while i < n {
        if dir != 0 { out[i] = t[k]; } else { out[k] = t[i]; }
        k += 1; i += kl;
    } }
}
fn route_b(t: &[u8], w: usize, dir: i32, mode: i32, out: &mut [u8]) {
    let n = t.len(); if w < 1 { out.copy_from_slice(t); return; }
    let h = (n + w - 1)/w;
    let mut path: Vec<usize> = Vec::with_capacity(w*h);
    match mode {
        0 => for r in 0..h { if r%2==0 { for c in 0..w { path.push(r*w+c); } } else { for c in (0..w).rev() { path.push(r*w+c); } } },
        1 => for c in 0..w { if c%2==0 { for r in 0..h { path.push(r*w+c); } } else { for r in (0..h).rev() { path.push(r*w+c); } } },
        2 => {
            let (mut top, mut bot, mut lef, mut rig) = (0i32, h as i32-1, 0i32, w as i32-1);
            while top <= bot && lef <= rig {
                for c in lef..=rig { path.push(top as usize*w + c as usize); } top += 1;
                for r in top..=bot { path.push(r as usize*w + rig as usize); } rig -= 1;
                if top <= bot { for c in (lef..=rig).rev() { path.push(bot as usize*w + c as usize); } bot -= 1; }
                if lef <= rig { for r in (top..=bot).rev() { path.push(r as usize*w + lef as usize); } lef += 1; }
            }
        },
        _ => for c in (0..w).rev() { for r in 0..h { path.push(r*w+c); } },
    }
    out.copy_from_slice(t);
    let pp: Vec<usize> = path.into_iter().filter(|&i| i < n).collect();
    for (i,&pi) in pp.iter().enumerate() {
        if i >= n { break; }
        if dir != 0 { out[pi] = t[i]; } else { out[i] = t[pi]; }
    }
}

fn poly_b(a: &[u8], key: &[u8], mode: i32, dir: i32, nn: u8, step: i32, out: &mut [u8]) {
    let kl = key.len(); if kl == 0 { out.copy_from_slice(a); return; }
    let half = nn/2;
    let mut st: Vec<u8> = key.to_vec();
    for i in 0..a.len() {
        let c = a[i] as i32;
        let mut k = if mode==4||mode==5 { if i<st.len() { st[i] as i32 } else { 0 } } else { key[i%kl] as i32 };
        if mode==7 { k = imod(k + (i/kl) as i32*step, nn as i32); }
        if mode==8 { k = imod(i as i32, nn as i32); }
        let r = match mode {
            0|6|7|8 => imod(if dir!=0 { c-k } else { c+k }, nn as i32),
            1 => imod(k-c, nn as i32),
            2 => imod(if dir!=0 { c+k } else { c-k }, nn as i32),
            3 => { let j = k/2;
                if c < half as i32 { imod(c + if dir!=0 {-j} else {j}, half as i32) + half as i32 }
                else { imod(c - half as i32 + if dir!=0 {-j} else {j}, half as i32) } },
            _ => { let r = imod(if dir!=0 { c-k } else { c+k }, nn as i32);
                while st.len() <= i+kl { st.push(0); }
                st[i+kl] = (if mode==4 { if dir!=0 {r} else {c} } else { if dir!=0 {c} else {r} }) as u8;
                r }
        };
        out[i] = r as u8;
    }
}

fn hill_b(a: &[u8], k: &[i32;4], dir: i32, nn: i32, out: &mut [u8]) {
    let det = imod(k[0]*k[3]-k[1]*k[2], nn);
    let iv = minv(det, nn);
    if iv == 0 { out.copy_from_slice(a); return; }
    let m = if dir!=0 { [imod(iv*k[3],nn), imod(-iv*k[1],nn), imod(-iv*k[2],nn), imod(iv*k[0],nn)] } else { *k };
    let mut i = 0usize;
    while i+1 < a.len() {
        let x = a[i] as i32; let y = a[i+1] as i32;
        out[i] = imod(m[0]*x+m[1]*y, nn) as u8;
        out[i+1] = imod(m[2]*x+m[3]*y, nn) as u8;
        i += 2;
    }
    if a.len()%2==1 { out[a.len()-1] = a[a.len()-1]; }
}

fn key_alpha(kw: &[u8], nn: usize) -> Vec<u8> {
    let mut seen: Vec<u8> = Vec::with_capacity(nn);
    for &c in kw { if (c as usize) < nn && !seen.contains(&c) { seen.push(c); } }
    for c in 0..nn as u8 { if !seen.contains(&c) { seen.push(c); } }
    seen.truncate(nn); seen
}
fn rec_key(map: &[u8], nn: usize) -> (Vec<u8>, i32) {
    let mut inv = vec![0u8; nn];
    for i in 0..nn { if (map[i] as usize) < nn { inv[map[i] as usize] = i as u8; } }
    for l in 1..=14.min(nn) {
        let kw = &inv[..l];
        let mut uniq = true;
        for i in 0..l { for j in i+1..l { if kw[i]==kw[j] { uniq=false; } } }
        if !uniq { continue; }
        if key_alpha(kw, nn) == inv { return (inv, l as i32); }
    }
    (inv, -1)
}
fn rec_square(sq: &[u8], maxk: usize) -> i32 {
    for l in 1..=maxk.min(sq.len()) {
        let kw = &sq[..l];
        let mut uniq = true;
        for i in 0..l { for j in i+1..l { if kw[i]==kw[j] { uniq=false; } } }
        if !uniq { continue; }
        let letters: Vec<u8> = kw.iter().map(|&c| PF_A[c as usize]).collect();
        if mk_square(&letters, 25) == sq { return l as i32; }
    }
    -1
}
fn dec_sub(ct: &[u8], m: &[u8]) -> Vec<u8> { ct.iter().map(|&c| m[c as usize]).collect() }
fn next_perm(a: &mut [u8]) -> bool {
    let n = a.len(); if n < 2 { return false; }
    let mut i = n-1; while i > 0 && a[i-1] >= a[i] { i -= 1; }
    if i == 0 { return false; }
    let mut j = n-1; while a[j] <= a[i-1] { j -= 1; }
    a.swap(i-1, j); a[i..].reverse(); true
}
fn next_rgs(a: &mut [u8]) -> bool {
    let n = a.len(); if n == 0 { return false; }
    let mut i = n-1;
    loop {
        let mx = if i == 0 { 0 } else { *a[..i].iter().max().unwrap() };
        if a[i] <= mx { a[i] += 1; for j in i+1..n { a[j] = 0; } return true; }
        if i == 0 { return false; }
        a[i] = 0; i -= 1;
    }
}

// ═══════════════ РЕШАТЕЛИ ═══════════════

const SEEDS: &[&[u8]] = &[b"MONARCHY",b"KEYWORD",b"CRYPTO",b"SHADOW",b"LANTERN",b"KEY",
    b"SECRET",b"CIPHER",b"PLAYFAIR",b"EXAMPLE",b"CHARLES",b"WHEATSTONE",b"QUEEN",
    b"VICTORIA",b"MONARCH",b"PYRAMID",b"KINGDOM",b"ANALYSIS",b"SIGNAL",b"HARBOUR",b"FLAG",b"CTF",b"BIFID",b"HILL"];
const SEEDS_RU: &[&str] = &["СЕКРЕТ","КЛЮЧ","ШИФР","ТАЙНА","КРИПТО","ПАРОЛЬ",
    "СИГНАЛ","ОТВЕТ","ВОСТОК","МАТРИЦА","МОНАРХИЯ","ФЛАГ","СООБЩЕНИЕ","АНАЛИЗ"];
const CRIBS: &[&[u8]] = &[b"THEQUICKBROWNFOX",b"THEREISNOTHING",b"THEMESSAGETOYOU",
    b"THISISTHESECRET",b"ATTACKATDAWN",b"INTHEMORNING",b"THECITYISQUIET",b"THEFLAGIS"];

fn seed_words(lang: i32) -> Vec<Vec<u8>> {
    if lang == 1 {
        SEEDS_RU.iter().map(|word| word.as_bytes().to_vec()).collect()
    } else {
        SEEDS.iter().map(|word| word.to_vec()).collect()
    }
}
fn seed_indices(word: &[u8], lang: i32) -> Vec<u8> {
    if lang == 1 {
        utf8_decode(word).iter().filter_map(|&c| {
            let i = lower_char(c, lang);
            if i >= 0 { Some(i as u8) } else { None }
        }).collect()
    } else {
        word.iter().filter_map(|&c| if c.is_ascii_uppercase() { Some(c-b'A') } else { None }).collect()
    }
}

#[derive(Clone)]
struct Cand { score: f64, txt: Vec<u8>, name: u32, key: Vec<u8>, kind: u8, kl: i32 }

fn attack_order(ct: &[u8], lang: i32) -> [usize; 8] {
    let nn = az(lang);
    let n = ct.len();
    let mut counts = vec![0u32; nn];
    for &c in ct { if (c as usize) < nn { counts[c as usize] += 1; } }
    let mut ranked: Vec<usize> = (0..nn).collect();
    ranked.sort_by(|&x,&y| counts[y].cmp(&counts[x]));
    let expected: Vec<usize> = if lang == 1 {
        "ОЕАИНТСРВЛКМДПУЯЫЬГЗБЧЙХЖШЮЦЩЭФЪ".chars()
            .map(|c| RU_A.iter().position(|&x| x == c).unwrap_or(0)).collect()
    } else {
        b"ETAOINSHRDLUCMFWYPVBGKQJXZ".iter().map(|&c| (c-b'A') as usize).collect()
    };
    let rank_distance: usize = ranked.iter().zip(expected.iter())
        .map(|(&x,&y)| x.abs_diff(y)).sum();
    let corr = 1.0 - rank_distance as f64 / (nn * nn) as f64 * 2.0;
    let mut chi = 0f64;
    for i in 0..nn {
        let f = if lang == 1 { RUF[i] } else { ENF[i] } / 100.0;
        let e = f * n as f64;
        if e > 0.0 { let d = counts[i] as f64 - e; chi += d*d/e; }
    }
    chi /= n.max(1) as f64;
    let mut pairs = vec![0u32; nn*nn];
    let mut pair_count = 0u32;
    for i in (0..n.saturating_sub(1)).step_by(2) {
        let pair = ct[i] as usize * nn + ct[i+1] as usize;
        if pair < pairs.len() { pairs[pair] += 1; pair_count += 1; }
    }
    let pair_ioc = if pair_count > 1 {
        pairs.iter().map(|&c| c as f64*(c as f64-1.0)).sum::<f64>()
            / (pair_count as f64*(pair_count-1) as f64)
    } else { 0.0 };
    let plain = if lang == 1 { 0.0529 } else { 0.0667 };
    let random = 1.0 / nn as f64;
    let max_k = 14usize.min((n/4).max(4));
    let best_col = (2..=max_k).filter(|&l| n/l >= 16)
        .map(|l| colioc_b(ct,l,nn)).fold(0.0f64,f64::max);
    let uniq = counts.iter().filter(|&&c| c > 0).count();
    let mut repeated_pairs = 0usize;
    let mut pair_total = 0usize;
    for i in (0..n.saturating_sub(1)).step_by(2) {
        pair_total += 1;
        if ct[i] == ct[i+1] { repeated_pairs += 1; }
    }
    let pf = pair_total > 10 && repeated_pairs == 0 && (17..=26).contains(&uniq);
    let high = ioc_from_counts(&counts,n) > random*1.3;
    let hill = pair_ioc > 2.3/(nn*nn) as f64 && ioc_from_counts(&counts,n) < random*1.5;
    let freq_ok = chi < 1.05 && corr > 0.42;
    let poly = best_col > plain*0.72;
    let plan: &[usize] = if uniq <= 2 { &[7,1] }
        else if uniq <= 6 { &[7,2,0] }
        else if high && freq_ok { &[2,0,1] }
        else if high { &[0,1,6,3] }
        else if pf { &[6,0,3,5] }
        else if hill { &[5,6,0,3] }
        else if poly { &[3,4,0,6] }
        else { &[4,3,6,0,2,5,7,1] };
    let mut order = [0usize; 8];
    let mut len = 0usize;
    for &method in plan.iter().chain([0usize,1,2,3,4,5,6,7].iter()) {
        if !order[..len].contains(&method) { order[len] = method; len += 1; }
    }
    order
}

fn ioc_from_counts(counts: &[u32], n: usize) -> f64 {
    if n < 2 { return 0.0; }
    counts.iter().map(|&c| c as f64*(c as f64-1.0)).sum::<f64>()
        / (n as f64*(n-1) as f64)
}

struct Atk {
    ct: Vec<u8>, lang: i32, crib: Vec<u8>, cands: Vec<Cand>, best: Option<Cand>,
    trace: Vec<f64>, names: Vec<u8>, pool: Vec<(f64, Vec<u8>)>,
    iters: u64, restarts: u32, best_score: f64,
    stage: usize, order: [usize; 8], sub: usize, cursor: usize, done: bool,
}
static mut ATK: Option<Atk> = None;

unsafe fn name_id(a: &mut Atk, s: &str) -> u32 {
    let off = a.names.len() as u32;
    a.names.extend_from_slice(s.as_bytes());
    a.names.push(0);
    off
}
unsafe fn push_cand(a: &mut Atk, c: Cand, top: usize) {
    let better = match a.best.as_ref() { Some(b) => c.score > b.score, None => true };
    if better { a.best = Some(c.clone()); }
    if c.score > a.best_score { a.best_score = c.score; }
    if let Some(existing) = a.cands.iter_mut().find(|x| x.kind == c.kind && x.txt == c.txt) {
        if c.score > existing.score { *existing = c; }
        return;
    }
    a.cands.push(c);
    a.cands.sort_by(|x,y| score_cmp_desc(x.score, y.score));
    let mut kept = [0usize; 9];
    let cap = top.max(1);
    a.cands.retain(|candidate| {
        let kind = candidate.kind as usize;
        if kind >= kept.len() || kept[kind] >= cap { return false; }
        kept[kind] += 1;
        true
    });
}

#[no_mangle]
pub extern "C" fn attack_start(ct_off: u32, n: u32, lang: i32) -> i32 {
    unsafe {
        if lang != 0 && lang != 1 { return -1; }
        if n == 0 || n as usize > MAX_ATTACK_LEN { return -2; }
        if !arena_range(ct_off, n as usize) { return -3; }
        let ct = core::slice::from_raw_parts(cp().add(ct_off as usize), n as usize).to_vec();
        RNG = n.wrapping_mul(2654435761).wrapping_add(12345);
        let order = attack_order(&ct, lang);
        ATK = Some(Atk { ct, lang, crib: Vec::new(), cands: Vec::new(), best: None, trace: Vec::new(),
            names: Vec::new(), pool: Vec::new(), iters: 0, restarts: 0, best_score: -1e18,
            stage: 0, order, sub: 0, cursor: 0, done: false });
        0
    }
}
#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn attack_set_crib(crib_off: u32, n: u32) -> i32 {
    unsafe {
        if n as usize > MAX_CRIB_LEN { return -1; }
        if !arena_range(crib_off, n as usize) { return -2; }
        let a = match ATK.as_mut() { Some(x) => x, None => return -3 };
        if n as usize > a.ct.len() { return -4; }
        let mut crib = Vec::with_capacity(n as usize);
        for &c in core::slice::from_raw_parts(cp().add(crib_off as usize), n as usize) {
            if !c.is_ascii_uppercase() { return -5; }
            crib.push(c - b'A');
        }
        a.crib = crib;
        0
    }
}
#[no_mangle] pub extern "C" fn attack_done() -> i32 { unsafe { ATK.as_ref().map(|a| if a.done {1} else {0}).unwrap_or(1) } }
#[no_mangle] pub extern "C" fn attack_stage() -> i32 { unsafe { ATK.as_ref().map(|a| a.stage as i32).unwrap_or(-1) } }
#[no_mangle] pub extern "C" fn attack_iters() -> f64 { unsafe { ATK.as_ref().map(|a| a.iters as f64).unwrap_or(0.0) } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn attack_restarts() -> i32 { unsafe { ATK.as_ref().map(|a| a.restarts as i32).unwrap_or(0) } }
#[no_mangle] pub extern "C" fn attack_best_score() -> f64 { unsafe { ATK.as_ref().map(|a| a.best_score).unwrap_or(0.0) } }
#[no_mangle] pub extern "C" fn cand_count() -> i32 { unsafe { ATK.as_ref().map(|a| a.cands.len() as i32).unwrap_or(0) } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn trace_len() -> i32 { unsafe { ATK.as_ref().map(|a| a.trace.len() as i32).unwrap_or(0) } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn trace_at(i: i32) -> f64 { unsafe { ATK.as_ref().map(|a| a.trace[i as usize]).unwrap_or(0.0) } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn name_at(off: u32, out: u32) -> i32 {
    unsafe {
        let a = match ATK.as_ref() { Some(x) => x, None => return 0 };
        let mut i = off as usize; let mut k = 0usize;
        while i < a.names.len() && a.names[i] != 0 { wr8(out as usize + k, a.names[i]); i += 1; k += 1; }
        wr8(out as usize + k, 0);
        k as i32
    }
}

#[no_mangle]
pub extern "C" fn cand_get(i: i32, out: u32, meta: u32) -> i32 {
    unsafe {
        let a = match ATK.as_ref() { Some(x) => x, None => return -1 };
        let c = match a.cands.get(i as usize) { Some(x) => x, None => return -1 };
        let lang = a.lang;
        for (j,&b) in c.txt.iter().enumerate() { wr8(out as usize + j, b); }
        let mo = META + 4096;
        judge_buf(&c.txt, lang, mo);
        wr64(meta as usize, c.score);
        for k in 0..4 { wr64(meta as usize + 8 + k*8, rd64(mo + k*8)); }
        wr64(meta as usize + 40, tnorm_buf(&c.txt, lang));
        wr64(meta as usize + 48, c.kind as f64);
        wr64(meta as usize + 56, c.kl as f64);
        wr64(meta as usize + 64, c.name as f64);
        c.txt.len() as i32
    }
}

#[no_mangle]
pub extern "C" fn cand_key(i: i32, out: u32, cap: i32) -> i32 {
    unsafe {
        if cap < 0 { return -1; }
        let a = match ATK.as_ref() { Some(x) => x, None => return -1 };
        let c = match a.cands.get(i as usize) { Some(x) => x, None => return -1 };
        let n = c.key.len().min(cap as usize);
        for j in 0..n { wr8(out as usize + j, c.key[j]); }
        n as i32
    }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn cand_batch(out: u32, capacity: i32) -> i32 {
    unsafe {
        if capacity < 8 { return -1; }
        let a = match ATK.as_ref() { Some(x) => x, None => return -1 };
        let mut selected = Vec::with_capacity(24);
        let mut per_kind = [0usize; 9];
        for (i, c) in a.cands.iter().enumerate() {
            let kind = c.kind as usize;
            if kind < per_kind.len() && per_kind[kind] < 2 {
                selected.push(i);
                per_kind[kind] += 1;
            }
        }
        selected.truncate(24);
        for i in 0..a.cands.len() {
            if selected.len() == 24 { break; }
            if !selected.contains(&i) { selected.push(i); }
        }
        selected.sort_by(|&x, &y| {
            score_cmp_desc(a.cands[x].score, a.cands[y].score)
        });
        let count = selected.len();
        let mut total = 8usize.saturating_add(count.saturating_mul(40));
        for &i in selected.iter() {
            let c = &a.cands[i];
            let name_start = (c.name as usize).min(a.names.len());
            let name_len = a.names[name_start..].iter().position(|&b| b == 0)
                .unwrap_or(a.names.len() - name_start);
            total = total.saturating_add(c.txt.len()).saturating_add(c.key.len()).saturating_add(name_len);
        }
        if total > capacity as usize { return -1; }
        let base = out as usize;
        wr32(base, count as u32);
        wr32(base + 4, total as u32);
        let mut data = base + 8 + count * 40;
        for (row_index, &candidate_index) in selected.iter().enumerate() {
            let c = &a.cands[candidate_index];
            let row = base + 8 + row_index * 40;
            let text_off = data;
            for (j, &b) in c.txt.iter().enumerate() { wr8(data + j, b); }
            data += c.txt.len();
            let key_off = data;
            for (j, &b) in c.key.iter().enumerate() { wr8(data + j, b); }
            data += c.key.len();
            let name_start = (c.name as usize).min(a.names.len());
            let name_len = a.names[name_start..].iter().position(|&b| b == 0)
                .unwrap_or(a.names.len() - name_start);
            let name_off = data;
            for j in 0..name_len { wr8(data + j, a.names[name_start + j]); }
            data += name_len;
            wr32(row, (text_off - base) as u32); wr32(row + 4, c.txt.len() as u32);
            wr32(row + 8, (key_off - base) as u32); wr32(row + 12, c.key.len() as u32);
            wr32(row + 16, (name_off - base) as u32); wr32(row + 20, name_len as u32);
            wr64(row + 24, c.score); wr32(row + 32, 0); wr32(row + 36, 0);
        }
        count as i32
    }
}

#[no_mangle]
pub extern "C" fn best_txt(out: u32, meta: u32) -> i32 {
    unsafe {
        let a = match ATK.as_ref() { Some(x) => x, None => return -1 };
        let c = match a.best.as_ref() { Some(x) => x, None => return -1 };
        let lang = a.lang;
        for (j,&b) in c.txt.iter().enumerate() { wr8(out as usize + j, b); }
        let mo = META + 4096;
        judge_buf(&c.txt, lang, mo);
        for k in 0..4 { wr64(meta as usize + k*8, rd64(mo + k*8)); }
        wr64(meta as usize + 32, c.score);
        wr64(meta as usize + 40, tnorm_buf(&c.txt, lang));
        wr64(meta as usize + 48, c.kind as f64);
        wr64(meta as usize + 56, c.kl as f64);
        wr64(meta as usize + 64, c.name as f64);
        c.txt.len() as i32
    }
}

#[no_mangle]
pub extern "C" fn verdict(ptr: u32, n: u32, lang: i32, nn_pct: f64, nn_ready: i32,
                          cov_thr: f64, long_thr: f64, aw_thr: f64, ngate_thr: f64, nw: f64, wq: f64,
                          is_pf: i32, pfkey_len: i32, out: u32) -> i32 {
    unsafe {
        let b = core::slice::from_raw_parts(cp().add(ptr as usize), n as usize);
        let mo = META + 4096;
        judge_buf(b, lang, mo);
        let cov = rd64(mo); let long = rd64(mo+8); let words = rd64(mo+16); let gap = rd64(mo+24);
        let tn = tnorm_buf(b, lang);
        let nn3 = (n as usize).saturating_sub(3).max(1) as f64;
        let qn = clamp01((qsum_buf(b, lang)/nn3 - FLOOR_Q[lang as usize])
                 / (REF_Q[lang as usize] - FLOOR_Q[lang as usize]).max(0.4));
        let need = (n as usize/18).max(3) as f64;
        let g_dict = cov >= cov_thr && long >= long_thr && words >= need && gap <= 8.0;
        let g_tri = tn >= aw_thr;
        let ready = nn_ready != 0;
        let pct = if ready { nn_pct } else { 0.0 };
        let g_nn = !ready || pct >= ngate_thr;
        let g_pf = if is_pf != 0 { pfkey_len > 0 } else { true };
        let solved = g_dict && g_tri && g_nn && g_pf;
        let base = (1.0-wq)*clamp01(cov/0.95) + wq*qn;
        let w = if ready { nw } else { 0.0 };
        let mut conf = 100.0*((1.0-w)*(0.6*base+0.4*tn) + w*pct);
        if !g_dict { conf = conf.min(58.0); }
        if !g_tri { conf = conf.min(52.0); }
        if ready && !g_nn { conf = conf.min(50.0); }
        if is_pf != 0 && !g_pf { conf = conf.min(44.0); }
        if solved { conf = conf.max(80.0 + ((cov-cov_thr)*90.0).min(18.0)); }
        conf = conf.min(99.6);
        let o = out as usize;
        wr64(o, conf); wr64(o+8, cov); wr64(o+16, long); wr64(o+24, words);
        wr64(o+32, gap); wr64(o+40, tn); wr64(o+48, if g_dict {1.0} else {0.0});
        wr64(o+56, if g_tri {1.0} else {0.0}); wr64(o+64, if g_nn {1.0} else {0.0});
        wr64(o+72, if g_pf {1.0} else {0.0}); wr64(o+80, if solved {1.0} else {0.0});
        wr64(o+88, pct); wr64(o+96, if ready {1.0} else {0.0});
        if solved {1} else {0}
    }
}

#[cfg(not(feature = "mini"))]
unsafe fn net_candidate_features(text: &[u8], ptr: usize, lang: i32, out: usize) {
    let n = text.len();
    let nn = az(lang);
    if n < 8 {
        for i in 0..16 { fs(out + i * 4, 0.0); }
        return;
    }

    let mut counts = [0u32; 32];
    for &c in text { if (c as usize) < nn { counts[c as usize] += 1; } }
    let letter_counts = counts;
    let mut ioc_sum = 0.0;
    let mut entropy = 0.0;
    let mut chi_sq = 0.0;
    for i in 0..nn {
        let c = counts[i] as f64;
        ioc_sum += c * (c - 1.0);
        if c > 0.0 { let p = c / n as f64; entropy -= p * p.log2(); }
        let f = if lang == 1 { RUF[i] } else { ENF[i] } / 100.0;
        let expected = f * n as f64;
        if expected > 0.0 { let d = c - expected; chi_sq += d * d / expected; }
    }
    let ic = ioc_sum / (n as f64 * (n - 1) as f64);
    chi_sq /= n as f64;
    let mut best_col_ioc = 0.0f64;
    for period in 2..=12usize.min((n >> 2).max(2)) {
        for col in 0..period {
            counts.fill(0);
            let mut k = 0u32;
            let mut j = col;
            while j < n {
                let c = text[j] as usize;
                if c < nn { counts[c] += 1; }
                k += 1; j += period;
            }
            if k > 1 {
                let mut sum = 0.0;
                for &c in counts.iter().take(nn) { let c = c as f64; sum += c * (c - 1.0); }
                best_col_ioc = best_col_ioc.max(sum / (k as f64 * (k - 1) as f64));
            }
        }
    }
    let den = ((n as f64 - 1.0) * ic) - 0.0385 * n as f64 + 0.0655;
    let friedman = (if den.abs() < 1e-9 { 1.0 } else { 0.0265 * n as f64 / den })
        .max(1.0).min(24.0);
    let tri_score = score(ptr as i32, n as i32, lang);
    let normalized_score = nscore(tri_score);
    let confidence = confc(tri_score, 0.7, n as i32);
    let max_word = mlen(ptr as i32, 0, n as i32, lang) as f64;
    let (cover_dp, pick) = dp_table(text, lang);
    let mut segments = 0usize;
    let mut pos = 0usize;
    while pos < n {
        let len = pick[pos] as usize;
        if len > 0 { segments += 1; pos += len; } else { pos += 1; }
    }
    let probes = 12usize.min((n - 3).max(1));
    let mut hits = 0usize;
    for i in 0..probes {
        let start = (i * 7) % (n - 3).max(1);
        if findw((ptr + start) as i32, 6.min((n - start) as i32), lang) >= 0 { hits += 1; }
    }
    let mut expected_order: Vec<usize> = if lang == 1 {
        "ОЕАИНТСРВЛКМДПУЯЫЬГЗБЧЙХЖШЮЦЩЭФЪ".chars()
            .map(|c| RU_A.iter().position(|&a| a == c).unwrap_or(0)).collect()
    } else {
        b"ETAOINSHRDLUCMFWYPVBGKQJXZ".iter()
            .map(|&c| EN_A.iter().position(|&a| a == c).unwrap_or(0)).collect()
    };
    expected_order.truncate(nn);
    let mut rank: Vec<usize> = (0..nn).collect();
    rank.sort_by(|&a, &b| letter_counts[b].cmp(&letter_counts[a]).then_with(|| a.cmp(&b)));
    let mut rank_error = 0usize;
    for i in 0..nn { rank_error += rank[i].abs_diff(expected_order[i]); }
    let mut pair_counts = [0u32; 32 * 32];
    let mut pair_n = 0usize;
    for j in (0..n.saturating_sub(1)).step_by(2) {
        let key = text[j] as usize * nn + text[j + 1] as usize;
        if key < pair_counts.len() { pair_counts[key] += 1; }
        pair_n += 1;
    }
    let mut pair_sum = 0.0;
    for &c in pair_counts.iter() { let c = c as f64; pair_sum += c * (c - 1.0); }
    let pair_ioc = if pair_n > 1 { pair_sum / (pair_n as f64 * (pair_n - 1) as f64) } else { 0.0 };
    let unique = letter_counts.iter().take(nn).filter(|&&c| c > 0).count();
    let plain_ioc = if lang == 1 { 0.0529 } else { 0.0667 };
    let values = [
        clamp01(ic / plain_ioc), clamp01(1.0 - chi_sq / 3.0),
        clamp01(entropy / (nn as f64).log2()), clamp01(best_col_ioc / plain_ioc),
        clamp01(friedman / 24.0), clamp01(normalized_score), clamp01(confidence / 100.0),
        clamp01(cover_dp[0] / n as f64), clamp01(max_word / 12.0),
        clamp01(segments as f64 / (n as f64 / 6.0).max(1.0)),
        hits as f64 / probes as f64, clamp01(pair_ioc * (nn * nn) as f64 / 6.0),
        unique as f64 / nn as f64,
        clamp01(1.0 - rank_error as f64 / (nn * nn) as f64 * 2.0),
        (n as f64).ln() / 8.0, if lang == 1 { 1.0 } else { 0.0 },
    ];
    for i in 0..16 { fs(out + i * 4, values[i] as f32); }
}

#[no_mangle]
#[cfg_attr(feature = "mini", allow(unused_mut, unused_variables))]
pub extern "C" fn cand_eval_batch(candidates: u32, ids: u32, lengths: u32, count: i32, lang: i32,
    nn_enabled: i32, gate_enabled: i32, cov_thr: f64, long_thr: f64, aw_thr: f64,
    ngate_thr: f64, nw: f64, wq: f64, rope: i32, ffn: i32, sparse: i32, feat: i32,
    ema: i32, lam: f64, bal: f64, zl: f64, clip: f64, wd: f64, out: u32) -> i32 {
    unsafe {
        if count < 0 || count > 24 || rd32(candidates as usize) != count as u32 { return -1; }
        let total = rd32(candidates as usize + 4) as usize;
        let base = candidates as usize;
        let result = out as usize;
        let stride = 400usize;
        #[cfg(not(feature = "mini"))]
        if nn_enabled != 0 && neural::NM.built {
            neural::net_cfg(rope, ffn, sparse, feat, ema, lam, bal, zl, clip, wd);
        }
        for i in 0..count as usize {
            let record = base + 8 + i * 40;
            let text_rel = rd32(record) as usize;
            let text_len = rd32(record + 4) as usize;
            let is_pf = rd32(record + 32) as i32;
            let pfkey_len = rd32(record + 36) as i32;
            if text_rel.saturating_add(text_len) > total { return -2; }
            let text_ptr = base + text_rel;
            let text = core::slice::from_raw_parts(cp().add(text_ptr), text_len);
            let id_len = rd32(lengths as usize + i * 4) as usize;
            let mut ce = -1.0;
            let mut pct = 0.0;
            #[cfg(not(feature = "mini"))]
            let active = nn_enabled != 0 && neural::NM.built && id_len >= 4;
            #[cfg(feature = "mini")]
            let active = false;
            let row_out = result + i * stride;
            let sur_out = row_out + 120;
            if active {
                #[cfg(not(feature = "mini"))]
                {
                if id_len > 68 { return -3; }
                if neural::NM.use_feat { net_candidate_features(text, text_ptr, lang, neural::NM.feat); }
                ce = neural::net_pass(ids + (i * 68 * 4) as u32, id_len as i32, 0, sur_out as u32);
                if ce < 0.0 { return -4; }
                pct = neural::net_pct(ce, lang);
                }
            }
            let ready = active && gate_enabled != 0;
            verdict(text_ptr as u32, text_len as u32, lang,
                if ready { pct } else { 0.0 }, if ready { 1 } else { 0 },
                cov_thr, long_thr, aw_thr, ngate_thr, nw, wq, is_pf, pfkey_len, row_out as u32);
            wr64(row_out + 104, ce);
            wr64(row_out + 112, pct);
        }
        count
    }
}

unsafe fn stage_shift(a: &mut Atk, budget: u64, top: usize) -> bool {
    let nn = az(a.lang) as i32;
    let ct = a.ct.clone();
    let mut ops = 0u64;
    let cur = a.cursor;
    let mut idx = 0usize;
    macro_rules! emit_shift {
        ($txt:expr, $name:expr, $key:expr, $kl:expr) => {
            if idx >= cur {
                let sc = qsum_buf(&$txt, a.lang);
                let nm = name_id(a, $name);
                push_cand(a, Cand{score:sc,txt:$txt.clone(),name:nm,key:$key,kind:1,kl:$kl}, top);
            }
            idx += 1;
            ops += 1;
            if ops >= budget {
                a.cursor = idx;
                return false;
            }
        }
    }
    for k in 0..nn {
        let t: Vec<u8> = ct.iter().map(|&c| imod(c as i32 - k, nn) as u8).collect();
        emit_shift!(t, &format!("Цезарь · {}", k), vec![k as u8], 1);
    }
    for x in 1..nn {
        let iv = minv(x, nn); if iv == 0 { continue; }
        for b in 0..nn {
            let t: Vec<u8> = ct.iter().map(|&c| imod(iv*(c as i32-b), nn) as u8).collect();
            emit_shift!(t, &format!("Аффинный {},{}", x, b), vec![x as u8,b as u8], 2);
        }
    }
    if nn == 32 {
        for k in 1..32u8 {
            let t: Vec<u8> = ct.iter().map(|&c| c ^ k).collect();
            emit_shift!(t, &format!("XOR32 · {}", k), vec![k], 1);
        }
    }
    let reversed: Vec<u8> = ct.iter().rev().copied().collect();
    emit_shift!(reversed.clone(), "Реверс", Vec::new(), 0);
    let reversed_atbash: Vec<u8> = reversed.iter().map(|&c| (nn-1) as u8-c).collect();
    emit_shift!(reversed_atbash, "Реверс+Атбаш", Vec::new(), 0);
    a.cursor = 0;
    true
}

unsafe fn stage_trans(a: &mut Atk, budget: u64, dbl: usize, top: usize) -> bool {
    let ct = a.ct.clone(); let n = ct.len();
    let lim = (n/2).min(28).max(2);
    let mut buf = vec![0u8; n];
    let mut ops = 0u64;
    let cur = a.cursor;
    let mut idx = 0usize;
    macro_rules! emit {
        ($nm:expr, $key:expr, $kl:expr) => {
            if idx >= cur {
                let sc = qsum_buf(&buf, a.lang);
                let nm = name_id(a, $nm);
                push_cand(a, Cand{score:sc,txt:buf.clone(),name:nm,key:$key,kind:2,kl:$kl}, top);
            }
            idx += 1; ops += 1;
            if ops >= budget { a.cursor = idx; return false; }
        }
    }
    for r in 2..=lim { rail_b(&ct, r, 1, &mut buf); emit!(&format!("Забор · {}", r), vec![r as u8], 1); }
    for w in 2..=lim { scyt_b(&ct, w, 1, &mut buf); emit!(&format!("Скитала · {}", w), vec![w as u8], 1); }
    for w in 2..=lim.min(16) { for mo in 0..4 {
        route_b(&ct, w, 1, mo, &mut buf);
        emit!(&format!("Маршрут {} · {}", mo, w), vec![w as u8, mo as u8], 2);
    } }
    for kl in 2..=6usize {
        let mut perm: Vec<u8> = (0..kl as u8).collect();
        loop {
            col_b(&ct, &perm, 1, &mut buf);
            emit!(&format!("Колонная · {:?}", perm), perm.clone(), kl as i32);
            if !next_perm(&mut perm) { break; }
        }
    }
    for kl in 2..=5usize {
        let mut pat = vec![0u8; kl];
        loop {
            mysz(&ct, &pat, 1, &mut buf);
            emit!(&format!("Мышковский · {:?}", pat), pat.clone(), kl as i32);
            if !next_rgs(&mut pat) { break; }
        }
    }
    for word in seed_words(a.lang) {
        let key = seed_indices(&word,a.lang);
        if key.len() < 2 || key.len() > 10 { continue; }
        col_b(&ct,&key,1,&mut buf);
        emit!(&format!("Колонная · ключ {}", String::from_utf8_lossy(&word)), key.clone(), key.len() as i32);
    }
    if dbl > 0 {
        let seeds: Vec<Cand> = a.cands.iter().filter(|c| c.kind == 2).take(dbl).cloned().collect();
        let mut b2 = vec![0u8; n];
        for s in seeds {
            for r in 2..=12usize {
                rail_b(&s.txt, r, 1, &mut b2);
                if idx >= cur {
                    let sc = qsum_buf(&b2, a.lang);
                    let nm = name_id(a, &format!("Двойной забор · {}", r));
                    push_cand(a, Cand{score:sc,txt:b2.clone(),name:nm,key:vec![r as u8],kind:2,kl:1}, top);
                }
                idx += 1; ops += 1;
                if ops >= budget { a.cursor = idx; return false; }
            }
            for kl in 2..=5usize {
                let mut perm: Vec<u8> = (0..kl as u8).collect();
                loop {
                    col_b(&s.txt, &perm, 1, &mut b2);
                    if idx >= cur {
                        let sc = qsum_buf(&b2, a.lang);
                        let nm = name_id(a, &format!("Двойная колонная · {:?}", perm));
                        push_cand(a, Cand{score:sc,txt:b2.clone(),name:nm,key:perm.clone(),kind:2,kl:kl as i32}, top);
                    }
                    idx += 1; ops += 1;
                    if ops >= budget { a.cursor = idx; return false; }
                    if !next_perm(&mut perm) { break; }
                }
            }
        }
    }
    a.cursor = 0;
    true
}

fn colioc_b(ct: &[u8], l: usize, nn: usize) -> f64 {
    let mut best = 0f64;
    for c in 0..l {
        let mut cnt = vec![0u32; nn]; let mut k = 0u32;
        let mut i = c; while i < ct.len() { if (ct[i] as usize) < nn { cnt[ct[i] as usize] += 1; } k += 1; i += l; }
        if k > 1 {
            let mut s = 0f64; for &x in cnt.iter() { s += (x as f64)*(x as f64-1.0); }
            let v = s/((k as f64)*(k as f64-1.0));
            if v > best { best = v; }
        }
    }
    best
}

unsafe fn stage_poly(a: &mut Atk, budget: u64, maxk: usize, top: usize) -> bool {
    let nn = az(a.lang); let ct = a.ct.clone(); let n = ct.len();
    let lp: Vec<f64> = if a.lang==1 { RUF.iter().map(|x| (x/100.0).ln()).collect() }
                       else { ENF.iter().map(|x| (x/100.0).ln()).collect() };
    let maxl = maxk.min(n/3).max(2);
    let mut pers: Vec<usize> = (1..=maxl).collect();
    pers.sort_by(|&x,&y| colioc_b(&ct,y,nn).total_cmp(&colioc_b(&ct,x,nn)));
    let mut ops = 0u64;
    let mut buf = vec![0u8; n];
    let modes = [0i32,1,2,3,6];
    let mut task = 0usize;
    for &l in pers.iter().take(9) {
        for &mode in modes.iter() {
            let current = task;
            task += 1;
            if current < a.cursor { continue; }
            let ll = if mode==8 {1} else {l};
            let opts = if mode==6 {10} else {nn};
            let mut key = vec![0u8; ll];
            if mode != 8 {
                for j in 0..ll {
                    let mut bs = -1e18; let mut bk = 0u8;
                    for k in 0..opts {
                        let mut s = 0f64; let mut i = j;
                        while i < n {
                            let c = ct[i] as i32;
                            let x = match mode { 1 => imod(k as i32-c, nn as i32),
                                                 2 => imod(c+k as i32, nn as i32),
                                                 _ => imod(c-k as i32, nn as i32) };
                            s += lp[x as usize]; i += ll;
                        }
                        if s > bs { bs = s; bk = k as u8; }
                    }
                    key[j] = bk;
                }
            }
            poly_b(&ct,&key,mode,1,nn as u8,0,&mut buf);
            let mut cur = qsum_buf(&buf,a.lang);
            for _ in 0..3 {
                let mut imp = false;
                for j in 0..ll {
                    let old = key[j]; let mut bk = old; let mut bs = cur;
                    for k in 0..opts {
                        if k as u8 == old { continue; }
                        key[j] = k as u8;
                        poly_b(&ct,&key,mode,1,nn as u8,0,&mut buf);
                        let s = qsum_buf(&buf,a.lang);
                        if s > bs + 1e-9 { bs = s; bk = k as u8; imp = true; }
                        ops += 1;
                    }
                    key[j] = bk; cur = bs;
                }
                if !imp { break; }
            }
            poly_b(&ct,&key,mode,1,nn as u8,0,&mut buf);
            let sc = qsum_buf(&buf,a.lang);
            let nm = name_id(a, &format!("Полиалф m{} · L{}", mode, ll));
            push_cand(a, Cand{score:sc,txt:buf.clone(),name:nm,key:key.clone(),kind:3,kl:ll as i32}, top);
            if ops >= budget { a.cursor = task; return false; }
        }
    }
    let current = task;
    task += 1;
    if current >= a.cursor {
        let key = vec![0u8; 1];
        poly_b(&ct,&key,8,1,nn as u8,0,&mut buf);
        let sc = qsum_buf(&buf,a.lang);
        let nm = name_id(a, "Тритемиус");
        push_cand(a, Cand{score:sc,txt:buf.clone(),name:nm,key,kind:3,kl:1}, top);
        if ops >= budget { a.cursor = task; return false; }
    }
    for ll in 1..=8usize.min(maxk) {
        let current = task;
        task += 1;
        if current < a.cursor { continue; }
        let mut key = vec![0u8; ll];
        for j in 0..ll {
            let mut bs = -1e18; let mut bk = 0u8;
            for k in 0..nn {
                key[j] = k as u8;
                poly_b(&ct,&key,7,1,nn as u8,1,&mut buf);
                let mut s = 0f64; let mut i = j;
                while i < n { s += lp[buf[i] as usize]; i += ll; }
                if s > bs { bs = s; bk = k as u8; }
            }
            key[j] = bk;
        }
        poly_b(&ct,&key,7,1,nn as u8,1,&mut buf);
        let mut cur = qsum_buf(&buf,a.lang);
        for _ in 0..4 {
            let mut imp = false;
            for j in 0..ll {
                let old = key[j]; let mut bk = old; let mut bs = cur;
                for k in 0..nn {
                    if k as u8 == old { continue; }
                    key[j] = k as u8;
                    poly_b(&ct,&key,7,1,nn as u8,1,&mut buf);
                    let s = qsum_buf(&buf,a.lang);
                    if s > bs + 1e-9 { bs = s; bk = k as u8; imp = true; }
                    ops += 1;
                }
                key[j] = bk; cur = bs;
            }
            if !imp { break; }
        }
        poly_b(&ct,&key,7,1,nn as u8,1,&mut buf);
        let sc = qsum_buf(&buf,a.lang);
        let nm = name_id(a, &format!("Прогрессивный · L{}", ll));
        push_cand(a, Cand{score:sc,txt:buf.clone(),name:nm,key:key.clone(),kind:3,kl:ll as i32}, top);
        if ops >= budget { a.cursor = task; return false; }
    }
    for kw in seed_words(a.lang) {
        let current = task;
        task += 1;
        if current < a.cursor { continue; }
        let key = key_alpha(&seed_indices(&kw,a.lang), nn);
        for &mode in [0i32,1,2,3,6,7].iter() {
            poly_b(&ct,&key,mode,1,nn as u8,if mode==7 {1} else {0},&mut buf);
            let sc = qsum_buf(&buf,a.lang);
            let nm = name_id(a, &format!("Полиалф m{} · ключ {}", mode, String::from_utf8_lossy(&kw)));
            push_cand(a, Cand{score:sc,txt:buf.clone(),name:nm,key:key.clone(),kind:3,kl:key.len() as i32}, top);
        }
        ops += 1;
        if ops >= budget { a.cursor = task; return false; }
    }
    a.cursor = 0;
    true
}

unsafe fn stage_auto(a: &mut Atk, budget: u64, top: usize) -> bool {
    let nn = az(a.lang); let ct = a.ct.clone(); let n = ct.len();
    let lp: Vec<f64> = if a.lang==1 { RUF.iter().map(|x| (x/100.0).ln()).collect() }
                       else { ENF.iter().map(|x| (x/100.0).ln()).collect() };
    let maxm = (n/8).min(12).max(2);
    let mut ops = 0u64;
    for m in 1..=maxm {
        if m < a.cursor { continue; }
        let mut base = vec![0u8; n];
        for i in m..n { base[i] = imod(ct[i] as i32 - ct[i-m] as i32, nn as i32) as u8; }
        let mut key = vec![0u8; m];
        let mut o = base.clone();
        for j in 0..m {
            let mut bs = -1e18; let mut bb = 0u8;
            for k in 0..nn {
                o[j] = imod(ct[j] as i32 - k as i32, nn as i32) as u8;
                let mut s = 0f64; for &x in o.iter() { s += lp[x as usize]; }
                if s > bs { bs = s; bb = k as u8; }
            }
            key[j] = bb; o[j] = imod(ct[j] as i32 - bb as i32, nn as i32) as u8;
        }
        let mut cur = qsum_buf(&o, a.lang);
        for _ in 0..4 {
            let mut imp = false;
            for j in 0..m {
                let old = key[j]; let mut bb = old; let mut bs = cur;
                for k in 0..nn {
                    if k as u8 == old { continue; }
                    o[j] = imod(ct[j] as i32 - k as i32, nn as i32) as u8;
                    let s = qsum_buf(&o, a.lang);
                    if s > bs + 1e-9 { bs = s; bb = k as u8; imp = true; }
                    ops += 1;
                }
                key[j] = bb; o[j] = imod(ct[j] as i32 - bb as i32, nn as i32) as u8; cur = bs;
            }
            if !imp { break; }
        }
        let nm = name_id(a, &format!("Автоключ ШТ · m{}", m));
        push_cand(a, Cand{score:cur,txt:o.clone(),name:nm,key,kind:4,kl:m as i32}, top);
        let mut idxs: Vec<Vec<usize>> = Vec::new();
        let mut chains: Vec<Vec<i32>> = Vec::new();
        for j in 0..m {
            let mut ix = Vec::new(); let mut aa = Vec::new();
            let mut acc = 0i32; let mut sg = 1i32;
            let mut i = j; while i < n { acc = imod(acc + sg*ct[i] as i32, nn as i32);
                aa.push(acc); ix.push(i); sg = -sg; i += m; }
            idxs.push(ix); chains.push(aa);
        }
        let mut key = vec![0u8; m];
        let mut o = vec![0u8; n];
        let fill = |key: &[u8], o: &mut Vec<u8>| {
            for j in 0..m { for (t,&i) in idxs[j].iter().enumerate() {
                o[i] = imod(chains[j][t] + if t%2==0 {-1} else {1} * key[j] as i32, nn as i32) as u8;
            } }
        };
        for j in 0..m {
            let mut bs = -1e18; let mut bb = 0u8;
            for k in 0..nn { key[j] = k as u8; fill(&key, &mut o);
                let mut s = 0f64; for &x in o.iter() { s += lp[x as usize]; }
                if s > bs { bs = s; bb = k as u8; } }
            key[j] = bb;
        }
        fill(&key, &mut o);
        let mut cur = qsum_buf(&o, a.lang);
        for _ in 0..4 {
            let mut imp = false;
            for j in 0..m {
                let old = key[j]; let mut bb = old; let mut bs = cur;
                for k in 0..nn {
                    if k as u8 == old { continue; }
                    key[j] = k as u8; fill(&key, &mut o);
                    let s = qsum_buf(&o, a.lang);
                    if s > bs + 1e-9 { bs = s; bb = k as u8; imp = true; }
                    ops += 1;
                }
                key[j] = bb; cur = bs;
            }
            if !imp { break; }
        }
        fill(&key, &mut o);
        let bonus = tnorm_buf(&o, a.lang)*40.0;
        let nm = name_id(a, &format!("Автоключ ОТ · m{}", m));
        push_cand(a, Cand{score:cur+bonus,txt:o.clone(),name:nm,key,kind:4,kl:m as i32}, top);
        a.cursor = m + 1;
        if ops >= budget { return false; }
    }
    for word in seed_words(a.lang) {
        let key = seed_indices(&word,a.lang);
        for mode in [4i32,5] {
            let mut out = vec![0u8; n];
            poly_b(&ct,&key,mode,1,nn as u8,0,&mut out);
            let score = qsum_buf(&out,a.lang);
            let mode_name = if mode == 4 { "ОТ" } else { "ШТ" };
            let name = name_id(a, &format!("Автоключ {} · ключ {}", mode_name, String::from_utf8_lossy(&word)));
            push_cand(a, Cand{score,txt:out,name,key:key.clone(),kind:4,kl:key.len() as i32}, top);
        }
    }
    a.cursor = 0;
    true
}

unsafe fn stage_hill(a: &mut Atk, budget: u64, top: usize) -> bool {
    if a.lang == 1 { return true; }
    let ct = a.ct.clone(); let n = ct.len(); if n < 12 { return true; }
    let mut buf = vec![0u8; n];
    let cur = a.cursor;
    let mut idx = 0usize;
    let mut ops = 0u64;
    for cr in CRIBS {
        let p: Vec<u8> = cr.iter().map(|&c| c - b'A').collect();
        let nd = p.len()/2;
        for i in 0..nd { for j in i+1..nd {
            if idx >= cur {
                let x1 = p[2*i] as i32; let y1 = p[2*i+1] as i32;
                let x2 = p[2*j] as i32; let y2 = p[2*j+1] as i32;
                let iv = minv(imod(x1*y2-x2*y1, 26), 26);
                if iv != 0 {
                    let u1 = ct[2*i] as i32; let v1 = ct[2*i+1] as i32;
                    let u2 = ct[2*j] as i32; let v2 = ct[2*j+1] as i32;
                    let k = [imod(iv*(u1*y2-u2*y1),26), imod(iv*(u2*x1-u1*x2),26),
                             imod(iv*(v1*y2-v2*y1),26), imod(iv*(v2*x1-v1*x2),26)];
                    hill_b(&ct, &k, 1, 26, &mut buf);
                    let sc = qsum_buf(&buf, a.lang);
                    let nm = name_id(a, "Hill · криб");
                    push_cand(a, Cand{score:sc,txt:buf.clone(),name:nm,
                        key:k.iter().map(|&x| x as u8).collect(),kind:5,kl:4}, top);
                }
            }
            idx += 1;
            ops += 1;
            if ops >= budget { a.cursor = idx; return false; }
        } }
    }
    a.cursor = 0;
    true
}

unsafe fn dig_score(out: &[u8], letters: &mut [u8], wb: f64) -> f64 {
    let n = out.len();
    for i in 0..n { letters[i] = pf2en(out[i]); }
    let q_count = (n-3).max(1) as f64;
    let q = qsum_buf(letters, 0)/q_count;
    let mut bg = 0f64; let mut cnt = 0f64;
    for i in 0..n.saturating_sub(1) {
        let a = out[i] as usize; let b = out[i+1] as usize;
        if a < 25 && b < 25 { bg += fg(TBL_TEN + (a*26+b)*4) as f64; cnt += 1.0; }
    }
    let bv = if cnt > 0.0 { bg/cnt } else { -12.0 };
    ((1.0-wb)*q + wb*bv)*q_count
}

unsafe fn stage_dig(a: &mut Atk, budget: u64, sqn: usize, maxk: usize, wb: f64, top: usize) -> bool {
    if a.lang == 1 { return true; }
    let ct_pf: Vec<u8> = a.ct.iter().map(|&c| en2pf(c)).collect();
    let n = ct_pf.len(); if n < 16 { return true; }
    let mut ops = 0u64;
    let mut out = vec![0u8; n];
    let mut letters = vec![0u8; n];
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for kw in SEEDS { seeds.push(mk_square(kw, 25)); }
    for s in 0..HASH_SLOTS {
        if seeds.len() >= sqn + SEEDS.len() { break; }
        let h = rd32(HASH + s*12);
        if h == 0 { continue; }
        let len = rd32(HASH + s*12+4) as usize;
        if len < 4 || len > 11 { continue; }
        let off = rd32(HASH + s*12+8) as usize;
        let up: Vec<u8> = (0..len).map(|i| EN_A[rd8(LEXB+off+i) as usize % 26]).collect();
        seeds.push(mk_square(&up, 25));
    }
    for sq in seeds.iter() {
        pf_trans(&ct_pf, sq, -1, &mut out);
        let s = dig_score(&out, &mut letters, wb);
        let kl = rec_square(sq, maxk);
        let nm = name_id(a, if kl > 0 { "Playfair · ключ" } else { "Playfair · квадрат" });
        push_cand(a, Cand{score:s,txt:letters.clone(),name:nm,key:sq.clone(),kind:6,kl}, top);
        ops += 1; if ops >= budget { return false; }
    }
    let lim = seeds.len().min(24);
    for i in 0..lim { for j in 0..lim {
        if i == j { continue; }
        two_sq(&ct_pf, &seeds[i], &seeds[j], &mut out);
        let s = dig_score(&out, &mut letters, wb);
        let kl = rec_square(&seeds[i], maxk);
        let nm = name_id(a, "Два квадрата");
        push_cand(a, Cand{score:s,txt:letters.clone(),name:nm,key:seeds[i].clone(),kind:6,kl}, top);
        ops += 1; if ops >= budget { return false; }
        four_sq_dec(&ct_pf, &seeds[i], &seeds[j], &mut out);
        let s2 = dig_score(&out, &mut letters, wb);
        let nm2 = name_id(a, "Четыре квадрата");
        push_cand(a, Cand{score:s2,txt:letters.clone(),name:nm2,key:seeds[i].clone(),kind:6,kl}, top);
        ops += 1; if ops >= budget { return false; }
    } }
    for per in 3..=8usize {
        for sq in seeds.iter().take(40) {
            bifid(&ct_pf, sq, per, -1, &mut out);
            let s = dig_score(&out, &mut letters, wb);
            let kl = rec_square(sq, maxk);
            let nm = name_id(a, &format!("Bifid · {}", per));
            push_cand(a, Cand{score:s,txt:letters.clone(),name:nm,key:sq.clone(),kind:6,kl}, top);
            ops += 1; if ops >= budget { return false; }
        }
    }
    let bestclone = a.cands.iter().find(|c| c.kind == 6).cloned();
    if let Some(b) = bestclone {
        if b.kind == 6 && b.key.len() == 25 {
            let mut sq = b.key.clone();
            pf_trans(&ct_pf,&sq,-1,&mut out);
            let mut cur = dig_score(&out,&mut letters,wb);
            let score_scale = (n-3).max(1) as f64;
            let mut temp = 0.5f64*score_scale;
            let steps = (sqn*45).max(2200);
            let ratio = ((0.015f64*score_scale)/temp).powf(1.0/steps as f64);
            for _ in 0..steps {
                temp *= ratio;
                let x = rndn(25) as usize; let y = rndn(25) as usize;
                if x == y { continue; }
                sq.swap(x,y);
                pf_trans(&ct_pf,&sq,-1,&mut out);
                let s = dig_score(&out,&mut letters,wb);
                let d = s - cur;
                if d >= 0.0 || rndf() < d/temp { cur = s; } else { sq.swap(x,y); }
                ops += 1; a.iters += 1;
                if ops >= budget { return false; }
            }
            pf_trans(&ct_pf,&sq,-1,&mut out);
            let sc = dig_score(&out,&mut letters,wb);
            let kl = rec_square(&sq, maxk);
            let nm = name_id(a, if kl>0 {"Playfair · подъём+ключ"} else {"Playfair · подъём"});
            push_cand(a, Cand{score:sc,txt:letters.clone(),name:nm,key:sq,kind:6,kl}, top);
            a.trace.push(cur);
        }
    }
    true
}

unsafe fn stage_frac(a: &mut Atk, top: usize) {
    let ct = a.ct.clone(); let n = ct.len();
    let mut uniq = ct.clone(); uniq.sort(); uniq.dedup();
    if uniq.len() == 2 {
        for f in 0..2u8 {
            let s: Vec<u8> = ct.iter().map(|&c| if (c==uniq[0]) != (f==1) {0u8} else {1u8}).collect();
            let mut o: Vec<u8> = Vec::new();
            let mut i = 0usize;
            while i+4 < s.len() {
                let mut v = 0u8;
                for j in 0..5 { v = v*2 + s[i+j]; }
                o.push(v % 26); i += 5;
            }
            if !o.is_empty() {
                let sc = qsum_buf(&o, a.lang);
                let nm = name_id(a, "Бекон");
                push_cand(a, Cand{score:sc,txt:o,name:nm,key:vec![f],kind:8,kl:1}, top);
            }
        }
    }
    if a.lang == 0 && uniq.iter().all(|&c| c < 5) {
        let mut seeds: Vec<Vec<u8>> = vec![mk_square(b"",25)];
        for kw in SEEDS { seeds.push(mk_square(kw,25)); }
        for sq in seeds.iter() {
            let mut o = Vec::with_capacity(n/2);
            let mut i = 0usize;
            while i+1 < n { o.push(pf2en(sq[(ct[i]*5+ct[i+1]) as usize % 25])); i += 2; }
            if !o.is_empty() {
                let sc = qsum_buf(&o,0);
                let nm = name_id(a, "Polybius");
                push_cand(a, Cand{score:sc,txt:o,name:nm,key:sq.clone(),kind:8,kl:1}, top);
            }
            let mut o2 = Vec::with_capacity(n/2);
            let mut j = 0usize;
            while j+1 < n { o2.push(pf2en(sq[((ct[j]+ct[j+1]) as usize)%25])); j += 2; }
            if !o2.is_empty() {
                let sc2 = qsum_buf(&o2,0);
                let nm2 = name_id(a, "Нигилист · сумма");
                push_cand(a, Cand{score:sc2,txt:o2,name:nm2,key:sq.clone(),kind:8,kl:1}, top);
            }
        }
    }
    if a.lang == 0 {
        let symbols5 = [0u8,3,5,6,23];
        if uniq.len() <= symbols5.len() && uniq.iter().all(|c| symbols5.contains(c)) {
            let normalized: Vec<u8> = ct.iter().map(|c| symbols5.iter().position(|x| x == c).unwrap_or(0) as u8).collect();
            let mut squares = vec![mk_square(b"",25)];
            for kw in SEEDS { squares.push(mk_square(kw,25)); }
            for width in [1usize,2,3,4,5,6,7,8,9,10,12] {
                let mut transposed = vec![0u8; n];
                if width == 1 { transposed.copy_from_slice(&normalized); }
                else { scyt_b(&normalized,width,1,&mut transposed); }
                for square in squares.iter() {
                    let mut plain = Vec::with_capacity(n/2);
                    for pair in transposed.chunks_exact(2) {
                        plain.push(pf2en(square[(pair[0] as usize)*5+pair[1] as usize]));
                    }
                    if !plain.is_empty() {
                        let score = qsum_buf(&plain,0);
                        let name = name_id(a, &format!("ADFGX · {}", width));
                        push_cand(a, Cand{score,txt:plain,name,key:square.clone(),kind:8,kl:width as i32}, top);
                    }
                }
            }
        }

        let symbols6 = [0u8,3,5,6,21,23];
        if uniq.len() <= symbols6.len() && uniq.iter().all(|c| symbols6.contains(c)) {
            let normalized: Vec<u8> = ct.iter().map(|c| symbols6.iter().position(|x| x == c).unwrap_or(0) as u8).collect();
            let mut squares = vec![mk_square36(b"")];
            for kw in SEEDS { squares.push(mk_square36(kw)); }
            for width in 1..=8usize {
                let mut transposed = vec![0u8; n];
                if width == 1 { transposed.copy_from_slice(&normalized); }
                else { scyt_b(&normalized,width,1,&mut transposed); }
                for square in squares.iter() {
                    let mut plain = Vec::with_capacity(n/2);
                    for pair in transposed.chunks_exact(2) {
                        let value = square[(pair[0] as usize)*6+pair[1] as usize];
                        if value < 26 { plain.push(value); }
                    }
                    if !plain.is_empty() {
                        let score = qsum_buf(&plain,0);
                        let name = name_id(a, &format!("ADFGVX · {}", width));
                        push_cand(a, Cand{score,txt:plain,name,key:square.clone(),kind:8,kl:width as i32}, top);
                    }
                }
            }
        }
    }
}

unsafe fn stage_sub(a: &mut Atk, budget: u64, rest: usize, steps: usize, temp0: f64,
                    dic: f64, polish: usize, top: usize) -> bool {
    let nn = az(a.lang);
    let ct = a.ct.clone(); let n = ct.len();
    if n < 8 { return true; }
    if a.pool.is_empty() {
        let mut cnt = vec![0u32; nn];
        for &c in ct.iter() { if (c as usize) < nn { cnt[c as usize] += 1; } }
        let mut rank: Vec<usize> = (0..nn).collect();
        rank.sort_by(|&x,&y| cnt[y].cmp(&cnt[x]));
        let ord: Vec<u8> = if a.lang == 1 {
            "ОЕАИНТСРВЛКМДПУЯЫЬГЗБЧЙХЖШЮЦЩЭФЪ".chars()
                .map(|c| RU_A.iter().position(|&x| x==c).unwrap_or(0) as u8).collect()
        } else { b"ETAOINSHRDLUCMFWYPVBGKQJXZ".iter().map(|&c| c - b'A').collect() };
        let mut seed = vec![0u8; nn];
        for i in 0..nn { seed[rank[i]] = ord[i % ord.len()]; }
        let t = dec_sub(&ct,&seed);
        a.pool.push((qsum_buf(&t,a.lang), seed));
        for word in seed_words(a.lang) {
            let ka = key_alpha(&seed_indices(&word,a.lang), nn);
            let t2 = dec_sub(&ct,&ka);
            a.pool.push((qsum_buf(&t2,a.lang), ka));
        }
    }
    let mut ops = 0u64;
    while (a.restarts as usize) < rest {
        let base = if (a.restarts as usize) < a.pool.len() { a.pool[a.restarts as usize].1.clone() }
                   else { a.pool[0].1.clone() };
        let mut mp = base;
        if a.restarts as usize >= a.pool.len() {
            for _ in 0..4 { let x = rndn(nn as i32) as usize; let y = rndn(nn as i32) as usize; mp.swap(x,y); }
        }
        let mut cur = qsum_buf(&dec_sub(&ct,&mp), a.lang);
        let mut lb = cur; let mut lbm = mp.clone();
        let ratio = (0.55/temp0).powf(1.0/steps as f64);
        let mut temp = temp0 * (0.55/temp0).powf(a.sub as f64/steps as f64);
        let start = a.sub;
        for it in start..steps {
            let x = rndn(nn as i32) as usize; let y = rndn(nn as i32) as usize;
            if x == y { continue; }
            mp.swap(x,y);
            let s = qsum_buf(&dec_sub(&ct,&mp), a.lang);
            let d = s - cur;
            if d >= 0.0 || rndf() < d/temp { cur = s; if s > lb { lb = s; lbm = mp.clone(); } }
            else { mp.swap(x,y); }
            temp *= ratio;
            ops += 1; a.iters += 1; a.sub = it+1;
            if ops >= budget { return false; }
        }
        a.pool.push((lb, lbm));
        a.pool.sort_by(|x,y| score_cmp_desc(x.0, y.0));
        if a.pool.len() > 4 { a.pool.truncate(4); }
        let top0 = a.pool[0].0;
        a.trace.push(top0); a.best_score = top0;
        a.restarts += 1; a.sub = 0;
    }
    let pool = a.pool.clone();
    let mut best: Option<Vec<u8>> = None; let mut bv = -1e18;
    for pi in 0..pool.len().min((top/3).max(1)) {
        let mut mp = pool[pi].1.clone();
        let t0 = dec_sub(&ct,&mp);
        let mut co = qsum_buf(&t0,a.lang) + dic*wsum_buf(&t0,a.lang);
        for _ in 0..polish.max(1) {
            let mut imp = false;
            for x in 0..nn { for y in x+1..nn {
                mp.swap(x,y);
                let t = dec_sub(&ct,&mp);
                let v = qsum_buf(&t,a.lang) + dic*wsum_buf(&t,a.lang);
                if v > co + 1e-9 { co = v; imp = true; } else { mp.swap(x,y); }
                ops += 1; if ops >= budget { return false; }
            } }
            if !imp { break; }
        }
        if co > bv { bv = co; best = Some(mp); }
    }
    if let Some(mp) = best {
        let txt = dec_sub(&ct,&mp);
        let (alpha, kl) = rec_key(&mp, nn);
        let nm = name_id(a, if kl > 0 { "Замена · ключ" } else { "Замена · отжиг" });
        let sc = qsum_buf(&txt,a.lang);
        push_cand(a, Cand{score:sc,txt,name:nm,key:alpha,kind:0,kl}, top);
    }
    true
}

#[no_mangle]
pub extern "C" fn attack_tick(budget: f64, rest: i32, steps: i32, temp: f64, dic: f64,
                              polish: i32, top: i32, maxk: i32, sqn: i32, dbl: i32, wb: f64) -> i32 {
    unsafe {
        let a = match ATK.as_mut() { Some(x) => x, None => return 1 };
        if a.done { return 1; }
        let bud = if budget.is_finite() { budget.max(1.0).min(10_000_000.0) as u64 } else { 10_000 };
        let top = top.max(1).min(100) as usize;
        let stage = a.order[a.stage];
        let ok = match stage {
            0 => stage_sub(a, bud, rest as usize, steps as usize, temp, dic, polish as usize, top),
            1 => stage_shift(a, bud, top),
            2 => stage_trans(a, bud, dbl as usize, top),
            3 => stage_poly(a, bud, maxk as usize, top),
            4 => stage_auto(a, bud, top),
            5 => stage_hill(a, bud, top),
            6 => stage_dig(a, bud, sqn as usize, 12, wb, top),
            7 => { stage_frac(a, top); true }
            _ => true,
        };
        if ok {
            a.stage += 1; a.cursor = 0; a.sub = 0;
            if a.stage > 7 { a.done = true; }
        }
        if a.done { 1 } else { 0 }
    }
}

// ═══════════════ TRIFID ═══════════════

#[no_mangle]
pub extern "C" fn trifid_attack(ct_off: u32, n: u32, budget: f64, top: i32) -> i32 {
    unsafe {
        let a = match ATK.as_mut() { Some(x) => x, None => return 0 };
        let ct = core::slice::from_raw_parts(cp().add(ct_off as usize), n as usize).to_vec();
        let nn = ct.len(); if nn < 16 { return 0; }
        let mut out = vec![0u8; nn];
        let mut letters: Vec<u8> = Vec::with_capacity(nn);
        let mut ops = 0u64; let bud = budget as u64;
        let mut seeds: Vec<Vec<u8>> = Vec::new();
        for kw in SEEDS {
            let up: Vec<u8> = kw.iter().map(|&c| if c==b'J' {26} else {c-b'A'}).collect();
            seeds.push(mk_square(&up, 27));
        }
        let mut cnt = 0i32;
        for per in 3..=8usize {
            for cube in seeds.iter() {
                trifid(&ct, cube, per, -1, &mut out);
                letters.clear();
                for &c in out.iter() { if c < 26 { letters.push(c); } }
                if letters.len() < 8 { continue; }
                let s = qsum_buf(&letters, 0);
                let nm = name_id(a, &format!("Trifid · {}", per));
                push_cand(a, Cand{score:s,txt:letters.clone(),name:nm,key:cube.clone(),kind:7,kl:per as i32}, top as usize);
                cnt += 1; ops += 1; if ops >= bud { return cnt; }
            }
        }
        let bc = a.best.clone();
        if let Some(b) = bc {
            if b.kind == 7 && b.key.len() == 27 {
                let per = b.kl.max(3) as usize;
                let mut cube = b.key.clone();
                let mut cur;
                {
                    trifid(&ct,&cube,per,-1,&mut out);
                    letters.clear();
                    for &x in out.iter() { if x < 26 { letters.push(x); } }
                    cur = qsum_buf(&letters, 0);
                }
                let mut temp = 0.5f64; let steps = 6000usize;
                let ratio = (0.015f64/0.5).powf(1.0/steps as f64);
                for _ in 0..steps {
                    temp *= ratio;
                    let x = rndn(27) as usize; let y = rndn(27) as usize;
                    if x == y { continue; }
                    cube.swap(x,y);
                    trifid(&ct,&cube,per,-1,&mut out);
                    let mut l: Vec<u8> = Vec::with_capacity(nn);
                    for &c in out.iter() { if c < 26 { l.push(c); } }
                    let s = qsum_buf(&l, 0);
                    let d = s - cur;
                    if d >= 0.0 || rndf() < d/temp { cur = s; } else { cube.swap(x,y); }
                    ops += 1; if ops >= bud { break; }
                }
                trifid(&ct,&cube,per,-1,&mut out);
                letters.clear();
                for &c in out.iter() { if c < 26 { letters.push(c); } }
                let nm = name_id(a, &format!("Trifid · подъём {}", per));
                push_cand(a, Cand{score:cur,txt:letters.clone(),name:nm,key:cube,kind:7,kl:per as i32}, top as usize);
                cnt += 1;
            }
        }
        cnt
    }
}

// ═══════════════ БАТАРЕЯ ═══════════════

static mut BAT: Vec<f64> = Vec::new();
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn bat_len() -> i32 { unsafe { BAT.len() as i32 } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn bat_at(i: i32) -> f64 { unsafe { BAT[i as usize] } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn bat_clear() { unsafe { BAT = Vec::new(); } }
#[cfg_attr(not(feature = "mini"), no_mangle)] pub extern "C" fn bat_push(kind: f64, exact: f64, cov: f64, long: f64, tri: f64, solved: f64, ms: f64) {
    unsafe { BAT.extend_from_slice(&[kind,exact,cov,long,tri,solved,ms]); }
}

#[cfg_attr(not(feature = "mini"), no_mangle)]
pub extern "C" fn enc_test(kind: i32, src: u32, n: u32, dst: u32, key: u32, kl: i32, lang: i32) -> i32 {
    unsafe {
        let s = core::slice::from_raw_parts(cp().add(src as usize), n as usize);
        let k = core::slice::from_raw_parts(cp().add(key as usize), kl.max(0) as usize);
        let nn = az(lang);
        let mut o = vec![0u8; s.len()];
        match kind {
            0 => { let m = key_alpha(k, nn); for i in 0..s.len() { o[i] = m[s[i] as usize]; } }
            1 => { for i in 0..s.len() { o[i] = imod(s[i] as i32 + k[0] as i32, nn as i32) as u8; } }
            2 => { let a = k[0] as i32; let b = k[1] as i32;
                   for i in 0..s.len() { o[i] = imod(a*s[i] as i32 + b, nn as i32) as u8; } }
            3 => { for i in 0..s.len() { o[i] = (nn as i32-1-s[i] as i32) as u8; } }
            4 => poly_b(s,k,0,0,nn as u8,0,&mut o),
            5 => poly_b(s,k,1,0,nn as u8,0,&mut o),
            6 => poly_b(s,k,2,0,nn as u8,0,&mut o),
            7 => poly_b(s,k,3,0,nn as u8,0,&mut o),
            8 => poly_b(s,k,6,0,nn as u8,0,&mut o),
            9 => poly_b(s,k,8,0,nn as u8,0,&mut o),
            10 => poly_b(s,k,7,0,nn as u8,1,&mut o),
            11 => poly_b(s,k,4,0,nn as u8,0,&mut o),
            12 => poly_b(s,k,5,0,nn as u8,0,&mut o),
            13 => { let kk = [k[0] as i32,k[1] as i32,k[2] as i32,k[3] as i32]; hill_b(s,&kk,0,nn as i32,&mut o); }
            14 => rail_b(s,k[0] as usize,0,&mut o),
            15 => scyt_b(s,k[0] as usize,0,&mut o),
            16 => col_b(s,k,0,&mut o),
            17 => mysz(s,k,0,&mut o),
            18 => route_b(s,k[0] as usize,0,2,&mut o),
            19 => { let pf: Vec<u8> = s.iter().map(|&c| en2pf(c)).collect();
                    let sq = mk_square(k,25); let pr = pf_prep(&pf);
                    let mut t = vec![0u8; pr.len()]; pf_trans(&pr,&sq,1,&mut t);
                    for (i,&b) in t.iter().enumerate() { wr8(dst as usize+i, pf2en(b)); }
                    return t.len() as i32; }
            20 => { let pf: Vec<u8> = s.iter().map(|&c| en2pf(c)).collect();
                    let sq = mk_square(k,25); let mut t = vec![0u8; pf.len()];
                    let per = if kl > 0 { k[kl as usize-1] as usize } else { 5 };
                    bifid(&pf,&sq,per.max(1),1,&mut t);
                    for i in 0..t.len() { o[i] = pf2en(t[i]); } }
            21 => { let s1 = mk_square(k,25); let s2 = mk_square(b"MONARCHY",25);
                    let pf: Vec<u8> = s.iter().map(|&c| en2pf(c)).collect();
                    let mut t = vec![0u8; pf.len()]; two_sq(&pf,&s1,&s2,&mut t);
                    for i in 0..t.len() { o[i] = pf2en(t[i]); } }
            22 => { let s1 = mk_square(k,25); let s2 = mk_square(b"KEYWORD",25);
                    let pf: Vec<u8> = s.iter().map(|&c| en2pf(c)).collect();
                    let mut t = vec![0u8; pf.len()]; four_sq_enc(&pf,&s1,&s2,&mut t);
                    for i in 0..t.len() { o[i] = pf2en(t[i]); } }
            23 => { for i in 0..s.len() { o[i] = s[i] ^ k[0]; } }
            24 => { let cube = mk_square(k,27); let mut t = vec![0u8; s.len()];
                    let per = if kl > 0 { k[kl as usize-1] as usize } else { 5 };
                    trifid(s,&cube,per.max(1),1,&mut t);
                    o.copy_from_slice(&t); }
            _ => { o.copy_from_slice(s); }
        }
        for (i,&b) in o.iter().enumerate() { wr8(dst as usize+i, b); }
        o.len() as i32
    }
}

#[cfg(test)]
mod tests {
    use super::score_cmp_desc;
    use std::cmp::Ordering;

    #[test]
    fn score_order_is_total_and_places_non_finite_scores_last() {
        let mut scores = [f64::NAN, f64::INFINITY, 1.0, f64::NEG_INFINITY, 2.0];
        scores.sort_by(|a, b| score_cmp_desc(*a, *b));
        assert_eq!(scores[0], 2.0);
        assert_eq!(scores[1], 1.0);
        assert!(scores[2].is_infinite());
        assert!(scores[3].is_infinite());
        assert!(scores[4].is_nan());
        assert_eq!(score_cmp_desc(f64::NAN, 1.0), Ordering::Greater);
        assert_eq!(score_cmp_desc(1.0, f64::NAN), Ordering::Less);
    }
}