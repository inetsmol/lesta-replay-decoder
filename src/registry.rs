//! Infer type ranges only from unambiguous descriptor layouts.
use crate::wire;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub type Types<'a> = BTreeMap<usize, &'a Value>;
pub fn word(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize)
}
fn rows(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn count(t: &Value) -> usize {
    rows(&t["properties"]).len() + rows(&t["methods"]).len()
}
fn entity(b: &[u8]) -> bool {
    b.len() >= 9 && b[2..5] == [0, 1, 1]
}

struct State {
    count: usize,
    values: Value,
    order: Vec<u8>,
    end: Option<usize>,
}
fn state(b: &[u8], offset: usize, ty: Option<&Value>) -> Option<State> {
    let n = *b.get(offset)?;
    if n & 128 == 0 || b.get(offset + 1) != Some(&0x82) {
        return None;
    }
    let n = ((n & 127) as usize).checked_sub(3)?;
    let mut pos = offset + 2 + n / 8 + 1;
    let mut bits = [0u8; 16];
    bits[..n / 8 + 1].copy_from_slice(b.get(offset + 2..pos)?);
    let bits = u128::from_le_bytes(bits);
    if bits >> n != 1 {
        return None;
    }
    let mut out = State {
        count: n,
        values: json!({}),
        order: vec![],
        end: None,
    };
    let Some(t) = ty else {
        out.end = (bits == 1 << n).then_some(pos);
        return Some(out);
    };
    if n != count(t) {
        return None;
    }
    let props = rows(&t["properties"]);
    for (i, p) in props.iter().enumerate() {
        if bits >> i & 1 != 0 {
            let (v, next) = wire::decode(&p["wire_spec"], b, pos).ok()?;
            out.values[p["name"].as_str()?] = v;
            pos = next;
        }
    }
    let m = n - props.len();
    if bits >> props.len() != ((1u128 << (m + 1)) - 1) {
        return None;
    }
    out.order = b.get(pos..pos + m)?.to_vec();
    let mut sorted = out.order.clone();
    sorted.sort_unstable();
    if !sorted.iter().copied().eq(0..m as u8) {
        return None;
    }
    out.end = Some(pos + m);
    Some(out)
}

fn handles(b: &[u8], mut prev: usize) -> Option<(Vec<usize>, usize)> {
    if word(b, 10)? != prev {
        return None;
    }
    let mut i = 12;
    let mut out = vec![];
    loop {
        let code = *b.get(i)?;
        i += 1;
        prev = match code {
            0 => return Some((out, i)),
            0x80 => {
                i += 2;
                word(b, i - 2)?
            }
            0x83 if out.is_empty() => prev + 1,
            1..=127 => prev + code as usize,
            _ => return None,
        };
        if prev > 65535 {
            return None;
        }
        out.push(prev);
    }
}

pub struct Component<'a> {
    pub handle: usize,
    pub parent: usize,
    pub id: usize,
    pub name: String,
    pub ty: Option<&'a Value>,
    pub members: Vec<&'a Value>,
    pub count: usize,
    pub values: Value,
    pub offset: usize,
    pub end: Option<usize>,
}
fn parse<'a>(
    b: &[u8],
    mut i: usize,
    implicit: Option<usize>,
    parent: Option<usize>,
    types: &Types<'a>,
) -> Option<Component<'a>> {
    let (h, p) = if let Some(h) = implicit {
        (h, parent?)
    } else {
        let pair = (word(b, i)?, word(b, i + 2)?);
        i += 4;
        if parent.is_some_and(|p| p != pair.1) {
            return None;
        }
        pair
    };
    let id = word(b, i)?;
    let len = word(b, i + 2)?;
    if len > 128 {
        return None;
    }
    let offset = i + 4 + len;
    let ty = types.get(&id).copied();
    let s = state(b, offset, ty)?;
    let mut members = vec![];
    if let Some(t) = ty {
        members.extend(rows(&t["properties"]));
        for rank in s.order {
            members.push(rows(&t["methods"]).get(rank as usize)?)
        }
    }
    Some(Component {
        handle: h,
        parent: p,
        id,
        name: String::from_utf8_lossy(&b[i + 4..offset]).into_owned(),
        ty,
        members,
        count: s.count,
        values: s.values,
        offset,
        end: s.end,
    })
}
fn next(b: &[u8], start: usize, implicit: bool, parent: usize) -> Option<usize> {
    (start..b.len()).find(|&i| {
        if !implicit && word(b, i + 2) != Some(parent) {
            return false;
        }
        let head = i + if implicit { 0 } else { 4 };
        let Some(n) = word(b, head + 2) else {
            return false;
        };
        let pos = head + 4 + n;
        n <= 128
            && pos + 2 < b.len()
            && b[head + 4..pos].iter().all(u8::is_ascii_graphic)
            && state(b, pos, None).is_some()
    })
}

pub fn create<'a>(b: &[u8], types: &Types<'a>) -> (Option<(usize, i32)>, Vec<Component<'a>>, bool) {
    if !entity(b) {
        let c = parse(b, 0, None, None, types);
        let complete = c
            .as_ref()
            .is_some_and(|v| v.end.is_none_or(|n| n == b.len()));
        return (None, c.into_iter().collect(), complete);
    }
    let h = word(b, 0).unwrap();
    let owner = Some((h, i32::from_le_bytes(b[5..9].try_into().unwrap())));
    let (list, mut i) = match b.get(9) {
        None => return (owner, vec![], true),
        Some(0) => (None, 10),
        Some(1) => match handles(b, h) {
            Some((hs, i)) => (Some(hs), i),
            None => return (owner, vec![], false),
        },
        _ => return (owner, vec![], false),
    };
    let mut out = vec![];
    while i < b.len() {
        let imp = list.as_ref().and_then(|hs| hs.get(out.len())).copied();
        if list.is_some() && imp.is_none() {
            return (owner, out, false);
        }
        let Some(mut c) = parse(b, i, imp, Some(h), types) else {
            return (owner, out, false);
        };
        i = c
            .end
            .or_else(|| next(b, c.offset + 1, imp.is_some(), h))
            .unwrap_or(b.len());
        c.end = Some(i);
        out.push(c);
    }
    let complete = list.is_none_or(|hs| hs.len() == out.len());
    (owner, out, complete)
}
fn unique(mut scores: Vec<(usize, usize)>) -> Option<(usize, usize)> {
    scores.sort_unstable();
    let best = scores.pop()?;
    scores.last().is_none_or(|s| s.0 != best.0).then_some(best)
}
pub fn calibrate<'a>(ds: &[&[u8]], schema: &'a Value) -> Option<(usize, Types<'a>, Value)> {
    let defs = rows(&schema["components"]);
    let mut announced = BTreeSet::new();
    for &b in ds {
        if entity(b) || b.len() < 9 {
            continue;
        }
        if let Some(&n) = b.get(8 + word(b, 6)?).filter(|v| **v & 128 != 0) {
            announced.insert((word(b, 4)?, (n & 127) as usize));
        }
    }
    let mut scores = vec![];
    for &(base, _) in &announced {
        let mut matched = 0;
        if announced
            .range((base, 0)..(base + defs.len(), 0))
            .all(|&(id, n)| {
                matched += 1;
                count(&defs[id - base]) + 3 == n
            })
            && matched > 0
        {
            scores.push((matched, base))
        }
    }
    let (_, base) = unique(scores)?;
    let mut types: Types = defs
        .iter()
        .enumerate()
        .map(|(i, t)| (base + i, t))
        .collect();
    let mut obs: BTreeMap<usize, Vec<&[u8]>> = BTreeMap::new();
    for &b in ds {
        let (_, cs, complete) = create(b, &types);
        for c in cs {
            if c.ty.is_none() && (complete || c.end.is_some_and(|i| i < b.len())) {
                obs.entry(c.id)
                    .or_default()
                    .push(&b[c.offset..c.end.unwrap_or(b.len())]);
            }
        }
    }
    let blocks = rows(&schema["extensions"]);
    let mut proposals = vec![];
    for (index, block) in blocks.iter().enumerate() {
        let defs_ext = rows(&block["components"]);
        let candidates: BTreeSet<_> = obs
            .keys()
            .flat_map(|&id| {
                (id + 1)
                    .saturating_sub(defs_ext.len())
                    .max(base + defs.len())..=id
            })
            .collect();
        let mut scores = vec![];
        for start in candidates {
            let mut score = 0;
            if obs
                .range(start..start + defs_ext.len())
                .all(|(&id, states)| {
                    score += 1;
                    states.iter().all(|b| {
                        state(b, 0, Some(&defs_ext[id - start]))
                            .is_some_and(|s| s.end == Some(b.len()))
                    })
                })
            {
                scores.push((score, start))
            }
        }
        if let Some((score, start)) = unique(scores) {
            proposals.push((std::cmp::Reverse(score), index, start))
        }
    }
    proposals.sort_unstable();
    let mut accepted = Vec::new();
    let mut extensions = json!({});
    for (_, idx, start) in proposals {
        let defs = rows(&blocks[idx]["components"]);
        let end = start + defs.len();
        if accepted
            .iter()
            .all(|&(j, s, e)| if j < idx { e <= start } else { end <= s })
        {
            accepted.push((idx, start, end));
            extensions[blocks[idx]["name"].as_str()?] = json!(start);
            types.extend(defs.iter().enumerate().map(|(i, t)| (start + i, t)));
        }
    }
    Some((base, types, extensions))
}
