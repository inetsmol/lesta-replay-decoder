//! Data-only pickle subset. Memo slots point into the arena so aliases see mutations.
use serde_json::{json, Value};
use std::io::{Cursor, Read};
enum Node {
    Scalar(Value),
    List(Vec<usize>),
    Dict(Vec<usize>),
}
fn expand(nodes: &[Node], id: usize, depth: usize, budget: &mut usize) -> Option<Value> {
    *budget = budget.checked_sub(32)?;
    if depth > 64 {
        return None;
    }
    let mut child = |i: &usize| expand(nodes, *i, depth + 1, budget);
    Some(match nodes.get(id)? {
        Node::Scalar(v) => {
            *budget = budget.checked_sub(v.as_str().map_or(0, str::len))?;
            v.clone()
        }
        Node::List(a) => Value::Array(a.iter().map(child).collect::<Option<_>>()?),
        Node::Dict(a) => {
            let mut out = json!({});
            for pair in a.chunks_exact(2) {
                let k = match child(&pair[0])? {
                    Value::String(s) => s,
                    Value::Number(n) => n.to_string(),
                    _ => return None,
                };
                out[k] = child(&pair[1])?;
            }
            out
        }
    })
}
pub(crate) fn decode_with_bytes(raw: &[u8]) -> Option<Value> {
    decode_data(raw, true)
}

pub fn decode(raw: &[u8]) -> Option<Value> {
    decode_data(raw, false)
}

fn decode_data(raw: &[u8], bytes: bool) -> Option<Value> {
    if raw.len() > 1 << 20 {
        return None;
    }
    let mut r = Cursor::new(raw);
    fn read<const N: usize>(r: &mut Cursor<&[u8]>) -> Option<[u8; N]> {
        let mut b = [0; N];
        r.read_exact(&mut b).ok()?;
        Some(b)
    }
    let mut nodes = Vec::new();
    let mut stack = Vec::new();
    let mut marks = Vec::new();
    let mut memo = std::collections::HashMap::new();
    loop {
        if stack.len() + marks.len() > 100_000 || nodes.len() > 100_000 {
            return None;
        }
        let op = read::<1>(&mut r)?[0];
        let floor = marks.last().copied().unwrap_or(0);
        let node = match op {
            0x80 => {
                if read::<1>(&mut r)?[0] > 2 {
                    return None;
                }
                continue;
            }
            b'.' => {
                return if stack.len() == 1 && marks.is_empty() && r.position() == raw.len() as u64 {
                    expand(&nodes, stack[0], 0, &mut (4 << 20))
                } else {
                    None
                }
            }
            b'(' => {
                marks.push(stack.len());
                continue;
            }
            b'N' => Node::Scalar(Value::Null),
            0x88 | 0x89 => Node::Scalar(json!(op == 0x88)),
            b'}' => Node::Dict(vec![]),
            b']' | b')' => Node::List(vec![]),
            b'K' => Node::Scalar(json!(read::<1>(&mut r)?[0])),
            b'M' => Node::Scalar(json!(u16::from_le_bytes(read(&mut r)?))),
            b'G' => {
                let value = f64::from_be_bytes(read(&mut r)?);
                if !value.is_finite() {
                    return None;
                }
                Node::Scalar(json!(value))
            }
            b'J' => Node::Scalar(json!(i32::from_le_bytes(read(&mut r)?))),
            0x8a | 0x8b => {
                let n = if op == 0x8a {
                    read::<1>(&mut r)?[0] as usize
                } else {
                    u32::from_le_bytes(read(&mut r)?) as usize
                };
                let mut b = [0u8; 8];
                r.read_exact(b.get_mut(..n)?).ok()?;
                if n > 0 && b[n - 1] & 128 != 0 {
                    b[n..].fill(255)
                }
                Node::Scalar(json!(i64::from_le_bytes(b)))
            }
            b'U' | 0x8c | b'X' | b'T' => {
                let n = if matches!(op, b'U' | 0x8c) {
                    read::<1>(&mut r)?[0] as usize
                } else {
                    u32::from_le_bytes(read(&mut r)?) as usize
                };
                let p = r.position() as usize;
                let end = p.checked_add(n)?;
                let raw = raw.get(p..end)?;
                r.set_position(end as u64);
                let value = match std::str::from_utf8(raw) {
                    Ok(text) => json!(text),
                    Err(_) if bytes && matches!(op, b'U' | b'T') => {
                        json!({"bytesHex":hex::encode(raw)})
                    }
                    Err(_) => return None,
                };
                Node::Scalar(value)
            }
            b'q' | b'r' | b'h' | b'j' => {
                let i = if matches!(op, b'q' | b'h') {
                    read::<1>(&mut r)?[0] as u32
                } else {
                    u32::from_le_bytes(read(&mut r)?)
                };
                if i >= 10000 {
                    return None;
                }
                if matches!(op, b'q' | b'r') {
                    memo.insert(i, *stack.get(floor..)?.last()?);
                } else {
                    stack.push(*memo.get(&i)?)
                }
                continue;
            }
            b'a' | b'e' | b's' | b'u' | b't' | 0x85..=0x87 => {
                let pos = match op {
                    b'e' | b'u' | b't' => marks.pop()?,
                    b'a' => stack.len().checked_sub(1)?,
                    b's' => stack.len().checked_sub(2)?,
                    _ => stack.len().checked_sub((op - 0x84) as usize)?,
                };
                if pos < floor {
                    return None;
                }
                let values = stack.split_off(pos);
                if matches!(op, b't' | 0x85..=0x87) {
                    Node::List(values)
                } else {
                    let target = *stack.get(marks.last().copied().unwrap_or(0)..)?.last()?;
                    match nodes.get_mut(target)? {
                        Node::List(a) if matches!(op, b'a' | b'e') => a.extend(values),
                        Node::Dict(a) if matches!(op, b's' | b'u') && values.len() % 2 == 0 => {
                            a.extend(values)
                        }
                        _ => return None,
                    }
                    continue;
                }
            }
            _ => return None,
        };
        stack.push(nodes.len());
        nodes.push(node);
    }
}
#[test]
fn data_only() {
    assert_eq!(decode(b"\x80\x02}K\x01K\x02s."), Some(json!({"1":2})));
    for b in [b"cos\nsystem\n." as &[u8], b"]q\0h\0a.", b"(u.", b"N.x"] {
        assert!(decode(b).is_none())
    }
}
