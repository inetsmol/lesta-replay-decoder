use serde_json::{json, Map, Value};

const MAX_ITEMS: usize = 65_536;
const MAX_DEPTH: usize = 128;

fn ty(s: &Value) -> &str {
    s.get("type").and_then(Value::as_str).unwrap_or("")
}
fn end(data: &[u8], o: usize, n: usize) -> Result<usize, String> {
    o.checked_add(n)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| "truncated value".into())
}
fn plen(data: &[u8], o: usize) -> Result<(usize, usize), String> {
    let b = *data.get(o).ok_or("truncated length")?;
    if b != 255 {
        Ok((b as usize, o + 1))
    } else {
        let e = end(data, o, 4)?;
        let mut a = [0u8; 4];
        a[..3].copy_from_slice(&data[o + 1..e]);
        Ok((u32::from_le_bytes(a) as usize, e))
    }
}
fn keys(s: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashMap::new();
    for p in s
        .get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let n = p
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let c = seen.entry(n.clone()).or_insert(0);
        *c += 1;
        out.push(if *c == 1 { n } else { format!("{}#{}", n, *c) });
    }
    out
}
fn dec(s: &Value, d: &[u8], o: usize, depth: usize) -> Result<(Value, usize), String> {
    if depth > MAX_DEPTH {
        return Err("wire recursion limit".into());
    }
    let t = ty(s);
    let ints = [
        ("BOOL", 1, false),
        ("UINT8", 1, false),
        ("INT8", 1, true),
        ("UINT16", 2, false),
        ("INT16", 2, true),
        ("UINT32", 4, false),
        ("INT32", 4, true),
        ("OBJECT_ID", 4, true),
        ("UINT64", 8, false),
        ("INT64", 8, true),
        ("DB_ID", 8, true),
    ];
    if let Some((_, n, sg)) = ints.iter().find(|x| x.0 == t) {
        let e = end(d, o, *n)?;
        let mut a = [if *sg && d[e - 1] & 128 != 0 { 255 } else { 0 }; 8];
        a[..*n].copy_from_slice(&d[o..e]);
        let v = if *sg {
            i64::from_le_bytes(a) as i128
        } else {
            u64::from_le_bytes(a) as i128
        };
        if t == "BOOL" {
            if v > 1 {
                return Err("invalid BOOL".into());
            }
            return Ok((Value::Bool(v != 0), e));
        }
        return Ok((
            if *sg {
                json!(v as i64)
            } else {
                json!(v as u64)
            },
            e,
        ));
    }
    let float = match t {
        "FLOAT" | "FLOAT32" => Some(4),
        "FLOAT64" => Some(8),
        _ => None,
    };
    if let Some(n) = float {
        let e = end(d, o, n)?;
        return Ok((
            if n == 4 {
                json!(f32::from_le_bytes(d[o..e].try_into().unwrap()))
            } else {
                json!(f64::from_le_bytes(d[o..e].try_into().unwrap()))
            },
            e,
        ));
    }
    if let Some(n) = match t {
        "VECTOR2" => Some(2),
        "VECTOR3" => Some(3),
        "VECTOR4" => Some(4),
        _ => None,
    } {
        let e = end(d, o, n * 4)?;
        return Ok((
            Value::Array(
                (0..n)
                    .map(|i| {
                        json!(f32::from_le_bytes(
                            d[o + i * 4..o + i * 4 + 4].try_into().unwrap()
                        ))
                    })
                    .collect(),
            ),
            e,
        ));
    }
    if matches!(t, "STRING" | "BLOB" | "UNICODE_STRING" | "PYTHON") {
        let (n, p) = plen(d, o)?;
        let e = end(d, p, n)?;
        let raw = &d[p..e];
        return Ok((
            match t {
                "UNICODE_STRING" => Value::String(
                    std::str::from_utf8(raw)
                        .map_err(|_| "invalid UNICODE_STRING")?
                        .to_string(),
                ),
                "PYTHON" => json!({"python_hex":hex::encode(raw)}),
                _ => Value::String(hex::encode(raw)),
            },
            e,
        ));
    }
    if t == "ARRAY" || t == "TUPLE" {
        let (n, p) = if let Some(n) = s.get("size").filter(|n| !n.is_null()) {
            (
                usize::try_from(n.as_u64().ok_or("invalid size")?).map_err(|_| "size overflow")?,
                o,
            )
        } else {
            plen(d, o)?
        };
        if n > MAX_ITEMS {
            return Err("container is too large".into());
        }
        let mut a = Vec::new();
        s["of"].as_object().ok_or("missing item spec")?;
        let mut p = p;
        for _ in 0..n {
            let (v, q) = dec(
                s.get("of").ok_or("container without item spec")?,
                d,
                p,
                depth + 1,
            )?;
            a.push(v);
            p = q
        }
        return Ok((Value::Array(a), p));
    }
    if t == "FIXED_DICT" {
        let mut p = o;
        if s.get("allow_none").and_then(Value::as_bool) == Some(true) {
            let m = *d.get(p).ok_or("truncated value")?;
            p += 1;
            if m == 0 {
                return Ok((Value::Null, p));
            }
            if m != 1 {
                return Err("invalid AllowNone marker".into());
            }
        }
        let props = s
            .get("properties")
            .and_then(Value::as_array)
            .ok_or("FIXED_DICT without properties")?;
        let mut m = Map::new();
        for (k, row) in keys(s).into_iter().zip(props) {
            let (v, q) = dec(
                row.get("spec").ok_or("property without spec")?,
                d,
                p,
                depth + 1,
            )?;
            p = q;
            m.insert(k, v);
        }
        return Ok((Value::Object(m), p));
    }
    Err(format!("unsupported wire type {:?}", t))
}
pub fn decode(spec: &Value, data: &[u8], offset: usize) -> Result<(Value, usize), String> {
    dec(spec, data, offset, 0)
}
pub fn length(data: &[u8], offset: usize) -> Result<(usize, usize), String> {
    plen(data, offset)
}
pub fn default_value(s: &Value) -> Result<Value, String> {
    let t = ty(s);
    if t == "BOOL" {
        return Ok(json!(false));
    }
    if [
        "UINT8",
        "INT8",
        "UINT16",
        "INT16",
        "UINT32",
        "INT32",
        "OBJECT_ID",
        "UINT64",
        "INT64",
        "DB_ID",
    ]
    .contains(&t)
    {
        return Ok(json!(0));
    }
    if ["FLOAT", "FLOAT32", "FLOAT64"].contains(&t) {
        return Ok(json!(0.0));
    }
    if let Some(n) = [("VECTOR2", 2), ("VECTOR3", 3), ("VECTOR4", 4)]
        .iter()
        .find(|x| x.0 == t)
    {
        return Ok(json!(vec![0.0; n.1]));
    }
    if matches!(t, "STRING" | "BLOB") {
        return Ok(Value::String(String::new()));
    }
    if t == "UNICODE_STRING" {
        return Ok(json!(""));
    }
    if t == "PYTHON" {
        return Ok(json!({"python_hex":""}));
    }
    if t == "FIXED_DICT" {
        if s.get("allow_none").and_then(Value::as_bool) == Some(true) {
            return Ok(Value::Null);
        }
        let mut m = Map::new();
        for (k, p) in keys(s).into_iter().zip(
            s.get("properties")
                .and_then(Value::as_array)
                .ok_or("properties")?,
        ) {
            m.insert(k, default_value(p.get("spec").ok_or("spec")?)?);
        }
        return Ok(Value::Object(m));
    }
    if matches!(t, "ARRAY" | "TUPLE") {
        let n = s.get("size").and_then(Value::as_u64).unwrap_or(0) as usize;
        if n > MAX_ITEMS {
            return Err("container is too large".into());
        }
        let v = (0..n)
            .map(|_| default_value(s.get("of").ok_or("of")?))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Value::Array(v));
    }
    Err(format!("no default for wire type {:?}", t))
}
fn bits(n: usize) -> usize {
    if n <= 1 {
        0
    } else {
        (usize::BITS - (n - 1).leading_zeros()) as usize
    }
}
struct Bit<'a> {
    d: &'a [u8],
    p: usize,
}
impl<'a> Bit<'a> {
    fn r(&mut self, n: usize) -> Result<usize, String> {
        if self.p + n > self.d.len() * 8 {
            return Err("truncated nested change path".into());
        }
        let mut v = 0;
        for _ in 0..n {
            v = (v << 1) | ((self.d[self.p / 8] >> (7 - self.p % 8)) & 1) as usize;
            self.p += 1;
        }
        Ok(v)
    }
    fn end(&self) -> usize {
        (self.p + 7) / 8
    }
}
fn csize(v: &Value, s: &Value) -> Result<usize, String> {
    if let Some(a) = v.as_array() {
        Ok(a.len())
    } else if s.get("type").and_then(Value::as_str) == Some("FIXED_DICT") {
        Ok(s.get("properties")
            .and_then(Value::as_array)
            .ok_or("properties")?
            .len())
    } else {
        Err("nested path leaves container".into())
    }
}
fn child_spec(s: &Value, i: usize) -> Result<&Value, String> {
    if s.get("type").and_then(Value::as_str) == Some("ARRAY") {
        s.get("of").ok_or("container without item spec".into())
    } else {
        s.get("properties")
            .and_then(Value::as_array)
            .and_then(|p| p.get(i))
            .and_then(|p| p.get("spec"))
            .ok_or("container without item spec".into())
    }
}
fn child<'a>(v: &'a mut Value, s: &Value, i: usize) -> Result<&'a mut Value, String> {
    if v.is_array() {
        v.get_mut(i)
    } else {
        v.get_mut(keys(s).get(i).ok_or("missing key")?)
    }
    .ok_or_else(|| "nested index out of range".into())
}
pub fn nested(
    spec: &Value,
    value: &Value,
    op: u8,
    payload: &[u8],
    count: usize,
    index: usize,
) -> Result<(Value, Value), String> {
    let mut b = Bit { d: payload, p: 0 };
    if b.r(1)? != 1 || b.r(bits(count))? != index {
        return Err("nested change addresses another property".into());
    }
    let mut root = value.clone();
    let (mut cur, mut s) = (&mut root, spec);
    let mut path = vec![];
    while b.r(1)? == 1 {
        let i = b.r(bits(csize(cur, s)?))?;
        cur = child(cur, s, i)?;
        s = child_spec(s, i)?;
        path.push(i);
    }
    let change = match op {
        2 => {
            let i = b.r(bits(csize(cur, s)?))?;
            let (item, end) = decode(child_spec(s, i)?, payload, b.end())?;
            if end != payload.len() {
                return Err("trailing item bytes".into());
            }
            *child(cur, s, i)? = item.clone();
            json!({"path":path,"index":i,"start":null,"end":null,"values":[item]})
        }
        1 if ty(s) == "ARRAY" => {
            let a = cur.as_array_mut().ok_or("not array")?;
            let width = bits(a.len() + 1);
            let (start, end) = (b.r(width)?, b.r(width)?);
            if start > end || end > a.len() {
                return Err("invalid slice".into());
            }
            let mut values = vec![];
            let mut pos = b.end();
            while pos < payload.len() {
                let (item, next) = decode(&s["of"], payload, pos)?;
                if next <= pos || a.len() - (end - start) + values.len() >= MAX_ITEMS {
                    return Err("invalid array growth".into());
                }
                values.push(item);
                pos = next;
            }
            a.splice(start..end, values.iter().cloned());
            json!({"path":path,"start":start,"end":end,"index":null,"values":values})
        }
        _ => return Err("invalid nested operation".into()),
    };
    Ok((root, change))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_and_extended() {
        assert_eq!(
            decode(&json!({"type":"INT16"}), &[0xff, 0xff], 0)
                .unwrap()
                .0,
            -1
        );
        assert_eq!(length(&[255, 44, 1, 0], 0).unwrap(), (300, 4));
        assert!(length(&[255, 44], 0).is_err());
    }
    #[test]
    fn nested_field() {
        let s = json!({"type":"ARRAY","of":{"type":"FIXED_DICT","properties":[{"name":"x","spec":{"type":"UINT8"}}]}});
        assert_eq!(
            nested(&s, &json!([{"x":1}]), 2, &[0xc0, 8], 1, 0)
                .unwrap()
                .0,
            json!([{"x":8}])
        );
    }
}
