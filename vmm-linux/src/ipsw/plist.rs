//! Clean-room XML Apple Property List (`plist`) parser and `BuildManifest.plist`
//! `vma2` BuildIdentity resolver.

use std::collections::BTreeMap;

const MAX_PLIST_DEPTH: usize = 64;

/// Parsed XML Property List value.
#[derive(Debug, Clone, PartialEq)]
pub enum PlistValue {
    Dict(BTreeMap<String, PlistValue>),
    Array(Vec<PlistValue>),
    String(String),
    Integer(i64),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
    Date(String),
}

impl PlistValue {
    pub fn as_dict(&self) -> Option<&BTreeMap<String, PlistValue>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) | Self::Date(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Self::Data(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        self.as_dict()?.get(key)
    }
}

/// Decodes standard Base64 ignoring ASCII whitespace.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                0
            }
            _ => return Err(format!("base64: invalid byte {b:#x}")),
        };
        if pad > 0 && b != b'=' {
            return Err("base64: non-padding character after '='".to_string());
        }
        quad[qlen] = val;
        qlen += 1;
        if qlen == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            if pad < 2 {
                out.push((quad[1] << 4) | (quad[2] >> 2));
            }
            if pad == 0 {
                out.push((quad[2] << 6) | quad[3]);
            }
            qlen = 0;
            pad = 0;
        }
    }
    if qlen != 0 {
        return Err("base64: truncated final quantum".to_string());
    }
    Ok(out)
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi) = s[i..].find(';') {
                let ent = &s[i + 1..i + semi];
                match ent {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" => out.push('\''),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        if let Ok(cp) = u32::from_str_radix(&ent[2..], 16) {
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                            }
                        }
                    }
                    _ if ent.starts_with('#') => {
                        if let Ok(cp) = ent[1..].parse::<u32>() {
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                            }
                        }
                    }
                    _ => {
                        out.push('&');
                        out.push_str(ent);
                        out.push(';');
                    }
                }
                i += semi + 1;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws_and_meta(&mut self) -> Result<(), String> {
        loop {
            let r = self.rest();
            let trimmed = r.trim_start();
            self.pos += r.len() - trimmed.len();
            let r = self.rest();
            if r.starts_with("<?") {
                let end = r
                    .find("?>")
                    .ok_or_else(|| "plist: unterminated XML processing instruction".to_string())?;
                self.pos += end + 2;
            } else if r.starts_with("<!--") {
                let end = r
                    .find("-->")
                    .ok_or_else(|| "plist: unterminated XML comment".to_string())?;
                self.pos += end + 3;
            } else if r.starts_with("<!DOCTYPE") {
                let end = r
                    .find('>')
                    .ok_or_else(|| "plist: unterminated DOCTYPE".to_string())?;
                self.pos += end + 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn read_tag(&mut self) -> Result<(&'a str, bool, bool), String> {
        self.skip_ws_and_meta()?;
        let r = self.rest();
        if !r.starts_with('<') {
            return Err(format!(
                "plist: expected '<' at byte {}",
                self.pos
            ));
        }
        let close = r
            .find('>')
            .ok_or_else(|| format!("plist: unterminated tag at byte {}", self.pos))?;
        let inner = r[1..close].trim();
        self.pos += close + 1;
        let is_closing = inner.starts_with('/');
        let is_self_closing = !is_closing && inner.ends_with('/');
        let name_part = inner
            .trim_start_matches('/')
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        Ok((name_part, is_closing, is_self_closing))
    }

    fn read_text_until_close(&mut self, expected_tag: &str) -> Result<String, String> {
        let start = self.pos;
        let close_pat = format!("</{expected_tag}>");
        let rel = self
            .rest()
            .find(&close_pat)
            .ok_or_else(|| format!("plist: missing </{expected_tag}>"))?;
        let raw = &self.src[start..start + rel];
        self.pos += rel + close_pat.len();
        Ok(unescape_xml(raw))
    }

    fn parse_value(&mut self, depth: usize) -> Result<PlistValue, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("plist: maximum nesting depth exceeded".to_string());
        }
        let (tag, is_closing, is_self_closing) = self.read_tag()?;
        if is_closing {
            return Err(format!("plist: unexpected closing tag </{tag}>"));
        }
        match tag {
            "true" => Ok(PlistValue::Bool(true)),
            "false" => Ok(PlistValue::Bool(false)),
            "string" => {
                if is_self_closing {
                    Ok(PlistValue::String(String::new()))
                } else {
                    Ok(PlistValue::String(self.read_text_until_close("string")?))
                }
            }
            "date" => {
                if is_self_closing {
                    Ok(PlistValue::Date(String::new()))
                } else {
                    Ok(PlistValue::Date(self.read_text_until_close("date")?))
                }
            }
            "integer" => {
                let txt = self.read_text_until_close("integer")?;
                let trimmed = txt.trim();
                let val = if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16)
                        .map(|u| u as i64)
                        .map_err(|_| format!("plist: invalid hex integer {trimmed:?}"))?
                } else {
                    trimmed
                        .parse::<i64>()
                        .map_err(|_| format!("plist: invalid integer {trimmed:?}"))?
                };
                Ok(PlistValue::Integer(val))
            }
            "real" => {
                let txt = self.read_text_until_close("real")?;
                let val = txt
                    .trim()
                    .parse::<f64>()
                    .map_err(|_| format!("plist: invalid real {txt:?}"))?;
                Ok(PlistValue::Real(val))
            }
            "data" => {
                if is_self_closing {
                    Ok(PlistValue::Data(Vec::new()))
                } else {
                    let txt = self.read_text_until_close("data")?;
                    Ok(PlistValue::Data(decode_base64(&txt)?))
                }
            }
            "array" => {
                if is_self_closing {
                    return Ok(PlistValue::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    self.skip_ws_and_meta()?;
                    if self.rest().starts_with("</array>") {
                        self.pos += "</array>".len();
                        break;
                    }
                    items.push(self.parse_value(depth + 1)?);
                }
                Ok(PlistValue::Array(items))
            }
            "dict" => {
                if is_self_closing {
                    return Ok(PlistValue::Dict(BTreeMap::new()));
                }
                let mut map = BTreeMap::new();
                loop {
                    self.skip_ws_and_meta()?;
                    if self.rest().starts_with("</dict>") {
                        self.pos += "</dict>".len();
                        break;
                    }
                    let (ktag, kclose, kself) = self.read_tag()?;
                    if kclose || ktag != "key" {
                        return Err(format!("plist: expected <key>, got <{ktag}>"));
                    }
                    let key = if kself {
                        String::new()
                    } else {
                        self.read_text_until_close("key")?
                    };
                    let val = self.parse_value(depth + 1)?;
                    map.insert(key, val);
                }
                Ok(PlistValue::Dict(map))
            }
            _ => Err(format!("plist: unknown XML element <{tag}>")),
        }
    }
}

/// Parses an XML Apple Property List document into a [`PlistValue`].
pub fn parse_xml_plist(xml: &[u8]) -> Result<PlistValue, String> {
    let text = std::str::from_utf8(xml).map_err(|e| format!("plist: invalid UTF-8: {e}"))?;
    let mut cur = XmlCursor::new(text);
    let (tag, is_closing, is_self_closing) = cur.read_tag()?;
    if is_closing || tag != "plist" {
        return Err(format!("plist: expected root <plist>, got <{tag}>"));
    }
    if is_self_closing {
        return Err("plist: empty root <plist/>".to_string());
    }
    let root = cur.parse_value(0)?;
    Ok(root)
}

/// Single firmware/image entry extracted from a `BuildIdentity` `Manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestComponent {
    pub path: String,
    pub digest_hex: Option<String>,
}

const MAX_IPSW_MEMBER_PATH_LEN: usize = 1024;
const MAX_MACOS_VARIANT_LEN: usize = 128;

/// Validates an IPSW ZIP member path referenced by `BuildManifest.plist` to
/// prevent path traversal, absolute paths, backslashes, or control bytes.
pub fn validate_ipsw_member_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_IPSW_MEMBER_PATH_LEN {
        return Err(format!(
            "invalid IPSW member path length ({} bytes)",
            path.len()
        ));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(format!("IPSW member path must be relative: {path:?}"));
    }
    if path
        .bytes()
        .any(|b| b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return Err(format!("IPSW member path contains forbidden characters: {path:?}"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("IPSW member path contains unsafe segment: {path:?}"));
        }
    }
    Ok(())
}

fn validate_safe_path_segment(label: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("invalid {label} length ({} bytes)", value.len()));
    }
    if value == "."
        || value == ".."
        || value
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return Err(format!("invalid {label} value: {value:?}"));
    }
    Ok(())
}

/// Resolved Apple `vma2` identity extracted from `BuildManifest.plist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vma2BuildManifest {
    pub product_version: String,
    pub product_build_version: String,
    pub device_class: String,
    pub variant: String,
    pub macos_variant: Option<String>,
    pub restore_behavior: String,
    pub board_id: Option<String>,
    pub chip_id: Option<String>,
    pub os_dmg: ManifestComponent,
    pub kernelcache: ManifestComponent,
    pub devicetree: ManifestComponent,
    pub static_trustcache: Option<ManifestComponent>,
    pub restore_ramdisk: Option<ManifestComponent>,
    pub cryptex_system_os: Option<ManifestComponent>,
    pub cryptex_system_trustcache: Option<ManifestComponent>,
    pub cryptex_system_volume: Option<ManifestComponent>,
    pub cryptex_app_os: Option<ManifestComponent>,
    pub cryptex_app_trustcache: Option<ManifestComponent>,
    pub cryptex_app_volume: Option<ManifestComponent>,
    pub base_system: Option<ManifestComponent>,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn extract_component(
    manifest: &PlistValue,
    key: &str,
) -> Result<Option<ManifestComponent>, String> {
    let Some(entry) = manifest.get(key) else {
        return Ok(None);
    };
    let entry_dict = entry
        .as_dict()
        .ok_or_else(|| format!("BuildManifest component '{key}' must be a dictionary"))?;
    let Some(info_val) = entry_dict.get("Info") else {
        return Ok(None);
    };
    let info_dict = info_val
        .as_dict()
        .ok_or_else(|| format!("BuildManifest component '{key}': Info must be a dictionary"))?;
    let Some(path_val) = info_dict.get("Path") else {
        return Ok(None);
    };
    let path = path_val
        .as_str()
        .ok_or_else(|| format!("BuildManifest component '{key}': Info.Path must be a string"))?;
    validate_ipsw_member_path(path)
        .map_err(|e| format!("BuildManifest component '{key}': {e}"))?;
    let digest_hex = match entry_dict.get("Digest") {
        None => None,
        Some(val) => {
            let bytes = val.as_data().ok_or_else(|| {
                format!("BuildManifest component '{key}': Digest must be <data>")
            })?;
            if bytes.is_empty() {
                return Err(format!(
                    "BuildManifest component '{key}': Digest <data> must not be empty"
                ));
            }
            Some(hex_lower(bytes))
        }
    };
    Ok(Some(ManifestComponent {
        path: path.to_string(),
        digest_hex,
    }))
}

fn identity_rank(device_class: &str, variant: &str, restore_behavior: &str) -> u32 {
    let mut score = 0u32;
    if device_class.eq_ignore_ascii_case("vma2macosap") {
        score += 40;
    } else if device_class.eq_ignore_ascii_case("vma2j180ap") {
        score += 30;
    } else if device_class.to_ascii_lowercase().starts_with("vma2") {
        score += 20;
    }
    if restore_behavior.eq_ignore_ascii_case("Erase") {
        score += 10;
    }
    if variant.contains("Customer Erase Install") {
        score += 8;
    } else if variant.contains("macOS Customer") {
        score += 5;
    }
    score
}

impl Vma2BuildManifest {
    /// Parses `BuildManifest.plist` XML and selects the best `vma2` BuildIdentity.
    pub fn from_xml(xml: &[u8]) -> Result<Self, String> {
        let root = parse_xml_plist(xml)?;
        let product_version = root
            .get("ProductVersion")
            .and_then(PlistValue::as_str)
            .unwrap_or("unknown")
            .to_string();
        let product_build_version = root
            .get("ProductBuildVersion")
            .and_then(PlistValue::as_str)
            .unwrap_or("unknown")
            .to_string();

        let identities = root
            .get("BuildIdentities")
            .and_then(PlistValue::as_array)
            .ok_or_else(|| "BuildManifest.plist missing BuildIdentities array".to_string())?;

        let mut best: Option<(u32, &PlistValue)> = None;
        for id in identities {
            let Some(info) = id.get("Info") else {
                continue;
            };
            let dc = info
                .get("DeviceClass")
                .and_then(PlistValue::as_str)
                .unwrap_or("");
            if !dc.to_ascii_lowercase().starts_with("vma2") {
                continue;
            }
            let variant = info
                .get("Variant")
                .and_then(PlistValue::as_str)
                .unwrap_or("");
            let behavior = info
                .get("RestoreBehavior")
                .and_then(PlistValue::as_str)
                .unwrap_or("");
            let rank = identity_rank(dc, variant, behavior);
            if best.is_none_or(|(best_rank, _)| rank > best_rank) {
                best = Some((rank, id));
            }
        }

        let (_, chosen) = best.ok_or_else(|| {
            "BuildManifest.plist contains no vma2 (VirtualMac) BuildIdentity".to_string()
        })?;
        let info = chosen.get("Info").unwrap();
        let manifest = chosen
            .get("Manifest")
            .ok_or_else(|| "vma2 BuildIdentity missing Manifest dictionary".to_string())?;

        let os_dmg = extract_component(manifest, "OS")?
            .ok_or_else(|| "vma2 BuildIdentity missing OS component".to_string())?;
        let kernelcache = extract_component(manifest, "KernelCache")?
            .ok_or_else(|| "vma2 BuildIdentity missing KernelCache component".to_string())?;
        let devicetree = extract_component(manifest, "DeviceTree")?
            .ok_or_else(|| "vma2 BuildIdentity missing DeviceTree component".to_string())?;

        let device_class = info
            .get("DeviceClass")
            .and_then(PlistValue::as_str)
            .unwrap_or("")
            .to_string();
        validate_safe_path_segment("DeviceClass", &device_class, 64)?;
        let macos_variant = match info.get("MacOSVariant") {
            None => None,
            Some(val) => {
                let v = val.as_str().ok_or_else(|| {
                    "BuildManifest Info.MacOSVariant must be a string".to_string()
                })?;
                validate_safe_path_segment("MacOSVariant", v, MAX_MACOS_VARIANT_LEN)?;
                Some(v.to_string())
            }
        };

        Ok(Self {
            product_version,
            product_build_version,
            device_class,
            variant: info
                .get("Variant")
                .and_then(PlistValue::as_str)
                .unwrap_or("")
                .to_string(),
            macos_variant,
            restore_behavior: info
                .get("RestoreBehavior")
                .and_then(PlistValue::as_str)
                .unwrap_or("")
                .to_string(),
            board_id: chosen
                .get("ApBoardID")
                .and_then(PlistValue::as_str)
                .map(str::to_string),
            chip_id: chosen
                .get("ApChipID")
                .and_then(PlistValue::as_str)
                .map(str::to_string),
            os_dmg,
            kernelcache,
            devicetree,
            static_trustcache: extract_component(manifest, "StaticTrustCache")?,
            restore_ramdisk: extract_component(manifest, "RestoreRamDisk")?,
            cryptex_system_os: extract_component(manifest, "Cryptex1,SystemOS")?,
            cryptex_system_trustcache: extract_component(manifest, "Cryptex1,SystemTrustCache")?,
            cryptex_system_volume: extract_component(manifest, "Cryptex1,SystemVolume")?,
            cryptex_app_os: extract_component(manifest, "Cryptex1,AppOS")?,
            cryptex_app_trustcache: extract_component(manifest, "Cryptex1,AppTrustCache")?,
            cryptex_app_volume: extract_component(manifest, "Cryptex1,AppVolume")?,
            base_system: extract_component(manifest, "BaseSystem")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>ProductVersion</key>
    <string>27.3.1</string>
    <key>ProductBuildVersion</key>
    <string>26C91</string>
    <key>BuildIdentities</key>
    <array>
        <dict>
            <key>ApBoardID</key>
            <string>0x20</string>
            <key>ApChipID</key>
            <string>0xfe00</string>
            <key>Info</key>
            <dict>
                <key>DeviceClass</key>
                <string>vma2macosap</string>
                <key>RestoreBehavior</key>
                <string>Update</string>
                <key>Variant</key>
                <string>Customer Upgrade Install (IPSW)</string>
            </dict>
            <key>Manifest</key>
            <dict>
                <key>OS</key>
                <dict><key>Info</key><dict><key>Path</key><string>update.dmg.aea</string></dict></dict>
                <key>KernelCache</key>
                <dict><key>Info</key><dict><key>Path</key><string>kernelcache.release.vma2</string></dict></dict>
                <key>DeviceTree</key>
                <dict><key>Info</key><dict><key>Path</key><string>Firmware/all_flash/DeviceTree.vma2macosap.im4p</string></dict></dict>
            </dict>
        </dict>
        <dict>
            <key>ApBoardID</key>
            <string>0x20</string>
            <key>ApChipID</key>
            <string>0xfe00</string>
            <key>Info</key>
            <dict>
                <key>DeviceClass</key>
                <string>vma2macosap</string>
                <key>RestoreBehavior</key>
                <string>Erase</string>
                <key>Variant</key>
                <string>Customer Erase Install (IPSW)</string>
            </dict>
            <key>Manifest</key>
            <dict>
                <key>OS</key>
                <dict>
                    <key>Digest</key>
                    <data>AQIDBA==</data>
                    <key>Info</key><dict><key>Path</key><string>141-78788-090.dmg.aea</string></dict>
                </dict>
                <key>KernelCache</key>
                <dict><key>Info</key><dict><key>Path</key><string>kernelcache.release.vma2</string></dict></dict>
                <key>DeviceTree</key>
                <dict><key>Info</key><dict><key>Path</key><string>Firmware/all_flash/DeviceTree.vma2macosap.im4p</string></dict></dict>
                <key>StaticTrustCache</key>
                <dict><key>Info</key><dict><key>Path</key><string>Firmware/141-78788-090.dmg.aea.trustcache</string></dict></dict>
            </dict>
        </dict>
    </array>
</dict>
</plist>"#;

    #[test]
    fn parses_vma2_erase_identity_from_build_manifest() {
        let m = Vma2BuildManifest::from_xml(SAMPLE_MANIFEST.as_bytes()).unwrap();
        assert_eq!(m.product_version, "27.3.1");
        assert_eq!(m.product_build_version, "26C91");
        assert_eq!(m.device_class, "vma2macosap");
        assert_eq!(m.restore_behavior, "Erase");
        assert_eq!(m.os_dmg.path, "141-78788-090.dmg.aea");
        assert_eq!(m.os_dmg.digest_hex.as_deref(), Some("01020304"));
        assert_eq!(m.kernelcache.path, "kernelcache.release.vma2");
        assert_eq!(
            m.devicetree.path,
            "Firmware/all_flash/DeviceTree.vma2macosap.im4p"
        );
        assert_eq!(
            m.static_trustcache.unwrap().path,
            "Firmware/141-78788-090.dmg.aea.trustcache"
        );
    }

    #[test]
    fn decodes_xml_entities_and_base64() {
        let xml = b"<plist version=\"1.0\"><dict><key>a&amp;b</key><string>&lt;ok&gt;</string><key>b</key><data>aGVs bG8=</data></dict></plist>";
        let v = parse_xml_plist(xml).unwrap();
        assert_eq!(v.get("a&b").unwrap().as_str(), Some("<ok>"));
        assert_eq!(v.get("b").unwrap().as_data(), Some(&b"hello"[..]));
    }

    #[test]
    fn parses_cryptex1_manifest_components_and_rejects_path_traversal() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ProductVersion</key><string>27.3.1</string>
  <key>ProductBuildVersion</key><string>26C91</string>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>MacOSVariant</key><string>macOS Customer</string>
      <key>RestoreBehavior</key><string>Erase</string>
      <key>Variant</key><string>Customer Erase Install (IPSW)</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg.aea</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kernelcache.release.vma2</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/all_flash/DeviceTree.vma2macosap.im4p</string></dict></dict>
      <key>Cryptex1,SystemOS</key><dict><key>Info</key><dict><key>Path</key><string>sys-cryptex.dmg.aea</string></dict></dict>
      <key>Cryptex1,SystemVolume</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/sys-cryptex.dmg.aea.root_hash</string></dict></dict>
      <key>Cryptex1,SystemTrustCache</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/sys-cryptex.dmg.aea.trustcache</string></dict></dict>
      <key>Cryptex1,AppOS</key><dict><key>Info</key><dict><key>Path</key><string>app-cryptex.dmg</string></dict></dict>
      <key>Cryptex1,AppVolume</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/app-cryptex.dmg.root_hash</string></dict></dict>
      <key>Cryptex1,AppTrustCache</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/app-cryptex.dmg.trustcache</string></dict></dict>
    </dict>
  </dict></array>
</dict></plist>"#;
        let m = Vma2BuildManifest::from_xml(xml).unwrap();
        assert_eq!(m.macos_variant.as_deref(), Some("macOS Customer"));
        assert_eq!(m.cryptex_system_os.unwrap().path, "sys-cryptex.dmg.aea");
        assert_eq!(
            m.cryptex_system_volume.unwrap().path,
            "Firmware/sys-cryptex.dmg.aea.root_hash"
        );
        assert_eq!(
            m.cryptex_system_trustcache.unwrap().path,
            "Firmware/sys-cryptex.dmg.aea.trustcache"
        );
        assert_eq!(m.cryptex_app_os.unwrap().path, "app-cryptex.dmg");
        assert_eq!(
            m.cryptex_app_volume.unwrap().path,
            "Firmware/app-cryptex.dmg.root_hash"
        );
        assert_eq!(
            m.cryptex_app_trustcache.unwrap().path,
            "Firmware/app-cryptex.dmg.trustcache"
        );

        for bad_path in [
            "",
            "/etc/passwd",
            "../escape.root_hash",
            "Firmware/../../escape.root_hash",
            "Firmware/./dot.root_hash",
            "Firmware//double.root_hash",
            "Firmware\\backslash.root_hash",
            "Firmware/trailing/",
            "Firmware/ctrl\x01.root_hash",
        ] {
            assert!(
                validate_ipsw_member_path(bad_path).is_err(),
                "expected path rejection for {bad_path:?}"
            );
            let bad_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>RestoreBehavior</key><string>Erase</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
      <key>Cryptex1,AppVolume</key><dict><key>Info</key><dict><key>Path</key><string>{bad_path}</string></dict></dict>
    </dict>
  </dict></array>
</dict></plist>"#
            );
            assert!(
                Vma2BuildManifest::from_xml(bad_xml.as_bytes()).is_err(),
                "expected manifest rejection for Cryptex1,AppVolume path {bad_path:?}"
            );
        }
    }

    #[test]
    fn rejects_non_data_digest_and_malformed_component_info_path() {
        let non_data_digest_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>RestoreBehavior</key><string>Erase</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
      <key>Cryptex1,SystemVolume</key><dict>
        <key>Digest</key><string>not-data-bytes</string>
        <key>Info</key><dict><key>Path</key><string>Firmware/os.root_hash</string></dict>
      </dict>
    </dict>
  </dict></array>
</dict></plist>"#;
        let err = Vma2BuildManifest::from_xml(non_data_digest_xml).unwrap_err();
        assert!(err.contains("Digest must be <data>"), "unexpected err: {err}");

        let empty_digest_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>RestoreBehavior</key><string>Erase</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
      <key>Cryptex1,SystemVolume</key><dict>
        <key>Digest</key><data/>
        <key>Info</key><dict><key>Path</key><string>Firmware/os.root_hash</string></dict>
      </dict>
    </dict>
  </dict></array>
</dict></plist>"#;
        let err = Vma2BuildManifest::from_xml(empty_digest_xml).unwrap_err();
        assert!(err.contains("must not be empty"), "unexpected err: {err}");

        let bad_path_type_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>RestoreBehavior</key><string>Erase</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
      <key>Cryptex1,AppVolume</key><dict>
        <key>Info</key><dict><key>Path</key><integer>42</integer></dict>
      </dict>
    </dict>
  </dict></array>
</dict></plist>"#;
        let err = Vma2BuildManifest::from_xml(bad_path_type_xml).unwrap_err();
        assert!(
            err.contains("Info.Path must be a string"),
            "unexpected err: {err}"
        );
    }
}
