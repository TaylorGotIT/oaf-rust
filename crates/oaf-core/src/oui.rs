// SPDX-License-Identifier: MIT
//! Offline MAC OUI lookup: vendor name plus a coarse device class.
//!
//! This is a curated table, not the full IEEE registry: it covers the vendors
//! that actually show up on a home/office LAN. It answers "phone or computer?"
//! for most clients without any packet inspection.

/// Coarse device class derived from the vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Phone,
    Tablet,
    Computer,
    Router,
    Virtual,
    IoT,
    Unknown,
}

impl DeviceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceKind::Phone => "手机",
            DeviceKind::Tablet => "平板",
            DeviceKind::Computer => "电脑",
            DeviceKind::Router => "路由/网络设备",
            DeviceKind::Virtual => "虚拟机",
            DeviceKind::IoT => "智能设备",
            DeviceKind::Unknown => "未知",
        }
    }
}

/// `(OUI prefix, vendor, class)` — prefixes are lower-case `xx:xx:xx`.
const TABLE: &[(&str, &str, DeviceKind)] = &[
    // Apple (iPhone / iPad / Mac 共用前缀，按类归为手机/平板)
    ("00:1b:63", "Apple", DeviceKind::Phone),
    ("00:1e:c2", "Apple", DeviceKind::Phone),
    ("00:23:df", "Apple", DeviceKind::Phone),
    ("00:25:00", "Apple", DeviceKind::Phone),
    ("00:26:08", "Apple", DeviceKind::Phone),
    ("00:26:4a", "Apple", DeviceKind::Phone),
    ("00:3e:e1", "Apple", DeviceKind::Phone),
    ("04:0c:ce", "Apple", DeviceKind::Phone),
    ("08:66:98", "Apple", DeviceKind::Phone),
    ("0c:4d:e9", "Apple", DeviceKind::Phone),
    ("10:40:f3", "Apple", DeviceKind::Phone),
    ("14:10:9f", "Apple", DeviceKind::Phone),
    ("18:af:61", "Apple", DeviceKind::Phone),
    ("1c:36:bb", "Apple", DeviceKind::Phone),
    ("20:78:f0", "Apple", DeviceKind::Phone),
    ("28:cf:e9", "Apple", DeviceKind::Phone),
    ("2c:1f:23", "Apple", DeviceKind::Phone),
    ("30:63:6b", "Apple", DeviceKind::Phone),
    ("34:15:9e", "Apple", DeviceKind::Phone),
    ("38:0f:4a", "Apple", DeviceKind::Phone),
    ("3c:07:54", "Apple", DeviceKind::Phone),
    ("40:30:04", "Apple", DeviceKind::Phone),
    ("44:2a:60", "Apple", DeviceKind::Phone),
    ("48:60:bc", "Apple", DeviceKind::Phone),
    ("4c:57:ca", "Apple", DeviceKind::Phone),
    ("50:ea:d6", "Apple", DeviceKind::Phone),
    ("54:26:96", "Apple", DeviceKind::Phone),
    ("58:55:ca", "Apple", DeviceKind::Phone),
    ("5c:f9:38", "Apple", DeviceKind::Phone),
    ("60:fb:42", "Apple", DeviceKind::Phone),
    ("64:76:ba", "Apple", DeviceKind::Phone),
    ("68:db:ca", "Apple", DeviceKind::Phone),
    ("6c:40:08", "Apple", DeviceKind::Phone),
    ("70:11:24", "Apple", DeviceKind::Phone),
    ("74:e2:f5", "Apple", DeviceKind::Phone),
    ("78:31:c1", "Apple", DeviceKind::Phone),
    ("7c:d1:c3", "Apple", DeviceKind::Phone),
    ("84:38:35", "Apple", DeviceKind::Phone),
    ("88:66:a5", "Apple", DeviceKind::Phone),
    ("8c:29:37", "Apple", DeviceKind::Phone),
    ("90:b0:ed", "Apple", DeviceKind::Phone),
    ("94:e9:6a", "Apple", DeviceKind::Phone),
    ("98:01:a7", "Apple", DeviceKind::Phone),
    ("9c:04:eb", "Apple", DeviceKind::Phone),
    ("9c:20:7b", "Apple", DeviceKind::Phone),
    ("a0:99:9b", "Apple", DeviceKind::Phone),
    ("a4:83:e7", "Apple", DeviceKind::Phone),
    ("a8:20:66", "Apple", DeviceKind::Phone),
    ("ac:29:3a", "Apple", DeviceKind::Phone),
    ("ac:bc:32", "Apple", DeviceKind::Phone),
    ("b0:65:bd", "Apple", DeviceKind::Phone),
    ("b4:18:d1", "Apple", DeviceKind::Phone),
    ("b8:09:8a", "Apple", DeviceKind::Phone),
    ("bc:52:b7", "Apple", DeviceKind::Phone),
    ("c0:63:94", "Apple", DeviceKind::Phone),
    ("c4:b3:01", "Apple", DeviceKind::Phone),
    ("c8:2a:14", "Apple", DeviceKind::Phone),
    ("cc:25:ef", "Apple", DeviceKind::Phone),
    ("d0:23:db", "Apple", DeviceKind::Phone),
    ("d0:81:7a", "Apple", DeviceKind::Phone),
    ("d4:61:9d", "Apple", DeviceKind::Phone),
    ("d8:00:4d", "Apple", DeviceKind::Phone),
    ("dc:2b:2a", "Apple", DeviceKind::Phone),
    ("e0:ac:cb", "Apple", DeviceKind::Phone),
    ("e4:8b:7f", "Apple", DeviceKind::Phone),
    ("e8:80:2e", "Apple", DeviceKind::Phone),
    ("ec:35:86", "Apple", DeviceKind::Phone),
    ("f0:18:98", "Apple", DeviceKind::Phone),
    ("f0:99:bf", "Apple", DeviceKind::Phone),
    ("f4:f1:5a", "Apple", DeviceKind::Phone),
    ("fc:d8:48", "Apple", DeviceKind::Phone),
    ("2c:f0:5d", "Apple", DeviceKind::Phone),
    ("2c:f0:ee", "Apple", DeviceKind::Phone),
    ("3c:ab:8e", "Apple", DeviceKind::Phone),
    ("40:98:ad", "Apple", DeviceKind::Phone),
    ("48:a1:95", "Apple", DeviceKind::Phone),
    ("4c:8d:79", "Apple", DeviceKind::Phone),
    ("58:b0:35", "Apple", DeviceKind::Phone),
    ("64:b9:e8", "Apple", DeviceKind::Phone),
    ("6c:19:c0", "Apple", DeviceKind::Phone),
    ("70:de:e2", "Apple", DeviceKind::Phone),
    ("78:7b:8a", "Apple", DeviceKind::Phone),
    ("7c:6d:62", "Apple", DeviceKind::Phone),
    ("80:e6:50", "Apple", DeviceKind::Phone),
    ("84:fc:fe", "Apple", DeviceKind::Phone),
    ("8c:85:90", "Apple", DeviceKind::Phone),
    ("90:72:40", "Apple", DeviceKind::Phone),
    ("98:9e:63", "Apple", DeviceKind::Phone),
    ("9c:f3:87", "Apple", DeviceKind::Phone),
    ("a4:c3:61", "Apple", DeviceKind::Phone),
    ("a8:88:08", "Apple", DeviceKind::Phone),
    ("ac:61:ea", "Apple", DeviceKind::Phone),
    ("b4:f0:ab", "Apple", DeviceKind::Phone),
    ("b8:17:c2", "Apple", DeviceKind::Phone),
    ("bc:92:6b", "Apple", DeviceKind::Phone),
    ("c0:ce:cd", "Apple", DeviceKind::Phone),
    ("c8:b1:cd", "Apple", DeviceKind::Phone),
    ("cc:08:8d", "Apple", DeviceKind::Phone),
    ("d0:03:4b", "Apple", DeviceKind::Phone),
    ("d4:f4:6f", "Apple", DeviceKind::Phone),
    ("dc:37:14", "Apple", DeviceKind::Phone),
    ("e0:5f:45", "Apple", DeviceKind::Phone),
    ("e4:9a:79", "Apple", DeviceKind::Phone),
    ("e8:b2:ac", "Apple", DeviceKind::Phone),
    ("f0:1f:c7", "Apple", DeviceKind::Phone),
    ("f4:37:b7", "Apple", DeviceKind::Phone),
    ("fc:25:3f", "Apple", DeviceKind::Phone),
    // 更多网卡/整机厂商
    ("00:1c:42", "Parallels", DeviceKind::Virtual),
    ("00:1c:14", "VMware", DeviceKind::Virtual),
    ("20:4e:f6", "Azurewave", DeviceKind::Computer),
    ("1c:c1:0c", "Intel", DeviceKind::Computer),
    ("74:4c:a1", "Intel", DeviceKind::Computer),
    ("10:a5:1d", "Intel", DeviceKind::Computer),
    ("c0:35:32", "Intel", DeviceKind::Computer),
    ("00:20:6b", "Intel", DeviceKind::Computer), // Android 手机 / 平板厂商
    ("00:12:fb", "Samsung", DeviceKind::Phone),
    ("00:15:99", "Samsung", DeviceKind::Phone),
    ("00:21:19", "Samsung", DeviceKind::Phone),
    ("34:23:ba", "Samsung", DeviceKind::Phone),
    ("5c:0a:5b", "Samsung", DeviceKind::Phone),
    ("78:1f:db", "Samsung", DeviceKind::Phone),
    ("8c:77:12", "Samsung", DeviceKind::Phone),
    ("a0:21:95", "Samsung", DeviceKind::Phone),
    ("c8:19:f7", "Samsung", DeviceKind::Phone),
    ("e8:50:8b", "Samsung", DeviceKind::Phone),
    ("00:e0:fc", "Huawei", DeviceKind::Phone),
    ("08:19:a6", "Huawei", DeviceKind::Phone),
    ("18:c5:8a", "Huawei", DeviceKind::Phone),
    ("34:6b:d3", "Huawei", DeviceKind::Phone),
    ("48:db:50", "Huawei", DeviceKind::Phone),
    ("5c:7d:5e", "Huawei", DeviceKind::Phone),
    ("70:72:3c", "Huawei", DeviceKind::Phone),
    ("a4:99:47", "Huawei", DeviceKind::Phone),
    ("f4:8e:38", "Huawei", DeviceKind::Phone),
    ("0c:1d:af", "Xiaomi", DeviceKind::Phone),
    ("28:6c:07", "Xiaomi", DeviceKind::Phone),
    ("34:ce:00", "Xiaomi", DeviceKind::Phone),
    ("64:09:80", "Xiaomi", DeviceKind::Phone),
    ("78:11:dc", "Xiaomi", DeviceKind::Phone),
    ("9c:99:a0", "Xiaomi", DeviceKind::Phone),
    ("f0:b4:29", "Xiaomi", DeviceKind::Phone),
    ("3c:bd:3e", "OPPO", DeviceKind::Phone),
    ("5c:1a:6f", "OPPO", DeviceKind::Phone),
    ("7c:b5:9b", "OPPO", DeviceKind::Phone),
    ("a4:50:46", "OPPO", DeviceKind::Phone),
    ("1c:77:f6", "vivo", DeviceKind::Phone),
    ("3c:ba:25", "vivo", DeviceKind::Phone),
    ("84:9d:c5", "vivo", DeviceKind::Phone),
    ("c0:ee:fb", "OnePlus", DeviceKind::Phone),
    ("94:65:2d", "OnePlus", DeviceKind::Phone),
    ("f8:a4:5f", "Google", DeviceKind::Phone),
    ("94:eb:2c", "Google", DeviceKind::Phone),
    // 电脑 / 网卡厂商
    ("00:1b:21", "Intel", DeviceKind::Computer),
    ("00:1e:67", "Intel", DeviceKind::Computer),
    ("34:13:e8", "Intel", DeviceKind::Computer),
    ("5c:51:4f", "Intel", DeviceKind::Computer),
    ("8c:16:45", "Intel", DeviceKind::Computer),
    ("a0:88:69", "Intel", DeviceKind::Computer),
    ("e4:a4:71", "Intel", DeviceKind::Computer),
    ("00:14:22", "Dell", DeviceKind::Computer),
    ("18:03:73", "Dell", DeviceKind::Computer),
    ("b8:2a:72", "Dell", DeviceKind::Computer),
    ("00:1b:78", "HP", DeviceKind::Computer),
    ("3c:d9:2b", "HP", DeviceKind::Computer),
    ("9c:b6:54", "HP", DeviceKind::Computer),
    ("00:1a:a0", "Lenovo", DeviceKind::Computer),
    ("54:e1:ad", "Lenovo", DeviceKind::Computer),
    ("d8:9e:f3", "Lenovo", DeviceKind::Computer),
    ("00:1b:fc", "ASUS", DeviceKind::Computer),
    ("1c:87:2c", "ASUS", DeviceKind::Computer),
    ("50:46:5d", "ASUS", DeviceKind::Computer),
    ("00:26:2d", "Acer", DeviceKind::Computer),
    ("70:f1:a1", "Realtek", DeviceKind::Computer),
    ("52:54:00", "QEMU", DeviceKind::Virtual),
    ("00:0c:29", "VMware", DeviceKind::Virtual),
    ("00:50:56", "VMware", DeviceKind::Virtual),
    ("08:00:27", "VirtualBox", DeviceKind::Virtual),
    ("00:15:5d", "Hyper-V", DeviceKind::Virtual),
    // 路由 / 智能设备
    ("00:1d:0f", "TP-Link", DeviceKind::Router),
    ("50:c7:bf", "TP-Link", DeviceKind::Router),
    ("b0:be:76", "TP-Link", DeviceKind::Router),
    ("24:0a:c4", "Espressif", DeviceKind::IoT),
    ("84:f3:eb", "Espressif", DeviceKind::IoT),
    ("dc:4f:22", "Espressif", DeviceKind::IoT),
    ("b8:27:eb", "Raspberry Pi", DeviceKind::Computer),
    ("dc:a6:32", "Raspberry Pi", DeviceKind::Computer),
    ("e4:5f:01", "Raspberry Pi", DeviceKind::Computer),
    ("00:17:88", "Philips Hue", DeviceKind::IoT),
    ("64:b5:c6", "Amazon", DeviceKind::IoT),
    ("68:54:fd", "Amazon", DeviceKind::IoT),
    ("f0:27:2d", "Amazon", DeviceKind::IoT),
];

/// Normalise a MAC to lower-case `xx:xx:xx:xx:xx:xx`.
fn normalize(mac: &str) -> String {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut out = String::with_capacity(17);
    for (i, b) in hex.as_bytes().chunks(2).enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(std::str::from_utf8(b).unwrap_or(""));
    }
    out
}

/// `(vendor, class)` for a MAC address, or `None` when the prefix is unknown.
pub fn lookup(mac: &str) -> Option<(&'static str, DeviceKind)> {
    let m = normalize(mac);
    if m.len() < 8 {
        return None;
    }
    let prefix = &m[..8];
    TABLE
        .iter()
        .find(|(oui, _, _)| *oui == prefix)
        .map(|(_, vendor, kind)| (*vendor, *kind))
}

/// Human readable device hint: `"Apple (手机)"`, or `"未知"`.
pub fn describe(mac: &str) -> String {
    match lookup(mac) {
        Some((vendor, kind)) => format!("{vendor} ({})", kind.as_str()),
        None => DeviceKind::Unknown.as_str().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_ouis() {
        assert_eq!(lookup("00:0C:29:12:0E:34").map(|v| v.0), Some("VMware"));
        assert_eq!(lookup("3C:07:54:AA:BB:CC").map(|v| v.0), Some("Apple"));
        assert_eq!(
            lookup("001b21aabbcc").map(|v| v.1),
            Some(DeviceKind::Computer)
        );
        assert!(lookup("02:00:00:00:00:01").is_none());
        assert_eq!(
            lookup("00:0c:29:aa:bb:cc").map(|v| v.1),
            Some(DeviceKind::Virtual)
        );
    }
}
