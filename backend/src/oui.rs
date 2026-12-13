pub fn lookup_vendor(bssid: &str) -> String {
    let normalized = bssid.to_uppercase().replace('-', ":");
    let prefix = normalized.get(0..8).unwrap_or("");
    match prefix {
        "00:1A:2B" | "00:0C:29" => "VMware / Virtual",
        "DC:A6:32" | "B8:27:EB" | "E4:5F:01" => "Raspberry Pi",
        "24:0A:C4" | "30:AE:A4" | "A4:CF:12" => "Espressif (ESP32)",
        "00:1B:63" | "F8:FF:C2" | "A4:83:E7" => "Apple",
        "00:16:6C" | "38:0A:94" | "BC:14:85" => "Samsung",
        "00:1E:58" | "50:C7:BF" | "C0:25:E9" => "TP-Link",
        "00:18:0A" | "00:24:6C" | "24:DE:C6" => "Aruba / HPE",
        "00:1A:A1" | "00:26:CB" | "F4:CF:E2" => "Cisco",
        "00:15:00" | "3C:5A:B4" | "94:65:2D" => "Intel",
        "DE:AD:BE" => "Spoofed / Simulator",
        _ => "Unknown Vendor",
    }
    .to_string()
}
