package com.ownkit.netops;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanResult;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.provider.Settings;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** On-device sensors — WiFi, BLE, device fingerprint, apps, interfaces. Real hardware reads. */
final class Tdevice {
    private Tdevice() {}

    static Context ctx() {
        return NetOpsApp.context();
    }

    static String wifiScan() {
        StringBuilder sb = new StringBuilder();
        sb.append(" WIFI SCAN (live radio)\n");
        try {
            Context c = ctx();
            WifiManager wm = (WifiManager) c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm == null) { sb.append("  ✗ WifiManager unavailable\n"); return sb.toString(); }
            boolean ok = wm.startScan();
            sb.append("  startScan: ").append(ok ? "✓" : "✗ (may need location on)").append("\n");
            // small wait for results
            try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
            List<android.net.wifi.ScanResult> results = wm.getScanResults();
            if (results == null || results.isEmpty()) {
                sb.append("  (لا نتائج — فعّل WiFi و Location ثم أعد المحاولة)\n");
            } else {
                sb.append("  networks: ").append(results.size()).append("\n");
                // sort by level
                Collections.sort(results, new java.util.Comparator<android.net.wifi.ScanResult>() {
                    @Override public int compare(android.net.wifi.ScanResult a, android.net.wifi.ScanResult b) {
                        return b.level - a.level;
                    }
                });
                for (android.net.wifi.ScanResult r : results) {
                    String sec = secOf(r.capabilities);
                    sb.append(String.format(Locale.US, "  %4d dBm  %-28s  %s  ch=%d  %s\n",
                            r.level,
                            r.SSID == null || r.SSID.isEmpty() ? "(hidden)" : r.SSID,
                            sec,
                            r.frequency > 14000 ? (r.frequency - 5000) / 5 : (r.frequency - 2407) / 5,
                            r.BSSID));
                }
            }
            // current connection
            WifiInfo wi = wm.getConnectionInfo();
            if (wi != null && wi.getSSID() != null) {
                String ssid = wi.getSSID();
                if (ssid.startsWith("\"")) ssid = ssid.substring(1, ssid.length() - 1);
                sb.append("\n  ── connected ──\n");
                sb.append("  ssid: ").append(ssid).append("\n");
                sb.append("  bssid: ").append(wi.getBSSID()).append("\n");
                sb.append("  rssi: ").append(wi.getRssi()).append(" dBm\n");
                sb.append("  link speed: ").append(wi.getLinkSpeed()).append(" Mbps\n");
                sb.append("  ip: ").append(formatIp(wi.getIpAddress())).append("\n");
                sb.append("  freq: ").append(wi.getFrequency()).append(" MHz\n");
            }
        } catch (SecurityException se) {
            sb.append("  ✗ permission denied — أضف موقع/nearby devices\n");
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    static String secOf(String caps) {
        if (caps == null) return "?";
        if (caps.contains("WPA3")) return "WPA3";
        if (caps.contains("SAE")) return "SAE";
        if (caps.contains("WPA2")) return "WPA2";
        if (caps.contains("WPA")) return "WPA";
        if (caps.contains("WEP")) return "WEP";
        if (caps.contains("OPEN") || caps.isEmpty()) return "OPEN?";
        return caps.length() > 18 ? caps.substring(0, 18) : caps;
    }

    static String formatIp(int ip) {
        return String.format(Locale.US, "%d.%d.%d.%d",
                ip & 0xff, (ip >> 8) & 0xff, (ip >> 16) & 0xff, (ip >> 24) & 0xff);
    }

    static String wifiAudit() {
        StringBuilder sb = new StringBuilder();
        sb.append(" WIFI SECURITY AUDIT\n");
        try {
            Context c = ctx();
            WifiManager wm = (WifiManager) c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            WifiInfo wi = wm.getConnectionInfo();
            List<android.net.wifi.ScanResult> results = wm.getScanResults();
            int open = 0, weak = 0, wep = 0, wpa = 0, wpa3 = 0;
            if (results != null) {
                for (android.net.wifi.ScanResult r : results) {
                    String cap = r.capabilities == null ? "" : r.capabilities;
                    if (cap.isEmpty() || cap.contains("OPEN")) open++;
                    else if (cap.contains("WEP")) wep++;
                    else if (cap.contains("WPA3") || cap.contains("SAE")) wpa3++;
                    else if (cap.contains("WPA")) wpa++;
                    if (r.level < -80) weak++;
                }
            }
            sb.append("  scanned: ").append(results == null ? 0 : results.size()).append("\n");
            sb.append("  open/none: ").append(open).append("  ⚠\n");
            sb.append("  WEP: ").append(wep).append("  ⚠ legacy\n");
            sb.append("  WPA/WPA2: ").append(wpa).append("\n");
            sb.append("  WPA3: ").append(wpa3).append("  ✓\n");
            sb.append("  weak signal <-80dBm: ").append(weak).append("\n");
            if (wi != null) {
                String ssid = wi.getSSID();
                if (ssid != null && ssid.startsWith("\"")) ssid = ssid.substring(1, ssid.length() - 1);
                sb.append("\n  current SSID: ").append(ssid).append("\n");
                sb.append("  RSSI: ").append(wi.getRssi()).append(" dBm\n");
                if (wi.getRssi() < -75) sb.append("  ⚠ weak current signal\n");
            }
            // recommendations
            sb.append("\n  ── توصيات ──\n");
            if (open > 0) sb.append("  · تجنب الشبكات المفتوحة (").append(open).append(")\n");
            if (wep > 0) sb.append("  · WEP قابل للكسر خلال دقائق — عدّل إلى WPA2/WPA3\n");
            sb.append("  · فعّل WPA3-SAE إن أجهزتك تدعمه\n");
            sb.append("  · عطّل auto-join للشبكات المجهولة\n");
            sb.append("  · استخدم VPN على الشبكات العامة\n");
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    static String bleScan() {
        final StringBuilder sb = new StringBuilder();
        sb.append(" BLE SCAN (live 5s)\n");
        try {
            BluetoothAdapter ad = BluetoothAdapter.getDefaultAdapter();
            if (ad == null) { sb.append("  ✗ no Bluetooth adapter\n"); return sb.toString(); }
            if (!ad.isEnabled()) {
                sb.append("  ⚠ Bluetooth disabled — فعّله ثم أعد\n");
                // still try
            }
            BluetoothLeScanner scanner = ad.getBluetoothLeScanner();
            if (scanner == null) {
                sb.append("  ✗ LE scanner unavailable\n");
                // classic discovery fallback
                boolean started = ad.startDiscovery();
                sb.append("  classic discovery: ").append(started).append("\n");
                try { Thread.sleep(4000); } catch (InterruptedException ignored) {}
                ad.cancelDiscovery();
                java.util.Set<BluetoothDevice> bonded = ad.getBondedDevices();
                if (bonded != null && !bonded.isEmpty()) {
                    sb.append("  bonded devices:\n");
                    for (BluetoothDevice d : bonded) {
                        sb.append("    ").append(d.getName()).append("  ").append(d.getAddress()).append("\n");
                    }
                }
                return sb.toString();
            }
            final List<String> found = Collections.synchronizedList(new ArrayList<String>());
            final CountDownLatch latch = new CountDownLatch(1);
            ScanCallback cb = new ScanCallback() {
                @Override public void onScanResult(int callbackType, ScanResult result) {
                    BluetoothDevice d = result.getDevice();
                    String name = d.getName();
                    String line = String.format(Locale.US, "  %s  rssi=%d  %s",
                            name == null ? "(unnamed)" : name,
                            result.getRssi(),
                            d.getAddress());
                    if (!found.contains(line)) found.add(line);
                }
                @Override public void onScanFailed(int errorCode) {
                    sb.append("  ✗ scan failed code=").append(errorError(errorCode)).append("\n");
                    latch.countDown();
                }
            };
            scanner.startScan(cb);
            try { Thread.sleep(5000); } catch (InterruptedException ignored) {}
            try { scanner.stopScan(cb); } catch (Exception ignored) {}
            sb.append("  devices: ").append(found.size()).append("\n");
            for (String s : found) sb.append(s).append("\n");
            if (found.isEmpty()) sb.append("  (لا أجهزة BLE قريبة أو الصلاحيات ناقصة)\n");
        } catch (SecurityException se) {
            sb.append("  ✗ BLUETOOTH_SCAN permission denied\n");
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    static String errorError(int code) { return String.valueOf(code); }

    static String deviceInfo() {
        StringBuilder sb = new StringBuilder();
        sb.append(" DEVICE FINGERPRINT\n");
        sb.append("  manufacturer: ").append(Build.MANUFACTURER).append("\n");
        sb.append("  brand: ").append(Build.BRAND).append("\n");
        sb.append("  model: ").append(Build.MODEL).append("\n");
        sb.append("  device: ").append(Build.DEVICE).append("\n");
        sb.append("  board: ").append(Build.BOARD).append("\n");
        sb.append("  hardware: ").append(Build.HARDWARE).append("\n");
        sb.append("  product: ").append(Build.PRODUCT).append("\n");
        sb.append("  android: ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        sb.append("  security patch: ").append(Build.VERSION.SECURITY_PATCH).append("\n");
        sb.append("  bootloader: ").append(Build.BOOTLOADER).append("\n");
        sb.append("  fingerprint:\n    ").append(Build.FINGERPRINT).append("\n");
        try {
            Context c = ctx();
            sb.append("  android_id: ").append(Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ANDROID_ID)).append("\n");
        } catch (Exception ignored) {}
        // CPU
        sb.append("  cores: ").append(Runtime.getRuntime().availableProcessors()).append("\n");
        sb.append("  max heap: ").append(Runtime.getRuntime().maxMemory() / (1024 * 1024)).append(" MB\n");
        // storage
        try {
            StatFs sf = new StatFs(Environment.getDataDirectory().getPath());
            long total = sf.getBlockCountLong() * sf.getBlockSizeLong();
            long free = sf.getAvailableBlocksLong() * sf.getBlockSizeLong();
            sb.append("  storage total: ").append(total / (1024 * 1024 * 1024)).append(" GB\n");
            sb.append("  storage free:  ").append(free / (1024 * 1024 * 1024)).append(" GB\n");
        } catch (Exception ignored) {}
        // battery-ish via temp
        sb.append("  java: ").append(System.getProperty("java.version")).append("\n");
        sb.append("  abi: ").append(Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "?").append("\n");
        return sb.toString();
    }

    static String apps() {
        StringBuilder sb = new StringBuilder();
        sb.append(" INSTALLED APPS\n");
        try {
            Context c = ctx();
            PackageManager pm = c.getPackageManager();
            List<android.content.pm.PackageInfo> pkgs = pm.getInstalledPackages(0);
            sb.append("  total: ").append(pkgs.size()).append("\n");
            int shown = 0;
            // sort by name
            Collections.sort(pkgs, new java.util.Comparator<android.content.pm.PackageInfo>() {
                @Override public int compare(android.content.pm.PackageInfo a, android.content.pm.PackageInfo b) {
                    return String.valueOf(a.packageName).compareTo(String.valueOf(b.packageName));
                }
            });
            for (android.content.pm.PackageInfo p : pkgs) {
                boolean system = (p.applicationInfo != null) &&
                        ((p.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
                // highlight non-system (user apps) first section
                if (!system) {
                    sb.append("  [USER] ").append(p.packageName);
                    try { sb.append("  ").append(pm.getApplicationLabel(p.applicationInfo)); } catch (Exception ignored) {}
                    sb.append("\n");
                    if (++shown >= 80) { sb.append("  … (user apps capped)\n"); break; }
                }
            }
            int sysCount = 0;
            for (android.content.pm.PackageInfo p : pkgs) {
                if (p.applicationInfo != null &&
                        (p.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0) sysCount++;
            }
            sb.append("  system packages: ").append(sysCount).append(" (omitted)\n");
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }

    static String ifaces() {
        StringBuilder sb = new StringBuilder();
        sb.append(" NETWORK INTERFACES\n");
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs.hasMoreElements()) {
                NetworkInterface ni = ifs.nextElement();
                sb.append("  ").append(ni.getDisplayName());
                try {
                    if (ni.isUp()) sb.append("  UP");
                    if (ni.isLoopback()) sb.append("  LOOPBACK");
                    if (ni.isVirtual()) sb.append("  VIRT");
                } catch (Exception ignored) {}
                sb.append("\n");
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    String t = a instanceof Inet4Address ? "IPv4" : "IPv6";
                    sb.append("    ").append(t).append("  ").append(a.getHostAddress()).append("\n");
                }
                try {
                    byte[] mac = ni.getHardwareAddress();
                    if (mac != null && mac.length > 0) {
                        StringBuilder ms = new StringBuilder();
                        for (byte b : mac) ms.append(String.format(Locale.US, "%02x:", b));
                        sb.append("    MAC  ").append(ms.substring(0, ms.length() - 1)).append("\n");
                    }
                } catch (Exception ignored) {}
            }
        } catch (Exception e) {
            sb.append("  ✗ ").append(e.getMessage()).append("\n");
        }
        return sb.toString();
    }
}
