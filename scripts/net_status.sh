#!/usr/bin/env bash
# Quick Network Monitor for ArchRecon Server

echo "======================================================"
echo "🌐 ArchRecon Server Network Usage Summary"
echo "======================================================"

python3 -c '
import time

def read_bytes():
    with open("/proc/net/dev") as f:
        for line in f:
            if "wlo1" in line:
                clean = line.replace("wlo1:", "wlo1 ")
                p = clean.split()
                return int(p[1]), int(p[9])
    return 0, 0

r1, t1 = read_bytes()
rx_gb = r1 / (1024**3)
tx_gb = t1 / (1024**3)
total_gb = rx_gb + tx_gb

print("📦 Total Data Transferred Since Boot:")
print(f"   ⬇️  Download (RX) : {rx_gb:.2f} GB")
print(f"   ⬆️  Upload   (TX) : {tx_gb:.2f} GB")
print(f"   📊 Total Bandwidth: {total_gb:.2f} GB\n")

time.sleep(1)
r2, t2 = read_bytes()
speed_rx = (r2 - r1) / 1024
speed_tx = (t2 - t1) / 1024

print("⚡ Live Network Speed (1s interval):")
print(f"   ⬇️  Download Speed: {speed_rx:.1f} KB/s")
print(f"   ⬆️  Upload Speed  : {speed_tx:.1f} KB/s")
'

echo "------------------------------------------------------"
echo "📈 vnStat Historical Summary:"
vnstat -i wlo1 -s 2>/dev/null
echo "======================================================"
