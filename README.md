# 🛡️ IP Guard - VPN / Proxy / Tor Detection (Free)

A lightweight Python tool to detect **VPN, Proxy, Tor, and spoofed IPs**  
using only **free APIs** and **open-source data** (no paid services).  

---

## 🚀 Features
- Checks **Tor exit nodes** (Tor Project’s public list)
- Detects **VPN/Proxy/Datacenter IPs** by ASN/Org
- Flags **bogon/private/reserved** IP ranges
- Uses **reverse DNS** for VPN/proxy hints
- Risk score (0–100) + LOW/MEDIUM/HIGH label
- Works via **CLI** or **Flask middleware**

---

## 📦 Installation
```bash
git clone https://github.com/YOUR-USERNAME/ip-guard.git
cd ip-guard
python -m venv .venv
# Windows: .venv\Scripts\activate
. .venv/bin/activate
pip install -r requirements.txt
