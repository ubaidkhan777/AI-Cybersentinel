# Lab testing guide (CyberSentinel AI)

Only scan machines **you own**, on **your own isolated network**. Never scan other people's devices
or a university/ISP network.

## Why a second device?
Npcap on your Wi-Fi adapter sees traffic to and from *this* PC. A scan launched from this same PC at
its own address goes through the loopback interface, which is not captured. So run Nmap from another
device (a second laptop, a phone with Termux + nmap, or a VirtualBox VM using a **Bridged Adapter**)
and aim it at your PC's Wi-Fi IP (find it with `ipconfig`, e.g. 192.168.1.5).

## Setup (two Administrator terminals on the monitored PC)
```bat
python scripts\run_api.py --iface "Wi-Fi"        :: terminal 1: capture + detection
python scripts\run_dashboard.py                  :: terminal 2: http://localhost:8501
```
Check the sidebar says "Capturing on Wi-Fi".

## Test 1 - normal traffic (false-alarm check, ~15 minutes)
Browse, stream video, download a file, use your usual apps. Do NOT run any attack.
Record from the dashboard Overview page:
- flows scored
- incidents at Medium or above (ideal: 0 to a few)
- what each incident was (open it in Incidents and read "Why was this flagged?")

False-positive rate for the report = flows rated Medium or above / flows scored.

## Test 2 - port scan (repeat 5 times, ~2 minutes apart)
From the other device:
```
nmap -sS -p 1-1000 <PC IP>        # SYN scan (needs root/admin on the scanning device)
nmap -sT -p 1-1000 <PC IP>        # connect scan, works without root
```
Expected: the Windows firewall filters most ports, so many probes get no reply (single-packet flows).
That is fine: the behavior rule counts tiny flows, not replies.
Flows are reported when they finish (about 15 s of silence), so allow 20-30 seconds after the scan.

Record for each run: detected (yes/no), severity, risk score, seconds from scan start to incident,
number of flows in the incident, and the "Detected by" column (port_scan expected).

## Test 3 - optional extras
- Faster scan: `nmap -sS -T4 --top-ports 200 <PC IP>`
- Host sweep (small network only): `nmap -sn 192.168.1.0/24` is ICMP/ARP, which this prototype does not
  analyze (TCP/UDP only). Use `nmap -sS -p 445 192.168.1.0/24` to test the host-sweep rule.

## What to put in the report
| Test | Runs | Detected | Median time to alert | Severity | False alarms |
|---|---|---|---|---|---|
| Normal browsing | 1 x 15 min | - | - | - | (count) |
| SYN scan | 5 | (n/5) | (s) | (High/Critical) | - |

Be honest about limits: scans from one source on one network; web attacks, bots and infiltration are
poorly detected by flow features (see AI Analysis page); results on CICIDS2017 are optimistic for new attacks.

## Tuning (only after you have the numbers above)
In `src/cybersentinel/config.py`: `VSCAN` (ports needed to start / reach full score), the severity bands,
and the weights `W_*`. If a real scan is missed, lower VSCAN's first number (default 10) a little;
if normal use causes alerts, raise it. Re-run Tests 1 and 2 after each change.
