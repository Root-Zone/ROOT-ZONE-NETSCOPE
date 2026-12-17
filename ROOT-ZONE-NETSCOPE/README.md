# ROOT-ZONE-NETSCOPE

**A desktop network discovery and port-scanning toolkit by ROOT ZONE**  
Developer: [@Root_Zone_Official](https://t.me/root_zone_official)

ROOT-ZONE-NETSCOPE is a Python desktop application for inspecting TCP and UDP port availability, reviewing basic network information, and producing readable scan reports. It uses a dark, high-contrast interface and keeps its scanning controls and results in one workspace.

> Use the application only on devices, networks, and services you own or have explicit permission to assess.

## Features

- **TCP port scanning** — checks whether selected TCP ports accept connections.
- **UDP probing** — sends a small generic datagram and records whether a response is received.
- **Host and network input** — accepts hostnames and IPv4 targets, with CIDR support for the network tools that provide it.
- **Service hints** — displays common service names for familiar port numbers.
- **Banner collection** — makes a brief, best-effort read from reachable TCP services.
- **Scan controls** — start, pause, resume, and stop supported scan operations.
- **Progress monitoring** — shows scan progress and activity in the application interface.
- **Web checks** — provides basic HTTP header, `robots.txt`, and common-path observations where that analysis is available.
- **Network utilities** — includes DNS, IANA WHOIS, ping, and small-subdomain checks.
- **Local simulator** — checks actual local TCP reachability for demonstration and troubleshooting.
- **Reports and history** — exports HTML reports and stores scan history locally.
- **Guided profiles** — offers Quick, Balanced, and Thorough starting points; their values can be adjusted before a scan.

## Requirements

- Windows, Linux, or macOS with a graphical desktop.
- Python 3.9 or newer.
- Tkinter, which is included with most standard Python installations.
- An internet connection for external DNS, WHOIS, web, and network checks.
- The system `ping` command for ping-related features.

No third-party Python packages are required by the application.

### Tkinter on Linux

If Tkinter is missing on Debian or Ubuntu, install the system package:

```bash
sudo apt install python3-tk
```

## Release identity and file integrity

The application checks the SHA-256 fingerprint of `identity.py` at startup. If that file is missing or has been edited, the application stops and reports an identity verification error instead of silently accepting the altered branding. This is intended to deter accidental or casual rebranding of the official release.

This check is tamper-evident, not tamper-proof. Because this is a distributed Python application, a determined person with the source code can modify the verification code or rebuild the application. The check should not be treated as a digital signature, proof of authorship, or a security boundary. For authenticity, download the project from the official ROOT ZONE channel and compare the release archive's published SHA-256 checksum.

## Installation and launch

1. Download and extract the project folder.
2. Make sure `port.py` and `identity.py` remain in the same directory.
3. Open a terminal in that directory.
4. Run:

```bash
python port.py
```

On Windows, this may be:

```powershell
py port.py
```

The application opens in a desktop window. If the window does not appear, confirm that Python was installed with Tk support and that you are not running the program in a headless terminal session.

## Using the scanner

1. Open the Port Scanner workspace.
2. Enter a hostname or IPv4 address that you are authorized to test.
3. Enter the desired port numbers. Comma-separated values and inclusive ranges are supported, for example:

   ```text
   22,80,443,8000-8100
   ```

4. Review the timeout, worker count, and scan options.
5. Choose a starting profile if useful, then review its values.
6. Start the scan and follow the live results.
7. Export a report if you need a copy of the findings.

Invalid port entries are rejected rather than silently adjusted. Use ports from `1` through `65535`.

### Scan profiles

The built-in profiles are presets, not fixed modes:

| Profile | Ports | Timeout | Workers |
|---|---:|---:|---:|
| Quick | 1–256 | 0.25 seconds | 32 |
| Balanced | 1–1024 | 0.35 seconds | 64 |
| Thorough | 1–4096 | 0.60 seconds | 96 |

A profile fills in the relevant fields. You can change the values before starting.

## Understanding results

### TCP

- **Open** — the target accepted the TCP connection.
- **Closed** — the target actively refused the connection.
- **Filtered** — the probe timed out or encountered a network condition consistent with filtering or unreachability.
- **Error** — another socket or operating-system error prevented a clear result.

### UDP

UDP does not establish a connection in the same way as TCP. A response to the generic probe is evidence that the port is reachable and responding. **No reply is reported as open or filtered**; it does not prove that the port is closed. Some UDP services ignore generic payloads and only respond to valid protocol-specific requests.

### Banners and service names

Service names are common associations based on port numbers, not verified identification. Banner collection is best-effort: a service may send no data, require a valid application request, or close the connection before a banner can be read.

### Web and diagnostic checks

HTTP headers, common paths, DNS responses, WHOIS output, and ping results are observations. They may be incomplete, blocked, redirected, or affected by remote service behavior. A reachable administrative path or a missing security header is not, by itself, proof of a vulnerability.

## Reports and local data

HTML reports are generated when requested through the application. Report content is escaped before being written as HTML.

Scan history is stored in `neomatrix_history.json` in the application's **current working directory**. Run the application from the project directory if you want the history file kept there. Back up this file before replacing or cleaning the project folder.

The application does not require an account or send scan history to a ROOT ZONE server.

## Troubleshooting

**The application does not start**
- Check your Python version with `python --version`.
- Confirm Tkinter is available: `python -m tkinter`.
- Run the command from the directory containing both Python files.

**The scan reports timeouts or filtered ports**
- Check that the target is online and that your network allows the probes.
- Firewalls, VPNs, routing rules, and rate limits can affect results.
- Try a longer timeout where appropriate.

**UDP ports show “open or filtered (no reply)”**
- This is an expected limitation of generic UDP probing. A lack of response cannot distinguish a closed port from a service or firewall that does not reply.

**Ping or external lookups fail**
- Confirm the operating system has the `ping` command where required.
- DNS, WHOIS, and web checks depend on network access and remote services being available.

**The interface looks different on another computer**
- Font availability, display scaling, operating-system theme settings, and screen resolution can affect Tkinter rendering. Segoe UI, Bahnschrift, and Cascadia Mono are used when available; fallback fonts may be selected by the operating system.

## Technical notes and limitations

- TCP checks use ordinary IPv4 socket connections; this is not a raw-packet scanner.
- UDP checks use a generic datagram and are not protocol-specific.
- DNS resolution and some system/network operations can take longer than an individual socket timeout.
- The web analyzer performs limited HTTP requests. Redirects may take a request to another host; ensure that any destination remains within your authorization.
- WHOIS lookup is limited to IANA and is not a complete registrar or ownership investigation.
- CIDR sweeps are intentionally limited in size by the application.
- Scan outcomes depend on the target, network path, host firewall, and remote service behavior.
- The interface and tools are intended for practical inspection, not as a substitute for a professional security assessment.

## Project layout

```text
ROOT-ZONE-NETSCOPE/
├── port.py       # Main desktop application
├── identity.py   # Product and developer identity
└── README.md     # Setup and usage guide
```

## Credits

**ROOT ZONE**  
Telegram: [@Root_Zone_Official](https://t.me/root_zone_official)

Built for network visibility, practical diagnostics, and authorized security testing.
