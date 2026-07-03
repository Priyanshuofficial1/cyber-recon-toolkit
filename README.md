![Cyber Recon Toolkit cover](assets/project-cover.png)

# Cyber Recon Toolkit

I built this as a small Python recon tool while practicing networking and basic cybersecurity. The goal was to understand how TCP port checks work instead of only using ready-made tools.

This is not a replacement for Nmap. It is a learning project for CTF labs, localhost testing, and systems I have permission to test.

## What It Does

- Checks selected TCP ports on a target host
- Shows which ports are open
- Tries basic banner grabbing when a service responds
- Saves scan results in JSON format
- Uses only Python standard libraries

## How to Run

```bash
python recon_toolkit.py --host 127.0.0.1 --ports 22,80,443,8080
```

Save output:

```bash
python recon_toolkit.py --host 127.0.0.1 --ports 22,80,443,8080 --output report.json
```

## Example Output

```text
Host: 127.0.0.1
Open ports:
- 80/tcp open
```

## Files

- `recon_toolkit.py` - main CLI tool
- `requirements.txt` - no external packages needed
- `SECURITY.md` - usage note

## What I Learned

- How TCP connect scans work at a basic level
- Why timeouts matter while scanning
- How banner grabbing can identify a running service
- How to structure a simple command-line security tool

## Improvements I Want to Add

- Add service name detection for common ports
- Add CSV export
- Add better error handling for invalid hosts
- Add a small test suite
