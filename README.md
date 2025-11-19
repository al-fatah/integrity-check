# File Integrity Checker

A lightweight file integrity monitoring tool that detects tampering in log files and directories by using **SHA-256 cryptographic hashing**.  
This tool helps strengthen system security by alerting administrators when log files are modified unexpectedly.

## Features

- Accepts a directory or a single file as input
- Computes secure SHA-256 hashes
- Stores baseline hashes on first initialization
- Compares current hashes against stored values
- Reports tampered, unmodified, or uninitialized files
- Allows manual re-initialization (`--force`)
- Supports updating hashes for legitimate changes

## Installation

```bash
chmod +x integrity-check
sudo mv integrity-check /usr/local/bin/
```

## Hash Storage

Stored securely at:

```
~/.integrity-check/hashes.json
```

Permissions automatically set to 600.

## Usage

### Initialize

```bash
integrity-check init /var/log
integrity-check init --force /var/log
```

### Check Integrity

```bash
integrity-check check /var/log/syslog
integrity-check check /var/log
```

### Update Hashes

```bash
integrity-check update /var/log/syslog
integrity-check update /var/log
```

## Learning Outcomes

- Understanding cryptographic hashing
- Basics of file integrity monitoring
- Python file handling
- Secure JSON storage

## License

MIT License
