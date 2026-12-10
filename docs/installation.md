# Installation

## Python package

```bash
git clone https://github.com/Sarxanov/ReconForge.git
cd ReconForge
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[test]"
```

The `test` extra installs pytest. ReconForge itself has no third-party runtime Python dependencies. `python -m pip install -e .` is sufficient for runtime use.

## Nmap (optional)

Nmap is used only by the active `scan` command. Install it separately using the supported package manager for your Linux distribution, for example:

```bash
sudo apt update
sudo apt install nmap
```

ReconForge does not install system packages, require root, or automatically run privileged scans. Nmap XML import and all report/history commands work without Nmap.

## Verify

```bash
reconforge --help
reconforge --version
reconforge doctor
python -m reconforge
```

`reconforge doctor` reports Nmap as optional when it is not installed.

## Configuration

`reconforge config init` creates `~/.config/reconforge/config.ini` with mode `0600`; it fails rather than overwriting. The default scope is loopback only. Assessment history is stored under `~/.local/share/reconforge/` with owner-only database file permissions, and newly created reports use mode `0600`. Paths can be changed explicitly in config or with a report command's `--output`.
