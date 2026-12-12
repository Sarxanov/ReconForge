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

The package installs `dnspython` for DNS record queries and Rich for terminal
presentation. `pip install -e "[test]"` also installs pytest;
`python -m pip install -e .` is sufficient for runtime use.

## Nmap (optional)

Nmap is used only by the active `-scan` module. Install it separately using the supported package manager for your Linux distribution, for example:

```bash
sudo apt update
sudo apt install nmap
```

ReconForge does not install system packages, require root, or automatically run privileged scans. Nmap XML import and all report/history commands work without Nmap.

## Verify

```bash
reconforge-scope --help
reconforge-scope --version
reconforge-scope -h
python -m reconforge
```

Nmap is optional unless `-scan` is selected; an unavailable Nmap executable is
reported in that module's status.

## Configuration

No configuration initialization is required for positional-target assessments. Optional general preferences may specify `output_directory` and `database_path` in a `[general]` INI section; target-specific entries are ignored. Assessment history defaults to `~/.local/share/reconforge/` with owner-only database file permissions, and newly created reports use mode `0600`. Paths can also be selected with `--database` and `--output-dir`.
