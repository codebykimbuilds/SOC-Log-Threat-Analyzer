# SOC Log & Threat Analyzer

A Bash-based cybersecurity tool designed to analyze SSH
authentication logs, identify suspicious login activity
and assist with security incident investigation.

Developed as part of the Applied Script course (CS26)
at Frans Schartaus Handelsinstitut.

## Project Overview

Security analysts regularly encounter large volumes of
authentication logs. Manually reviewing these logs can
be time-consuming and may result in missed incidents.

The goal of this project is to automate the identification
of suspicious authentication activity and provide actionable
information for further investigation.

The intended audience includes SOC analysts, system
administrators and cybersecurity students.

## Features

- Automated SSH authentication log analysis
- Failed login detection within configurable time windows
- Detection of successful logins following failed attempts
- IPv4 address validation
- MITRE ATT&CK technique mapping
- VirusTotal threat intelligence integration
- Risk scoring and severity classification
- Incident summary
- CSV report generation in mock mode
- Traditional syslog and ISO 8601 timestamp support
- Mode-specific dependency validation

## Workflow Diagram

```mermaid
flowchart TD
    A[Start] --> B[Validate arguments and dependencies]
    B --> C[Read SSH authentication log]
    C --> D[Parse and validate log entries]
    D --> E[Group events by IP address]
    E --> F{Login threshold reached?}
    F -->|No| G[Continue analysis]
    F -->|Yes| H[Check for successful logins]
    H --> I[Map MITRE ATT&CK techniques]
    I --> J{Analysis mode}
    J -->|Mock| K[Simulated threat intelligence]
    J -->|Live| L[Approved VirusTotal lookups]
    J -->|Offline| M[Local analysis]
    K --> N[Calculate risk score]
    L --> N
    M --> N
    N --> O[Generate incident findings]
    O --> P[Display incident summary]
    G --> P
    P --> Q[End]
```

## System Requirements

- Linux
- Bash
- AWK
- GNU Coreutils
- jq
- curl (live mode)
- Python 3 (live mode)
- grep (live mode)

A VirusTotal API key is required for live threat
intelligence lookups.

## Installation

Clone the repository:

```bash
git clone https://github.com/codebykimbuilds/SOC-Log-Threat-Analyzer.git
cd SOC-Log-Threat-Analyzer
```

Install dependencies on Debian-based distributions:

```bash
sudo apt update
sudo apt install bash gawk coreutils jq curl python3 grep
```

Make the script executable:

```bash
chmod +x analyzer.sh
```

## Usage

Run the analyzer with default settings:

```bash
./analyzer.sh
```

Display the help menu:

```bash
./analyzer.sh --help
```

Run with custom settings:

```bash
./analyzer.sh data/auth.log 10 5 mock
```

Analyze traditional syslog timestamps:

```bash
./analyzer.sh --syslog-year 2026 data/example.log 10 5 offline
```

Replace `data/example.log` with the path to your own
traditional syslog file.

## Command-Line Arguments

| Argument | Description | Default |
|---|---|---|
| log | Path to SSH authentication log | data/auth.log |
| threshold | Minimum failed login attempts | 10 |
| minutes | Detection time window | 5 |
| mode | Analysis mode | mock |

### Available Flags

| Flag | Description |
|---|---|
| `-h` | Display help information |
| `--help` | Display help information |
| `--syslog-year YYYY` | Specify year for traditional syslog timestamps |

## Analysis Modes

### Mock

Uses simulated threat intelligence from a local JSON
file. Suitable for demonstrations and testing without
external API requests.

```bash
./analyzer.sh data/auth.log 10 5 mock
```

### Offline

Performs local log analysis without external API requests.

```bash
./analyzer.sh data/auth.log 10 5 offline
```

### Live

Uses the VirusTotal API to retrieve threat intelligence
for approved IP addresses.

The API key is configured through the `VT_API_KEY`
environment variable.

Approved IP addresses are managed through
`data/approved_ips.txt`.

Never commit API keys or sensitive credentials
to the repository.

#### Live Demo Log Validation

The live demo checks whether the selected log file
exists, is a regular file and has read permissions.

If the default log file `data/live-demo.log` is missing,
the user can provide an alternative approved log file
or press Enter to return to the main menu.

Local log files are excluded through `.gitignore`
to prevent accidental exposure of sensitive information.

## MITRE ATT&CK Mapping

| Technique ID | Technique |
|---|---|
| T1110.001 | Password Guessing |
| T1078 | Valid Accounts |

A successful login following repeated authentication
failures may indicate potential account compromise.
Further investigation is required to confirm an incident.

## Risk Assessment

The analyzer evaluates suspicious activity using
authentication events and available threat intelligence.

Findings are assigned a numerical risk score and
classified into four severity levels.

- CRITICAL
- HIGH
- MEDIUM
- LOW

The analyzer also provides recommended actions
to assist with incident investigation.

## Example Output

The following example demonstrates the analyzer
running in mock mode.

![Mock analysis](screenshots/mock-analysis.png)

### Example Results

| Metric | Result |
|---|---:|
| Analyzed events | 38 |
| Flagged IP addresses | 2 |
| Possible account abuse | 1 |
| Critical incidents | 1 |
| High incidents | 0 |
| Medium incidents | 1 |
| Low incidents | 0 |

## Reporting

Mock mode generates a CSV report containing
incident findings.

The report is saved to:

```text
reports/incidents.csv
```

## Testing

The analyzer has been tested using simulated
authentication logs and the Loghub OpenSSH dataset.

### Loghub OpenSSH Dataset Results

| Metric | Result |
|---|---:|
| Log entries | 2000 |
| Recognized SSH events | 519 |
| Flagged IP addresses | 6 |

### Automated Regression Tests

Run the automated syslog tests:

```bash
bash tests/syslog.sh
```

The tests cover:

- ISO 8601 timestamp compatibility
- Traditional syslog timestamp parsing
- Invalid year handling

Additional manual testing includes missing dependencies,
invalid arguments and different analysis modes.

## Known Limitations

- Currently supports IPv4 addresses.
- Traditional syslog timestamps are interpreted as UTC.
- Traditional syslog entries are assumed to belong
  to the same calendar year.
- Live threat intelligence depends on API availability
  and rate limits.
- CSV reporting is currently available in mock mode.
- Risk scores require manual interpretation.

## Disclaimer

This project is intended for educational purposes
and authorized security monitoring.

Only analyze logs that you have permission to access.

## Author

**Kim Källström**

IT and Cybersecurity Specialist Student  
Frans Schartaus Handelsinstitut

GitHub: [codebykimbuilds](https://github.com/codebykimbuilds)
