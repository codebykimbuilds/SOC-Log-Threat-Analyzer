#!/bin/bash

# SOC Log & Threat Analyzer
# Author: Kim Källström
# Applied Script - CS26

set -euo pipefail

# ==========================================
# DEPENDENCY CHECK
# ==========================================

require_tools() {
    local tool

    for tool in "$@"; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Error: Missing required command: $tool" >&2
            exit 127
        fi
    done
}

require_tools dirname

# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

# ==========================================
# HELP MENU
# ==========================================

show_help() {

    cat <<'EOF'
====================================
     SOC LOG & THREAT ANALYZER
====================================

Usage:
  ./analyzer.sh [--syslog-year YYYY] [log] [threshold] [minutes] [mode]

Arguments:
  log         Path to SSH log file
  threshold   Minimum failed login attempts
  minutes     Detection time window
  mode        mock, offline or live

Default values:
  Log:        data/auth.log
  Threshold:  10
  Window:     5 minutes
  Mode:       mock

Analysis modes:
  mock        Simulated threat intelligence
  offline     Local analysis without API requests
  live        Real VirusTotal threat intelligence

Options:
  -h, --help  Display this help menu
  --syslog-year YYYY  Specify year for traditional syslog timestamps (UTC)


Examples:
  ./analyzer.sh
  ./analyzer.sh data/auth.log 20 5 mock
  ./analyzer.sh data/auth.log 10 5 offline
  ./analyzer.sh data/live-demo.log 10 5 live
  ./analyzer.sh --syslog-year 2026 data/syslog.log 10 5 offline

Live mode requires VT_API_KEY.
Only approved public IP addresses are queried.
Use mock mode with synthetic logs only.
EOF
}

# Check for help argument
if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    require_tools cat
    show_help
    exit 0
fi

# Optional year for traditional syslog timestamps
syslog_year=""

if [[ "${1:-}" == "--syslog-year" ]]; then

    # Validate that the year contains four digits
    if [[ ! "${2:-}" =~ ^[1-9][0-9]{3}$ ]]; then
        echo "Error: --syslog-year requires a four-digit year (1000-9999)." >&2
        exit 2
    fi

    syslog_year=$2
    shift 2
fi

log=${1:-"$BASE/data/auth.log"}
threshold=${2:-10}
minutes=${3:-5}
mode=${4:-mock}

# Validate user input
if [[ ! -r "$log" || ! -f "$log" ]]; then
    echo "Error: Cannot read log file."
    exit 1
fi

if [[ ! "$threshold" =~ ^[1-9][0-9]{0,3}$ ||
      ! "$minutes" =~ ^[1-9][0-9]{0,2}$ ]]; then
    echo "Error: Invalid threshold or time."
    exit 1
fi

case "$mode" in
    mock|offline|live) ;;
    *)
        echo "Use mock, offline or live."
        exit 1
        ;;
esac

# Required tools for all analysis modes
require_tools awk date jq mktemp rm sort wc

# Mode-specific dependencies
case "$mode" in
    mock)
        require_tools mkdir
        ;;
    live)
        require_tools curl grep python3 sleep
        ;;
esac

window=$((minutes * 60))

# Create temporary workspace
tmp=$(mktemp -d)
# Clean up temporary files when the script exits
cleanup() {
    rm -rf -- "$tmp"

    if [[ -n "${temp_report:-}" && -f "$temp_report" ]]; then
        rm -f -- "$temp_report"
    fi
}

trap cleanup EXIT

# ==========================================
# 2. LOG PARSING
# ==========================================

awk -v year="$syslog_year" '
BEGIN {
    OFS="\t"

    # Map month names to numbers
    split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", months, " ")

    for (m=1; m<=12; m++)
        month[months[m]]=m
}

# Convert traditional syslog timestamps to ISO 8601
year != "" && ($1 in month) &&
$2 ~ /^[0-9][0-9]?$/ &&
$3 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ {

    stamp=sprintf("%s-%02d-%02dT%sZ", year, month[$1], $2, $3)

    sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+/, stamp)
}

# Validate IPv4 addresses
function valid(ip, a,n,j) {
    n=split(ip,a,".")

    if(n!=4) return 0

    for(j=1;j<=4;j++) {
        if(a[j]!~/^[0-9]+$/ ||
           length(a[j])>3 ||
           (length(a[j])>1 && substr(a[j],1,1)=="0") ||
           a[j]+0>255)
            return 0
    }

    return 1
}

# Extract supported SSH password events
$1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/ &&
$3 ~ /^sshd(-session)?\[[0-9]+\]:$/ &&
($4=="Failed" || $4=="Accepted") &&
$5=="password" && $6=="for" {

    i=7

    if($i=="invalid" && $(i+1)=="user")
        i+=2

    if($(i+1)=="from" &&
       $(i+3)=="port" &&
       valid($(i+2)))
        print $1,$4,$i,$(i+2)

}' < "$log" |

while IFS=$'\t' read -r stamp status account ip; do

    # Convert timestamp to Unix time
    if epoch=$(date -u -d "$stamp" +%s 2>/dev/null); then
        printf '%s\t%s\t%s\t%s\n' \
            "$epoch" "$status" "$account" "$ip"
    fi

done | sort -s -t $'\t' -k1,1n > "$tmp/events.tsv"

if [[ ! -s "$tmp/events.tsv" ]]; then
    echo "No supported SSH events found."
    exit 0
fi

# ==========================================
# 3. TIME WINDOW & THREAT DETECTION
# ==========================================

awk -F '\t' \
-v window="$window" \
-v threshold="$threshold" '

BEGIN {
    OFS="\t"
}

# Remove events outside the time window
function prune(key,now) {

    if(!(key in head))
        return 0

    while(head[key]<=tail[key] &&
          now-times[key,head[key]]>window) {

        delete times[key,head[key]]
        head[key]++
    }

    return tail[key]-head[key]+1
}

# Add new event to the time window
function add(key,now) {

    if(!(key in head))
        head[key]=1

    times[key,++tail[key]]=now

    return prune(key,now)
}

{
    ts=$1
    status=$2
    account=$3
    ip=$4

    pair="pair:" ip "|" account

    if(status=="Failed") {

        total[ip]++

        n=add("ip:" ip,ts)

        add(pair,ts)

        if(n>peak[ip])
            peak[ip]=n

    } else if(status=="Accepted" &&
              prune(pair,ts)>=threshold) {

        success[ip]=1
    }
}

END {

    for(ip in peak) {

        if(peak[ip]>=threshold)
            print ip,peak[ip],total[ip],(success[ip]?1:0)
    }
}

' "$tmp/events.tsv" |
sort -t $'\t' -k2,2nr > "$tmp/candidates.tsv"

# ==========================================
# 4. VIRUSTOTAL FUNCTION
# ==========================================

vt_lookup() {

    local ip=$1
    local response

    case "$mode" in

        offline)
            return 1
            ;;

        mock)
            response=$(jq -ce --arg ip "$ip" \
                '.[$ip] // empty' \
                "$BASE/data/virustotal_mock.json") ||
                return 1
            ;;

        live)
            # Require API key
            [[ -n ${VT_API_KEY:-} ]] || return 1

            # Only query explicitly approved IPs
            grep -Fxq -- "$ip" \
                "$BASE/data/approved_ips.txt" ||
                return 1

            # Reject non-global and multicast IPs
            python3 -c '
import ipaddress,sys
a=ipaddress.ip_address(sys.argv[1])
sys.exit(not (a.is_global and not a.is_multicast))
' "$ip" || return 1

	    # API rate limiting
            echo "[*] Waiting 16 seconds before API request..." >&2
            sleep 16

            # Query VirusTotal
            response=$(
                printf 'x-apikey: %s\n' "$VT_API_KEY" |
                curl -fsS --max-time 20 -H @- \
                "https://www.virustotal.com/api/v3/ip_addresses/$ip"
            ) || return 1
            ;;
    esac

    # Extract threat statistics
    jq -er '
        .data.attributes.last_analysis_stats |
        select(
            (.malicious|type)=="number" and
            (.suspicious|type)=="number"
        ) |
        [.malicious,.suspicious] |
        @tsv
    ' <<< "$response"
}

# ==========================================
# 5. MITRE ATT&CK FUNCTION
# ==========================================

mitre_name() {

    jq -er --arg id "$1" \
        '.[$id].name' \
        "$BASE/data/mitre.json"
}

# ==========================================
# 6. REPORT CONFIGURATION
# ==========================================
# Format a value safely for CSV

csv_escape() {
    local value="$1"
    value="${value//\"/\"\"}"
    printf '"%s"' "$value"
}

echo "===================================="
echo "     SOC LOG & THREAT ANALYZER"
echo "===================================="

printf 'Mode: %s\n' "$mode"
printf 'Threshold: %s\n' "$threshold"
printf 'Time window: %s minutes\n' "$minutes"

printf 'Recognized events: %s\n' \
    "$(wc -l < "$tmp/events.tsv")"

report="$BASE/reports/incidents.csv"
temp_report="$BASE/reports/.incidents.csv.tmp"
csv_rows=0

# Save reports only in synthetic test mode
if [[ "$mode" == mock ]]; then

    mkdir -p "$BASE/reports"

    echo "ip,peak_failed,total_failed,success_after_failures,vt_malicious,vt_suspicious,vt_status,score,risk,mitre_ids" > "$temp_report"
fi

# ==========================================
# 7. RISK SCORING
# ==========================================

# Incident summary counters
total_incidents=0
critical_count=0
high_count=0
medium_count=0
low_count=0
compromise_count=0
vt_unknown_count=0

while IFS=$'\t' read -r ip peak total success; do

    # Log analysis score
    if (( peak >= threshold * 5 )); then
        score=40
    elif (( peak >= threshold * 2 )); then
        score=25
    else
        score=15
    fi

    ids=T1110.001

    echo ""
    echo "------------------------------------"
    printf 'IP: %s\n' "$ip"
    printf 'Peak failed logins: %s\n' "$peak"
    printf 'Total failed logins: %s\n' "$total"

    printf 'MITRE: %s - %s\n' \
        "$ids" "$(mitre_name "$ids")"

    # Successful login detection
    if (( success )); then

        score=$((score + 30))
        ids+=';T1078'

        printf 'MITRE: T1078 - %s (possible abuse)\n' \
            "$(mitre_name T1078)"
    fi

    # VirusTotal threat intelligence
    malicious=NA
    suspicious=NA
    vt_status=unknown

    if stats=$(vt_lookup "$ip"); then

        IFS=$'\t' read -r malicious suspicious <<< "$stats"

        if [[ "$malicious" =~ ^[0-9]{1,4}$ &&
              "$suspicious" =~ ^[0-9]{1,4}$ ]]; then

            vt_status=$mode

            if (( malicious >= 10 )); then
                score=$((score + 30))
            elif (( malicious >= 5 )); then
                score=$((score + 20))
            elif (( malicious >= 1 )); then
                score=$((score + 10))
            fi

        else
            malicious=NA
            suspicious=NA
        fi
    fi

# Classify risk
if (( score >= 80 )); then
    risk=CRITICAL
    color=31
elif (( score >= 60 )); then
    risk=HIGH
    color='38;5;208'
elif (( score >= 30 )); then
    risk=MEDIUM
    color=33
else
    risk=LOW
    color=32
fi

    # Update incident counters
    total_incidents=$((total_incidents + 1))

    case "$risk" in
        CRITICAL)
            critical_count=$((critical_count + 1))
            ;;
        HIGH)
            high_count=$((high_count + 1))
            ;;
        MEDIUM)
            medium_count=$((medium_count + 1))
            ;;
        LOW)
            low_count=$((low_count + 1))
            ;;
    esac

    # Count possible account abuse
    if (( success )); then
        compromise_count=$((compromise_count + 1))
    fi

    # Count unavailable threat intelligence
    if [[ "$vt_status" == unknown ]]; then
        vt_unknown_count=$((vt_unknown_count + 1))
    fi

    # Display results
    printf 'Success after failures: %s\n' "$success"
    printf 'VirusTotal status: %s\n' "$vt_status"
    printf 'Malicious detections: %s\n' "$malicious"
    printf 'Suspicious detections: %s\n' "$suspicious"
    # Display risk with terminal colors
if [[ -t 1 ]]; then
    printf '\033[%smRisk: %s/100 - %s\033[0m\n' \
        "$color" "$score" "$risk"
else
    printf 'Risk: %s/100 - %s\n' "$score" "$risk"
fi

    if [[ "$vt_status" == unknown ]]; then
        echo "Partial score: Threat intelligence unavailable."
    fi

    # Recommended actions
    if (( success )); then
        echo "Action: Investigate successful login and active sessions."
    else
        echo "Action: Review failed logins and source activity."
    fi

    # Export CSV report
    if [[ "$mode" == mock ]]; then

        {
        csv_escape "$ip"; printf ','
        csv_escape "$peak"; printf ','
        csv_escape "$total"; printf ','
        csv_escape "$success"; printf ','
        csv_escape "$malicious"; printf ','
        csv_escape "$suspicious"; printf ','
        csv_escape "$vt_status"; printf ','
        csv_escape "$score"; printf ','
        csv_escape "$risk"; printf ','
        csv_escape "$ids"; printf '\n'
    } >> "$temp_report"
            
    ((csv_rows+=1))
fi

done < "$tmp/candidates.tsv"
# Kontrollera att den temporära CSV-rapporten finns och inte är tom
if [[ "$mode" == mock ]]; then
    if [[ ! -s "$temp_report" ]]; then
        echo "ERROR: CSV report generation failed!" >&2
        exit 1
    fi
fi
# Verify that all expected CSV rows were written
if [[ "$mode" == mock ]]; then
    expected_rows=$((csv_rows + 1))
    actual_rows=$(wc -l < "$temp_report")

    if [[ "$actual_rows" -ne "$expected_rows" ]]; then
        echo "ERROR: CSV report has an unexpected number of rows!" >&2
        exit 1
    fi
fi
# Ersätt den gamla rapporten först när den nya är färdig
if [[ "$mode" == mock ]]; then
    if ! mv -f -- "$temp_report" "$report"; then
        echo "ERROR: Could not replace the CSV report!" >&2
        exit 1
    fi
fi

# ==========================================
# 8. COMPLETION
# ==========================================

if [[ ! -s "$tmp/candidates.tsv" ]]; then
    echo "No IP reached threshold."
fi

# ==========================================
# INCIDENT SUMMARY
# ==========================================

echo ""
echo "===================================="
echo "          INCIDENT SUMMARY"
echo "===================================="

printf 'Analyzed events:          %s\n' \
    "$(wc -l < "$tmp/events.tsv")"

printf 'Flagged IP addresses:     %s\n' "$total_incidents"
printf 'Possible account abuse:   %s\n' "$compromise_count"

echo "------------------------------------"

if [[ -t 1 ]]; then
    printf '\033[31mCRITICAL: %s\033[0m\n' "$critical_count"
    printf '\033[38;5;208mHIGH:     %s\033[0m\n' "$high_count"
    printf '\033[33mMEDIUM:   %s\033[0m\n' "$medium_count"
    printf '\033[32mLOW:      %s\033[0m\n' "$low_count"
else
    printf 'CRITICAL: %s\n' "$critical_count"
    printf 'HIGH:     %s\n' "$high_count"
    printf 'MEDIUM:   %s\n' "$medium_count"
    printf 'LOW:      %s\n' "$low_count"
fi

echo "------------------------------------"

printf 'VirusTotal unavailable:   %s\n' "$vt_unknown_count"

echo ""
echo "===================================="
echo "         Analysis completed"
echo "===================================="

if [[ "$mode" == mock ]]; then
    printf 'Report saved: %s\n' "$report"
fi
