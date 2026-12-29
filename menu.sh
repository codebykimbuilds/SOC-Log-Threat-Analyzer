#!/bin/bash

# SOC Log & Threat Analyzer - Interactive Menu
# Author: Kim Källström
# Applied Script - CS26

BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

# ==========================================
# 1. DISPLAY MENU
# ==========================================

show_menu() {

    echo ""
    echo "===================================="
    echo "     SOC LOG & THREAT ANALYZER"
    echo "===================================="
    echo ""
    echo "[1] Run Mock Analysis"
    echo "[2] Run Offline Analysis"
    echo "[3] Run Live VirusTotal Demo"
    echo "[4] Custom Analysis"
    echo "[5] View Incident Report"
    echo "[6] Help"
    echo "[0] Exit"
    echo ""
}

# ==========================================
# 2. RUN ANALYSIS
# ==========================================

run_analysis() {

    if [[ "$4" == live && -z ${VT_API_KEY:-} ]]; then
        echo "Error: VirusTotal API key is not loaded."
        return 1
    fi

    if ! bash "$BASE/analyzer.sh" "$@"; then
        echo "Error: Analysis failed."
        return 1
    fi
}

# ==========================================
# LIVE DEMO VALIDATION
# ==========================================

run_live_demo() {

    local log="$BASE/data/live-demo.log"

    while true; do

        if [[ ! -e "$log" ]]; then
            echo "Error: Log file not found: $log"

        elif [[ ! -f "$log" ]]; then
            echo "Error: Not a regular file: $log"

        elif [[ ! -r "$log" ]]; then
            echo "Error: Cannot read log file: $log"

        else
            run_analysis "$log" 10 5 live
            return $?
        fi

        read -rp "Enter another approved log file (Enter to cancel): " log || return 1

        [[ -z "$log" ]] && return 0

    done
}

# ==========================================
# 3. CUSTOM ANALYSIS
# ==========================================

custom_analysis() {

    echo ""
    echo "--- Custom Analysis ---"

    read -rp "Log file [data/auth.log]: " log || return
    read -rp "Failed login threshold [10]: " threshold || return
    read -rp "Time window in minutes [5]: " minutes || return
    read -rp "Mode (mock/offline/live) [offline]: " mode || return

    log=${log:-"$BASE/data/auth.log"}
    threshold=${threshold:-10}
    minutes=${minutes:-5}
    mode=${mode:-offline}

    run_analysis "$log" "$threshold" "$minutes" "$mode"
}

# ==========================================
# 4. VIEW INCIDENT REPORT
# ==========================================

view_report() {

    report="$BASE/reports/incidents.csv"

    if [[ -f "$report" ]]; then

        echo ""
        echo "--- Latest Mock Incident Report ---"

        if command -v column >/dev/null 2>&1; then
            column -s ',' -t "$report"
        else
            cat "$report"
        fi

    else
        echo "No incident report found."
        echo "Run a mock analysis first."
    fi
}

# ==========================================
# 5. HELP
# ==========================================

show_help() {

    echo ""
    echo "===================================="
    echo "                HELP"
    echo "===================================="
    echo ""
    echo "Mock: Simulated threat intelligence."
    echo "Offline: Local log analysis only."
    echo "Live: Real VirusTotal API requests."
    echo ""
    echo "Threshold: Minimum failed logins."
    echo "Time window: Detection period in minutes."
    echo ""
    echo "MITRE T1110.001: Password Guessing."
    echo "MITRE T1078: Valid Accounts."
    echo ""
    echo "Use mock mode with synthetic logs only."
    echo "Live mode requires VT_API_KEY."
    echo "Only approved public IPs are queried."
}

# ==========================================
# 6. MAIN MENU LOOP
# ==========================================

while true; do

    show_menu

    read -rp "Select an option: " choice || break

    case "$choice" in

        1)
            run_analysis "$BASE/data/auth.log" 10 5 mock
            ;;

        2)
            run_analysis "$BASE/data/auth.log" 10 5 offline
            ;;

        3)
            run_live_demo
            ;;

        4)
            custom_analysis
            ;;

        5)
            view_report
            ;;

        6)
            show_help
            ;;

        0)
            echo "Exiting SOC Log & Threat Analyzer."
            break
            ;;

        *)
            echo "Invalid option. Please try again."
            ;;

    esac

    echo ""
    read -rp "Press Enter to continue..." || break

done
