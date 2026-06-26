#!/bin/bash

# ==========================================
# Color Definitions
# ==========================================
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# ==========================================
# Banner & Initialization
# ==========================================
echo -e "${GREEN}---------------------------------------------${NC}"
echo -e "${GREEN}  _____  ___      ___  _____  ________  ___  ___  ________ ___  ___        ___     ${NC}"
echo -e "${GREEN} / __  \|\  \    /  /|/ __  \|\   __  \|\  \|\  \|\  _____\\  \|\  \      |\  \    ${NC}"
echo -e "${GREEN}|\/_|\  \ \  \  /  / /\/_|\  \ \  \|\  \ \  \\\  \ \  \__/\ \  \\\  \     \ \  \   ${NC}"
echo -e "${GREEN}\|/ \ \  \ \  \/  / /\|/ \ \  \ \   __  \ \   __  \ \   __\\ \  \\\  \  __ \ \  \  ${NC}"
echo -e "${GREEN}     \ \  \ \    / /      \ \  \ \  \ \  \ \  \ \  \ \  \_| \ \  \\\  \|\  \\_\  \ ${NC}"
echo -e "${GREEN}      \ \__\ \__/ /        \ \__\ \__\ \__\ \__\ \__\ \__\   \ \_______\ \________\ ${NC}"
echo -e "${GREEN}       \|__|\|__|/          \|__|\|__|\|__|\|__|\|__|\|__|    \|_______|\|________|${NC}"
echo -e "${GREEN}---------------------------------------------${NC}"
echo -e "${BLUE}       Advanced Pro Subdomain Enumeration Script${NC}"
echo

# Check for jq (Required for free API parsing)
if ! command -v jq &> /dev/null; then
    echo -e "${RED}[!] Warning: 'jq' is not installed. Free API queries will fail.${NC}"
    echo -e "${RED}    Install it using: sudo apt install jq (Debian/Ubuntu) or brew install jq (macOS)${NC}"
    echo
fi

# ==========================================
# Help & Usage
# ==========================================
if [ "$1" == "-h" ]; then
    echo -e "${YELLOW}Usage:${NC}"
    echo -e "  ${GREEN}subdomain domain.com${NC}"
    echo -e "  ${GREEN}subdomain target.txt${NC}"
    echo -e "  ${GREEN}subdomain domain.com target.txt list2.txt${NC}"
    echo
    echo -e "${BLUE}This script automates the enumeration of subdomains, domains, and other resources.${NC}"
    echo -e "It uses various tools and free APIs to gather subdomains and store the results in the 'results' directory."
    echo
    echo -e "${YELLOW}Options:${NC}"
    echo -e "  ${GREEN}domain.com${NC}           : A single domain to enumerate."
    echo -e "  ${GREEN}target.txt${NC}           : A file containing a list of domains to enumerate."
    echo -e "  ${GREEN}domain.com target.txt${NC}: A single domain followed by a file with additional domains."
    exit 0
fi

if [ $# -lt 1 ]; then
    echo -e "${RED}Usage:${NC}"
    echo -e "  ${GREEN}auto_enum domain.com${NC}"
    echo -e "  ${GREEN}auto_enum target.txt${NC}"
    echo -e "  ${GREEN}auto_enum domain.com target.txt list2.txt${NC}"
    exit 1
fi

mkdir -p results

# ==========================================
# Core Processing Function
# ==========================================
process_domain() {
    domain="$1"

    echo -e "${BLUE}=================================${NC}"
    echo -e "${GREEN} Enumerating: $domain${NC}"
    echo -e "${BLUE}=================================${NC}"

    outdir="results/$domain"
    mkdir -p "$outdir"

    # --- Standard Tools ---
    echo -e "${BLUE}[+] Running Sublist3r...${NC}"
    sublist3r -d "$domain" -o "$outdir/sub1.txt" 2>/dev/null
    
    echo -e "${BLUE}[+] Running Subfinder (All sources)...${NC}"
    subfinder -d "$domain" -all -silent -o "$outdir/sub2.txt" 2>/dev/null
    
    echo -e "${BLUE}[+] Running Shodanx...${NC}"
    shodanx subdomain -d "$domain" -o "$outdir/sub3.txt" 2>/dev/null

    echo -e "${BLUE}[+] Running Amass (Passive)...${NC}"
    amass enum -passive -d "$domain" -o "$outdir/sub4.txt" 2>/dev/null
    
    echo -e "${BLUE}[+] Running Assetfinder...${NC}"
    assetfinder --subs-only "$domain" > "$outdir/sub5.txt" 2>/dev/null
    
    echo -e "${BLUE}[+] Running Chaos...${NC}"
    chaos -d "$domain" -silent > "$outdir/sub6.txt" 2>/dev/null
    
    echo -e "${BLUE}[+] Running Findomain...${NC}"
    findomain -t "$domain" -q > "$outdir/sub7.txt" 2>/dev/null

    # --- Verified Working Free Web APIs (No API Key Required) ---
    
    echo -e "${BLUE}[+] Querying crt.sh (Certificate Transparency)...${NC}"
    curl -sL --max-time 30 "https://crt.sh/?q=${domain}&output=json" 2>/dev/null | jq -r '.[].name_value' 2>/dev/null | sed 's/\*\.//g' | grep "\.$domain$\|^$domain$" | sort -u > "$outdir/sub_crt.txt"

    echo -e "${BLUE}[+] Querying HackerTarget...${NC}"
    curl -s --max-time 30 "https://api.hackertarget.com/hostsearch/?q=$domain" 2>/dev/null | cut -d',' -f1 | grep "\.$domain$\|^$domain$" | sort -u > "$outdir/sub_hackertarget.txt"

    echo -e "${BLUE}[+] Querying certspotter.com...${NC}"
    curl -s --max-time 30 "https://api.certspotter.com/v1/issuances?domain=${domain}&include_subdomains=true&expand=dns_names" 2>/dev/null | jq -r '.[].dns_names[]' 2>/dev/null | grep "\.$domain$\|^$domain$" | sed 's/\*\.//g' | sort -u > "$outdir/sub_certspotter.txt"

    # --- Advanced Pro Tools ---
    echo -e "${BLUE}[+] Fetching historical URLs (gau)...${NC}"
    gau --subs "$domain" 2>/dev/null | awk -F/ '{print $3}' | grep "\.$domain$\|^$domain$" | sort -u > "$outdir/sub_gau.txt"

    # Combine all intermediate results
    cat "$outdir"/sub*.txt 2>/dev/null | grep -v "^$" | sort -u > "$outdir/combined.txt"
    
    # Advanced DNS Resolution & Wildcard Filtering using dnsx (if available)
    if command -v dnsx &> /dev/null; then
        echo -e "${BLUE}[+] Advanced DNS resolution and wildcard filtering (dnsx)...${NC}"
        dnsx -silent -l "$outdir/combined.txt" -o "$outdir/dnsx_out.txt" 2>/dev/null
        mv "$outdir/dnsx_out.txt" "$outdir/final.txt"
    else
        mv "$outdir/combined.txt" "$outdir/final.txt"
    fi

    echo -e "${GREEN}[+] Removing intermediate sub files...${NC}"
    rm "$outdir"/sub*.txt "$outdir/combined.txt" 2>/dev/null

    echo -e "${BLUE}[+] Checking alive hosts (httpx)...${NC}"
    httpx -silent -threads 100 -status-code -follow-redirects \
    < "$outdir/final.txt" 2>/dev/null | grep -E "^[^#].* [2-5][0-9][0-9]" | cut -d " " -f 1 > "$outdir/alive.txt"

    echo -e "${GREEN}[+] Total unique subdomains:${NC} $(wc -l < "$outdir/final.txt" 2>/dev/null || echo 0)"
    echo -e "${GREEN}[+] Total alive hosts:${NC} $(wc -l < "$outdir/alive.txt" 2>/dev/null || echo 0)"

    # Append to global results
    cat "$outdir/final.txt" >> "results/final.txt" 2>/dev/null
    cat "$outdir/alive.txt" >> "results/alive.txt" 2>/dev/null
    
    # Clean up domain specific folder
    rm -rf "$outdir"
    echo -e "${GREEN}[+] Done for $domain${NC}"
    echo ""
}

# ==========================================
# Main Execution Loop
# ==========================================
for input in "$@"; do
    # If input is a file → read domains from file
    if [ -f "$input" ]; then
        while IFS= read -r domain || [[ -n "$domain" ]]; do
            [[ -z "$domain" ]] && continue
            process_domain "$domain"
        done < "$input"
    # Otherwise treat as domain
    else
        process_domain "$input"
    fi
done

echo -e "${GREEN}=====================================${NC}"
echo -e "${GREEN} ALL ENUMERATION COMPLETED${NC}"
echo -e "${GREEN} Results stored in ./results folder${NC}"
echo -e "${GREEN}=====================================${NC}"
