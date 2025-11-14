#!/bin/bash

TARGET="$1"

if [ -z "$TARGET" ]; then
    echo "Usage: $0 <IP-or-domain>"
    exit 1
fi

echo "=== Honeypot Detection Script ==="
echo "Target: $TARGET"
echo ""

# 1. Ping TTL fingerprinting
echo "[+] Checking TTL values..."
TTL=$(ping -c 1 "$TARGET" 2>/dev/null | grep ttl= | awk -F "ttl=" '{print $2}' | awk '{print $1}')
if [ -z "$TTL" ]; then 
    echo " - No ping response. (Possible firewall or honeypot)"
else
    echo " - TTL: $TTL"
    if [ "$TTL" -lt 50 ]; then
        echo "   Suspicious TTL (very low) → possible honeypot."
    fi
fi

echo ""

# 2. Banner grabbing
echo "[+] Grabbing service banners..."
for PORT in 22 23 80 443 21 25 3306 3389; do
    timeout 3 bash -c "echo > /dev/tcp/$TARGET/$PORT" 2>/dev/null
    if [ $? -eq 0 ]; then
        echo " - Port $PORT open"
        BANNER=$(echo "" | timeout 3 nc -nv "$TARGET" "$PORT" 2>/dev/null)
        if [ -n "$BANNER" ]; then
            echo "   Banner: $BANNER"
        else
            echo "   Empty or generic banner → possible honeypot."
        fi
    fi
done

echo ""

# 3. Response timing behavior
echo "[+] Testing response timing consistency..."
TIMES=()
for i in {1..5}; do
    START=$(date +%s%N)
    timeout 3 bash -c "echo > /dev/tcp/$TARGET/80" 2>/dev/null
    END=$(date +%s%N)
    DIFF=$(( (END - START)/1000000 ))
    TIMES+=($DIFF)
done

echo " - Timings (ms): ${TIMES[@]}"

# Check for identical timings (non-human system)
UNIQUE=$(printf "%s\n" "${TIMES[@]}" | sort -u | wc -l)
if [ "$UNIQUE" -lt 3 ]; then
    echo "   Too consistent → strong honeypot indicator!"
fi

echo ""

# 4. Fake OS fingerprinting
echo "[+] Running light OS fingerprint detection..."
OS=$(nmap -O --osscan-limit --max-os-tries 1 "$TARGET" 2>/dev/null | grep "OS details")
if [ -z "$OS" ]; then
    echo " - No reliable OS fingerprint (common in honeypots)"
else
    echo " - $OS"
fi

echo ""

# 5. Check for too many open ports
echo "[+] Checking port density..."
OPEN=$(nmap -p- --min-rate=500 "$TARGET" 2>/dev/null | grep "open" | wc -l)
echo " - Open ports: $OPEN"
if [ "$OPEN" -gt 20 ]; then
    echo "   Unnaturally high number of open ports → likely honeypot."
fi

echo ""
echo "=== Scan Finished ==="
