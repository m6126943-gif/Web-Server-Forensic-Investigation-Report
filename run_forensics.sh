#!/bin/bash

# Web Server Log Forensics & Attack Detection Runner Script

echo -e "\n======================================================="
echo -e "       Guardian Web Forensics - Automated Runner       "
echo -e "=======================================================\n"

echo "[*] Step 1: Generating Malicious Traffic Logs..."
python3 attack_simulator.py
if [ $? -ne 0 ]; then
    echo "[!] Error running attack simulator."
    exit 1
fi

echo -e "\n[*] Step 2: Running Initial Forensic Analyzer Sweep..."
python3 forensic_analyzer.py -w logs/access.log -a /home/noah/Downloads/DeliverEats-main/storage/logs/laravel.log
if [ $? -ne 0 ]; then
    echo "[!] Error running forensic analyzer."
    exit 1
fi

echo -e "\n[*] Step 3: Launching Visual Studio Code..."
if command -v code &> /dev/null; then
    code .
    echo "[+] VS Code opened successfully."
else
    echo "[WARNING] 'code' command not found. Please open the project in your IDE manually."
fi

echo -e "\n[*] Step 4: Starting Live SOC Monitoring Services..."
echo "[+] Launching Real-Time Forensic Monitor..."

# Start live monitoring engine in the background, allowing stdout to stream to terminal
python3 forensic_analyzer.py -w logs/access.log -a /home/noah/Downloads/DeliverEats-main/storage/logs/laravel.log --live &
MONITOR_PID=$!

echo "[+] Starting Dashboard Web Server at: http://localhost:8000/dashboard.html"

# Start Python HTTP server in the background
python3 -m http.server 8000 > /dev/null 2>&1 &
SERVER_PID=$!

# Give them a second to start up
sleep 1.5

# Try to open the browser automatically
if command -v xdg-open &> /dev/null; then
    xdg-open "http://localhost:8000/dashboard.html"
elif command -v google-chrome &> /dev/null; then
    google-chrome "http://localhost:8000/dashboard.html"
else
    echo "[!] Could not detect browser. Please open the link manually."
fi

echo -e "\n======================================================="
echo -e "  SOC ACTIVE. Monitoring DeliverEats Logs in REAL TIME."
echo -e "  Check Dashboard for auto-refreshing metrics!"
echo -e "  To stop services, run: kill $MONITOR_PID $SERVER_PID"
echo -e "=======================================================\n"
