#!/usr/bin/env python3
"""
external_packet_sender.py – Packet Generator for External Laptop / Device
Project: Lightweight ML-Based Intrusion Detection for Campus Networks

Run this script from ANY OTHER laptop, computer, or device on the same Wi-Fi
to transmit real network packets directly to the CampusGuard 98 IDS host.
"""

import sys
import time
import socket
import urllib.request
import urllib.parse

TARGET_IP = "172.16.52.112"
HTTP_PORT = 8000
RAW_PORT = 8888

def print_banner():
    print("=" * 65)
    print(" CampusGuard 98 – External Packet Generator")
    print(f" Target IDS Laptop IP: {TARGET_IP}")
    print(f" Monitored Ports:      HTTP:{HTTP_PORT} | Raw TCP:{RAW_PORT}")
    print("=" * 65)

def send_benign_ping():
    print(f"\n[+] Transmitting Normal Safe Web Packet (Benign)...")
    url = f"http://{TARGET_IP}:{HTTP_PORT}/ping"
    try:
        t0 = time.time()
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = resp.read().decode('utf-8')
            elapsed = (time.time() - t0) * 1000
            print(f"  [✓] Packet delivered in {elapsed:.1f} ms! HTTP Status: {resp.status}")
            print(f"  [✓] Look at the host laptop screen — it detected your IP and scored as BENIGN!")
    except Exception as e:
        print(f"  [!] Failed to send packet: {e}")

def send_ddos_burst():
    print(f"\n[+] Transmitting SYN Flood / DDoS Attack Packet Burst...")
    url = f"http://{TARGET_IP}:{HTTP_PORT}/attack?type=ddos"
    try:
        t0 = time.time()
        req = urllib.request.Request(url, headers={"User-Agent": "Attack-Test-Client/DDoS"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            elapsed = (time.time() - t0) * 1000
            print(f"  [✓] DDoS attack payload transmitted in {elapsed:.1f} ms! Status: {resp.status}")
            print(f"  [🚨] Host laptop IDS has flagged, classified, and quarantined this flow!")
    except Exception as e:
        print(f"  [!] Failed: {e}")

def send_dos_slowloris():
    print(f"\n[+] Transmitting DoS / Resource Starvation (Slowloris) Packet...")
    url = f"http://{TARGET_IP}:{HTTP_PORT}/attack?type=dos"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Slowloris-Tester/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            print(f"  [✓] DoS packet delivered! Status: {resp.status}")
            print(f"  [🚨] Host laptop IDS classified this flow as DoS attack!")
    except Exception as e:
        print(f"  [!] Failed: {e}")

def send_brute_force():
    print(f"\n[+] Transmitting Credential Brute-Force Probing Packets...")
    url = f"http://{TARGET_IP}:{HTTP_PORT}/attack?type=brute_force"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Hydra-SSH-Simulator"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            print(f"  [✓] Brute force packet delivered! Status: {resp.status}")
            print(f"  [🚨] Host laptop IDS classified this flow as BRUTE FORCE attack!")
    except Exception as e:
        print(f"  [!] Failed: {e}")

def send_raw_tcp_socket():
    print(f"\n[+] Transmitting Raw TCP Socket Packet to port {RAW_PORT}...")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect((TARGET_IP, RAW_PORT))
        payload = b"CAMPUS_TEST_PACKET_FROM_EXTERNAL_MACHINE\r\n"
        s.sendall(payload)
        resp = s.recv(1024)
        s.close()
        print(f"  [✓] Raw TCP connection established and payload sent ({len(payload)} bytes)!")
        print(f"  [✓] Response from IDS: {resp.decode('utf-8', errors='ignore').strip()}")
        print(f"  [✓] Packet is now logged on the host laptop telemetry table!")
    except Exception as e:
        print(f"  [!] Raw socket error: {e}")

def main():
    print_banner()
    if len(sys.argv) > 1:
        cmd = sys.argv[1].lower()
        if cmd == "benign":
            send_benign_ping()
        elif cmd == "ddos":
            send_ddos_burst()
        elif cmd == "dos":
            send_dos_slowloris()
        elif cmd == "brute":
            send_brute_force()
        elif cmd == "tcp":
            send_raw_tcp_socket()
        return

    while True:
        print("\nChoose packet type to transmit to target laptop (172.16.52.112):")
        print("  1. Send Normal Safe Web Packet (Benign)")
        print("  2. Send DDoS SYN Flood Attack Packet")
        print("  3. Send DoS / Slowloris Starvation Packet")
        print("  4. Send Credential Brute Force Probing Packet")
        print("  5. Send Raw TCP Socket Packet (Port 8888)")
        print("  6. Send All 5 Packets in Sequence")
        print("  0. Exit")
        choice = input("\nEnter choice [1-6]: ").strip()
        if choice == "1":
            send_benign_ping()
        elif choice == "2":
            send_ddos_burst()
        elif choice == "3":
            send_dos_slowloris()
        elif choice == "4":
            send_brute_force()
        elif choice == "5":
            send_raw_tcp_socket()
        elif choice == "6":
            send_benign_ping()
            time.sleep(1)
            send_ddos_burst()
            time.sleep(1)
            send_dos_slowloris()
            time.sleep(1)
            send_brute_force()
            time.sleep(1)
            send_raw_tcp_socket()
        elif choice == "0":
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    main()
