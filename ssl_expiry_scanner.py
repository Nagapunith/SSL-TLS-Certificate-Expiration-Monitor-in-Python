#!/usr/bin/env python3

import ssl
import socket
import datetime
import sys
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed

def parse_host(host_entry):
    host_entry = host_entry.strip()
    if ':' in host_entry:
        hostname, port = host_entry.rsplit(':', 1)
        return hostname.strip(), int(port.strip())
    return host_entry.strip(), 443

def get_ssl_expiry(hostname, port=443, timeout=10):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert['notAfter']
                expiry_date = datetime.datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
                days_remaining = (expiry_date - datetime.datetime.now()).days
                return expiry_date.strftime('%Y-%m-%d %H:%M:%S'), days_remaining, None
    except ssl.SSLError as e:
        return None, None, f"SSL Error: {str(e)}"
    except socket.timeout:
        return None, None, "Connection timeout"
    except socket.gaierror:
        return None, None, "DNS resolution failed"
    except Exception as e:
        return None, None, f"Error: {str(e)}"

def scan_host(host_entry):
    hostname, port = parse_host(host_entry)
    expiry_date, days_remaining, error = get_ssl_expiry(hostname, port)
    
    result = {
        'host': host_entry,
        'hostname': hostname,
        'port': port,
        'expiry_date': expiry_date,
        'days_remaining': days_remaining,
        'status': 'OK' if days_remaining is not None else 'ERROR',
        'error': error
    }
    
    # Alert logic with console output
    if days_remaining is not None:
        if days_remaining <= 30:
            result['alert'] = 'CRITICAL - EXPIRES SOON'
            print(f"🚨 ALERT: {hostname}:{port} expires in {days_remaining} days ({expiry_date})")
        elif days_remaining <= 60:
            result['alert'] = 'WARNING - Expires within 60 days'
            print(f"⚠️  WARNING: {hostname}:{port} expires in {days_remaining} days ({expiry_date})")
        else:
            result['alert'] = 'OK'
            print(f"✅ {hostname}:{port} - {days_remaining} days remaining")
    else:
        result['alert'] = 'ERROR'
        print(f"❌ {hostname}:{port} - {error}")
    
    return result

def get_hosts_file(filename):
    try:
        with open(filename, 'r') as f:
            hosts = [line.strip() for line in f if line.strip()]
        print(f"📁 Loaded {len(hosts)} hosts from '{filename}'")
        return hosts
    except FileNotFoundError:
        print(f"❌ Error: File '{filename}' not found.")
        sys.exit(1)

def get_hosts_interactive():
    print("\n" + "="*60)
    print("INTERACTIVE MODE")
    print("="*60)
    print("Enter hostnames (one per line):")
    print("  - Format: hostname or hostname:port")
    print("  - Examples: google.com, github.com:8443")
    print("  - Press ENTER on a BLANK LINE to finish")
    print("="*60)
    
    hosts = []
    print("\n> ", end='', flush=True)
    
    while True:
        try:
            line = input().strip()
            if not line:  # Blank line = finish
                break
            hosts.append(line)
            print("> ", end='', flush=True)
        except (EOFError, KeyboardInterrupt):
            print("\n👋 Exiting interactive mode.")
            break
    
    if not hosts:
        print("❌ No hosts entered.")
        sys.exit(1)
    
    print(f"\n📋 Added {len(hosts)} hosts:")
    for i, host in enumerate(hosts, 1):
        print(f"   {i}. {host}")
    print()
    return hosts

def main():
    print("🔍 SSL Certificate Expiry Scanner")
    print("-" * 50)
    
    # Input handling
    if len(sys.argv) > 1:
        hosts = get_hosts_file(sys.argv[1])
    else:
        hosts = get_hosts_interactive()
    
    print(f"🚀 Starting scan of {len(hosts)} hosts...\n")
    
    # Parallel scanning
    results = []
    max_workers = min(50, len(hosts))
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_host = {executor.submit(scan_host, host): host for host in hosts}
        for future in as_completed(future_to_host):
            result = future.result()
            results.append(result)

    # CSV Export
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    csv_filename = f"ssl_expiry_scan_{timestamp}.csv"
    
    with open(csv_filename, 'w', newline='', encoding='utf-8') as csvfile:
        fieldnames = ['host', 'hostname', 'port', 'expiry_date', 'days_remaining', 
                     'status', 'alert', 'error']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    
    print(f"\n📊 Scan complete! Results saved to: {csv_filename}")
    
    # Summary Statistics
    total = len(results)
    critical = len([r for r in results if r.get('days_remaining') is not None and r['days_remaining'] <= 30])
    warnings = len([r for r in results if r.get('days_remaining') is not None and 30 < r['days_remaining'] <= 60])
    healthy = len([r for r in results if r.get('days_remaining') is not None and r['days_remaining'] > 60])
    errors = total - (critical + warnings + healthy)
    
    print("\n📈 SUMMARY:")
    print(f"   ┌{'─'*48}┐")
    print(f"   │ Total: {total:>39} │")
    print(f"   │ Critical (<30d): {critical:>28} 🚨 │")
    print(f"   │ Warnings (30-60d): {warnings:>23} ⚠️  │")
    print(f"   │ Healthy (>60d): {healthy:>29} ✅ │")
    print(f"   │ Errors: {errors:>37} ❌ │")
    print(f"   └{'─'*48}┘")

if __name__ == "__main__":
    main()