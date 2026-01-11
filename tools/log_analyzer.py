#!/usr/bin/env python3
"""
Mini-SIEM: parse a /var/log/secure-like log sample and print a short security summary

Events:

- SSH Accepted publickey
- SSH invalid user probes
- SSH failed publickey attempts
- sudo commands
- useradd/userdel

"""

import argparse
import re
from collections import Counter, defaultdict

# --- Regular  expressions for identifying different event types ---

# Successful SSH login w/publickey
RE_ACCEPT = re.compile(r"Accepted publickey for (\S+) from (\S+)")

# SSH attempt with non-existing user
RE_INVALID = re.compile(r"Invalid user (\S+) from (\S+)")

# Failed SSH login using publickey auth
RE_FAILED = re.compile(r"Failed publickey for (?:invalid user )?(\S+) from (\S+)")

# sudo-privileged command
RE_SUDO = re.compile(r"sudo:\s+(\S+)\s*:.*COMMAND=(.+)$")

# User account creation
RE_USERADD = re.compile(r"useradd.*name=([a-zA-Z0-9._-]+)")

# User account deletion
RE_USERDEL = re.compile(r"userdel.*delete user '([a-zA-Z0-9._-]+)'")

def analyze_log(path: str) -> dict:

	"""
	Reads the log file and extracts relevant events.

	Returns dictionary with:
		- counts: number of each event type
		- ip_counts: events per source IP
		- user_counts: events per user
		- sudo_cmds: which sudo commands executed
		- failed_by_ip: failed SSH attempts grouped by IP
		- invalid_by_ip: invalid-user SSH attempts grouped by IP
	"""

	# Counter = dictionary for counting occurrences
	counts = Counter()
	ip_counts = Counter()
	user_counts = Counter()
	sudo_cmds = Counter()

	# For detecting anomalies: count failed/invalid attempts per IP
	failed_by_ip = defaultdict(int)
	invalid_by_ip = defaultdict(int)

	# Open log file and process it line/line
	with open(path, "r", encoding="utf-8", errors="replace") as f:

		for line in f:

			line = line.rstrip("\n")

			# 1) Successful SSH login
			m = RE_ACCEPT.search(line)

			if m:
				user, ip = m.group(1), m.group(2)
				counts["ssh_accept"] += 1
				user_counts[user] += 1
				ip_counts[ip] += 1
				continue

			# 2) Invalid user SSH attempt
			m = RE_INVALID.search(line)

			if m:
				user, ip = m.group(1), m.group(2)
				counts["ssh_invalid_user"] += 1
				user_counts[user] += 1
				ip_counts[ip] += 1
				invalid_by_ip[ip] += 1
				continue

			# 3) failed SSH publickey auth
			m = RE_FAILED.search(line)

			if m:
				user, ip = m.group(1), m.group(2)
				counts["ssh_failed_pubkey"] += 1
				user_counts[user] += 1
				ip_counts[ip] += 1
				failed_by_ip[ip] += 1
				continue
			# 4) sudo command (privileged operation)
			m = RE_SUDO.search(line)

			if m:
				user, cmd = m.group(1), m.group(2)
				counts["sudo_command"] += 1
				user_counts[user] += 1
				sudo_cmds[cmd] += 1
				continue

			# 5) User account creation
			m = RE_USERADD.search(line)

			if m:
				counts["user_created"] += 1
				user_counts[m.group(1)] += 1
				continue

			# 6) User account deletion
			m = RE_USERDEL.search(line)

			if m:
				counts["user_deleted"] += 1
				user_counts[m.group(1)] += 1
				continue

	# Return collected statistics
	return {
		"counts": counts,
		"ip_counts": ip_counts,
		"user_counts": user_counts,
		"sudo_cmds": sudo_cmds,
		"failed_by_ip": failed_by_ip,
		"invalid_by_ip": invalid_by_ip
	}


def print_report(data: dict, fail_threshold: int) -> None:

	"""
	Prints an easily readable SIEM-style report and anomaly signals.
	"""

	counts = data["counts"]
	ip_counts = data["ip_counts"]
	user_counts = data["user_counts"]
	sudo_cmds = data["sudo_cmds"]
	failed_by_ip = data["failed_by_ip"]
	invalid_by_ip = data["invalid_by_ip"]

	print("=== Mini-SIEM report ===")
	print(f"Total parsed events: {sum(counts.values())}\n")

	# Show event types and their counts
	print("Event types:")
	for k, v in counts.most_common():
		print(f"  - {k}: {v}")

	# Show most common source IP's
	print("\nTop source IPs:")
	for ip, c in ip_counts.most_common(5):
		print(f"  - {ip}: {c}")

	if not ip_counts:
		print("  (none)")

	# Show most common users
	print("\nTop users:")
	for u, c in user_counts.most_common(5):
		print(f"  - {u}: {c}")

	if not user_counts:
		print("  (none)")

	# Show most common sudo cmds
	print("\nTop sudo commands:")
	for cmd, c in sudo_cmds.most_common(5):
		print(f"  - {c}x {cmd}")
	if not sudo_cmds:
		print("  (none)")

	# --- Very simple anomaly detection rules ---
	print("\nSignals / anomalies:")
	any_signal = False

	# Rule 1 - many failed SSH attempts from same IP
	for ip, c in sorted(failed_by_ip.items(), key=lambda x: x[1], reverse=True):
		if c >= fail_threshold:
			print(f"  - {c} failed SSH publickey attempts from {ip} (>= {fail_threshold})")
			any_signal = True

	# Rule 2 - many invalid user probes from same IP
	for ip, c in sorted(invalid_by_ip.items(), key=lambda x: x[1], reverse=True):
		if c >= max(3, fail_threshold):
			print(f"  - {c} invalid-user probes from {ip}")
			any_signal=True

	# Rule 3: user account creation or deletion occurred
	if counts.get("user_created", 0) or counts.get("user_deleted", 0):
		print("  - user lifecycle events observed (useradd/userdel) -> verify authorization")
		any_signal = True

	if not any_signal:
		print("  (none)")

def main() -> int:
	"""
	CLI:
		- --log : path to the log file
		- --fail-threshold : how many failed attempts trigger a signal
	"""

	ap = argparse.ArgumentParser()
	ap.add_argument("--log", required=True, help="Path to log file (e.g., sample_logs/secure.sample)")
	ap.add_argument("--fail-threshold", type=int, default=3, help="Threshold for failed SSH attempts signal")
	args = ap.parse_args()

	# Analyze log file
	data = analyze_log(args.log)

	# Print report
	print_report(data, fail_threshold=args.fail_threshold)
	return 0

if __name__ == "__main__":
	raise SystemExit(main())


