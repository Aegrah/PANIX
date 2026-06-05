revert_snmp() {
	usage_revert_snmp() {
		echo "Usage: ./panix.sh --revert snmp"
		echo "Reverts any changes made by the setup_snmp module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Restore snmpd.conf from backup (preferred)
	# ================================================================
	#
	# The setup module modifies snmpd.conf in multiple places:
	#   - Adds extend directive (PANIX_SNMP_START/END block)
	#   - May comment out agentAddress (PANIX_ORIGINAL_AGENT)
	#   - May add a new agentAddress line
	#   - May add a view line for extend OIDs
	#
	# Restoring from backup is cleanest and handles all of these.

	for snmpd_conf in /etc/snmp/snmpd.conf /etc/snmpd.conf; do
		[[ -f "$snmpd_conf" ]] || continue

		local has_panix=0
		if grep -q "PANIX" "$snmpd_conf" 2>/dev/null; then
			has_panix=1
		fi

		if [[ $has_panix -eq 1 ]]; then
			if [[ -f "${snmpd_conf}.panix.bak" ]] && ! grep -q "PANIX" "${snmpd_conf}.panix.bak" 2>/dev/null; then
				# Backup is clean ΓÇö restore it
				mv "${snmpd_conf}.panix.bak" "$snmpd_conf"
				echo "[+] Restored $snmpd_conf from clean backup"
			else
				# No clean backup ΓÇö manual cleanup
				echo "[*] No clean backup; performing manual cleanup of $snmpd_conf"

				# Remove extend block
				sed -i '/# PANIX_SNMP_START/,/# PANIX_SNMP_END/d' "$snmpd_conf"

				# Restore original agentAddress
				if grep -q "PANIX_ORIGINAL_AGENT" "$snmpd_conf" 2>/dev/null; then
					# Remove the replacement agentAddress line (right after the comment)
					sed -i '/^agentAddress\s\+udp:161/d' "$snmpd_conf"
					# Uncomment the original line
					sed -i 's/^# PANIX_ORIGINAL_AGENT: //' "$snmpd_conf"
					echo "[+] Restored original agentAddress"
				fi

				# Remove injected view line (extend OID)
				sed -i '/\.1\.3\.6\.1\.4\.1\.8072\.1\.3$/d' "$snmpd_conf"

				# Remove any remaining inline PANIX comments
				sed -i '/#.*PANIX/d' "$snmpd_conf"

				echo "[+] Cleaned up PANIX artifacts from $snmpd_conf"
			fi
			found=1
		fi

		# Remove leftover backup files
		if [[ -f "${snmpd_conf}.panix.bak" ]]; then
			rm -f "${snmpd_conf}.panix.bak"
		fi
	done

	# ================================================================
	# Step 2: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.snmp-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.snmp-probe.lock" ]]; then
		rm -f "/tmp/.snmp-probe.lock"
		echo "[+] Removed lockfile: /tmp/.snmp-probe.lock"
		found=1
	fi

	# ================================================================
	# Step 4: Kill payload processes, then restart snmpd
	# ================================================================
	#
	# The extend payload forks a reverse shell via nohup/setsid, but
	# the child process stays in snmpd's cgroup. If we just call
	# "systemctl restart snmpd", systemd waits for ALL processes in
	# the cgroup to exit (KillMode=control-group is the default).
	# The interactive reverse shell never exits ΓåÆ systemctl hangs.
	#
	# Fix: kill any payload/shell children BEFORE stopping snmpd.

	if [[ $found -gt 0 ]]; then
		# Kill any lingering payload processes
		pkill -9 -f '\.snmp-payload' 2>/dev/null
		pkill -9 -f '/usr/local/lib/\.panix/\.snmp-payload' 2>/dev/null
		# Kill reverse shells spawned by the payload
		pkill -9 -f '/dev/tcp/' 2>/dev/null
		sleep 1

		if command -v systemctl &>/dev/null; then
			# Stop first (now safe ΓÇö payload children are dead),
			# then start with clean config.
			systemctl stop snmpd 2>/dev/null
			sleep 1
			systemctl start snmpd 2>/dev/null
			if systemctl is-active snmpd &>/dev/null; then
				echo "[+] Restarted snmpd with clean config."
			else
				echo "[!] snmpd failed to start ΓÇö check: journalctl -xeu snmpd"
			fi
		elif command -v service &>/dev/null; then
			service snmpd stop 2>/dev/null
			sleep 1
			service snmpd start 2>/dev/null
			echo "[+] Restarted snmpd via SysV init."
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX SNMP persistence artifacts found."
	else
		echo "[+] SNMP extend persistence reverted."
	fi

	return 0
}
