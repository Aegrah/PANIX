revert_core_pattern() {
	usage_revert_core_pattern() {
		echo "Usage: ./panix.sh --revert core-pattern"
		echo "Reverts any changes made by the setup_core_pattern module."
	}

	local found=0
	local panix_dir="/usr/local/lib/.panix"

	# ================================================================
	# Step 1: Restore original core_pattern
	# ================================================================

	local orig_file="${panix_dir}/.core-pattern-orig"
	local sysctl_conf="/etc/sysctl.d/99-coredump.conf"

	if [[ -f "$sysctl_conf" ]]; then
		if grep -q "\.panix\|\.core-handler" "$sysctl_conf" 2>/dev/null; then
			rm -f "$sysctl_conf"
			echo "[+] Removed sysctl config: $sysctl_conf"
			found=1
		fi
	fi

	# Restore original core_pattern value
	if [[ -f "$orig_file" ]]; then
		local orig_pattern
		orig_pattern=$(cat "$orig_file" 2>/dev/null)
		if [[ -n "$orig_pattern" ]]; then
			echo "$orig_pattern" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored original core_pattern: $orig_pattern"
		else
			# Default fallback if original was empty
			echo "core" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored default core_pattern: core"
		fi
		rm -f "$orig_file"
		echo "[+] Removed saved original: $orig_file"
		found=1
	else
		# No saved original — try to restore systemd-coredump if available
		if [[ -f "/usr/lib/systemd/systemd-coredump" ]]; then
			echo "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored systemd-coredump as core handler"
			found=1
		elif [[ -f "$sysctl_conf" ]]; then
			# sysctl_conf was removed above but core_pattern still set
			echo "core" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored default core_pattern: core"
		fi
	fi

	# Reload sysctl to pick up any remaining configs
	sysctl --system >/dev/null 2>&1

	# ================================================================
	# Step 2: Remove handler and payload scripts
	# ================================================================

	for f in "${panix_dir}/.core-handler" "${panix_dir}/.core-payload"; do
		if [[ -f "$f" ]]; then
			rm -f "$f"
			echo "[+] Removed: $f"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.core-handler.lock" ]]; then
		rm -f "/tmp/.core-handler.lock"
		echo "[+] Removed lockfile: /tmp/.core-handler.lock"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX core_pattern persistence artifacts found."
	else
		local current
		current=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
		echo "[+] core_pattern persistence reverted."
		echo "[*] Current core_pattern: $current"
	fi

	return 0
}
