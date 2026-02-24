revert_dhcp() {
	usage_revert_dhcp() {
		echo "Usage: ./panix.sh --revert dhcp"
		echo "Reverts any changes made by the setup_dhcp module."
	}

	local found=0

	# ================================================================
	# Step 1a: Remove dhclient .d directory hooks
	# ================================================================

	local dhclient_dir="/etc/dhcp/dhclient-exit-hooks.d"

	if [[ -d "$dhclient_dir" ]]; then
		for h in "$dhclient_dir"/*; do
			[[ -f "$h" ]] || continue
			if grep -q "# PANIX" "$h" 2>/dev/null; then
				rm -f "$h"
				echo "[+] Removed dhclient .d hook: $h"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 1b: Remove dhclient single file hook
	# ================================================================

	local single_hook="/etc/dhcp/dhclient-exit-hooks"
	if [[ -f "$single_hook" ]] && grep -q "# PANIX" "$single_hook" 2>/dev/null; then
		if [[ -f "${single_hook}.panix.bak" ]]; then
			mv "${single_hook}.panix.bak" "$single_hook"
			echo "[+] Restored $single_hook from backup"
		else
			# Remove the PANIX-injected block (from comment to esac)
			sed -i '/# DHCP client network state diagnostics hook/,/^esac$/d' "$single_hook" 2>/dev/null
			# Clean up empty lines at end
			sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$single_hook" 2>/dev/null
			if [[ ! -s "$single_hook" ]]; then
				rm -f "$single_hook"
				echo "[+] Removed empty $single_hook"
			else
				echo "[+] Removed PANIX block from $single_hook"
			fi
		fi
		found=1
	fi

	# ================================================================
	# Step 2: Remove dhcpcd hooks
	# ================================================================

	# Check directory-based hooks
	for hook_dir in /usr/lib/dhcpcd/dhcpcd-hooks /lib/dhcpcd/dhcpcd-hooks; do
		if [[ -d "$hook_dir" ]]; then
			for h in "$hook_dir"/*; do
				[[ -f "$h" ]] || continue
				if grep -q "# PANIX" "$h" 2>/dev/null; then
					rm -f "$h"
					echo "[+] Removed dhcpcd hook: $h"
					found=1
				fi
			done
		fi
	done

	# Check single exit-hook file
	local exit_hook="/etc/dhcpcd.exit-hook"
	if [[ -f "$exit_hook" ]] && grep -q "# PANIX" "$exit_hook" 2>/dev/null; then
		# Restore backup if available
		if [[ -f "${exit_hook}.panix.bak" ]]; then
			mv "${exit_hook}.panix.bak" "$exit_hook"
			echo "[+] Restored $exit_hook from backup"
		else
			# Remove PANIX-injected block
			# Remove from "# Network state diagnostics hook" to the end of the case block
			sed -i '/# Network state diagnostics hook/,/^esac$/d' "$exit_hook" 2>/dev/null
			# If file is now empty, remove it
			if [[ ! -s "$exit_hook" ]]; then
				rm -f "$exit_hook"
				echo "[+] Removed empty $exit_hook"
			else
				echo "[+] Removed PANIX block from $exit_hook"
			fi
		fi
		found=1
	fi

	# ================================================================
	# Step 3: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.dhcp-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 4: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.dhcp-hook.lock" ]]; then
		rm -f "/tmp/.dhcp-hook.lock"
		echo "[+] Removed lockfile: /tmp/.dhcp-hook.lock"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX DHCP hook persistence artifacts found."
	else
		echo "[+] DHCP hook persistence reverted."
	fi

	return 0
}
