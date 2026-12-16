revert_alternatives() {
	usage_revert_alternatives() {
		echo "Usage: ./panix.sh --revert alternatives"
		echo "Reverts any changes made by the setup_alternatives module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local wrapper_dir="/usr/local/lib/.panix"

	# ================================================================
	# Remove PANIX alternatives from the alternatives system
	# ================================================================
	# Scan all registered alternative groups for PANIX wrapper scripts.

	if command -v update-alternatives &>/dev/null; then
		# Get all alternative group names
		local groups
		groups=$(update-alternatives --get-selections 2>/dev/null | awk '{print $1}')

		for group in $groups; do
			# Check if the current selection points to a PANIX wrapper
			local current
			current=$(update-alternatives --display "$group" 2>/dev/null | grep "link currently points to" | awk '{print $NF}')

			if [[ -n "$current" ]] && echo "$current" | grep -q "panix" 2>/dev/null; then
				# Remove the PANIX alternative entry
				update-alternatives --remove "$group" "$current" 2>/dev/null
				if [[ $? -eq 0 ]]; then
					echo "[+] Removed PANIX alternative for group '$group': $current"
					found=1
				else
					echo "[-] Warning: Failed to remove alternative for '$group'."
				fi
			fi

			# Also scan all registered alternatives for this group (not just current)
			update-alternatives --display "$group" 2>/dev/null | grep "^/" | while read -r alt_line; do
				local alt_path
				alt_path=$(echo "$alt_line" | awk '{print $1}')
				if [[ -n "$alt_path" ]] && echo "$alt_path" | grep -q "panix" 2>/dev/null; then
					update-alternatives --remove "$group" "$alt_path" 2>/dev/null
					if [[ $? -eq 0 ]]; then
						echo "[+] Removed PANIX alternative for group '$group': $alt_path"
						found=1
					fi
				fi
			done
		done
	fi

	# ================================================================
	# Remove PANIX wrapper scripts
	# ================================================================

	if [[ -d "$wrapper_dir" ]]; then
		for wrapper in "${wrapper_dir}"/.panix-*; do
			if [[ -f "$wrapper" ]] && grep -q "# PANIX" "$wrapper" 2>/dev/null; then
				rm -f "$wrapper"
				echo "[+] Removed wrapper script: $wrapper"
				found=1
			fi
		done

		# Clean up the directory if empty
		if [[ -z "$(ls -A "$wrapper_dir" 2>/dev/null)" ]]; then
			rmdir "$wrapper_dir" 2>/dev/null
			echo "[+] Removed empty directory: $wrapper_dir"
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX alternatives persistence artifacts found."
	else
		echo "[+] Alternatives persistence reverted."
		echo "[*] The system will auto-select the next highest-priority alternative."
		echo "[*] Verify with: update-alternatives --display editor"
	fi

	return 0
}
