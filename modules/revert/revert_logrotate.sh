revert_logrotate() {
	usage_revert_logrotate() {
		echo "Usage: ./panix.sh --revert logrotate"
		echo "Reverts any changes made by the setup_logrotate module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Scan all logrotate configs for PANIX artifacts
	# ================================================================
	# Check /etc/logrotate.d/ and /etc/logrotate.conf for injected lines.

	local configs_to_scan=(
		/etc/logrotate.conf
	)

	# Add all files in /etc/logrotate.d/
	if [[ -d /etc/logrotate.d ]]; then
		for conf in /etc/logrotate.d/*; do
			if [[ -f "$conf" ]]; then
				configs_to_scan+=("$conf")
			fi
		done
	fi

	for conf in "${configs_to_scan[@]}"; do
		if [[ -f "$conf" ]] && grep -q "# PANIX" "$conf" 2>/dev/null; then
			# Check if a backup exists — restore it (cleanest revert)
			if [[ -f "${conf}.panix.bak" ]]; then
				mv "${conf}.panix.bak" "$conf"
				echo "[+] Restored logrotate config from backup: $conf"
			else
				# No backup — remove the injected PANIX lines
				# Remove lines containing "# PANIX"
				sed -i '/# PANIX/d' "$conf"

				# If we added a whole postrotate block (postrotate + payload + endscript),
				# check if there's now an empty postrotate/endscript pair and remove it
				if grep -qP '^\s*postrotate\s*$' "$conf" 2>/dev/null; then
					# Check if the postrotate block is now empty
					local in_postrotate=0
					local is_empty=1
					while IFS= read -r line; do
						if echo "$line" | grep -qP '^\s*postrotate\s*$'; then
							in_postrotate=1
							continue
						fi
						if [[ $in_postrotate -eq 1 ]]; then
							if echo "$line" | grep -qP '^\s*endscript\s*$'; then
								break
							fi
							# Check if there's any non-whitespace content
							if echo "$line" | grep -qP '\S'; then
								is_empty=0
								break
							fi
						fi
					done < "$conf"

					if [[ $is_empty -eq 1 ]]; then
						# Remove the empty postrotate/endscript block
						sed -i '/^\s*postrotate\s*$/,/^\s*endscript\s*$/d' "$conf"
						echo "[+] Removed empty postrotate block from: $conf"
					fi
				fi

				echo "[+] Removed PANIX lines from: $conf"
			fi
			found=1
		fi

		# Clean up orphaned backup files
		if [[ -f "${conf}.panix.bak" ]]; then
			rm -f "${conf}.panix.bak"
			echo "[+] Removed orphaned backup: ${conf}.panix.bak"
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX logrotate persistence artifacts found."
	else
		echo "[+] Logrotate persistence reverted."
	fi

	return 0
}
