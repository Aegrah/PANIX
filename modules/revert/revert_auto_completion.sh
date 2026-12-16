revert_auto_completion() {
	usage_revert_auto_completion() {
		echo "Usage: ./panix.sh --revert auto-completion"
		echo "Reverts any changes made by the setup_auto_completion module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove deregistration script
	# ================================================================

	local dereg_file="/etc/bash_completion.d/zzz-comp-init"
	if [[ -f "$dereg_file" ]] && grep -q "# PANIX" "$dereg_file" 2>/dev/null; then
		rm -f "$dereg_file"
		echo "[+] Removed deregistration script: $dereg_file"
		found=1
	fi

	# ================================================================
	# Step 2: Restore hijacked / remove created completion files
	# ================================================================

	local comp_dir="/usr/share/bash-completion/completions"
	if [[ -d "$comp_dir" ]]; then
		for comp_file in "${comp_dir}"/*; do
			# Skip non-files and backup files
			[[ -f "$comp_file" ]] || continue
			[[ "$comp_file" == *.panix.bak ]] && continue

			if grep -q "# PANIX" "$comp_file" 2>/dev/null; then
				local comp_name
				comp_name=$(basename "$comp_file")

				if [[ -f "${comp_file}.panix.bak" ]]; then
					# Hijacked file: restore from backup
					mv "${comp_file}.panix.bak" "$comp_file"
					echo "[+] Restored original completion: $comp_name"
				else
					# Created file: remove entirely
					rm -f "$comp_file"
					echo "[+] Removed completion trigger: $comp_name"
				fi
				found=1
			fi
		done

		# Clean up any orphaned backups
		for bak_file in "${comp_dir}"/*.panix.bak; do
			if [[ -f "$bak_file" ]]; then
				local orig="${bak_file%.panix.bak}"
				local bak_name
				bak_name=$(basename "$orig")
				mv "$bak_file" "$orig"
				echo "[+] Restored orphaned backup: $bak_name"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.comp_init_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed rate-limit lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX auto-completion persistence artifacts found."
	else
		echo "[+] Auto-completion hijack persistence reverted."
	fi

	return 0
}
