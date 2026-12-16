revert_less() {
	usage_revert_less() {
		echo "Usage: ./panix.sh --revert less"
		echo "Reverts any changes made by the setup_less module."
	}

	local found=0

	# Revert ~/.lessfilter and LESSOPEN from .bashrc for a single user
	revert_lessfilter() {
		local home_dir="$1"
		local filter_file="${home_dir}/.lessfilter"
		local bashrc="${home_dir}/.bashrc"

		# Revert .lessfilter file
		if [[ -f "$filter_file" ]]; then
			if grep -q "# PANIX" "$filter_file" 2>/dev/null; then
				if [[ -f "${filter_file}.bak" ]]; then
					mv "${filter_file}.bak" "$filter_file"
					echo "[+] Restored .lessfilter from backup: $filter_file"
				else
					rm -f "$filter_file"
					echo "[+] Removed malicious .lessfilter: $filter_file"
				fi
				found=1
			fi
		fi

		# Remove LESSOPEN line injected by PANIX from .bashrc
		if [[ -f "$bashrc" ]]; then
			if grep -q 'LESSOPEN.*# PANIX' "$bashrc" 2>/dev/null; then
				sed -i '/LESSOPEN.*# PANIX/d' "$bashrc"
				echo "[+] Removed PANIX LESSOPEN entry from: $bashrc"
				found=1
			fi
		fi
	}

	# Revert lesspipe.sh injection
	revert_lesspipe() {
		local lesspipe_path=""
		for candidate in /usr/bin/lesspipe.sh /usr/bin/lesspipe /usr/local/bin/lesspipe.sh; do
			if [[ -f "$candidate" ]]; then
				lesspipe_path="$candidate"
				break
			fi
		done

		if [[ -n "$lesspipe_path" ]]; then
			if grep -q "# PANIX" "$lesspipe_path" 2>/dev/null; then
				if [[ -f "${lesspipe_path}.bak" ]]; then
					mv "${lesspipe_path}.bak" "$lesspipe_path"
					echo "[+] Restored lesspipe from backup: $lesspipe_path"
				else
					# Remove the injected PANIX lines
					sed -i '/# PANIX/d' "$lesspipe_path"
					sed -i '/nohup setsid bash -c.*>& \/dev\/tcp\//d' "$lesspipe_path"
					echo "[+] Removed injected payload from: $lesspipe_path"
				fi
				found=1
			fi
		fi
	}

	if check_root; then
		echo "[+] Running as root. Reverting less persistence for root and all users."

		# Revert lesspipe.sh (system-wide, root only)
		revert_lesspipe

		# Revert .lessfilter + LESSOPEN for root
		revert_lessfilter "/root"

		# Revert .lessfilter + LESSOPEN for all users in /home
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_lessfilter "$user_home"
			fi
		done
	else
		echo "[+] Running as non-root. Reverting less persistence for current user."

		# Revert .lessfilter + LESSOPEN for current user
		revert_lessfilter "$HOME"
	fi

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX less persistence artifacts found."
	fi

	return 0
}
