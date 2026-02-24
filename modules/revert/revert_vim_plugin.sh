revert_vim_plugin() {
	usage_revert_vim_plugin() {
		echo "Usage: ./panix.sh --revert vim-plugin"
		echo "Reverts any changes made by the setup_vim_plugin module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove from system-wide vim plugin directories (root)
	# ================================================================

	if check_root; then
		local plugin_name="syntax_check_cache.vim"

		# Check all vim runtime directories
		for vim_dir in /usr/share/vim/vim*/plugin/; do
			if [[ -d "$vim_dir" ]]; then
				local plugin_file="${vim_dir}${plugin_name}"
				if [[ -f "$plugin_file" ]]; then
					if grep -q "loaded_syntax_check_cache" "$plugin_file" 2>/dev/null; then
						rm -f "$plugin_file"
						echo "[+] Removed vim plugin: $plugin_file"
						found=1
					fi
				fi

				# Also scan for any PANIX-marked .vim files
				for vf in "$vim_dir"*.vim; do
					[[ -f "$vf" ]] || continue
					if grep -q "# PANIX" "$vf" 2>/dev/null; then
						rm -f "$vf"
						echo "[+] Removed PANIX vim plugin: $vf"
						found=1
					fi
				done
			fi
		done

		# Remove system payload script
		local sys_payload="/usr/local/lib/.panix/.vim-plugin"
		if [[ -f "$sys_payload" ]]; then
			rm -f "$sys_payload"
			echo "[+] Removed payload script: $sys_payload"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Remove from user-level vim plugin directories
	# ================================================================

	local user_homes=()
	if check_root; then
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_plugin_dir="${user_home}/.vim/plugin"
		if [[ -d "$user_plugin_dir" ]]; then
			for vf in "$user_plugin_dir"/*.vim; do
				[[ -f "$vf" ]] || continue
				if grep -q "loaded_syntax_check_cache" "$vf" 2>/dev/null || grep -q "# PANIX" "$vf" 2>/dev/null; then
					rm -f "$vf"
					echo "[+] Removed PANIX vim plugin: $vf"
					found=1
				fi
			done
		fi

		# Remove user payload script
		local user_payload="${user_home}/.vim/.panix-payload"
		if [[ -f "$user_payload" ]]; then
			rm -f "$user_payload"
			echo "[+] Removed payload script: $user_payload"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.vim_scc_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX vim plugin persistence artifacts found."
	else
		echo "[+] Vim plugin persistence reverted."
	fi

	return 0
}
