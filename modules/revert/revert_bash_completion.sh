revert_bash_completion() {
	usage_revert_bash_completion() {
		echo "Usage: ./panix.sh --revert bash-completion"
		echo "Reverts any changes made by the setup_bash_completion module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove system-wide completion hooks
	# ================================================================

	local system_hooks=(
		"/etc/bash_completion.d/git-prompt"
		"/usr/share/bash-completion/completions/git-prompt"
	)

	for hook in "${system_hooks[@]}"; do
		if [[ -f "$hook" ]] && grep -q "# PANIX" "$hook" 2>/dev/null; then
			if [[ -f "${hook}.panix.bak" ]]; then
				mv "${hook}.panix.bak" "$hook"
				echo "[+] Restored from backup: $hook"
			else
				rm -f "$hook"
				echo "[+] Removed completion hook: $hook"
			fi
			found=1
		elif [[ -f "${hook}.panix.bak" ]]; then
			mv "${hook}.panix.bak" "$hook"
			echo "[+] Restored orphaned backup: $hook"
			found=1
		fi
	done

	# ================================================================
	# Step 2: Clean up user-scope hooks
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
		local user_hook="${user_home}/.bash_completion"

		if [[ -f "$user_hook" ]] && grep -q "# PANIX" "$user_hook" 2>/dev/null; then
			if [[ -f "${user_hook}.panix.bak" ]]; then
				mv "${user_hook}.panix.bak" "$user_hook"
				echo "[+] Restored from backup: $user_hook"
			else
				# Remove only the PANIX section
				# The section starts with __git_prompt_init function and ends with the call
				sed -i '/# git-prompt - completion helper/,/^__git_prompt_init$/d' "$user_hook" 2>/dev/null
				# If file is now empty, remove it
				if [[ ! -s "$user_hook" ]]; then
					rm -f "$user_hook"
					echo "[+] Removed empty completion file: $user_hook"
				else
					echo "[+] Removed PANIX hook from: $user_hook"
				fi
			fi
			found=1
		elif [[ -f "${user_hook}.panix.bak" ]]; then
			mv "${user_hook}.panix.bak" "$user_hook"
			echo "[+] Restored orphaned backup: $user_hook"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	# System-wide lockfile
	if [[ -f /tmp/.bash_comp_gp.lock ]]; then
		rm -f /tmp/.bash_comp_gp.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# Per-user lockfiles
	for lockfile in /tmp/.bash_comp_gp_*.lock; do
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
		echo "[-] No PANIX bash-completion persistence artifacts found."
	else
		echo "[+] Bash completion hook persistence reverted."
	fi

	return 0
}
