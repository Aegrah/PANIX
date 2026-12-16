revert_python_pth() {
	usage_revert_python_pth() {
		echo "Usage: ./panix.sh --revert python-pth"
		echo "Reverts any changes made by the setup_python_pth module."
	}

	local found=0

	# Collect all site-packages/dist-packages directories to scan.
	# NOTE: We intentionally avoid calling python3 here, because the
	# persistence payload would fire on any python3 invocation.
	# Instead, we discover paths via filesystem globbing.
	local dirs_to_scan=()

	if check_root; then
		# System-wide: scan stdlib dirs (where sitecustomize.py often lives)
		# as well as all known site-packages and dist-packages directories
		for pydir in /usr/lib/python3* \
					 /usr/local/lib/python3* \
					 /usr/lib/python*/site-packages \
					 /usr/lib/python*/dist-packages \
					 /usr/lib/python3/dist-packages \
					 /usr/local/lib/python*/site-packages \
					 /usr/local/lib/python*/dist-packages; do
			if [[ -d "$pydir" ]]; then
				dirs_to_scan+=("$pydir")
			fi
		done

		# Also scan user site-packages for all users
		for user_home in /home/* /root; do
			if [[ -d "$user_home" ]]; then
				for pydir in "$user_home"/.local/lib/python*/site-packages; do
					if [[ -d "$pydir" ]]; then
						dirs_to_scan+=("$pydir")
					fi
				done
			fi
		done
	else
		# Non-root: only scan user site-packages
		for pydir in "$HOME"/.local/lib/python*/site-packages; do
			if [[ -d "$pydir" ]]; then
				dirs_to_scan+=("$pydir")
			fi
		done
	fi

	# Deduplicate the list (globs may overlap)
	local unique_dirs=()
	local seen=""
	for d in "${dirs_to_scan[@]}"; do
		local resolved
		resolved=$(realpath "$d" 2>/dev/null) || resolved="$d"
		if [[ ":$seen:" != *":$resolved:"* ]]; then
			unique_dirs+=("$d")
			seen="${seen}:${resolved}"
		fi
	done
	dirs_to_scan=("${unique_dirs[@]}")

	if [[ ${#dirs_to_scan[@]} -eq 0 ]]; then
		echo "[-] No Python directories found to scan."
		return 0
	fi

	for dir in "${dirs_to_scan[@]}"; do
		echo "[*] Scanning directory: $dir"

		# Remove panix.pth files
		if [[ -f "${dir}/panix.pth" ]]; then
			rm -f "${dir}/panix.pth"
			echo "[+] Removed malicious .pth file: ${dir}/panix.pth"
			found=1
		fi

		# Also check for any .pth files containing the PANIX marker
		for pth_file in "${dir}"/*.pth; do
			if [[ -f "$pth_file" ]] && grep -q "# PANIX" "$pth_file" 2>/dev/null; then
				rm -f "$pth_file"
				echo "[+] Removed PANIX-marked .pth file: $pth_file"
				found=1
			fi
		done

		# Handle sitecustomize.py
		if [[ -f "${dir}/sitecustomize.py" ]]; then
			if grep -q "# PANIX" "${dir}/sitecustomize.py" 2>/dev/null; then
				if [[ -f "${dir}/sitecustomize.py.bak" ]]; then
					# Restore from backup (covers both injected and freshly created cases)
					mv "${dir}/sitecustomize.py.bak" "${dir}/sitecustomize.py"
					echo "[+] Restored sitecustomize.py from backup in: $dir"
				else
					# No backup: check if the file has non-PANIX content
					local non_panix_lines
					non_panix_lines=$(grep -cv "# PANIX" "${dir}/sitecustomize.py" 2>/dev/null)
					if [[ "$non_panix_lines" -gt 0 ]]; then
						# File has other content — only remove the injected PANIX lines
						sed -i '/# PANIX/d' "${dir}/sitecustomize.py"
						echo "[+] Removed injected PANIX lines from sitecustomize.py in: $dir"
					else
						# File only contains PANIX lines — safe to remove entirely
						rm -f "${dir}/sitecustomize.py"
						echo "[+] Removed malicious sitecustomize.py from: $dir"
					fi
				fi
				found=1
			fi
		fi

		# Handle usercustomize.py
		if [[ -f "${dir}/usercustomize.py" ]]; then
			if grep -q "# PANIX" "${dir}/usercustomize.py" 2>/dev/null; then
				if [[ -f "${dir}/usercustomize.py.bak" ]]; then
					# Restore from backup
					mv "${dir}/usercustomize.py.bak" "${dir}/usercustomize.py"
					echo "[+] Restored usercustomize.py from backup in: $dir"
				else
					# No backup: check if the file has non-PANIX content
					local non_panix_lines
					non_panix_lines=$(grep -cv "# PANIX" "${dir}/usercustomize.py" 2>/dev/null)
					if [[ "$non_panix_lines" -gt 0 ]]; then
						# File has other content — only remove the injected PANIX lines
						sed -i '/# PANIX/d' "${dir}/usercustomize.py"
						echo "[+] Removed injected PANIX lines from usercustomize.py in: $dir"
					else
						# File only contains PANIX lines — safe to remove entirely
						rm -f "${dir}/usercustomize.py"
						echo "[+] Removed malicious usercustomize.py from: $dir"
					fi
				fi
				found=1
			fi
		fi
	done

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX Python persistence artifacts found."
	fi

	return 0
}
