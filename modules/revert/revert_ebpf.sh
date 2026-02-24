revert_ebpf() {
	usage_revert_ebpf() {
		echo "Usage: ./panix.sh --revert ebpf"
		echo "Reverts any changes made by the setup_ebpf module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local install_dir="/usr/local/lib/.panix-ebpf"
	local marker_file="${install_dir}/.panix_ebpf_marker"
	# tc pins BPF maps under /sys/fs/bpf/tc/globals/ by default
	local bpf_pin_dir="/sys/fs/bpf/tc/globals"
	local service_name="panix-ebpf-loader"
	local service_file="/etc/systemd/system/${service_name}.service"

	# ================================================================
	# Step 1: Read marker file for deployment details
	# ================================================================

	local iface=""
	local pid_file=""

	if [[ -f "$marker_file" ]]; then
		while IFS='=' read -r key value; do
			case "$key" in
				iface) iface="$value" ;;
				pid_file) pid_file="$value" ;;
			esac
		done < <(grep -v '^#' "$marker_file")
	fi

	# ================================================================
	# Step 2: Stop the userspace watcher
	# ================================================================

	# Try marker-based PID file first
	if [[ -n "$pid_file" && -f "$pid_file" ]]; then
		local watcher_pid
		watcher_pid=$(cat "$pid_file" 2>/dev/null)
		if [[ -n "$watcher_pid" ]] && kill -0 "$watcher_pid" 2>/dev/null; then
			kill "$watcher_pid" 2>/dev/null
			sleep 1
			echo "[+] Stopped watcher process (PID: $watcher_pid)"
			found=1
		fi
		rm -f "$pid_file"
	fi

	# Also try to find and kill by name
	local pids
	pids=$(pgrep -f "panix_watcher" 2>/dev/null)
	if [[ -n "$pids" ]]; then
		echo "$pids" | xargs kill 2>/dev/null
		sleep 1
		echo "[+] Stopped panix_watcher process(es)"
		found=1
	fi

	# ================================================================
	# Step 3: Remove TC BPF filter
	# ================================================================

	if [[ -n "$iface" ]] && ip link show "$iface" &>/dev/null; then
		if tc filter show dev "$iface" ingress 2>/dev/null | grep -q bpf; then
			tc filter del dev "$iface" ingress 2>/dev/null
			echo "[+] Removed TC BPF filter from $iface"
			found=1
		fi

		# Remove clsact qdisc if no other filters remain
		if ! tc filter show dev "$iface" ingress 2>/dev/null | grep -q .; then
			tc qdisc del dev "$iface" clsact 2>/dev/null
			echo "[+] Removed clsact qdisc from $iface"
		fi
	else
		# Scan all interfaces for PANIX BPF filters
		for iface_candidate in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}'); do
			if tc filter show dev "$iface_candidate" ingress 2>/dev/null | grep -q bpf; then
				tc filter del dev "$iface_candidate" ingress 2>/dev/null
				echo "[+] Removed TC BPF filter from $iface_candidate"
				found=1

				if ! tc filter show dev "$iface_candidate" ingress 2>/dev/null | grep -q .; then
					tc qdisc del dev "$iface_candidate" clsact 2>/dev/null
					echo "[+] Removed clsact qdisc from $iface_candidate"
				fi
			fi
		done
	fi

	# ================================================================
	# Step 4: Remove pinned BPF maps
	# ================================================================

	# Remove the specific pinned map file (don't remove the whole tc/globals dir)
	local map_pin="${bpf_pin_dir}/panix_trigger_map"
	if [[ -e "$map_pin" ]]; then
		rm -f "$map_pin"
		echo "[+] Removed pinned BPF map: $map_pin"
		found=1
	fi

	# Also clean up legacy pin dir if it exists
	if [[ -d "/sys/fs/bpf/panix" ]]; then
		rm -rf "/sys/fs/bpf/panix"
		echo "[+] Removed legacy BPF pin directory: /sys/fs/bpf/panix"
		found=1
	fi

	# ================================================================
	# Step 5: Remove systemd service (if --persistence was used)
	# ================================================================

	if [[ -f "$service_file" ]]; then
		systemctl stop "${service_name}.service" 2>/dev/null
		systemctl disable "${service_name}.service" 2>/dev/null
		rm -f "$service_file"
		systemctl daemon-reload
		echo "[+] Removed systemd service: $service_file"
		found=1
	fi

	# ================================================================
	# Step 6: Remove installed files
	# ================================================================

	if [[ -d "$install_dir" ]]; then
		rm -rf "$install_dir"
		echo "[+] Removed install directory: $install_dir"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX eBPF persistence artifacts found."
	else
		echo "[+] eBPF magic packet backdoor reverted."
	fi

	return 0
}
