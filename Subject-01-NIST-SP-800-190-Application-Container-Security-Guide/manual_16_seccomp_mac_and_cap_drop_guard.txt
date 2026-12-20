# Production Control & Kill-Switch Manual — `code_16_seccomp_mac_and_cap_drop_guard.py`

* **Title:** seccomp Syscall, MAC & CAP_DROP ALL Guard
* **Linked Source Notes:** `Subject-01 -> Notes [2, 4, 5]`
* **Script:** [`code_16_seccomp_mac_and_cap_drop_guard.py`](./code_16_seccomp_mac_and_cap_drop_guard.py)

## 1. Architect X-Ray
Enforces seccomp syscall filtering (RuntimeDefault/Localhost), SELinux/AppArmor Mandatory Access Control, and dropping ALL Linux capabilities by default.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass seccomp='RuntimeDefault', mac_ok=True, and cap_drop=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with custom per-service seccomp profiles and allowPrivilegeEscalation: false.
* **3. Live Execution & Verification:** `python3 code_16_seccomp_mac_and_cap_drop_guard.py | aa-status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and reload AppArmor/SELinux policies.
