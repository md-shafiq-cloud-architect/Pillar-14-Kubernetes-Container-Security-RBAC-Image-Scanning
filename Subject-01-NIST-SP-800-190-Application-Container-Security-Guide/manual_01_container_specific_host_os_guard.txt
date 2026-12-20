# Production Control & Kill-Switch Manual — `code_01_container_specific_host_os_guard.py`

* **Title:** Container-Specific Immutable Host OS Guard
* **Linked Source Notes:** `Subject-01 -> Notes [1, 2, 4]`
* **Script:** [`code_01_container_specific_host_os_guard.py`](./code_01_container_specific_host_os_guard.py)

## 1. Architect X-Ray
Enforces minimal container-specific host OSs (RHCOS/Flatcar/Talos) with read-only rootfs and zero non-container daemons to shrink kernel attack surfaces.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass os_profile='container-specific', readonly_rootfs=True, extra_daemons=0.
* **2. Tightening vs. Relaxation:** Tighten with immutable dm-verity rootfs; avoid general-purpose OSs unless hardened per NIST SP 800-123.
* **3. Live Execution & Verification:** `python3 code_01_container_specific_host_os_guard.py | cat /etc/os-release`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and drain node via kubectl drain <node> --ignore-daemonsets.
