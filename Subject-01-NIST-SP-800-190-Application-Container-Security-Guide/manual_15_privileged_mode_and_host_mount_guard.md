# Production Control & Kill-Switch Manual — `code_15_privileged_mode_and_host_mount_guard.py`

* **Title:** Privileged Container & Sensitive HostPath Blocker
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_15_privileged_mode_and_host_mount_guard.py`](./code_15_privileged_mode_and_host_mount_guard.py)

## 1. Architect X-Ray
Blocks privileged: true containers, prevents mounting sensitive host directories (/, /boot, /etc, /proc, /sys), and enforces hostPID/hostNetwork=False.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass privileged=False, host_paths=['/mnt/app-pvc'], and host_ns=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with Pod Security Admission 'restricted' profile across all namespaces.
* **3. Live Execution & Verification:** `python3 code_15_privileged_mode_and_host_mount_guard.py | kubectl get ns --show-labels`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and evict any privileged pod immediately.
