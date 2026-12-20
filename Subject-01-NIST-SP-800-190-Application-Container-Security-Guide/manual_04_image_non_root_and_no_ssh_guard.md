# Production Control & Kill-Switch Manual — `code_04_image_non_root_and_no_ssh_guard.py`

* **Title:** Non-Root Container User & No-SSH Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_04_image_non_root_and_no_ssh_guard.py`](./code_04_image_non_root_and_no_ssh_guard.py)

## 1. Architect X-Ray
Enforces non-root execution (UID != 0), mandates minimal base layers (Alpine/Distroless/Nano), and blocks SSH daemons inside immutable containers.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass uid=10001, sshd=False, and minimal=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with runAsNonRoot: true and readOnlyRootFilesystem: true in Kubernetes PodSecurity.
* **3. Live Execution & Verification:** `python3 code_04_image_non_root_and_no_ssh_guard.py | kubectl get pod <pod> -o yaml`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and terminate non-compliant pods immediately.
