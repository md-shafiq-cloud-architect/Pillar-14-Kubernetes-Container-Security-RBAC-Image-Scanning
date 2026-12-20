# Production Control & Kill-Switch Manual — `code_02_workload_sensitivity_isolation_guard.py`

* **Title:** Kernel-Level Workload Sensitivity Isolation Guard
* **Linked Source Notes:** `Subject-01 -> Notes [1, 3, 4]`
* **Script:** [`code_02_workload_sensitivity_isolation_guard.py`](./code_02_workload_sensitivity_isolation_guard.py)

## 1. Architect X-Ray
Prevents mixing low-sensitivity web apps with high-sensitivity PCI/financial containers on the same host OS kernel via dedicated node taints and labels.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tiers=['pci-finance', 'pci-finance'] and node_taint=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with dedicated physical/VM node pools per compliance tier; relax only within identical trust zones.
* **3. Live Execution & Verification:** `python3 code_02_workload_sensitivity_isolation_guard.py | kubectl get nodes --show-labels`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and cordon compromised nodes via kubectl cordon <node>.
