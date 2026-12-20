# Production Control & Kill-Switch Manual — `code_18_rogue_container_and_namespace_guard.py`

* **Title:** Rogue Container & Cgroups Resource Quota Guard
* **Linked Source Notes:** `Subject-01 -> Notes [2, 3, 4]`
* **Script:** [`code_18_rogue_container_and_namespace_guard.py`](./code_18_rogue_container_and_namespace_guard.py)

## 1. Architect X-Ray
Blocks unmanaged ad-hoc containers outside the orchestrator, mandates cgroups CPU/memory limits to prevent DoS, and requires USER namespace remapping.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass managed=True, cgroups_ok=True, and userns_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with namespace ResourceQuotas and LimitRanges on every tenant namespace.
* **3. Live Execution & Verification:** `python3 code_18_rogue_container_and_namespace_guard.py | crictl ps`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and remove unmanaged containers via crictl rm -f <id>.
