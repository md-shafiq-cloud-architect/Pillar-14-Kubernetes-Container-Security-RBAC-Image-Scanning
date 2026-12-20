# Production Control & Kill-Switch Manual — `code_09_orchestrator_least_privilege_rbac_guard.py`

* **Title:** Orchestrator Least-Privilege RBAC Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_09_orchestrator_least_privilege_rbac_guard.py`](./code_09_orchestrator_least_privilege_rbac_guard.py)

## 1. Architect X-Ray
Blocks wildcard verbs and cluster-admin bindings for routine workloads and isolates dev/test environments from production clusters.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass role_name='payments-ns-deployer', wildcard_verbs=False, env_isolated=True.
* **2. Tightening vs. Relaxation:** Tighten with namespace-scoped Roles and automated RBAC drift audits.
* **3. Live Execution & Verification:** `python3 code_09_orchestrator_least_privilege_rbac_guard.py | kubectl auth can-i --list`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delete overly permissive ClusterRoleBindings.
