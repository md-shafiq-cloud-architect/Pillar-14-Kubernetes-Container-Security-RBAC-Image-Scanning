# Production Control & Kill-Switch Manual — `code_12_orchestrator_node_mtls_trust_guard.py`

* **Title:** Orchestrator Node mTLS & Enrollment Trust Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_12_orchestrator_node_mtls_trust_guard.py`](./code_12_orchestrator_node_mtls_trust_guard.py)

## 1. Architect X-Ray
Enforces mutual TLS between control plane and worker nodes, blocks static shared join keys, and disables automatic CSR approval for unknown nodes.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass mtls=True, static_key=False, and auto_approve=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with short-lived node certificates and hardware TPM node attestation.
* **3. Live Execution & Verification:** `python3 code_12_orchestrator_node_mtls_trust_guard.py | kubectl get csr`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delete rogue nodes via kubectl delete node <node>.
