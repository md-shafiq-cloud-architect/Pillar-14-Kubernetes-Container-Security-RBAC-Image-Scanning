# Production Control & Kill-Switch Manual — `code_14_container_egress_dynamic_firewall_guard.py`

* **Title:** Container-Aware Dynamic Egress Firewall Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4, 5]`
* **Script:** [`code_14_container_egress_dynamic_firewall_guard.py`](./code_14_container_egress_dynamic_firewall_guard.py)

## 1. Architect X-Ray
Blocks unbounded container internet egress, mandates identity/label-aware dynamic policies over static IPs, and blocks cloud IMDS credential theft.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass unrestricted=False, label_policy=True, and imds_blocked=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten egress to explicit DNS/FQDN allowlists using Cilium or Calico egress policies.
* **3. Live Execution & Verification:** `python3 code_14_container_egress_dynamic_firewall_guard.py | kubectl describe networkpolicy`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and sever outbound pod traffic on anomalous DNS spikes.
