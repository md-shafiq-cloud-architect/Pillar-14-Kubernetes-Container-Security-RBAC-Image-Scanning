# Production Control & Kill-Switch Manual — `code_11_overlay_network_segmentation_guard.py`

* **Title:** Overlay Network Segmentation & Tier Isolation Guard
* **Linked Source Notes:** `Subject-01 -> Notes [2, 3, 4]`
* **Script:** [`code_11_overlay_network_segmentation_guard.py`](./code_11_overlay_network_segmentation_guard.py)

## 1. Architect X-Ray
Enforces default-deny NetworkPolicies, encrypted SDN overlay tunnels, and strict network separation between public web tiers and sensitive databases.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass default_deny=True, overlay_enc=True, and flat_shared=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with mTLS service mesh (Istio/Linkerd) zero-trust authorization policies.
* **3. Live Execution & Verification:** `python3 code_11_overlay_network_segmentation_guard.py | kubectl get networkpolicy -A`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and apply emergency deny-all NetworkPolicy.
