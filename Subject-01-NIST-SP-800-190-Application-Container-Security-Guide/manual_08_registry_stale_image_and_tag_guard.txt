# Production Control & Kill-Switch Manual — `code_08_registry_stale_image_and_tag_guard.py`

* **Title:** Registry Stale Image & ':latest' Tag Blocker
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_08_registry_stale_image_and_tag_guard.py`](./code_08_registry_stale_image_and_tag_guard.py)

## 1. Architect X-Ray
Blocks mutable ':latest' tags, enforces immutable tag policies, and flags stale images older than 90 days for automated pruning.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tag='v2.4.1', age_days=18, and immutable_tags=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten image retention to <= 30 days for high-velocity microservices.
* **3. Live Execution & Verification:** `python3 code_08_registry_stale_image_and_tag_guard.py | aws ecr describe-images`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and quarantine stale image tags.
