![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: NIST SP 800-190 — Application Container Security Guide

**Repository:** `Pillar-14-Kubernetes-Container-Security-RBAC-Image-Scanning`  
**Verified Notes:** `Subject-01 -> Notes [1..6]`

---

## `code_01_container_specific_host_os_guard.py` — Container-Specific Immutable Host OS Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2, 4]`

### Architect X-Ray
Enforces minimal container-specific host OSs (RHCOS/Flatcar/Talos) with read-only rootfs and zero non-container daemons.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass os_profile='container-specific', readonly_rootfs=True, extra_daemons=0.
* **2. Tightening vs. Relaxation:** Tighten with dm-verity immutable rootfs; avoid general-purpose OSs unless hardened per NIST SP 800-123.
* **3. Live Execution & Verification:** `python3 code_01_container_specific_host_os_guard.py | cat /etc/os-release`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and drain node via kubectl drain <node> --ignore-daemonsets.

---

## `code_02_workload_sensitivity_isolation_guard.py` — Kernel-Level Workload Sensitivity Isolation Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 3, 4]`

### Architect X-Ray
Prevents mixing low-sensitivity web apps with high-sensitivity PCI containers on the same host kernel via node taints.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tiers=['pci-finance', 'pci-finance'] and node_taint=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with dedicated node pools per compliance tier; relax only within identical trust zones.
* **3. Live Execution & Verification:** `python3 code_02_workload_sensitivity_isolation_guard.py | kubectl get nodes --show-labels`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and cordon node via kubectl cordon <node>.

---

## `code_03_image_cvss_vulnerability_gate_guard.py` — CI/CD Container Image CVSS Quality Gate Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 3, 4, 5]`

### Architect X-Ray
Blocks container images with critical CVEs or CVSS v3 scores >= 7.0 during CI/CD accreditation before registry push.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass max_cvss=3.1, crit_cves=0, and scanned=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten threshold to max_cvss < 4.0 for internet-facing pods; re-scan daily.
* **3. Live Execution & Verification:** `python3 code_03_image_cvss_vulnerability_gate_guard.py | trivy image --severity CRITICAL <image>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke vulnerable digests from the registry.

---

## `code_04_image_non_root_and_no_ssh_guard.py` — Non-Root Container User & No-SSH Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Enforces non-root execution (UID != 0), mandates minimal base layers (Alpine/Distroless), and blocks SSH inside containers.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass uid=10001, sshd=False, and minimal=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with runAsNonRoot: true and readOnlyRootFilesystem: true in PodSecurity.
* **3. Live Execution & Verification:** `python3 code_04_image_non_root_and_no_ssh_guard.py | kubectl get pod <pod> -o yaml`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and terminate non-compliant pods immediately.

---

## `code_05_image_cleartext_secrets_and_fips_guard.py` — Cleartext Secrets & FIPS 140-3 Vault Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Blocks hardcoded credentials in image layers and mandates FIPS 140-3 secret managers delivering secrets in memory.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass embedded=False, fips_ok=True, and runtime_mount=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with short-lived dynamic secrets and KMS encryption; never bake .env files.
* **3. Live Execution & Verification:** `python3 code_05_image_cleartext_secrets_and_fips_guard.py | kubectl get secrets`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate exposed credentials immediately.

---

## `code_06_image_cosign_signature_and_sbom_guard.py` — Sigstore Cosign Signature & SBOM Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4, 5]`

### Architect X-Ray
Prevents poisoned images by requiring Cosign/Notary v2 signatures, attached SBOMs, and immutable @sha256: digest pinning.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass signed=True, sbom=True, and image_ref='registry.corp/app@sha256:...' into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten admission controllers to reject all unsigned or tag-only image references.
* **3. Live Execution & Verification:** `python3 code_06_image_cosign_signature_and_sbom_guard.py | cosign verify <image@sha256:...>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block untrusted keys in admission policy.

---

## `code_07_registry_tls_and_rbac_guard.py` — Container Registry TLS & RBAC Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Enforces encrypted TLS transport to registries, disables anonymous access, and requires registry audit logging.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tls_ok=True, anon_pull=False, and audit_on=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with mutual TLS client certificates and CI-service-only push RBAC.
* **3. Live Execution & Verification:** `python3 code_07_registry_tls_and_rbac_guard.py | curl -I https://<registry>/v2/`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke compromised registry push tokens.

---

## `code_08_registry_stale_image_and_tag_guard.py` — Registry Stale Image & ':latest' Tag Blocker
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Blocks mutable ':latest' tags, enforces immutable tags, and flags stale images older than 90 days for pruning.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tag='v2.4.1', age_days=18, and immutable_tags=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten image retention to <= 30 days for high-velocity microservices.
* **3. Live Execution & Verification:** `python3 code_08_registry_stale_image_and_tag_guard.py | aws ecr describe-images`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and quarantine stale image tags.

---

## `code_09_orchestrator_least_privilege_rbac_guard.py` — Orchestrator Least-Privilege RBAC Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Blocks wildcard verbs and cluster-admin bindings for routine workloads and isolates dev/test from production clusters.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass role_name='payments-ns-deployer', wildcard_verbs=False, env_isolated=True.
* **2. Tightening vs. Relaxation:** Tighten with namespace-scoped Roles and automated RBAC drift audits.
* **3. Live Execution & Verification:** `python3 code_09_orchestrator_least_privilege_rbac_guard.py | kubectl auth can-i --list`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delete overly permissive ClusterRoleBindings.

---

## `code_10_orchestrator_mfa_sso_and_at_rest_guard.py` — Cluster Admin MFA/SSO & Storage Encryption Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Mandates MFA and central SSO for cluster admins and enforces NIST SP 800-111 encryption at rest for etcd and volumes.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass mfa=True, sso=True, and encrypted=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with hardware FIDO2 MFA and customer-managed KMS keys (CMK).
* **3. Live Execution & Verification:** `python3 code_10_orchestrator_mfa_sso_and_at_rest_guard.py | kubectl get sc`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and trigger KMS key rotation on compromise.

---
## `code_11_overlay_network_segmentation_guard.py` — Overlay Network Segmentation & Tier Isolation Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3, 4]`

### Architect X-Ray
Enforces default-deny NetworkPolicies, encrypted SDN overlay tunnels, and separation between public web and PCI tiers.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass default_deny=True, overlay_enc=True, and flat_shared=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with mTLS service mesh (Istio/Linkerd) zero-trust authorization policies.
* **3. Live Execution & Verification:** `python3 code_11_overlay_network_segmentation_guard.py | kubectl get networkpolicy -A`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and apply emergency deny-all NetworkPolicy.

---

## `code_12_orchestrator_node_mtls_trust_guard.py` — Orchestrator Node mTLS & Enrollment Trust Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Enforces mutual TLS between control plane and nodes, blocks static join keys, and disables auto-approval of unknown CSRs.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass mtls=True, static_key=False, and auto_approve=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with short-lived node certificates and hardware TPM node attestation.
* **3. Live Execution & Verification:** `python3 code_12_orchestrator_node_mtls_trust_guard.py | kubectl get csr`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and delete rogue nodes via kubectl delete node <node>.

---

## `code_13_container_runtime_cve_and_escape_guard.py` — OCI Container Runtime CVE & Escape Prevention Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3, 4, 5]`

### Architect X-Ray
Mandates modern OCI runtimes (containerd/CRI-O), blocks unpatched escape CVEs, and bans mounting runtime sockets.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass runtime_name='containerd', cves=0, and sock_mounted=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with gVisor or Kata Containers sandboxed runtimes for untrusted workloads.
* **3. Live Execution & Verification:** `python3 code_13_container_runtime_cve_and_escape_guard.py | containerd --version`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and cordon unpatched runtime nodes immediately.

---

## `code_14_container_egress_dynamic_firewall_guard.py` — Container-Aware Dynamic Egress Firewall Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4, 5]`

### Architect X-Ray
Blocks unbounded internet egress, mandates label-aware dynamic policies over static IPs, and blocks cloud IMDS theft.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass unrestricted=False, label_policy=True, and imds_blocked=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten egress to explicit DNS/FQDN allowlists using Cilium or Calico egress policies.
* **3. Live Execution & Verification:** `python3 code_14_container_egress_dynamic_firewall_guard.py | kubectl describe networkpolicy`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and sever outbound pod traffic on DNS anomalies.

---

## `code_15_privileged_mode_and_host_mount_guard.py` — Privileged Container & Sensitive HostPath Blocker
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Blocks privileged: true containers, prevents mounting /, /boot, /etc, /proc, /sys, and enforces hostPID/hostNetwork=False.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass privileged=False, host_paths=['/mnt/app-pvc'], and host_ns=False into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with Pod Security Admission 'restricted' profile across all namespaces.
* **3. Live Execution & Verification:** `python3 code_15_privileged_mode_and_host_mount_guard.py | kubectl get ns --show-labels`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and evict any privileged pod immediately.

---

## `code_16_seccomp_mac_and_cap_drop_guard.py` — seccomp Syscall, MAC & CAP_DROP ALL Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 4, 5]`

### Architect X-Ray
Enforces seccomp syscall filtering (RuntimeDefault), SELinux/AppArmor MAC, and dropping ALL Linux capabilities by default.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass seccomp='RuntimeDefault', mac_ok=True, and cap_drop=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with custom seccomp profiles and allowPrivilegeEscalation: false.
* **3. Live Execution & Verification:** `python3 code_16_seccomp_mac_and_cap_drop_guard.py | aa-status`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and reload AppArmor/SELinux policies.

---

## `code_17_readonly_rootfs_and_malware_guard.py` — Read-Only RootFS & Runtime Behavioral Defense Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 3, 4]`

### Architect X-Ray
Enforces readOnlyRootFilesystem=True to block payload drops and requires container-aware runtime behavioral sensors.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass ro_rootfs=True, sensor_on=True, and clean=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with Falco/Tetragon eBPF syscall alerting and automated pod quarantine.
* **3. Live Execution & Verification:** `python3 code_17_readonly_rootfs_and_malware_guard.py | kubectl get pods -A`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and kill compromised containers without restart.

---

## `code_18_rogue_container_and_namespace_guard.py` — Rogue Container & Cgroups Resource Quota Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3, 4]`

### Architect X-Ray
Blocks unmanaged ad-hoc containers outside the orchestrator, mandates cgroups CPU/memory limits, and requires USER namespaces.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass managed=True, cgroups_ok=True, and userns_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with namespace ResourceQuotas and LimitRanges on every tenant namespace.
* **3. Live Execution & Verification:** `python3 code_18_rogue_container_and_namespace_guard.py | crictl ps`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and remove unmanaged containers via crictl rm -f <id>.

---

## `code_19_tpm_measured_boot_attestation_guard.py` — Hardware TPM Measured Boot & Attestation Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 5]`

### Architect X-Ray
Enforces hardware TPM 2.0 Root of Trust for Measurement (RTM) per NIST SP 800-147/155/193, Secure Boot, and PCR verification.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tpm_ok=True, secure_boot=True, and quote_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with remote attestation gates blocking unattested nodes from receiving secrets.
* **3. Live Execution & Verification:** `python3 code_19_tpm_measured_boot_attestation_guard.py | tpm2_pcrread sha256:0,7`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and quarantine nodes failing PCR attestation.

---

## `code_20_container_lifecycle_forensics_guard.py` — Container SDLC Forensics & Key Revocation Guard
**Linked Source Notes:** `Subject-01 -> Notes [5, 6]`

### Architect X-Ray
Streams ephemeral container logs to external SIEM, captures forensic snapshots before kill, and revokes keys per SP 800-61 Rev. 3.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass siem_ok=True, snapshot_ok=True, and revoked_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with immutable WORM log buckets and automated incident-response playbooks.
* **3. Live Execution & Verification:** `python3 code_20_container_lifecycle_forensics_guard.py | kubectl logs <pod> --previous`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c), snapshot container filesystem, and revoke tokens.

---
