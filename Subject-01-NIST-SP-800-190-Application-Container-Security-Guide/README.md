# Subject-01: NIST SP 800-190 — Application Container Security Guide

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-14-Kubernetes-Container-Security-RBAC-Image-Scanning`  
**Verified Source Notes:** `Subject-01 -> Notes [1..6]`

---

## `code_01_container_specific_host_os_guard.py` — Container-Specific Immutable Host OS Guard
* **Linked Notes:** `Subject-01 -> Notes [1, 2, 4]` | **Manual:** [`manual_01_container_specific_host_os_guard.txt`](./manual_01_container_specific_host_os_guard.txt)
* **Architect X-Ray:** Enforces minimal container-specific host OSs (RHCOS/Flatcar/Talos) with read-only rootfs and zero non-container daemons to shrink kernel attack surfaces.

## `code_02_workload_sensitivity_isolation_guard.py` — Kernel-Level Workload Sensitivity Isolation Guard
* **Linked Notes:** `Subject-01 -> Notes [1, 3, 4]` | **Manual:** [`manual_02_workload_sensitivity_isolation_guard.txt`](./manual_02_workload_sensitivity_isolation_guard.txt)
* **Architect X-Ray:** Prevents mixing low-sensitivity web apps with high-sensitivity PCI/financial containers on the same host OS kernel via dedicated node taints and labels.

## `code_03_image_cvss_vulnerability_gate_guard.py` — CI/CD Container Image CVSS Quality Gate Guard
* **Linked Notes:** `Subject-01 -> Notes [1, 3, 4, 5]` | **Manual:** [`manual_03_image_cvss_vulnerability_gate_guard.txt`](./manual_03_image_cvss_vulnerability_gate_guard.txt)
* **Architect X-Ray:** Blocks container images with unpatched critical CVEs or CVSS v3 scores >= 7.0 during CI/CD accreditation before registry push.

## `code_04_image_non_root_and_no_ssh_guard.py` — Non-Root Container User & No-SSH Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_04_image_non_root_and_no_ssh_guard.txt`](./manual_04_image_non_root_and_no_ssh_guard.txt)
* **Architect X-Ray:** Enforces non-root execution (UID != 0), mandates minimal base layers (Alpine/Distroless/Nano), and blocks SSH daemons inside immutable containers.

## `code_05_image_cleartext_secrets_and_fips_guard.py` — Cleartext Secrets & FIPS 140-3 Vault Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_05_image_cleartext_secrets_and_fips_guard.txt`](./manual_05_image_cleartext_secrets_and_fips_guard.txt)
* **Architect X-Ray:** Blocks hardcoded credentials in image layers and mandates FIPS 140-3 validated secret managers delivering secrets via in-memory runtime mounts.

## `code_06_image_cosign_signature_and_sbom_guard.py` — Sigstore Cosign Signature & SBOM Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4, 5]` | **Manual:** [`manual_06_image_cosign_signature_and_sbom_guard.txt`](./manual_06_image_cosign_signature_and_sbom_guard.txt)
* **Architect X-Ray:** Prevents poisoned images by requiring cryptographic Cosign/Notary v2 signatures, attached SBOM attestations, and immutable @sha256: digest pinning.

## `code_07_registry_tls_and_rbac_guard.py` — Container Registry TLS & RBAC Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_07_registry_tls_and_rbac_guard.txt`](./manual_07_registry_tls_and_rbac_guard.txt)
* **Architect X-Ray:** Enforces encrypted TLS transport to registries, disables anonymous pull/push access, and requires registry audit logging to prevent MITM tampering.

## `code_08_registry_stale_image_and_tag_guard.py` — Registry Stale Image & ':latest' Tag Blocker
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_08_registry_stale_image_and_tag_guard.txt`](./manual_08_registry_stale_image_and_tag_guard.txt)
* **Architect X-Ray:** Blocks mutable ':latest' tags, enforces immutable tag policies, and flags stale images older than 90 days for automated pruning.

## `code_09_orchestrator_least_privilege_rbac_guard.py` — Orchestrator Least-Privilege RBAC Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_09_orchestrator_least_privilege_rbac_guard.txt`](./manual_09_orchestrator_least_privilege_rbac_guard.txt)
* **Architect X-Ray:** Blocks wildcard verbs and cluster-admin bindings for routine workloads and isolates dev/test environments from production clusters.

## `code_10_orchestrator_mfa_sso_and_at_rest_guard.py` — Cluster Admin MFA/SSO & Storage Encryption Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_10_orchestrator_mfa_sso_and_at_rest_guard.txt`](./manual_10_orchestrator_mfa_sso_and_at_rest_guard.txt)
* **Architect X-Ray:** Mandates MFA and central SSO integration for cluster administrators and enforces NIST SP 800-111 encryption at rest for etcd and persistent volumes.
## `code_11_overlay_network_segmentation_guard.py` — Overlay Network Segmentation & Tier Isolation Guard
* **Linked Notes:** `Subject-01 -> Notes [2, 3, 4]` | **Manual:** [`manual_11_overlay_network_segmentation_guard.txt`](./manual_11_overlay_network_segmentation_guard.txt)
* **Architect X-Ray:** Enforces default-deny NetworkPolicies, encrypted SDN overlay tunnels, and strict network separation between public web tiers and sensitive databases.

## `code_12_orchestrator_node_mtls_trust_guard.py` — Orchestrator Node mTLS & Enrollment Trust Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_12_orchestrator_node_mtls_trust_guard.txt`](./manual_12_orchestrator_node_mtls_trust_guard.txt)
* **Architect X-Ray:** Enforces mutual TLS between control plane and worker nodes, blocks static shared join keys, and disables automatic CSR approval for unknown nodes.

## `code_13_container_runtime_cve_and_escape_guard.py` — OCI Container Runtime CVE & Escape Prevention Guard
* **Linked Notes:** `Subject-01 -> Notes [2, 3, 4, 5]` | **Manual:** [`manual_13_container_runtime_cve_and_escape_guard.txt`](./manual_13_container_runtime_cve_and_escape_guard.txt)
* **Architect X-Ray:** Mandates modern OCI runtimes (containerd/CRI-O), blocks unpatched container-escape CVEs, and prohibits mounting runtime sockets inside containers.

## `code_14_container_egress_dynamic_firewall_guard.py` — Container-Aware Dynamic Egress Firewall Guard
* **Linked Notes:** `Subject-01 -> Notes [3, 4, 5]` | **Manual:** [`manual_14_container_egress_dynamic_firewall_guard.txt`](./manual_14_container_egress_dynamic_firewall_guard.txt)
* **Architect X-Ray:** Blocks unbounded container internet egress, mandates identity/label-aware dynamic policies over static IPs, and blocks cloud IMDS credential theft.

## `code_15_privileged_mode_and_host_mount_guard.py` — Privileged Container & Sensitive HostPath Blocker
* **Linked Notes:** `Subject-01 -> Notes [3, 4]` | **Manual:** [`manual_15_privileged_mode_and_host_mount_guard.txt`](./manual_15_privileged_mode_and_host_mount_guard.txt)
* **Architect X-Ray:** Blocks privileged: true containers, prevents mounting sensitive host directories (/, /boot, /etc, /proc, /sys), and enforces hostPID/hostNetwork=False.

## `code_16_seccomp_mac_and_cap_drop_guard.py` — seccomp Syscall, MAC & CAP_DROP ALL Guard
* **Linked Notes:** `Subject-01 -> Notes [2, 4, 5]` | **Manual:** [`manual_16_seccomp_mac_and_cap_drop_guard.txt`](./manual_16_seccomp_mac_and_cap_drop_guard.txt)
* **Architect X-Ray:** Enforces seccomp syscall filtering (RuntimeDefault/Localhost), SELinux/AppArmor Mandatory Access Control, and dropping ALL Linux capabilities by default.

## `code_17_readonly_rootfs_and_malware_guard.py` — Read-Only RootFS & Runtime Behavioral Defense Guard
* **Linked Notes:** `Subject-01 -> Notes [1, 3, 4]` | **Manual:** [`manual_17_readonly_rootfs_and_malware_guard.txt`](./manual_17_readonly_rootfs_and_malware_guard.txt)
* **Architect X-Ray:** Enforces readOnlyRootFilesystem=True to block in-container payload drops and requires container-aware runtime behavioral sensors for malware detection.

## `code_18_rogue_container_and_namespace_guard.py` — Rogue Container & Cgroups Resource Quota Guard
* **Linked Notes:** `Subject-01 -> Notes [2, 3, 4]` | **Manual:** [`manual_18_rogue_container_and_namespace_guard.txt`](./manual_18_rogue_container_and_namespace_guard.txt)
* **Architect X-Ray:** Blocks unmanaged ad-hoc containers outside the orchestrator, mandates cgroups CPU/memory limits to prevent DoS, and requires USER namespace remapping.

## `code_19_tpm_measured_boot_attestation_guard.py` — Hardware TPM Measured Boot & Attestation Guard
* **Linked Notes:** `Subject-01 -> Notes [1, 5]` | **Manual:** [`manual_19_tpm_measured_boot_attestation_guard.txt`](./manual_19_tpm_measured_boot_attestation_guard.txt)
* **Architect X-Ray:** Enforces hardware TPM 2.0 Root of Trust for Measurement (RTM) per NIST SP 800-147/155/193, UEFI Secure Boot, and PCR quote verification.

## `code_20_container_lifecycle_forensics_guard.py` — Container SDLC Forensics & Key Revocation Guard
* **Linked Notes:** `Subject-01 -> Notes [5, 6]` | **Manual:** [`manual_20_container_lifecycle_forensics_guard.txt`](./manual_20_container_lifecycle_forensics_guard.txt)
* **Architect X-Ray:** Ensures ephemeral container logs stream to an external SIEM, captures forensic snapshots before termination, and revokes keys per NIST SP 800-61 Rev. 3.
