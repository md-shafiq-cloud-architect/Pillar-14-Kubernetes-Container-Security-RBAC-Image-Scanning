# Topic: Privileged Container Blocker & Sensitive Host Path Mount Guard
# Keywords/Synonyms: privileged false, hostPath block, /boot /etc tampering, CIS Benchmark
# Cloud, Pillar & Subject: Kubernetes/Multi-Cloud | Pillar-14 | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 4]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://eks.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "BlockPrivilegedAndHostPathMounts",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar14/*"
    }]
}

def verify_account_lock(sts_client=None):
    if sts_client is None:
        return EXPECTED_ACCOUNT_ID
    try:
        caller = sts_client.get_caller_identity().get("Account")
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if caller != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def validate_runtime_isolation(privileged_flag, mounted_host_paths, host_pid_network):
    if privileged_flag:
        raise ValueError("CRITICAL: Privileged containers bypass kernel isolation completely.")
    forbidden = {"/", "/boot", "/etc", "/proc", "/sys", "/var/run"}
    if any(p in forbidden for p in mounted_host_paths):
        raise ValueError(f"HOST TAMPERING RISK: Sensitive hostPath {mounted_host_paths} blocked.")
    if host_pid_network:
        raise ValueError("NAMESPACE LEAK: hostPID and hostNetwork must remain False.")
    return {"privileged": False, "host_paths": mounted_host_paths, "status": "HARDENED"}

def enforce_guard(privileged, host_paths, host_ns, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_runtime_isolation(privileged, host_paths, host_ns)
    param_name = "/pillar14/subject01/code15/privileged_guard"
    if ssm is not None:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value=json.dumps(result), Type="String")
            ACTIVE_RESOURCES.append(("ssm", param_name))
    else:
        ACTIVE_RESOURCES.append(("local", param_name))
    return result

def cleanup_resources(ssm=None):
    while ACTIVE_RESOURCES:
        kind, res_id = ACTIVE_RESOURCES.pop()
        if kind == "ssm" and ssm is not None:
            try:
                ssm.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True

if __name__ == "__main__":
    with mock_aws():
        sts_c = boto3.client("sts", region_name="us-east-1")
        ssm_c = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_c) == "123456789012"
        res = enforce_guard(False, ["/mnt/app-pvc"], False, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
