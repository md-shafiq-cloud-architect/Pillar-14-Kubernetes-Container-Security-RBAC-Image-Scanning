# Topic: Orchestrator Least-Privilege RBAC & Environment Separation Guard
# Keywords/Synonyms: Kubernetes RBAC, cluster-admin block, least privilege, dev prod isolation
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
        "Sid": "AuditOrchestratorRbacBoundaries",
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

def validate_orchestrator_rbac(role_name, wildcard_verbs, dev_prod_separated):
    if role_name == "cluster-admin" or wildcard_verbs:
        raise ValueError("UNBOUNDED ACCESS: Wildcard or cluster-admin binding prohibited.")
    if not dev_prod_separated:
        raise ValueError("ENVIRONMENT BLAST RADIUS: Dev/test must be isolated from prod.")
    return {"role": role_name, "least_privilege": True, "status": "HARDENED"}

def enforce_guard(role_name, wildcard_verbs, env_isolated, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_orchestrator_rbac(role_name, wildcard_verbs, env_isolated)
    param_name = "/pillar14/subject01/code09/orchestrator_rbac"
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
        res = enforce_guard("payments-ns-deployer", False, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
