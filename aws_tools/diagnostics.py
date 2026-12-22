import boto3
from botocore.exceptions import ClientError

REGION = "ap-south-1"

ec2_client = boto3.client("ec2", region_name=REGION)
logs_client = boto3.client("logs", region_name=REGION)


def get_ec2_status() -> list[dict]:
    """Return instance ID, name, state, and public IP for all EC2 instances."""
    response = ec2_client.describe_instances()
    instances = []

    for reservation in response.get("Reservations", []):
        for inst in reservation.get("Instances", []):
            name = next(
                (t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"),
                "unnamed",
            )
            instances.append({
                "instance_id": inst["InstanceId"],
                "name": name,
                "state": inst["State"]["Name"],
                "public_ip": inst.get("PublicIpAddress", "N/A"),
            })
    return instances


def check_security_groups() -> list[dict]:
    """Inspect inbound rules across security groups and flag ports open to 0.0.0.0/0."""
    response = ec2_client.describe_security_groups()
    findings = []

    for sg in response.get("SecurityGroups", []):
        open_rules = []
        for perm in sg.get("IpPermissions", []):
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    open_rules.append({
                        "protocol": perm.get("IpProtocol"),
                        "from_port": perm.get("FromPort", "all"),
                        "to_port": perm.get("ToPort", "all"),
                        "cidr": "0.0.0.0/0",
                    })
        findings.append({
            "group_id": sg["GroupId"],
            "group_name": sg["GroupName"],
            "exposed_to_internet": open_rules,
        })
    return findings


def get_cloudwatch_logs(log_group: str, limit: int = 20) -> list[str]:
    """Fetch the latest log lines from a CloudWatch log group."""
    try:
        streams = logs_client.describe_log_streams(
            logGroupName=log_group,
            orderBy="LastEventTime",
            descending=True,
            limit=1,
        ).get("logStreams", [])

        if not streams:
            return [f"No log streams found in '{log_group}'."]

        events = logs_client.get_log_events(
            logGroupName=log_group,
            logStreamName=streams[0]["logStreamName"],
            limit=limit,
            startFromHead=False,
        ).get("events", [])

        return [e["message"].strip() for e in events]
    except ClientError as exc:
        return [f"AWS ClientError: {exc.response['Error']['Message']}"]


if __name__ == "__main__":
    print("--- EC2 Status ---")
    print(get_ec2_status())
    print("\n--- Security Groups ---")
    print(check_security_groups())
