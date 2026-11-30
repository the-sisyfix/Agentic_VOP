"""EC2/SSM provider: launches, probes and terminates playground instances.

The only module that talks to AWS. Clients come from `client_factory(service_name)` so tests can
inject fakes and a later change (assuming a role in a separate sandbox account) is a one-function
swap, not a rewrite.
"""

from __future__ import annotations

import base64
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from .config import PlaygroundConfig

logger = logging.getLogger(__name__)

TAG_PROJECT = {"Key": "Project", "Value": "sisyfix"}
TAG_COMPONENT = {"Key": "Component", "Value": "playground"}
SHARED_SG_NAME = "sisyfix-playground-noingress"


class ProviderError(RuntimeError):
    """A launch/probe/terminate call failed in a way the caller should surface."""


class TargetProvider(Protocol):
    """What the playground service needs from a target backend. EC2 today; a container or
    a different account later would implement the same five methods."""

    def resolve_ami(self) -> str: ...

    def launch(
        self,
        *,
        lease_id: str,
        run_id: str,
        tenant_id: str | None,
        ami_id: str,
        name_prefix: str,
        expires_at: str,
    ) -> str: ...

    def wait_online(self, instance_id: str, timeout_s: int) -> None: ...

    def run_script(self, instance_id: str, script: str, timeout_s: int) -> tuple[str, str, str]: ...

    def terminate(self, instance_id: str) -> None: ...

    def list_playground_instances(self) -> list[dict]: ...


def default_client_factory(region: str) -> Callable[[str], Any]:
    import boto3  # noqa: PLC0415

    def factory(service: str) -> Any:
        return boto3.client(service, region_name=region)

    return factory


class Ec2AmiProvider:
    def __init__(
        self,
        cfg: PlaygroundConfig,
        client_factory: Callable[[str], Any] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.cfg = cfg
        factory = client_factory or default_client_factory(cfg.region)
        self.ec2 = factory("ec2")
        self.ssm = factory("ssm")
        self._sleep = sleep

    # ---- image ----
    def resolve_ami(self) -> str:
        try:
            value = self.ssm.get_parameter(Name=self.cfg.ami_param)["Parameter"]["Value"]
        except Exception as e:  # noqa: BLE001
            raise ProviderError(f"cannot read AMI parameter {self.cfg.ami_param}: {e}") from e
        if not str(value).startswith("ami-"):
            raise ProviderError(
                f"AMI parameter {self.cfg.ami_param} holds {value!r}, not an AMI id"
            )
        return value

    # ---- network ----
    def _subnet_and_vpc(self) -> tuple[str, str]:
        if self.cfg.subnet_id:
            subnet = self.ec2.describe_subnets(SubnetIds=[self.cfg.subnet_id])["Subnets"][0]
            return subnet["SubnetId"], subnet["VpcId"]
        vpcs = self.ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
        if not vpcs:
            raise ProviderError("no default VPC; set PLAYGROUND_SUBNET_ID")
        vpc = vpcs[0]["VpcId"]
        subnets = self.ec2.describe_subnets(
            Filters=[
                {"Name": "vpc-id", "Values": [vpc]},
                {"Name": "default-for-az", "Values": ["true"]},
            ]
        )["Subnets"]
        if not subnets:
            raise ProviderError(f"no default subnet in {vpc}; set PLAYGROUND_SUBNET_ID")
        subnets.sort(key=lambda s: s["AvailabilityZone"])
        return subnets[0]["SubnetId"], vpc

    def _security_group(self, vpc_id: str) -> str:
        """Shared group with no inbound rules (SSM needs none). Found by name, created once."""
        if self.cfg.security_group_id:
            return self.cfg.security_group_id
        found = self.ec2.describe_security_groups(
            Filters=[
                {"Name": "group-name", "Values": [SHARED_SG_NAME]},
                {"Name": "vpc-id", "Values": [vpc_id]},
            ]
        )["SecurityGroups"]
        if found:
            return found[0]["GroupId"]
        return self.ec2.create_security_group(
            GroupName=SHARED_SG_NAME,
            VpcId=vpc_id,
            Description="Sisyfix playground: no inbound rules (SSM only)",
            TagSpecifications=[
                {
                    "ResourceType": "security-group",
                    "Tags": [TAG_PROJECT, TAG_COMPONENT, {"Key": "Name", "Value": SHARED_SG_NAME}],
                }
            ],
        )["GroupId"]

    # ---- lifecycle ----
    def launch(
        self,
        *,
        lease_id: str,
        run_id: str,
        tenant_id: str | None,
        ami_id: str,
        name_prefix: str,
        expires_at: str,
    ) -> str:
        if not self.cfg.instance_profile:
            raise ProviderError("PLAYGROUND_INSTANCE_PROFILE is not set")
        subnet, vpc = self._subnet_and_vpc()
        sg = self._security_group(vpc)
        tags = [
            TAG_PROJECT,
            TAG_COMPONENT,
            {"Key": "Name", "Value": f"playground-{name_prefix}"},
            {"Key": "LeaseId", "Value": lease_id},
            {"Key": "RunId", "Value": run_id},
            {"Key": "TenantId", "Value": tenant_id or "none"},
            {"Key": "AmiId", "Value": ami_id},
            {"Key": "ExpiresAt", "Value": expires_at},
        ]
        try:
            resp = self.ec2.run_instances(
                ImageId=ami_id,
                InstanceType=self.cfg.instance_type,
                MinCount=1,
                MaxCount=1,
                IamInstanceProfile={"Name": self.cfg.instance_profile},
                NetworkInterfaces=[
                    {
                        "DeviceIndex": 0,
                        "SubnetId": subnet,
                        "Groups": [sg],
                        "AssociatePublicIpAddress": True,
                    }
                ],
                MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": tags},
                    {"ResourceType": "volume", "Tags": tags},
                ],
            )
        except Exception as e:  # noqa: BLE001
            raise ProviderError(f"run_instances failed: {e}") from e
        return resp["Instances"][0]["InstanceId"]

    def wait_online(self, instance_id: str, timeout_s: int) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            info = self.ssm.describe_instance_information(
                Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
            )["InstanceInformationList"]
            if info and info[0].get("PingStatus") == "Online":
                return
            self._sleep(5)
        raise ProviderError(f"{instance_id} did not become SSM Online within {timeout_s}s")

    def run_script(self, instance_id: str, script: str, timeout_s: int) -> tuple[str, str, str]:
        b64 = base64.b64encode(script.encode()).decode()
        cid = self.ssm.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            TimeoutSeconds=max(60, timeout_s),
            Parameters={
                "commands": [f"echo {b64} | base64 -d | bash"],
                "executionTimeout": [str(timeout_s)],
            },
        )["Command"]["CommandId"]
        deadline = time.time() + timeout_s + 120
        self._sleep(2)
        while time.time() < deadline:
            try:
                inv = self.ssm.get_command_invocation(CommandId=cid, InstanceId=instance_id)
            except Exception as e:  # noqa: BLE001 — invocation can be briefly invisible
                if "InvocationDoesNotExist" in type(e).__name__ or "InvocationDoesNotExist" in str(
                    e
                ):
                    self._sleep(2)
                    continue
                raise
            if inv["Status"] not in ("Pending", "InProgress", "Delayed"):
                return (
                    inv["Status"],
                    inv.get("StandardOutputContent", ""),
                    inv.get("StandardErrorContent", ""),
                )
            self._sleep(3)
        return "LocalTimeout", "", ""

    def terminate(self, instance_id: str) -> None:
        try:
            self.ec2.terminate_instances(InstanceIds=[instance_id])
        except Exception as e:  # noqa: BLE001
            # An instance that is already gone is fine; anything else is the caller's problem.
            if "InvalidInstanceID.NotFound" in str(e):
                return
            raise ProviderError(f"terminate_instances failed for {instance_id}: {e}") from e

    def list_playground_instances(self) -> list[dict]:
        """Live instances this component launched, with their LeaseId tag (for the orphan sweep)."""
        out: list[dict] = []
        resp = self.ec2.describe_instances(
            Filters=[
                {"Name": "tag:Component", "Values": ["playground"]},
                {"Name": "tag:Project", "Values": ["sisyfix"]},
                {
                    "Name": "instance-state-name",
                    "Values": ["pending", "running", "stopping", "stopped"],
                },
            ]
        )
        for r in resp.get("Reservations", []):
            for i in r.get("Instances", []):
                tags = {t["Key"]: t["Value"] for t in i.get("Tags", [])}
                launched = i.get("LaunchTime")
                out.append(
                    {
                        "instance_id": i["InstanceId"],
                        "lease_id": tags.get("LeaseId"),
                        "launched_at": launched
                        if isinstance(launched, datetime)
                        else datetime.now(UTC),
                    }
                )
        return out
