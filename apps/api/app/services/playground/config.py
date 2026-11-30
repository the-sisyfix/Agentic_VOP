"""Playground configuration, read from app settings (all PLAYGROUND_* env vars)."""

from __future__ import annotations

from dataclasses import dataclass

MODE_STATIC = "static"
MODE_EPHEMERAL = "ephemeral"


@dataclass(frozen=True)
class PlaygroundConfig:
    mode: str = MODE_STATIC
    region: str = "us-east-1"
    # SSM parameter holding the current golden AMI id (published by build_ami.py).
    ami_param: str = "/sisyfix/dev/playground/ami/ubuntu2004-labs/latest"
    instance_type: str = "t3.small"
    # Existing IAM instance profile with SSM access. No default: the caller must choose, so a
    # playground never silently inherits a broad profile.
    instance_profile: str = ""
    # Optional. When empty the default VPC's first default-for-az subnet and a shared
    # no-ingress security group are used.
    subnet_id: str = ""
    security_group_id: str = ""
    # Terraform state backend for the CSPM lab (same bucket/table env1 to env3 use).
    state_bucket: str = ""
    lock_table: str = ""
    max_leases: int = 5
    # Hard ceiling on a lease's life. Stops leaks if a run never releases.
    ttl_minutes: int = 240
    # A ready lease nobody has touched for this long is released.
    idle_minutes: int = 30
    # A lease stuck in `provisioning` for longer than this is failed and cleaned up.
    provision_timeout_minutes: int = 20

    @property
    def enabled(self) -> bool:
        return self.mode == MODE_EPHEMERAL


def load_config_from_settings() -> PlaygroundConfig:
    from ...config import settings  # noqa: PLC0415 — keep settings import off module load

    return PlaygroundConfig(
        mode=(settings.playground_mode or MODE_STATIC).strip().lower(),
        region=settings.aws_region or "us-east-1",
        ami_param=settings.playground_ami_param,
        instance_type=settings.playground_instance_type,
        instance_profile=settings.playground_instance_profile,
        subnet_id=settings.playground_subnet_id,
        security_group_id=settings.playground_security_group_id,
        state_bucket=settings.playground_state_bucket,
        lock_table=settings.playground_lock_table,
        max_leases=settings.playground_max_leases,
        ttl_minutes=settings.playground_ttl_minutes,
        idle_minutes=settings.playground_idle_minutes,
        provision_timeout_minutes=settings.playground_provision_timeout_minutes,
    )
