"""Ephemeral remediation playgrounds.

One short-lived EC2 instance per pipeline run, launched from the golden AMI built by
infra/playground-ami/. Design: docs/architecture/ephemeral-playground-design.md.

Off by default: nothing here is used unless settings.playground_mode == "ephemeral".
"""
