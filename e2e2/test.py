#!/usr/bin/env python3
"""Run the disposable Docker E2E tailnet from one deterministic coordinator."""

import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
COMPOSE_FILE = HERE / "compose.yaml"
POLICY_FILE = HERE / "compose-policy.hujson"
PROJECT = "domain-gateway-e2e2"


def compose(*args, capture=False):
    command = ["docker", "compose", "--project-name", PROJECT, "--file", str(COMPOSE_FILE), *args]
    print("E2E:", " ".join(command), flush=True)
    return subprocess.run(command, text=True, check=True, capture_output=capture)


def wait_for(name, command, timeout=90):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            return command()
        except (subprocess.CalledProcessError, ValueError, KeyError, StopIteration) as error:
            last_error = error
            time.sleep(1)
    raise RuntimeError("timed out waiting for %s: %s" % (name, last_error))


def headscale(*args, capture=False):
    return compose("exec", "-T", "headscale", "headscale", *args, capture=capture)


def apply_policy():
    """Install the fixture policy through Headscale, as production updates do."""
    compose("cp", str(POLICY_FILE), "headscale:/tmp/e2e-policy.hujson")
    headscale("policy", "set", "--file", "/tmp/e2e-policy.hujson")


def user_id():
    users = json.loads(headscale("users", "list", "--output", "json", capture=True).stdout)
    return next(user["id"] for user in users if user["name"] == "e2e")


def nodes_ready(*expected):
    nodes = json.loads(headscale("nodes", "list", "--output", "json", capture=True).stdout)
    names = {node["givenName"] for node in nodes}
    if not set(expected) <= names:
        raise ValueError("nodes have not enrolled: want %s, have %s" % (expected, names))


def auth_key(tag, expiration="1h"):
    result = headscale(
        "preauthkeys", "create", "--user", str(user_id()), "--reusable", "--expiration", expiration,
        "--tags", tag, "--output", "json", capture=True,
    )
    return json.loads(result.stdout)["key"]


def restart_with_key(service, role, key):
    """Restart a service, keeping its tsnet state but replacing its auth key."""
    compose("exec", "-T", "headscale", "sh", "-c", 'printf %s "$1" >"/auth/$2"', "sh", key, role)
    compose("restart", service)


def verify_auth_key_reuse():
    """Registered nodes ignore stale keys; deleted nodes enroll again."""
    expired = auth_key("tag:dns", "1s")
    time.sleep(2)
    restart_with_key("dns", "dns", expired)
    # A rejected key is fatal within seconds; later probes prove DNS serves.
    time.sleep(8)
    if "dns" not in compose("ps", "--services", "--status", "running", capture=True).stdout.split():
        raise RuntimeError("registered DNS node did not survive an expired auth key")

    nodes = json.loads(headscale("nodes", "list", "--output", "json", capture=True).stdout)
    gateway = next(node["id"] for node in nodes if node["givenName"] == "e2e-gateway")
    headscale("nodes", "delete", "--identifier", str(gateway), "--force")
    restart_with_key("gateway", "gateway1", auth_key("tag:gateway1"))
    wait_for("gateway enrollment after deletion", lambda: nodes_ready("e2e-gateway"))


def run_with_client(tag, probe):
    """Run one fresh userspace client after its tagged node has joined the tailnet."""
    name = "e2e-%s-%s" % (tag.removeprefix("tag:"), secrets.token_hex(3))
    compose(
        "run", "--rm", "-e", "AUTH_KEY=" + auth_key(tag), "-e", "CLIENT_NAME=" + name,
        "client", "python3", "/e2e/client.py", probe,
    )


def main():
    # The build is deliberately serialized: the DNS and gateway images share
    # one build graph, and concurrent exports have raced in Docker BuildKit.
    environment = os.environ | {"COMPOSE_PARALLEL_LIMIT": "1"}
    subprocess.run(
        ["docker", "compose", "--project-name", PROJECT, "--file", str(COMPOSE_FILE), "build"],
        check=True, env=environment,
    )
    # Headscale allocates addresses in enrollment order and its fixture config
    # names 100.64.0.1 as the tailnet resolver, so DNS must enroll first.
    compose("up", "--detach", "--no-build", "headscale", "upstream", "dns")
    wait_for("Headscale user", user_id)
    apply_policy()
    wait_for("DNS enrollment", lambda: nodes_ready("e2e-dns"))
    compose("up", "--detach", "--no-build", "gateway")
    wait_for("gateway enrollment", lambda: nodes_ready("e2e-gateway"))
    verify_auth_key_reuse()

    # An authorized query creates the allocation before the denied lookup,
    # proving that authorization is evaluated at query time rather than merely
    # by whether a synthetic address already exists.
    run_with_client("tag:client", "authorized")
    run_with_client("tag:denied", "denied")
    run_with_client("tag:gateway1", "gateway-dns")


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        try:
            compose("logs", "--no-color")
        except subprocess.CalledProcessError:
            pass
        raise
    finally:
        try:
            compose("down", "--volumes", "--remove-orphans")
        except subprocess.CalledProcessError:
            pass
