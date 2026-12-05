"""Posture rules for Google Cloud resources.

CIS numbers refer to the CIS Google Cloud Platform Foundation Benchmark v2.0
and were checked against the mapping Google publishes for Security Command
Center (cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings).
A number is given only where the rule tests the same thing as the CIS
recommendation; the rules are not a certified implementation of the benchmark.
"""
from __future__ import annotations

from typing import Optional

from app.services.cloud_posture.rules import (
    ADMIN_PORTS, SENSITIVE_PORTS, WORLD, Inventory, Rule, need, port_spec_covers,
)

PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
FULL_ACCESS_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
SSL_ONLY_MODES = {"ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"}
SERVICE_ACCOUNT_USE_ROLES = {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"}


def _on(value) -> bool:
    """Whether an instance metadata value means "enabled" (Compute Engine accepts TRUE, true, 1, Y, yes)."""
    return str(value).strip().lower() in ("true", "1", "y", "yes")


# ── Cloud Storage ───────────────────────────────────────────────────

def bucket_public(c: dict, inv: Inventory) -> Optional[str]:
    if c.get("public_access_prevention") == "enforced":
        return None                       # public grants are ignored while prevention is enforced
    grants = sorted({f"{g.get('member')} has {g.get('role')}" for g in need(c, "public_members")})
    return f"The bucket is public: {'; '.join(grants[:5])}." if grants else None


def bucket_uniform_access(c: dict, inv: Inventory) -> Optional[str]:
    if need(c, "uniform_bucket_level_access"):
        return None
    return "Uniform bucket-level access is off, so individual objects can carry their own access lists."


def bucket_versioning(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "versioning_enabled") else "Object versioning is not enabled."


def bucket_logging(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "logging_enabled") else "Usage and storage logging is not enabled."


# ── VPC firewall ────────────────────────────────────────────────────

def _open_to_world(config: dict, port: int) -> bool:
    """Whether an enabled ingress rule admits the whole internet to a TCP port."""
    if config.get("disabled") or str(config.get("direction", "INGRESS")).upper() != "INGRESS":
        return False
    if not set(need(config, "source_ranges")) & WORLD:
        return False
    for allowed in need(config, "allowed"):
        protocol = str(allowed.get("protocol", "")).lower()
        if protocol == "all":
            return True
        if protocol not in ("tcp", "6"):
            continue
        ports = allowed.get("ports") or []
        if not ports or any(port_spec_covers(spec, port) for spec in ports):     # no ports listed means every port
            return True
    return False


def _admin_port(port: int):
    def check(c: dict, inv: Inventory) -> Optional[str]:
        return f"{ADMIN_PORTS[port]} (port {port}) is open to the whole internet." if _open_to_world(c, port) else None
    return check


def firewall_sensitive_ports(c: dict, inv: Inventory) -> Optional[str]:
    hits = sorted(f"{name} ({port})" for port, name in SENSITIVE_PORTS.items() if _open_to_world(c, port))
    return f"Open to the whole internet: {', '.join(hits)}." if hits else None


# ── Cloud SQL ───────────────────────────────────────────────────────

def sql_any_ip(c: dict, inv: Inventory) -> Optional[str]:
    if not need(c, "ipv4_enabled"):
        return None
    return "The authorized networks include 0.0.0.0/0: every IP address may connect." if set(need(c, "authorized_networks")) & WORLD else None


def sql_ssl(c: dict, inv: Inventory) -> Optional[str]:
    mode = c.get("ssl_mode")
    if mode in SSL_ONLY_MODES:
        return None
    if mode in (None, "SSL_MODE_UNSPECIFIED") and need(c, "require_ssl"):
        return None
    return "The instance accepts connections that are not encrypted."


def sql_public_ip(c: dict, inv: Inventory) -> Optional[str]:
    return "The instance has a public IP address." if need(c, "ipv4_enabled") else None


def sql_backups(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "backup_enabled") else "Automated backups are off."


def sql_deletion_protection(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "deletion_protection") else "Deletion protection is off."


# ── Compute Engine ──────────────────────────────────────────────────

def _gke_node(c: dict) -> bool:
    # GKE creates and manages these instances; they are configured through the cluster.
    return str(c.get("name", "")).startswith("gke-")


def _default_account(c: dict) -> Optional[dict]:
    for account in need(c, "service_accounts"):
        if str(account.get("email", "")).endswith("-compute@developer.gserviceaccount.com"):
            return account
    return None


def instance_full_api_access(c: dict, inv: Inventory) -> Optional[str]:
    if _gke_node(c):
        return None
    account = _default_account(c)
    if account and FULL_ACCESS_SCOPE in (account.get("scopes") or []):
        return "The instance runs as the default service account with access to all Cloud APIs."
    return None


def instance_default_account(c: dict, inv: Inventory) -> Optional[str]:
    if _gke_node(c):
        return None
    return "The instance runs as the Compute Engine default service account." if _default_account(c) else None


def instance_ip_forwarding(c: dict, inv: Inventory) -> Optional[str]:
    if _gke_node(c):
        return None
    return "IP forwarding is enabled: the instance may send and receive packets for other addresses." if need(c, "can_ip_forward") else None


def instance_shielded(c: dict, inv: Inventory) -> Optional[str]:
    if _gke_node(c):
        return None
    shielded = need(c, "shielded")
    missing = [label for key, label in (("vtpm", "vTPM"), ("integrity_monitoring", "integrity monitoring")) if not shielded.get(key)]
    return f"Shielded VM is not fully on: {' and '.join(missing)} disabled." if missing else None


def instance_public_ip(c: dict, inv: Inventory) -> Optional[str]:
    if _gke_node(c):
        return None
    return "The instance has a public IP address." if need(c, "has_external_ip") else None


def instance_serial_port(c: dict, inv: Inventory) -> Optional[str]:
    return "Connecting to the serial console is enabled." if _on(need(c, "metadata").get("serial-port-enable")) else None


def instance_project_ssh_keys(c: dict, inv: Inventory) -> Optional[str]:
    if _gke_node(c) or c.get("is_windows"):
        return None
    metadata = need(c, "metadata")
    if _on(metadata.get("block-project-ssh-keys")) or _on(metadata.get("enable-oslogin")):
        return None                       # with OS Login, SSH keys in metadata are not used
    return "Project-wide SSH keys are accepted: a key added to the project logs in to this instance."


# ── IAM ─────────────────────────────────────────────────────────────

def _user_service_account(member: str) -> bool:
    """Whether an IAM member is a service account a customer created or a default one.

    Google's own service agents (service-<number>@…, @gcp-sa-…, @cloudservices…)
    hold broad roles by design and are not counted.
    """
    kind, _, email = member.partition(":")
    if kind != "serviceAccount":
        return False
    local, _, domain = email.partition("@")
    if email.endswith("-compute@developer.gserviceaccount.com") or domain == "appspot.gserviceaccount.com":
        return True
    return domain.endswith(".iam.gserviceaccount.com") and not local.startswith("service-") and not domain.startswith("gcp-sa-")


def _admin_role(role: str) -> bool:
    return role in ("roles/owner", "roles/editor") or role.lower().endswith("admin")


def binding_admin_service_account(c: dict, inv: Inventory) -> Optional[str]:
    role = need(c, "role")
    if not _admin_role(role):
        return None
    accounts = sorted(m.partition(":")[2] for m in need(c, "members") if _user_service_account(m))
    return f"Service account {', '.join(accounts[:5])} holds {role} on the project." if accounts else None


def binding_personal_accounts(c: dict, inv: Inventory) -> Optional[str]:
    personal = sorted(m.partition(":")[2] for m in need(c, "members") if m.startswith("user:") and m.lower().endswith("@gmail.com"))
    return f"Personal Gmail account {', '.join(personal[:5])} holds {need(c, 'role')} on the project." if personal else None


def binding_service_account_user(c: dict, inv: Inventory) -> Optional[str]:
    role = need(c, "role")
    if role not in SERVICE_ACCOUNT_USE_ROLES:
        return None
    users = sorted(m.partition(":")[2] for m in need(c, "members") if m.startswith("user:"))
    if not users:
        return None
    return f"{', '.join(users[:5])} can act as every service account in the project ({role} granted at project level)."


def binding_public(c: dict, inv: Inventory) -> Optional[str]:
    public = sorted(set(need(c, "members")) & PUBLIC_MEMBERS)
    return f"{' and '.join(public)} hold {need(c, 'role')} on the project." if public else None


GCP_RULES: list[Rule] = [
    Rule("GN-GCP-GCS-001", "Cloud Storage bucket is public", "CRITICAL", "storage", "google_storage_bucket", bucket_public,
         "Remove allUsers and allAuthenticatedUsers from the bucket's permissions, or enforce public access prevention.", "5.1"),
    Rule("GN-GCP-GCS-002", "Bucket does not use uniform bucket-level access", "MEDIUM", "storage", "google_storage_bucket", bucket_uniform_access,
         "Enable uniform bucket-level access.", "5.2"),
    Rule("GN-GCP-GCS-003", "Bucket versioning is off", "LOW", "storage", "google_storage_bucket", bucket_versioning,
         "Enable object versioning so overwritten or deleted objects can be recovered."),
    Rule("GN-GCP-GCS-004", "Bucket logging is off", "LOW", "logging", "google_storage_bucket", bucket_logging,
         "Enable usage logging to a separate log bucket."),
    Rule("GN-GCP-FW-001", "SSH open to the internet", "CRITICAL", "network", "google_compute_firewall", _admin_port(22),
         "Restrict port 22 to known addresses or use Identity-Aware Proxy.", "3.6"),
    Rule("GN-GCP-FW-002", "RDP open to the internet", "CRITICAL", "network", "google_compute_firewall", _admin_port(3389),
         "Restrict port 3389 to known addresses or use Identity-Aware Proxy.", "3.7"),
    Rule("GN-GCP-FW-003", "Database or admin service port open to the internet", "HIGH", "network", "google_compute_firewall", firewall_sensitive_ports,
         "Restrict these ports to the application's own networks or service accounts."),
    Rule("GN-GCP-SQL-001", "Cloud SQL instance accepts connections from every IP address", "CRITICAL", "database", "google_sql_database_instance", sql_any_ip,
         "Remove 0.0.0.0/0 from the authorized networks.", "6.5"),
    Rule("GN-GCP-SQL-002", "Cloud SQL instance does not require SSL", "HIGH", "encryption", "google_sql_database_instance", sql_ssl,
         "Set the instance to allow only SSL connections.", "6.4"),
    Rule("GN-GCP-SQL-003", "Cloud SQL instance has a public IP address", "MEDIUM", "database", "google_sql_database_instance", sql_public_ip,
         "Use a private IP address and remove the public one.", "6.6"),
    Rule("GN-GCP-SQL-004", "Cloud SQL automated backups are off", "MEDIUM", "backup", "google_sql_database_instance", sql_backups,
         "Enable automated backups.", "6.7"),
    Rule("GN-GCP-SQL-005", "Cloud SQL deletion protection is off", "LOW", "backup", "google_sql_database_instance", sql_deletion_protection,
         "Enable deletion protection."),
    Rule("GN-GCP-GCE-001", "Instance uses the default service account with full API access", "HIGH", "iam", "google_compute_instance", instance_full_api_access,
         "Run the instance as a dedicated service account with only the roles it needs.", "4.2"),
    Rule("GN-GCP-GCE-002", "Instance uses the default service account", "MEDIUM", "iam", "google_compute_instance", instance_default_account,
         "Run the instance as a dedicated service account.", "4.1"),
    Rule("GN-GCP-GCE-003", "Instance has IP forwarding enabled", "MEDIUM", "network", "google_compute_instance", instance_ip_forwarding,
         "IP forwarding is fixed at creation: recreate the instance without it unless it is a router or NAT.", "4.6"),
    Rule("GN-GCP-GCE-004", "Shielded VM is not enabled", "LOW", "compute", "google_compute_instance", instance_shielded,
         "Stop the instance and turn on vTPM and integrity monitoring.", "4.8"),
    Rule("GN-GCP-GCE-005", "Instance has a public IP address", "MEDIUM", "network", "google_compute_instance", instance_public_ip,
         "Remove the external IP and reach the instance through a load balancer, Cloud NAT or Identity-Aware Proxy.", "4.9"),
    Rule("GN-GCP-GCE-006", "Serial console access is enabled", "MEDIUM", "compute", "google_compute_instance", instance_serial_port,
         "Remove the serial-port-enable metadata key or set it to false.", "4.5"),
    Rule("GN-GCP-GCE-007", "Instance accepts project-wide SSH keys", "LOW", "iam", "google_compute_instance", instance_project_ssh_keys,
         "Enable OS Login, or set block-project-ssh-keys to true on the instance.", "4.3"),
    Rule("GN-GCP-IAM-001", "Service account has administrator access to the project", "HIGH", "iam", "google_project_iam_binding", binding_admin_service_account,
         "Replace the role with the specific roles the service account needs.", "1.5"),
    Rule("GN-GCP-IAM-002", "Personal Gmail account has access to the project", "MEDIUM", "iam", "google_project_iam_binding", binding_personal_accounts,
         "Grant access to accounts of your organization and remove the personal account.", "1.1"),
    Rule("GN-GCP-IAM-003", "User can act as any service account in the project", "MEDIUM", "iam", "google_project_iam_binding", binding_service_account_user,
         "Grant the role on the individual service accounts the user needs, not on the project.", "1.6"),
    Rule("GN-GCP-IAM-004", "Project role is granted to everyone", "CRITICAL", "iam", "google_project_iam_binding", binding_public,
         "Remove allUsers and allAuthenticatedUsers from the project's permissions."),
]
