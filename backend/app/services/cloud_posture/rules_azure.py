"""Posture rules for Azure resources.

CIS numbers refer to the CIS Microsoft Azure Foundations Benchmark v2.0.0 and
were checked against the control list Microsoft publishes for Azure Policy
(learn.microsoft.com/azure/governance/policy/samples/cis-azure-2-0-0).
A number is given only where the rule tests the same thing as the CIS
recommendation; the rules are not a certified implementation of the benchmark.
"""
from __future__ import annotations

from typing import Optional

from app.services.cloud_posture.rules import (
    ADMIN_PORTS, SENSITIVE_PORTS, Inventory, Rule, Unknown, need, port_spec_covers,
)

# How Azure writes "any source on the internet" in a network security rule.
WORLD_SOURCES = {"*", "0.0.0.0/0", "::/0", "internet", "any", "/0"}
OLD_TLS = {"TLS1_0", "TLS1_1", "1.0", "1.1"}


def known(config: dict, key: str):
    """Value of a setting, or :class:`Unknown` when it was not read or Azure returned no value."""
    value = need(config, key)
    if value is None:
        raise Unknown(key)
    return value


# ── storage accounts ────────────────────────────────────────────────

def storage_public_blobs(c: dict, inv: Inventory) -> Optional[str]:
    # Azure returns no value on accounts created before the setting existed, and its
    # meaning for those changed between API versions, so "no value" is not judged.
    if known(c, "allow_blob_public_access"):
        return "Anonymous public access to blobs is allowed: any container in the account can be made public."
    return None


def storage_https(c: dict, inv: Inventory) -> Optional[str]:
    return None if known(c, "https_only") else "Secure transfer is not required, so the account accepts plain HTTP."


def storage_tls(c: dict, inv: Inventory) -> Optional[str]:
    version = need(c, "min_tls_version")
    if version is None:
        return "No minimum TLS version is set on the account."
    return f"The minimum TLS version is {version.replace('TLS', 'TLS ').replace('_', '.')}." if version in OLD_TLS else None


def storage_network(c: dict, inv: Inventory) -> Optional[str]:
    if known(c, "network_default_action") == "Allow":
        return "The default network rule is Allow: the account can be reached from every network."
    return None


def storage_infrastructure_encryption(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "infrastructure_encryption_enabled") else "Infrastructure (double) encryption is not enabled."


# ── network security groups ─────────────────────────────────────────

def _open_rule(config: dict, port: int) -> Optional[dict]:
    """The inbound rule that lets the whole internet reach a TCP port, if any.

    Rules apply in priority order, so the first internet-wide rule that covers
    the port decides: an earlier Deny hides a later Allow.
    """
    for rule in sorted(need(config, "inbound_rules"), key=lambda r: r.get("priority") or 0):
        if str(rule.get("protocol", "*")).lower() not in ("tcp", "*"):
            continue
        if not {str(s).lower() for s in rule.get("sources") or []} & WORLD_SOURCES:
            continue
        if any(port_spec_covers(spec, port) for spec in rule.get("ports") or []):
            return rule if rule.get("access") == "Allow" else None
    return None


def _admin_port(port: int):
    def check(c: dict, inv: Inventory) -> Optional[str]:
        rule = _open_rule(c, port)
        if rule is None:
            return None
        return f"{ADMIN_PORTS[port]} (port {port}) is open to the whole internet by rule '{rule.get('name')}'."
    return check


def nsg_sensitive_ports(c: dict, inv: Inventory) -> Optional[str]:
    hits = sorted(f"{name} ({port})" for port, name in SENSITIVE_PORTS.items() if _open_rule(c, port))
    return f"Open to the whole internet: {', '.join(hits)}." if hits else None


# ── SQL servers ─────────────────────────────────────────────────────

def _any_ip(rule: dict) -> bool:
    return rule.get("start_ip") == "0.0.0.0" and rule.get("end_ip") == "255.255.255.255"


def sql_any_ip(c: dict, inv: Inventory) -> Optional[str]:
    if c.get("public_network_access") == "Disabled":
        return None
    names = sorted(str(r.get("name")) for r in need(c, "firewall_rules") if _any_ip(r))
    return f"Firewall rule {', '.join(names)} allows every IP address on the internet." if names else None


def sql_auditing(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "auditing_enabled") else "Server auditing is off."


def sql_tls(c: dict, inv: Inventory) -> Optional[str]:
    version = need(c, "minimal_tls_version")
    return f"The server accepts TLS {version}." if version in OLD_TLS else None


def sql_public_network(c: dict, inv: Inventory) -> Optional[str]:
    if known(c, "public_network_access") == "Disabled":
        return None
    return "Public network access is enabled: the server has a public endpoint guarded only by its firewall rules."


def sql_azure_services(c: dict, inv: Inventory) -> Optional[str]:
    if c.get("public_network_access") == "Disabled":
        return None
    for rule in need(c, "firewall_rules"):
        if rule.get("start_ip") == "0.0.0.0" and rule.get("end_ip") == "0.0.0.0":
            return (
                "'Allow Azure services and resources to access this server' is on, which admits connections "
                "from any Azure subscription, not only yours."
            )
    return None


# ── key vaults ──────────────────────────────────────────────────────

def vault_recoverable(c: dict, inv: Inventory) -> Optional[str]:
    if need(c, "soft_delete_enabled") is False:
        return "Soft delete is off: a deleted vault, key or secret cannot be recovered."
    if not need(c, "purge_protection_enabled"):
        return "Purge protection is off: a deleted vault, key or secret can be permanently purged before the retention period ends."
    return None


def vault_rbac(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "enable_rbac_authorization") else "The vault uses access policies instead of Azure role-based access control."


def vault_network(c: dict, inv: Inventory) -> Optional[str]:
    if c.get("public_network_access") == "Disabled":
        return None
    if known(c, "network_acls_default_action") == "Allow":
        return "The vault firewall allows every network: the vault can be reached from the whole internet."
    return None


# ── compute and access ──────────────────────────────────────────────

def vm_managed_disks(c: dict, inv: Inventory) -> Optional[str]:
    return None if need(c, "uses_managed_disks") else "The OS disk is an unmanaged disk (a VHD in a storage account)."


def owner_service_principal(c: dict, inv: Inventory) -> Optional[str]:
    if c.get("role_definition_name") != "Owner" or not c.get("is_subscription_scope"):
        return None
    if need(c, "principal_type") != "ServicePrincipal":
        return None
    return (
        "A service principal is Owner of the whole subscription. Whoever holds its credential can change "
        "anything, including who has access."
    )


def custom_admin_role(c: dict, inv: Inventory) -> Optional[str]:
    if "*" not in need(c, "actions"):
        return None
    wide = [s for s in need(c, "assignable_scopes") if s == "/" or s.lower().count("/") == 2 and s.lower().startswith("/subscriptions/")]
    if not wide:
        return None
    return "This custom role allows every action (*) and can be assigned at subscription scope."


AZURE_RULES: list[Rule] = [
    Rule("GN-AZURE-STG-001", "Storage account allows public blob access", "HIGH", "storage", "azurerm_storage_account", storage_public_blobs,
         "Set 'Allow Blob anonymous access' to Disabled on the storage account.", "3.7"),
    Rule("GN-AZURE-STG-002", "Storage account accepts plain HTTP", "HIGH", "encryption", "azurerm_storage_account", storage_https,
         "Set 'Secure transfer required' to Enabled.", "3.1"),
    Rule("GN-AZURE-STG-003", "Storage account allows TLS older than 1.2", "MEDIUM", "encryption", "azurerm_storage_account", storage_tls,
         "Set the minimum TLS version to 1.2.", "3.15"),
    Rule("GN-AZURE-STG-004", "Storage account is reachable from all networks", "MEDIUM", "network", "azurerm_storage_account", storage_network,
         "Set the default network access rule to Deny and allow only the networks that need access.", "3.8"),
    Rule("GN-AZURE-STG-005", "Storage account has no infrastructure encryption", "LOW", "encryption", "azurerm_storage_account", storage_infrastructure_encryption,
         "Infrastructure encryption can only be chosen when an account is created: create a new account with it enabled and move the data.", "3.2"),
    Rule("GN-AZURE-NSG-001", "SSH open to the internet", "CRITICAL", "network", "azurerm_network_security_group", _admin_port(22),
         "Restrict port 22 to known addresses, or use Azure Bastion or just-in-time access.", "6.2"),
    Rule("GN-AZURE-NSG-002", "RDP open to the internet", "CRITICAL", "network", "azurerm_network_security_group", _admin_port(3389),
         "Restrict port 3389 to known addresses, or use Azure Bastion or just-in-time access.", "6.1"),
    Rule("GN-AZURE-NSG-003", "Database or admin service port open to the internet", "HIGH", "network", "azurerm_network_security_group", nsg_sensitive_ports,
         "Restrict these ports to the application's own subnets."),
    Rule("GN-AZURE-SQL-001", "SQL server firewall allows every IP address", "CRITICAL", "database", "azurerm_mssql_server", sql_any_ip,
         "Delete the firewall rule and allow only the addresses that need access, or use a private endpoint.", "4.1.2"),
    Rule("GN-AZURE-SQL-002", "SQL server auditing is off", "MEDIUM", "logging", "azurerm_mssql_server", sql_auditing,
         "Enable auditing on the server.", "4.1.1"),
    Rule("GN-AZURE-SQL-003", "SQL server accepts TLS older than 1.2", "MEDIUM", "encryption", "azurerm_mssql_server", sql_tls,
         "Set the minimum TLS version to 1.2."),
    Rule("GN-AZURE-SQL-004", "SQL server has public network access", "MEDIUM", "database", "azurerm_mssql_server", sql_public_network,
         "Disable public network access and connect through a private endpoint."),
    Rule("GN-AZURE-SQL-005", "SQL server admits all Azure services", "MEDIUM", "database", "azurerm_mssql_server", sql_azure_services,
         "Turn off 'Allow Azure services and resources to access this server' and allow specific networks."),
    Rule("GN-AZURE-KV-001", "Key vault is not recoverable", "MEDIUM", "backup", "azurerm_key_vault", vault_recoverable,
         "Enable soft delete and purge protection on the vault.", "8.5"),
    Rule("GN-AZURE-KV-002", "Key vault does not use role-based access control", "LOW", "iam", "azurerm_key_vault", vault_rbac,
         "Switch the vault's permission model to Azure role-based access control.", "8.6"),
    Rule("GN-AZURE-KV-003", "Key vault is reachable from all networks", "MEDIUM", "network", "azurerm_key_vault", vault_network,
         "Set the vault firewall's default action to Deny and allow specific networks, or use a private endpoint."),
    Rule("GN-AZURE-VM-001", "Virtual machine uses unmanaged disks", "MEDIUM", "compute", "azurerm_virtual_machine", vm_managed_disks,
         "Migrate the virtual machine to managed disks.", "7.2"),
    Rule("GN-AZURE-IAM-001", "Service principal is Owner of the subscription", "MEDIUM", "iam", "azurerm_role_assignment", owner_service_principal,
         "Give the service principal a narrower role at the scope it works in."),
    Rule("GN-AZURE-IAM-002", "Custom role grants full administrator access", "HIGH", "iam", "azurerm_role_definition", custom_admin_role,
         "Replace the wildcard with the actions the role needs, or use a built-in role.", "1.23"),
]
