#!/usr/bin/env python3
"""
Jenkins OSS JCasC → CloudBees CI rbac.yaml Converter
=====================================================

Converts Jenkins open source JCasC authorization strategies into
CloudBees CI CasC rbac.yaml format.

Supported source formats:
  - matrix-auth plugin: globalMatrix / projectMatrix
  - role-strategy plugin: roleBased (global, items, agents)

Usage:
  python jcasc_to_cloudbees_rbac.py <input_jenkins_yaml> [output_rbac_yaml]

  If output is omitted, prints to stdout.

Author: CloudBees PS Migration Tooling
"""

import sys
import yaml
import re
import copy
from collections import defaultdict
from pathlib import Path


# ─────────────────────────────────────────────────────────────────────
# Permission Mapping: Jenkins OSS shorthand → CloudBees CI fully-qualified
# ─────────────────────────────────────────────────────────────────────
PERMISSION_MAP = {
    # Overall
    "Overall/Administer":    "hudson.model.Hudson.Administer",
    "Overall/Read":          "hudson.model.Hudson.Read",
    "Overall/Manage":        "hudson.model.Hudson.Manage",
    "Overall/SystemRead":    "hudson.model.Hudson.SystemRead",
    "Overall/RunScripts":    "hudson.model.Hudson.RunScripts",
    "Overall/ConfigureUpdateCenter": "hudson.model.Hudson.ConfigureUpdateCenter",
    "Overall/UploadPlugins": "hudson.model.Hudson.UploadPlugins",

    # Job/Item
    "Job/Read":       "hudson.model.Item.Read",
    "Job/Build":      "hudson.model.Item.Build",
    "Job/Create":     "hudson.model.Item.Create",
    "Job/Delete":     "hudson.model.Item.Delete",
    "Job/Configure":  "hudson.model.Item.Configure",
    "Job/Discover":   "hudson.model.Item.Discover",
    "Job/Cancel":     "hudson.model.Item.Cancel",
    "Job/Move":       "hudson.model.Item.Move",
    "Job/Workspace":  "hudson.model.Item.Workspace",

    # Run
    "Run/Delete":  "hudson.model.Run.Delete",
    "Run/Replay":  "hudson.model.Run.Replay",
    "Run/Update":  "hudson.model.Run.Update",

    # View
    "View/Read":       "hudson.model.View.Read",
    "View/Create":     "hudson.model.View.Create",
    "View/Delete":     "hudson.model.View.Delete",
    "View/Configure":  "hudson.model.View.Configure",

    # SCM
    "SCM/Tag": "hudson.scm.SCM.Tag",

    # Agent / Computer
    "Agent/Build":      "hudson.model.Computer.Build",
    "Agent/Configure":  "hudson.model.Computer.Configure",
    "Agent/Connect":    "hudson.model.Computer.Connect",
    "Agent/Create":     "hudson.model.Computer.Create",
    "Agent/Delete":     "hudson.model.Computer.Delete",
    "Agent/Disconnect": "hudson.model.Computer.Disconnect",
    "Agent/ExtendedRead": "hudson.model.Computer.ExtendedRead",

    # Credentials plugin
    "Credentials/Create":        "com.cloudbees.plugins.credentials.CredentialsProvider.Create",
    "Credentials/Delete":        "com.cloudbees.plugins.credentials.CredentialsProvider.Delete",
    "Credentials/ManageDomains": "com.cloudbees.plugins.credentials.CredentialsProvider.ManageDomains",
    "Credentials/Update":        "com.cloudbees.plugins.credentials.CredentialsProvider.Update",
    "Credentials/View":          "com.cloudbees.plugins.credentials.CredentialsProvider.View",
    "Credentials/UseOwn":        "com.cloudbees.plugins.credentials.CredentialsProvider.UseOwn",
    "Credentials/UseItem":       "com.cloudbees.plugins.credentials.CredentialsProvider.UseItem",

    # Lockable Resources plugin
    "Lockable-Resources/View":     "org.jenkins.plugins.lockableresources.LockableResourcesManager.View",
    "Lockable-Resources/Reserve":  "org.jenkins.plugins.lockableresources.LockableResourcesManager.Reserve",
    "Lockable-Resources/Steal":    "org.jenkins.plugins.lockableresources.LockableResourcesManager.Steal",
    "Lockable-Resources/Unlock":   "org.jenkins.plugins.lockableresources.LockableResourcesManager.Unlock",

    # Pipeline / Replay (sometimes shown differently)
    "Replay/Replay": "hudson.model.Run.Replay",

    # Release plugin
    "Release/Release": "hudson.plugins.release.ReleaseWrapper.Release",

    # Metrics (CloudBees)
    "Metrics/View":  "com.cloudbees.jenkins.plugin.metrics.views.Alerter.View",
    "Metrics/Mute":  "com.cloudbees.jenkins.plugin.metrics.views.Alerter.Mute",

    # Support (CloudBees)
    "Support/DownloadBundle": "com.cloudbees.jenkins.support.SupportPlugin.DownloadBundle",

    # RBAC (CloudBees)
    "Groups/View":    "nectar.plugins.rbac.groups.Group.View",
    "Groups/Manage":  "nectar.plugins.rbac.groups.Group.Manage",
    "Roles/View":     "nectar.plugins.rbac.roles.Role.View",
    "Roles/Allocate": "nectar.plugins.rbac.roles.Role.Allocate",

    # Template Catalogs (CloudBees)
    "TemplateCatalog/ViewCatalogs":   "com.cloudbees.pipeline.governance.templates.catalog.TemplateCatalogAction.ViewCatalogs",
    "TemplateCatalog/ManageCatalogs": "com.cloudbees.pipeline.governance.templates.catalog.TemplateCatalogAction.ManageCatalogs",

    # Operations Center (CloudBees)
    "ClientMaster/Configure": "com.cloudbees.opscenter.server.model.ClientMaster.Configure",
    "ClientMaster/Lifecycle":  "com.cloudbees.opscenter.server.model.ClientMaster.Lifecycle",

    # Managed Master (CloudBees - modern cloud)
    "ManagedMaster/Configure": "com.cloudbees.opscenter.server.model.ManagedMaster.Configure",
    "ManagedMaster/Lifecycle":  "com.cloudbees.opscenter.server.model.ManagedMaster.Lifecycle",
}

# Common CloudBees-specific permissions to suggest adding
CLOUDBEES_EXTRAS = {
    "admin": [
        "com.cloudbees.jenkins.plugin.metrics.views.Alerter.Mute",
        "com.cloudbees.jenkins.plugin.metrics.views.Alerter.View",
        "com.cloudbees.jenkins.support.SupportPlugin.DownloadBundle",
        "com.cloudbees.pipeline.governance.templates.catalog.TemplateCatalogAction.ManageCatalogs",
    ],
    "manager": [
        "hudson.model.Hudson.SystemRead",
        "hudson.model.Hudson.Manage",
        "com.cloudbees.plugins.credentials.CredentialsProvider.View",
        "com.cloudbees.pipeline.governance.templates.catalog.TemplateCatalogAction.ViewCatalogs",
        "com.cloudbees.jenkins.plugin.metrics.views.Alerter.View",
        "nectar.plugins.rbac.groups.Group.View",
        "nectar.plugins.rbac.roles.Role.View",
    ],
    "authenticated": [
        "hudson.model.Hudson.Read",
    ],
}


def map_permission(perm_shorthand):
    """Map Jenkins OSS permission shorthand to CloudBees fully-qualified format."""
    # Already fully qualified
    if "." in perm_shorthand and "/" not in perm_shorthand:
        return perm_shorthand

    mapped = PERMISSION_MAP.get(perm_shorthand)
    if mapped:
        return mapped

    # Attempt best-effort mapping for unknown permissions
    print(f"  ⚠  Unknown permission '{perm_shorthand}' - passing through as-is (manual review needed)",
          file=sys.stderr)
    return perm_shorthand


# ─────────────────────────────────────────────────────────────────────
# Parser: matrix-auth (globalMatrix / projectMatrix)
# ─────────────────────────────────────────────────────────────────────
def parse_matrix_auth(auth_config):
    """
    Parse globalMatrix or projectMatrix format.
    
    Formats handled:
      Legacy:  "Permission:sid"
      Modern:  "TYPE:Permission:sid"  (TYPE = USER, GROUP, EITHER)
      Entries: list of dicts with user/group + permissions
    """
    strategy_type = None
    permissions_data = None

    if "globalMatrix" in auth_config:
        strategy_type = "globalMatrix"
        permissions_data = auth_config["globalMatrix"]
    elif "projectMatrix" in auth_config:
        strategy_type = "projectMatrix"
        permissions_data = auth_config["projectMatrix"]
    else:
        return None, {}

    # Collect: sid → set of permissions
    role_assignments = defaultdict(lambda: {"permissions": set(), "type": "EITHER"})

    # Handle 'permissions' list format (string-based)
    if "permissions" in permissions_data:
        for entry in permissions_data["permissions"]:
            parts = entry.split(":")
            if len(parts) == 3:
                # "TYPE:Permission:sid"
                auth_type, perm, sid = parts
                role_assignments[sid]["permissions"].add(perm)
                if auth_type in ("USER", "GROUP"):
                    role_assignments[sid]["type"] = auth_type
            elif len(parts) == 2:
                # "Permission:sid"
                perm, sid = parts
                role_assignments[sid]["permissions"].add(perm)

    # Handle 'entries' list format (structured)
    if "entries" in permissions_data:
        for entry in permissions_data["entries"]:
            if "user" in entry:
                user_data = entry["user"]
                sid = user_data.get("name", "")
                perms = user_data.get("permissions", [])
                role_assignments[sid]["permissions"].update(perms)
                role_assignments[sid]["type"] = "USER"
            elif "group" in entry:
                group_data = entry["group"]
                sid = group_data.get("name", "")
                perms = group_data.get("permissions", [])
                role_assignments[sid]["permissions"].update(perms)
                role_assignments[sid]["type"] = "GROUP"

    return strategy_type, dict(role_assignments)


def convert_matrix_to_rbac(strategy_type, role_assignments):
    """
    Convert matrix-auth assignments into CloudBees rbac.yaml structure.
    
    Strategy: Group permissions by identical permission sets into roles,
    then create groups for each role with their members.
    """
    # Step 1: Identify unique permission sets and name them
    perm_set_to_sids = defaultdict(list)
    for sid, data in role_assignments.items():
        perm_key = frozenset(data["permissions"])
        perm_set_to_sids[perm_key].append({"sid": sid, "type": data["type"]})

    roles = []
    groups = []
    role_counter = 0
    used_role_names = set()

    # Step 2: Create roles and groups from unique permission sets
    for perm_set, sids in perm_set_to_sids.items():
        mapped_perms = sorted([map_permission(p) for p in perm_set])

        # Determine role name (ensure uniqueness)
        role_name = _infer_role_name(mapped_perms, role_counter)
        if role_name in used_role_names:
            role_name = f"{role_name}-{role_counter}"
        used_role_names.add(role_name)
        role_counter += 1

        # Determine if filterable (not admin)
        is_admin = "hudson.model.Hudson.Administer" in mapped_perms
        role_def = {"name": role_name, "permissions": mapped_perms}
        if not is_admin:
            role_def["filterable"] = "true"
        roles.append(role_def)

        # Build group membership
        users = []
        external_groups = []
        for entry in sids:
            if entry["type"] == "GROUP" or entry["sid"] in ("authenticated", "anonymous"):
                external_groups.append(entry["sid"])
            else:
                users.append(entry["sid"])

        group_name = f"{role_name}-group"
        group_def = {
            "name": group_name,
            "roles": [{"name": role_name}],
            "members": {}
        }
        if users:
            group_def["members"]["users"] = sorted(users)
        if external_groups:
            group_def["members"]["external_groups"] = sorted(external_groups)
        groups.append(group_def)

    return roles, groups


# ─────────────────────────────────────────────────────────────────────
# Parser: role-strategy (roleBased)
# ─────────────────────────────────────────────────────────────────────
def parse_role_strategy(auth_config):
    """Parse role-strategy plugin roleBased format."""
    if "roleBased" not in auth_config:
        return None

    role_based = auth_config["roleBased"]
    roles_config = role_based.get("roles", {})

    return {
        "global": roles_config.get("global", []),
        "items": roles_config.get("items", []),
        "agents": roles_config.get("agents", []),
    }


def convert_role_strategy_to_rbac(role_data):
    """
    Convert role-strategy roleBased config into CloudBees rbac.yaml.
    
    This is the more direct mapping since role-strategy already has
    a roles concept.
    """
    roles = []
    groups = []
    item_roles_notes = []

    # ── Global roles ──
    for role in role_data.get("global", []):
        role_name = role.get("name", "unnamed")
        perms = role.get("permissions", [])
        mapped_perms = sorted([map_permission(p) for p in perms])

        is_admin = "hudson.model.Hudson.Administer" in mapped_perms
        role_def = {"name": role_name, "permissions": mapped_perms}
        if not is_admin:
            role_def["filterable"] = "true"
        roles.append(role_def)

        # Membership - handle both 'assignments' (old) and 'entries' (new) formats
        users = []
        external_groups = []

        # Old format: assignments list of strings
        if "assignments" in role:
            for sid in role["assignments"]:
                if sid in ("authenticated", "anonymous"):
                    external_groups.append(sid)
                else:
                    users.append(sid)

        # New format: entries list of dicts
        if "entries" in role:
            for entry in role["entries"]:
                if "user" in entry:
                    users.append(entry["user"])
                elif "group" in entry:
                    external_groups.append(entry["group"])

        group_name = f"{role_name}-group"
        group_def = {
            "name": group_name,
            "roles": [{"name": role_name}],
            "members": {}
        }
        if users:
            group_def["members"]["users"] = sorted(users)
        if external_groups:
            group_def["members"]["external_groups"] = sorted(external_groups)
        groups.append(group_def)

    # ── Item roles (folder-level) ──
    # These can't be directly mapped to root-level rbac.yaml groups.
    # They need to become folder-level groups via items.yaml, or we note them.
    for role in role_data.get("items", []):
        role_name = role.get("name", "unnamed-item")
        pattern = role.get("pattern", ".*")
        perms = role.get("permissions", [])
        mapped_perms = sorted([map_permission(p) for p in perms])

        # Add as a filterable role (can be assigned at folder level)
        role_def = {
            "name": role_name,
            "filterable": "true",
            "permissions": mapped_perms
        }
        roles.append(role_def)

        users = []
        external_groups = []
        if "entries" in role:
            for entry in role["entries"]:
                if "user" in entry:
                    users.append(entry["user"])
                elif "group" in entry:
                    external_groups.append(entry["group"])
        if "assignments" in role:
            for sid in role["assignments"]:
                users.append(sid)

        note = {
            "role": role_name,
            "pattern": pattern,
            "users": users,
            "external_groups": external_groups,
            "note": (
                f"This item role used regex pattern '{pattern}' in Jenkins OSS. "
                f"In CloudBees CI, create a folder matching this scope and assign "
                f"a group with role '{role_name}' at that folder level via items.yaml."
            )
        }
        item_roles_notes.append(note)

    # ── Agent roles ──
    for role in role_data.get("agents", []):
        role_name = f"agent-{role.get('name', 'unnamed')}"
        perms = role.get("permissions", [])
        mapped_perms = sorted([map_permission(p) for p in perms])
        pattern = role.get("pattern", ".*")

        role_def = {
            "name": role_name,
            "filterable": "true",
            "permissions": mapped_perms
        }
        roles.append(role_def)

        note = {
            "role": role_name,
            "pattern": pattern,
            "note": (
                f"Agent role with pattern '{pattern}'. CloudBees CI handles agent "
                f"permissions differently. Review and adjust for shared agents or "
                f"Kubernetes pod templates."
            )
        }
        item_roles_notes.append(note)

    return roles, groups, item_roles_notes


# ─────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────
def _infer_role_name(permissions, counter):
    """Try to infer a meaningful role name from the permission set."""
    perm_set = set(permissions)

    if "hudson.model.Hudson.Administer" in perm_set:
        return "administer"
    if perm_set == {"hudson.model.Hudson.Read"}:
        return "authenticated"
    if perm_set <= {"hudson.model.Hudson.Read", "hudson.model.Item.Read", "hudson.model.View.Read"}:
        return "browser"

    has_create = "hudson.model.Item.Create" in perm_set
    has_configure = "hudson.model.Item.Configure" in perm_set
    has_build = "hudson.model.Item.Build" in perm_set
    has_delete = "hudson.model.Item.Delete" in perm_set

    if has_create and has_configure and has_build:
        if has_delete:
            return "developer-full"
        return "developer"
    if has_build and not has_configure:
        return "builder"
    if has_configure and not has_create:
        return "configurator"

    return f"custom-role-{counter}"


def build_rbac_yaml(roles, groups, remove_strategy="SYNC", add_cloudbees_extras=True):
    """Assemble the final CloudBees CI rbac.yaml structure."""
    # Optionally enrich admin/manager roles with CloudBees-specific permissions
    if add_cloudbees_extras:
        for role in roles:
            if role["name"] == "administer":
                # Admin already has Administer which implies everything
                pass
            elif "manager" in role["name"]:
                existing = set(role["permissions"])
                for extra in CLOUDBEES_EXTRAS.get("manager", []):
                    if extra not in existing:
                        role["permissions"].append(extra)
                role["permissions"] = sorted(role["permissions"])

    rbac = {
        "removeStrategy": {"rbac": remove_strategy},
        "roles": roles,
        "groups": groups,
    }
    return rbac


def generate_migration_report(source_type, roles, groups, item_notes=None):
    """Generate a human-readable migration report."""
    lines = [
        "=" * 70,
        "  MIGRATION REPORT: Jenkins OSS JCasC → CloudBees CI rbac.yaml",
        "=" * 70,
        "",
        f"  Source format: {source_type}",
        f"  Roles created: {len(roles)}",
        f"  Groups created: {len(groups)}",
        "",
        "  ROLES:",
    ]
    for r in roles:
        filterable = " (filterable)" if r.get("filterable") == "true" else ""
        lines.append(f"    • {r['name']}{filterable} — {len(r['permissions'])} permissions")

    lines.append("")
    lines.append("  GROUPS:")
    for g in groups:
        members = g.get("members", {})
        user_count = len(members.get("users", []))
        ext_count = len(members.get("external_groups", []))
        int_count = len(members.get("internal_groups", []))
        role_names = ", ".join(r["name"] for r in g.get("roles", []))
        lines.append(f"    • {g['name']} → roles: [{role_names}] | "
                      f"users: {user_count}, ext_groups: {ext_count}, int_groups: {int_count}")

    if item_notes:
        lines.append("")
        lines.append("  ⚠  MANUAL REVIEW REQUIRED (item/agent roles):")
        for note in item_notes:
            lines.append(f"    • {note['role']} (pattern: {note.get('pattern', 'N/A')})")
            lines.append(f"      {note['note']}")

    lines.extend([
        "",
        "  NEXT STEPS:",
        "    1. Review the generated rbac.yaml for correctness",
        "    2. Add any CloudBees-specific permissions (template catalogs, metrics, etc.)",
        "    3. Verify user/group names match your IdP (LDAP/SAML/AD)",
        "    4. If item roles were detected, create matching folders in items.yaml",
        "       and assign folder-level groups there",
        "    5. Add 'rbac: - rbac.yaml' to your bundle.yaml",
        "    6. Ensure jenkins.yaml has the correct authorizationStrategy",
        "    7. Test in a non-production controller first",
        "",
        "  JENKINS.YAML ADDITION NEEDED:",
        '    jenkins:',
        '      authorizationStrategy: "cloudbeesDiskAccessControl"',
        "",
        "=" * 70,
    ])
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────
# Main converter
# ─────────────────────────────────────────────────────────────────────
def convert(input_yaml_content):
    """
    Main entry point. Takes raw YAML string, returns:
      - rbac_yaml: dict ready to dump as YAML
      - report: string with migration notes
    """
    data = yaml.safe_load(input_yaml_content)

    # Navigate to authorizationStrategy (may be nested under 'jenkins:')
    auth_strategy = None
    if "jenkins" in data and "authorizationStrategy" in data["jenkins"]:
        auth_strategy = data["jenkins"]["authorizationStrategy"]
    elif "authorizationStrategy" in data:
        auth_strategy = data["authorizationStrategy"]
    else:
        raise ValueError(
            "Could not find 'authorizationStrategy' in the input YAML. "
            "Expected it under 'jenkins.authorizationStrategy' or at root level."
        )

    item_notes = []

    # Detect format and convert
    if "roleBased" in auth_strategy:
        source_type = "role-strategy (roleBased)"
        role_data = parse_role_strategy(auth_strategy)
        roles, groups, item_notes = convert_role_strategy_to_rbac(role_data)

    elif "globalMatrix" in auth_strategy or "projectMatrix" in auth_strategy:
        source_type = "matrix-auth (globalMatrix/projectMatrix)"
        strategy_type, role_assignments = parse_matrix_auth(auth_strategy)
        roles, groups = convert_matrix_to_rbac(strategy_type, role_assignments)

    else:
        strategy_keys = list(auth_strategy.keys())
        raise ValueError(
            f"Unsupported authorization strategy: {strategy_keys}. "
            f"Supported: roleBased, globalMatrix, projectMatrix"
        )

    # Assemble output
    rbac_yaml = build_rbac_yaml(roles, groups)
    report = generate_migration_report(source_type, roles, groups, item_notes)

    return rbac_yaml, report


# ─────────────────────────────────────────────────────────────────────
# YAML output formatting
# ─────────────────────────────────────────────────────────────────────
class RbacYamlDumper(yaml.SafeDumper):
    """Custom YAML dumper for clean rbac.yaml output."""
    pass


def str_representer(dumper, data):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


RbacYamlDumper.add_representer(str, str_representer)


def format_rbac_yaml(rbac_dict):
    """Format the rbac dict into clean YAML string."""
    return yaml.dump(
        rbac_dict,
        Dumper=RbacYamlDumper,
        default_flow_style=False,
        sort_keys=False,
        width=120,
        indent=2,
    )


# ─────────────────────────────────────────────────────────────────────
# Validation & Completeness Checking
# ─────────────────────────────────────────────────────────────────────
def validate_input_coverage(input_yaml_content):
    """
    Parse the input JCasC YAML and report on:
    1. All permissions found in the source
    2. Which ones have mappings vs which are unknown
    3. Any users/groups referenced
    4. Overall completeness score

    Returns a validation report dict.
    """
    data = yaml.safe_load(input_yaml_content)

    auth_strategy = None
    if "jenkins" in data and "authorizationStrategy" in data["jenkins"]:
        auth_strategy = data["jenkins"]["authorizationStrategy"]
    elif "authorizationStrategy" in data:
        auth_strategy = data["authorizationStrategy"]
    else:
        return {"error": "No authorizationStrategy found"}

    all_permissions = set()
    all_users = set()
    all_groups = set()

    # Extract all permissions from any format
    def extract_from_dict(d, depth=0):
        if isinstance(d, dict):
            for k, v in d.items():
                if k == "permissions" and isinstance(v, list):
                    for p in v:
                        # Handle "TYPE:Perm:sid", "Perm:sid", or just "Perm"
                        if isinstance(p, str):
                            parts = p.split(":")
                            if len(parts) == 3:
                                all_permissions.add(parts[1])
                                sid = parts[2]
                                if parts[0] == "USER":
                                    all_users.add(sid)
                                elif parts[0] == "GROUP":
                                    all_groups.add(sid)
                            elif len(parts) == 2:
                                all_permissions.add(parts[0])
                                all_users.add(parts[1])
                            else:
                                all_permissions.add(p)
                elif k == "entries" and isinstance(v, list):
                    for entry in v:
                        if isinstance(entry, dict):
                            if "user" in entry:
                                u = entry["user"]
                                if isinstance(u, dict):
                                    all_users.add(u.get("name", ""))
                                    perms = u.get("permissions", [])
                                    all_permissions.update(perms)
                                else:
                                    all_users.add(u)
                            if "group" in entry:
                                g = entry["group"]
                                if isinstance(g, dict):
                                    all_groups.add(g.get("name", ""))
                                    perms = g.get("permissions", [])
                                    all_permissions.update(perms)
                                else:
                                    all_groups.add(g)
                elif k == "assignments" and isinstance(v, list):
                    for sid in v:
                        if sid in ("authenticated", "anonymous"):
                            all_groups.add(sid)
                        else:
                            all_users.add(sid)
                else:
                    extract_from_dict(v, depth + 1)
        elif isinstance(d, list):
            for item in d:
                extract_from_dict(item, depth + 1)

    extract_from_dict(auth_strategy)

    # Check mapping coverage
    mapped = set()
    unmapped = set()
    already_qualified = set()

    for perm in all_permissions:
        if perm in PERMISSION_MAP:
            mapped.add(perm)
        elif "." in perm and "/" not in perm:
            already_qualified.add(perm)
        else:
            unmapped.add(perm)

    total = len(all_permissions)
    covered = len(mapped) + len(already_qualified)
    coverage_pct = (covered / total * 100) if total > 0 else 100

    return {
        "total_permissions": total,
        "mapped_permissions": sorted(mapped),
        "already_qualified": sorted(already_qualified),
        "unmapped_permissions": sorted(unmapped),
        "coverage_percent": round(coverage_pct, 1),
        "all_users": sorted(all_users),
        "all_groups": sorted(all_groups),
        "strategy_type": list(auth_strategy.keys()),
    }


def fetch_permissions_from_instance(jenkins_url, username, api_token):
    """
    Fetch all available permissions from a running Jenkins/CloudBees CI instance.
    
    Uses the Jenkins API to discover permissions registered by all installed plugins.
    This can be used to build/extend the permission mapping dynamically.
    
    Returns a list of permission strings.
    
    Usage:
      perms = fetch_permissions_from_instance(
          "https://my-jenkins.example.com",
          "admin",
          "my-api-token"
      )
    """
    import urllib.request
    import json
    import base64

    # The RBAC roles page on CloudBees CI exposes available permissions
    # For Jenkins OSS, we can query the security configuration
    urls_to_try = [
        f"{jenkins_url}/roles/api/json?depth=2",       # CloudBees CI RBAC
        f"{jenkins_url}/configureSecurity/api/json",     # Jenkins security config
    ]

    auth_header = base64.b64encode(f"{username}:{api_token}".encode()).decode()
    headers = {"Authorization": f"Basic {auth_header}"}

    for url in urls_to_try:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read())
                # Extract permissions from CloudBees RBAC roles API
                permissions = set()
                if "roles" in data:
                    for role in data["roles"]:
                        for perm in role.get("grantedPermissions", []):
                            permissions.add(perm)
                return sorted(permissions)
        except Exception:
            continue

    return []


def generate_validation_report(validation_result):
    """Format a validation report for the consultant."""
    v = validation_result

    if "error" in v:
        return f"  ❌ Validation Error: {v['error']}"

    lines = [
        "",
        "=" * 70,
        "  INPUT VALIDATION & COVERAGE REPORT",
        "=" * 70,
        "",
        f"  Authorization Strategy: {', '.join(v['strategy_type'])}",
        f"  Total unique permissions found: {v['total_permissions']}",
        f"  Coverage: {v['coverage_percent']}%",
        "",
    ]

    if v["mapped_permissions"]:
        lines.append(f"  ✅ MAPPED ({len(v['mapped_permissions'])} permissions):")
        for p in v["mapped_permissions"]:
            lines.append(f"     {p}  →  {PERMISSION_MAP[p]}")

    if v["already_qualified"]:
        lines.append(f"")
        lines.append(f"  ✅ ALREADY FULLY-QUALIFIED ({len(v['already_qualified'])} permissions):")
        for p in v["already_qualified"]:
            lines.append(f"     {p}")

    if v["unmapped_permissions"]:
        lines.append(f"")
        lines.append(f"  ⚠  UNMAPPED ({len(v['unmapped_permissions'])} permissions) — MANUAL REVIEW:")
        for p in v["unmapped_permissions"]:
            lines.append(f"     ❓ {p}")
        lines.append(f"")
        lines.append(f"  These permissions are likely from plugins. To resolve:")
        lines.append(f"    1. Check the plugin docs for the fully-qualified permission class")
        lines.append(f"    2. Or run: python jcasc_to_cloudbees_rbac.py --discover <jenkins_url> <user> <token>")
        lines.append(f"    3. Or on the CloudBees CI instance: <url>/roles/api/json?depth=2")
        lines.append(f"    4. Or on Jenkins OSS: Manage Jenkins → Script Console →")
        lines.append(f"       Jenkins.get().getAuthorizationStrategy().descriptor.allPermissions")

    lines.extend([
        "",
        f"  IDENTITIES FOUND:",
        f"    Users:  {', '.join(v['all_users']) if v['all_users'] else '(none)'}",
        f"    Groups: {', '.join(v['all_groups']) if v['all_groups'] else '(none)'}",
        "",
        "=" * 70,
    ])
    return "\n".join(lines)


GROOVY_PERMISSION_DISCOVERY = '''
// Groovy script for Jenkins Script Console
// Lists all registered permissions with their fully-qualified IDs
// Run at: <jenkins_url>/script

import hudson.security.Permission
import hudson.security.PermissionGroup

println "=" * 70
println "  ALL REGISTERED PERMISSIONS"
println "=" * 70
println ""

PermissionGroup.getAll().each { group ->
    println "  [${group.title}]"
    group.getPermissions().each { perm ->
        println "    ${perm.group.title}/${perm.name} → ${perm.id}"
    }
    println ""
}
'''


# ─────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────
def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python jcasc_to_cloudbees_rbac.py <input.yaml> [output_rbac.yaml]")
        print("  python jcasc_to_cloudbees_rbac.py --validate <input.yaml>")
        print("  python jcasc_to_cloudbees_rbac.py --discover <jenkins_url> <user> <token>")
        print("  python jcasc_to_cloudbees_rbac.py --groovy")
        print("")
        print("Modes:")
        print("  (default)    Convert Jenkins OSS JCasC to CloudBees CI rbac.yaml")
        print("  --validate   Check input coverage without converting")
        print("  --discover   Fetch permissions from a running instance")
        print("  --groovy     Print Groovy script for Jenkins Script Console permission discovery")
        sys.exit(1)

    # Mode: --groovy (print discovery script)
    if sys.argv[1] == "--groovy":
        print(GROOVY_PERMISSION_DISCOVERY)
        sys.exit(0)

    # Mode: --discover (fetch from running instance)
    if sys.argv[1] == "--discover":
        if len(sys.argv) < 5:
            print("Usage: python jcasc_to_cloudbees_rbac.py --discover <jenkins_url> <user> <token>",
                  file=sys.stderr)
            sys.exit(1)
        perms = fetch_permissions_from_instance(sys.argv[2], sys.argv[3], sys.argv[4])
        if perms:
            print(f"Found {len(perms)} permissions:")
            for p in perms:
                print(f"  {p}")
        else:
            print("Could not fetch permissions. Try the Groovy script instead:")
            print("  python jcasc_to_cloudbees_rbac.py --groovy")
        sys.exit(0)

    # Mode: --validate (check coverage)
    if sys.argv[1] == "--validate":
        if len(sys.argv) < 3:
            print("Usage: python jcasc_to_cloudbees_rbac.py --validate <input.yaml>",
                  file=sys.stderr)
            sys.exit(1)
        input_path = Path(sys.argv[2])
        if not input_path.exists():
            print(f"Error: Input file not found: {input_path}", file=sys.stderr)
            sys.exit(1)
        input_content = input_path.read_text()
        result = validate_input_coverage(input_content)
        print(generate_validation_report(result))
        if result.get("unmapped_permissions"):
            sys.exit(2)  # Exit code 2 = unmapped permissions found
        sys.exit(0)

    # Mode: default (convert)
    input_path = Path(sys.argv[1])
    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    input_content = input_path.read_text()

    # Always run validation first
    validation = validate_input_coverage(input_content)
    print(generate_validation_report(validation), file=sys.stderr)

    try:
        rbac_yaml, report = convert(input_content)
    except (ValueError, yaml.YAMLError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    # Print migration report to stderr
    print(report, file=sys.stderr)

    # Output YAML
    output_str = format_rbac_yaml(rbac_yaml)

    if len(sys.argv) >= 3:
        output_path = Path(sys.argv[2])
        output_path.write_text(output_str)
        print(f"\n  ✅ rbac.yaml written to: {output_path}", file=sys.stderr)
    else:
        print(output_str)


if __name__ == "__main__":
    main()
