# Jenkins OSS JCasC → CloudBees CI rbac.yaml Migration Tool

## Overview

This Python tool converts Jenkins open source JCasC authorization configurations
into CloudBees CI Configuration as Code (CasC) `rbac.yaml` format.

## Supported Source Formats

| Source Plugin | JCasC Key | Notes |
|---|---|---|
| **matrix-auth** | `globalMatrix` / `projectMatrix` | Groups permissions by identical sets into roles |
| **role-strategy** | `roleBased` | Direct mapping of global/item/agent roles |

## Usage

```bash
# Convert: output to stdout
python jcasc_to_cloudbees_rbac.py jenkins.yaml

# Convert: write to file
python jcasc_to_cloudbees_rbac.py jenkins.yaml rbac.yaml

# Validate only: check permission coverage without converting
python jcasc_to_cloudbees_rbac.py --validate jenkins.yaml
# Exit code 0 = 100% coverage, Exit code 2 = unmapped permissions found

# Discover permissions from running instance (CloudBees CI RBAC API)
python jcasc_to_cloudbees_rbac.py --discover https://jenkins.example.com admin api-token

# Generate Groovy script for Jenkins Script Console permission discovery
python jcasc_to_cloudbees_rbac.py --groovy

# Capture reports separately from YAML output
python jcasc_to_cloudbees_rbac.py jenkins.yaml rbac.yaml 2>migration_report.txt
```

## Validation & Completeness Checking

The tool now validates that **all permissions in the source YAML have known mappings**
before conversion. This addresses the real-world issue that installed plugins add
their own permissions (Artifactory, Gerrit, Lockable Resources, etc.) that may
not be in the built-in mapping table.

**Workflow for the consultant:**

1. Run `--validate` first to get a coverage report
2. If unmapped permissions are found, resolve them:
   - Check the plugin docs for the fully-qualified Java permission class
   - Use `--discover` against the source Jenkins instance to fetch all registered permissions
   - Use `--groovy` to get a script for the Jenkins Script Console that lists all permissions
   - Query the CloudBees CI RBAC API: `<url>/roles/api/json?depth=2`
3. Add any missing mappings to the `PERMISSION_MAP` dict in the script
4. Re-run `--validate` to confirm 100% coverage
5. Then run the conversion

## What It Does

1. **Parses** the source JCasC `jenkins.yaml` and detects the authorization strategy
2. **Maps permissions** from Jenkins OSS shorthand (`Job/Build`) to CloudBees fully-qualified format (`hudson.model.Item.Build`)
3. **Creates roles** from either direct role definitions (role-strategy) or by grouping identical permission sets (matrix-auth)
4. **Creates groups** with user and external_group membership
5. **Flags item/agent roles** that need manual folder-level setup in `items.yaml`
6. **Generates a migration report** with next steps

## What It Does NOT Do

- Does **not** create the `jenkins.yaml` authorizationStrategy entry (but tells you what to add)
- Does **not** generate `items.yaml` for folder-level RBAC (item roles are flagged for manual review)
- Does **not** add CloudBees-specific permissions like template catalogs, metrics, etc. (but the code has hooks for this)
- Does **not** validate against a running CloudBees instance

## Post-Conversion Steps

1. **Review** the generated `rbac.yaml` — verify role names, permissions, and group membership
2. **Add CloudBees-specific permissions** as needed:
   - `com.cloudbees.pipeline.governance.templates.catalog.TemplateCatalogAction.ViewCatalogs`
   - `com.cloudbees.jenkins.plugin.metrics.views.Alerter.View`
   - `nectar.plugins.rbac.groups.Group.View` / `nectar.plugins.rbac.roles.Role.View`
3. **Verify IdP group names** match what your LDAP/SAML/AD provides
4. **Handle item roles** — if the source had regex-pattern item roles, create corresponding folders in `items.yaml` and assign folder-level groups
5. **Update bundle.yaml** to include the rbac entry:
   ```yaml
   rbac:
     - "rbac.yaml"
   ```
6. **Update jenkins.yaml** with the authorization strategy:
   ```yaml
   jenkins:
     authorizationStrategy: "cloudbeesDiskAccessControl"
   ```
7. **Set controller opt-out** if managing RBAC per-controller (not inheriting from OC)
8. **Test** on a non-production controller first

## Migration Patterns

### Pattern A: Centralized OC (simple, uniform access)
- Convert once, apply `rbac.yaml` to the OC CasC bundle
- All controllers inherit the same roles/groups
- No opt-out needed

### Pattern B: Per-Controller RBAC (isolated teams)
- Run the converter per source Jenkins instance
- Place each `rbac.yaml` in the corresponding controller's CasC bundle
- Opt controllers out to "Enforce Authentication only" on the OC

### Pattern C: Hybrid (shared baseline + per-controller folders)
- Convert the common roles to the OC `rbac.yaml`
- Use `items.yaml` on each controller for folder-level group assignments
- Keeps OC authorization enforcement enabled

## Requirements

- Python 3.7+
- PyYAML (`pip install pyyaml`)

## Note on CloudBees CasC Export Quality

The built-in CasC export (`Manage Jenkins → CloudBees CasC export and update`)
has improved significantly since ~2022-2023 when it occasionally produced YAML
with syntax errors. Current versions include JSON schema-based validation and
inline validation messages. CloudBees also provides a "Transform an exported bundle"
workflow acknowledging that exports may need cleanup.

**Recommendation:** If using the export as your starting point (Migration Pattern 2),
always diff the exported YAML against expected output before deploying. The export
is a starting point, not a finished product. This converter tool (Pattern 4) avoids
that issue entirely by generating fresh, clean YAML from the source config.
