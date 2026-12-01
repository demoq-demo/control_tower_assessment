#!/usr/bin/env python3
"""
AWS Control Tower Assessment
============================
Read-only assessment of an AWS Control Tower landing zone, run from the
Organizations MANAGEMENT account (built for AWS CloudShell, works anywhere
with boto3 and credentials).

What it inspects
  * Landing zone      version vs latest, status, drift, manifest (governed regions,
                      centralized logging, KMS, retention, access management, backup),
                      recent landing-zone operations
  * Organization      OU tree, OU registration, accounts, enrollment evidence,
                      shared accounts (Log Archive / Audit), suspended accounts
  * Baselines         enabled baselines per OU/account, status, drift, version skew
  * Controls          enabled controls per OU, behaviour (Preventive / Detective /
                      Proactive) from the AWS Control Catalog, status + drift,
                      inferred mandatory controls, strongly-recommended gaps
  * Overview          org at a glance, accounts per OU, landing zone integrations (logging, Config,
                      Backup, Identity Center), baselines, security services + delegated admins
  * SCP insights      plain-English explanation of every statement, SCPs by OU (direct +
                      inherited), protection themes per OU, allowed/denied Regions per account,
                      encryption enforcement (SCP/RCP/controls) and accounts affected
  * SCP / RCP / other organization policies: content, targets, every affected
                      account (direct + inherited), per-target quota use, size quota,
                      statement-level analysis (deny-all, NotAction, region deny,
                      root restriction, principal exemptions, allow-list strategy,
                      Control Tower role exemptions), duplicates, unattached
  * CloudFormation    stacks + StackSets in the home region (Control Tower, CfCT, AFT,
                      customer), stack instances per account/region, drift, failed ops
  * IAM (management)  root (MFA/keys/usage), centralized root access, password policy,
                      credential report users, roles (Control Tower service roles,
                      admin rights, trust relationships / external accounts, unused),
                      customer managed policies
  * Identity Center   instance, permission sets, session duration, admin sets,
                      provisioning to the management account
  * Org services      organization CloudTrail, delegated administrators, trusted access,
                      GuardDuty / Security Hub delegated admin per governed Region,
                      Access Analyzer / Config in mgmt account, active Access Analyzer findings
  * Operations        Account Factory provisioned products (TAINTED/ERROR, version skew),
                      failed control operations, Identity Center provisioning failures and
                      outdated permission sets, CfCT / AFT / LZA pipeline health,
                      AI opt-out / declarative / tag / backup policy adoption
  * Mgmt account      multi-Region workload inventory, spend by service, account-level hygiene
  * Lifecycle         version currency/age, auto-enrollment, upgrade blockers (incl. 4.0 prerequisite),
                      baseline Region coverage after Region changes, Control Catalog recommendations,
                      legacy/deprecated controls, lifecycle-event alerting
  * Drift             CT API drift, structural drift, CloudFormation drift, CloudTrail
                      out-of-band changes, optional live drift detection
  Scope: management account only. Nothing is read from inside member accounts.

Outputs  ./ct-assessment-<account>-<UTC timestamp>/
  report.html   self-contained, collapsible, searchable, sortable; every table exportable to CSV
                from the report (Export center), including findings and the action plan
  *.csv         only with --csv: one CSV per table, plus findings.csv
  raw.json      everything collected (re-render offline with --from-json)
  ../<folder>.zip   CloudShell: Actions > Download file > enter the zip path

Usage
  python3 ct_assessment.py                       # uses CloudShell region as hint
  python3 ct_assessment.py --home-region eu-west-1
  python3 ct_assessment.py --from-json ct-assessment-.../raw.json   # re-render only

Scope guarantee
  Runs ONLY in the Organizations management (Control Tower) account and stops if run anywhere else.
  It never assumes roles or connects to member accounts: the only STS call is GetCallerIdentity.
  Member-account information comes from management-account APIs (Organizations, Control Tower,
  StackSets, Service Catalog, IAM Identity Center, delegated-admin listings).
  Every API call was checked against the AWS SDK (botocore) service models: operations,
  parameters, result keys and pagination.
  Writes: iam:GenerateCredentialReport (creates the credential report, no configuration change);
  with --run-drift-detection only: cloudformation:DetectStackSetDrift / DetectStackDrift
  (start drift checks, no resource changes).

Permissions (read-only; nothing is modified)
  Least-privilege policy: ct_assessment_iam_policy.json (108 read actions + optional drift statement).
  Alternatively:
  ReadOnlyAccess (or SecurityAudit + ViewOnlyAccess) plus:
  controltower:Get*, controltower:List*, controlcatalog:List*, controlcatalog:Get*,
  sso:List*, sso:Describe*, sso:Get*, identitystore:List*,
  iam:GenerateCredentialReport, iam:GetCredentialReport, iam:ListOrganizationsFeatures,
  guardduty:ListOrganizationAdminAccounts, securityhub:ListOrganizationAdminAccounts,
  servicecatalog:SearchProvisionedProducts, controltower:ListControlOperations,
  access-analyzer:ListFindingsV2, codepipeline:ListPipelines, codepipeline:ListPipelineExecutions,
  ce:GetCostAndUsage, ce:GetAnomalyMonitors, budgets:ViewBudget, account:GetAlternateContact,
  account:ListRegions, cloudtrail:LookupEvents, events:ListRules
  (--run-drift-detection additionally needs cloudformation:DetectStackSetDrift / DetectStackDrift)
"""

import argparse
import csv
import datetime as dt
import hashlib
import html
import io
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError
except ImportError:  # --from-json still works without boto3
    boto3 = None
    ClientError = Exception

VERSION = "1.0.0"
NOW = dt.datetime.now(dt.timezone.utc)
STALE_DAYS = 90
SCP_SIZE_LIMIT = 5120
POLICIES_PER_TARGET_LIMIT = 5

# --------------------------------------------------------------------------------------
# Reference documentation used in recommendations
# --------------------------------------------------------------------------------------
DOCS = {
    "ct_bp": "https://docs.aws.amazon.com/controltower/latest/userguide/best-practices.html",
    "ct_drift": "https://docs.aws.amazon.com/controltower/latest/userguide/drift.html",
    "ct_update": "https://docs.aws.amazon.com/controltower/latest/userguide/update-controltower.html",
    "ct_release": "https://docs.aws.amazon.com/controltower/latest/userguide/release-notes.html",
    "ct_lz_api": "https://docs.aws.amazon.com/controltower/latest/userguide/lz-api-launch.html",
    "ct_mandatory": "https://docs.aws.amazon.com/controltower/latest/controlreference/mandatory-controls.html",
    "ct_strongly": "https://docs.aws.amazon.com/controltower/latest/controlreference/strongly-recommended-controls.html",
    "ct_controls": "https://docs.aws.amazon.com/controltower/latest/controlreference/controls.html",
    "ct_proactive": "https://docs.aws.amazon.com/controltower/latest/controlreference/proactive-controls.html",
    "ct_enroll": "https://docs.aws.amazon.com/controltower/latest/userguide/enroll-account.html",
    "ct_register_ou": "https://docs.aws.amazon.com/controltower/latest/userguide/importing-existing.html",
    "ct_roles": "https://docs.aws.amazon.com/controltower/latest/userguide/access-control-managing-permissions.html",
    "ct_kms": "https://docs.aws.amazon.com/controltower/latest/userguide/controltower-console-encryption.html",
    "ct_manifest": "https://docs.aws.amazon.com/controltower/latest/userguide/lz-manifest-file.html",
    "ct_ou_region_deny": "https://docs.aws.amazon.com/controltower/latest/controlreference/ou-region-deny.html",
    "ct_lz4": "https://docs.aws.amazon.com/controltower/latest/userguide/landing-zone-v4-migration-guide.html",
    "ct_lz_roles": "https://docs.aws.amazon.com/controltower/latest/userguide/lz-api-prereques.html",
    "ct_region_deny": "https://docs.aws.amazon.com/controltower/latest/userguide/region-deny.html",
    "ct_baselines": "https://docs.aws.amazon.com/controltower/latest/userguide/types-of-baselines.html",
    "ct_logging": "https://docs.aws.amazon.com/controltower/latest/userguide/logging-and-monitoring.html",
    "ct_cfct": "https://docs.aws.amazon.com/controltower/latest/userguide/cfct-overview.html",
    "ct_aft": "https://docs.aws.amazon.com/controltower/latest/userguide/aft-overview.html",
    "ct_troubleshoot": "https://docs.aws.amazon.com/controltower/latest/userguide/troubleshooting.html",
    "ct_guidance": "https://docs.aws.amazon.com/controltower/latest/userguide/getting-started-guidance.html",
    "ct_orgs_guidance": "https://docs.aws.amazon.com/controltower/latest/userguide/orgs-guidance.html",
    "ct_backup": "https://docs.aws.amazon.com/controltower/latest/userguide/backup.html",
    "org_scp": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html",
    "org_scp_eval": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html",
    "org_scp_syntax": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html",
    "org_scp_examples": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_examples.html",
    "org_quotas": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html",
    "org_rcp": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html",
    "org_mgmt_bp": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_best-practices_mgmt-acct.html",
    "org_services": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html",
    "org_ous": "https://docs.aws.amazon.com/whitepapers/latest/organizing-your-aws-environment/recommended-ous-and-accounts.html",
    "org_suspended": "https://docs.aws.amazon.com/whitepapers/latest/organizing-your-aws-environment/suspended-ou.html",
    "iam_root": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html",
    "iam_root_mfa": "https://docs.aws.amazon.com/IAM/latest/UserGuide/enable-mfa-for-root.html",
    "iam_root_central": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-enable-root-access.html",
    "iam_bp": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    "iam_pwd": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html",
    "iam_keys": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    "iam_mfa": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html",
    "iam_last_access": "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html",
    "iam_confused_deputy": "https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html",
    "iam_third_party": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html",
    "iam_access_analyzer": "https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html",
    "sso": "https://docs.aws.amazon.com/singlesignon/latest/userguide/what-is.html",
    "sso_session": "https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosessionduration.html",
    "sso_ps": "https://docs.aws.amazon.com/singlesignon/latest/userguide/permissionsetsconcept.html",
    "cfn_ss_drift": "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-drift.html",
    "cfn_drift": "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html",
    "cfn_ss_trouble": "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-troubleshooting.html",
    "trail_org": "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html",
    "trail_lookup": "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html",
    "ct_af_update": "https://docs.aws.amazon.com/controltower/latest/userguide/update-account-in-sc.html",
    "ct_af_external": "https://docs.aws.amazon.com/controltower/latest/userguide/external-resources.html",
    "ct_update_accounts": "https://docs.aws.amazon.com/controltower/latest/userguide/update-existing-accounts.html",
    "ct_gov_drift": "https://docs.aws.amazon.com/controltower/latest/userguide/governance-drift.html",
    "ct_auto_enroll": "https://docs.aws.amazon.com/controltower/latest/userguide/account-auto-enrollment.html",
    "ct_configure_auto": "https://docs.aws.amazon.com/controltower/latest/userguide/configure-auto-enroll.html",
    "ct_lz4_changes": "https://docs.aws.amazon.com/controltower/latest/userguide/key-changes-lz-v4.html",
    "ct_config_updates": "https://docs.aws.amazon.com/controltower/latest/userguide/configuration-updates.html",
    "ct_about_updates": "https://docs.aws.amazon.com/controltower/latest/userguide/about-updates.html",
    "ct_region_how": "https://docs.aws.amazon.com/controltower/latest/userguide/region-how.html",
    "ct_lifecycle": "https://docs.aws.amazon.com/controltower/latest/userguide/lifecycle-events.html",
    "org_ai_optout": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_ai-opt-out_all.html",
    "org_declarative": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_declarative_policies.html",
    "org_tag_policy": "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_tag-policies.html",
    "sso_provision": "https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ProvisionPermissionSet.html",
    "aa_review": "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings-view.html",
    "aa_remediate": "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings-remediate.html",
    "trail_validation": "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html",
    "gd_org": "https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_organizations.html",
    "sh_org": "https://docs.aws.amazon.com/securityhub/latest/userguide/designate-orgs-admin-account.html",
    "sra": "https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/welcome.html",
    "sra_mgmt": "https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/org-management.html",
    "org_ous_mgmt": "https://docs.aws.amazon.com/whitepapers/latest/organizing-your-aws-environment/design-principles-for-your-multi-account-strategy.html",
    "s3_bpa": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    "vpc_sg": "https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html",
    "ebs_default": "https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html",
    "acct_contacts": "https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-update-contact-alternate.html",
    "acct_regions": "https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html",
    "budgets": "https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html",
    "anomaly": "https://docs.aws.amazon.com/cost-management/latest/userguide/getting-started-ad.html",
    "sso_delegated": "https://docs.aws.amazon.com/singlesignon/latest/userguide/delegated-admin.html",
}

# Control Tower service roles expected in the management account -> trusted service
CT_REQUIRED_ROLES = {
    "AWSControlTowerAdmin": "controltower.amazonaws.com",
    "AWSControlTowerCloudTrailRole": "cloudtrail.amazonaws.com",
    "AWSControlTowerStackSetRole": "cloudformation.amazonaws.com",
    "AWSControlTowerConfigAggregatorRoleForOrganizations": "config.amazonaws.com",
}

# Statement Sids used by Control Tower in aws-guardrails-* SCPs for MANDATORY preventive controls
CT_MANDATORY_SCP_SIDS = {
    "GRCLOUDTRAILENABLED": "AWS-GR_CLOUDTRAIL_CHANGE_PROHIBITED (CloudTrail configuration changes)",
    "GRCLOUDWATCHEVENTPOLICY": "AWS-GR_CLOUDWATCH_EVENTS_CHANGE_PROHIBITED (CT EventBridge rules)",
    "GRCONFIGAGGREGATIONAUTHORIZATIONPOLICY": "AWS-GR_CONFIG_AGGREGATION_AUTHORIZATION_POLICY",
    "GRCONFIGENABLED": "AWS-GR_CONFIG_CHANGE_PROHIBITED (AWS Config changes)",
    "GRCONFIGRULEPOLICY": "AWS-GR_CONFIG_RULE_CHANGE_PROHIBITED (CT Config rules)",
    "GRCONFIGRULETAGSPOLICY": "Config rule tag protection",
    "GRIAMROLEPOLICY": "AWS-GR_IAM_ROLE_CHANGE_PROHIBITED (CT IAM roles)",
    "GRLAMBDAFUNCTIONPOLICY": "AWS-GR_LAMBDA_CHANGE_PROHIBITED (CT Lambda functions)",
    "GRLOGGROUPPOLICY": "AWS-GR_LOG_GROUP_POLICY (CT CloudWatch log group)",
    "GRSNSTOPICPOLICY": "AWS-GR_SNS_CHANGE_PROHIBITED (CT SNS topics)",
    "GRSNSSUBSCRIPTIONPOLICY": "AWS-GR_SNS_SUBSCRIPTION_CHANGE_PROHIBITED",
    "GRAUDITBUCKETDELETIONPROHIBITED": "AWS-GR_AUDIT_BUCKET_DELETION_PROHIBITED",
    "GRCTAUDITBUCKETENCRYPTIONCHANGESPROHIBITED": "AWS-GR_CT_AUDIT_BUCKET_ENCRYPTION_CHANGES_PROHIBITED",
    "GRCTAUDITBUCKETLIFECYCLECONFIGURATIONCHANGESPROHIBITED": "AWS-GR_CT_AUDIT_BUCKET_LIFECYCLE_CONFIGURATION_CHANGES_PROHIBITED",
    "GRCTAUDITBUCKETLOGGINGCONFIGURATIONCHANGESPROHIBITED": "AWS-GR_CT_AUDIT_BUCKET_LOGGING_CONFIGURATION_CHANGES_PROHIBITED",
    "GRCTAUDITBUCKETPOLICYCHANGESPROHIBITED": "AWS-GR_CT_AUDIT_BUCKET_POLICY_CHANGES_PROHIBITED",
}

# Strongly-recommended controls (legacy identifiers / aliases)
CT_STRONGLY_RECOMMENDED = {
    "AWS-GR_RESTRICT_ROOT_USER_ACCESS_KEYS": "Disallow creation of access keys for the root user",
    "AWS-GR_RESTRICT_ROOT_USER": "Disallow actions as a root user",
    "AWS-GR_ROOT_ACCOUNT_MFA_ENABLED": "Detect whether MFA for the root user is enabled",
    "AWS-GR_ENCRYPTED_VOLUMES": "Detect whether EBS volumes attached to EC2 are encrypted",
    "AWS-GR_RESTRICTED_COMMON_PORTS": "Detect unrestricted incoming TCP traffic",
    "AWS-GR_RESTRICTED_SSH": "Detect unrestricted SSH",
    "AWS-GR_S3_BUCKET_PUBLIC_READ_PROHIBITED": "Detect public read access to S3 buckets",
    "AWS-GR_S3_BUCKET_PUBLIC_WRITE_PROHIBITED": "Detect public write access to S3 buckets",
    "AWS-GR_EBS_SNAPSHOT_PUBLIC_RESTORABLE_CHECK": "Detect EBS snapshots restorable by all accounts",
    "AWS-GR_RDS_INSTANCE_PUBLIC_ACCESS_CHECK": "Detect public access to RDS instances",
    "AWS-GR_RDS_SNAPSHOTS_PUBLIC_PROHIBITED": "Detect public RDS snapshots",
    "AWS-GR_RDS_STORAGE_ENCRYPTED": "Detect RDS storage encryption",
    "AWS-GR_EC2_VOLUME_INUSE_CHECK": "Detect EBS volumes not attached to EC2",
}

# AWS services Control Tower itself operates through in member accounts
CT_SERVICE_PREFIXES = {"cloudformation", "config", "cloudtrail", "iam", "sns", "lambda", "logs",
                       "s3", "events", "sts", "kms", "organizations", "securityhub", "backup"}

POLICY_TYPES = ["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY", "DECLARATIVE_POLICY_EC2",
                "TAG_POLICY", "BACKUP_POLICY", "AISERVICES_OPT_OUT_POLICY", "CHATBOT_POLICY"]

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


# --------------------------------------------------------------------------------------
# Generic helpers
# --------------------------------------------------------------------------------------
def log(msg):
    sys.stderr.write("[%s] %s\n" % (dt.datetime.now().strftime("%H:%M:%S"), msg))
    sys.stderr.flush()


def jdefault(o):
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    if isinstance(o, bytes):
        return o.decode("utf-8", "replace")
    return str(o)


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def parse_dt(s):
    if not s or not isinstance(s, str) or s in ("N/A", "not_supported", "no_information"):
        return None
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def days_since(s):
    d = parse_dt(s)
    return None if d is None else (NOW - d).days


def short_date(s):
    d = parse_dt(s)
    return d.strftime("%Y-%m-%d") if d else (s or "")


def norm_doc(doc):
    """IAM documents may arrive as dicts or URL-encoded JSON strings."""
    if doc is None:
        return {}
    if isinstance(doc, dict):
        return doc
    try:
        return json.loads(urllib.parse.unquote(doc))
    except ValueError:
        try:
            return json.loads(doc)
        except ValueError:
            return {}


def version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


def id_from_arn(arn):
    return (arn or "").rstrip("/").split("/")[-1]


def control_short_id(identifier):
    """arn:aws:controltower:us-east-1::control/AWS-GR_X -> AWS-GR_X ; catalog arn -> its id."""
    return (identifier or "").split("/")[-1]


# --------------------------------------------------------------------------------------
# AWS access wrapper
# --------------------------------------------------------------------------------------
class Ctx:
    def __init__(self, session, home_region, workers):
        self.session = session
        self.home = home_region
        self.workers = workers
        self.cfg = Config(retries={"max_attempts": 10, "mode": "adaptive"},
                          connect_timeout=10, read_timeout=60,
                          user_agent_extra="ct-assessment/" + VERSION)
        self._clients = {}
        self._lock = threading.Lock()
        self.errors = []
        self._errkeys = set()

    def client(self, svc, region=None):
        key = (svc, region or self.home)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self.session.client(svc, region_name=key[1], config=self.cfg)
            return self._clients[key]

    def _record(self, label, e, quiet):
        if isinstance(e, ClientError) and hasattr(e, "response"):
            code = e.response.get("Error", {}).get("Code", "ClientError")
            msg = e.response.get("Error", {}).get("Message", "")
        else:
            code, msg = type(e).__name__, str(e)
        if "*" in quiet or code in quiet:
            return
        key = (label, code)
        with self._lock:
            if key not in self._errkeys:
                self._errkeys.add(key)
                self.errors.append({"call": label, "code": code, "message": msg[:400]})

    def call(self, svc, op, region=None, quiet=(), default=None, **kw):
        try:
            return getattr(self.client(svc, region), op)(**kw)
        except Exception as e:  # noqa: BLE001 - recorded and reported in the HTML
            self._record("%s.%s@%s" % (svc, op, region or self.home), e, quiet)
            return default

    def paginate(self, svc, op, key, region=None, quiet=(), **kw):
        out = []
        try:
            c = self.client(svc, region)
            if c.can_paginate(op):
                for page in c.get_paginator(op).paginate(**kw):
                    out.extend(page.get(key, []) or [])
            else:
                params = dict(kw)
                while True:
                    resp = getattr(c, op)(**params)
                    out.extend(resp.get(key, []) or [])
                    tok_name = "NextToken" if "NextToken" in resp else "nextToken"
                    tok = resp.get(tok_name)
                    if not tok:
                        break
                    params[tok_name] = tok
        except Exception as e:  # noqa: BLE001
            self._record("%s.%s@%s" % (svc, op, region or self.home), e, quiet)
        return out

    def pmap(self, fn, items, workers=None):
        items = list(items)
        if not items:
            return []
        with ThreadPoolExecutor(max_workers=workers or self.workers) as ex:
            return list(ex.map(fn, items))


# --------------------------------------------------------------------------------------
# Collection
# --------------------------------------------------------------------------------------
def collect(ctx, args):
    d = {"meta": {"tool_version": VERSION, "generated_utc": NOW.isoformat(),
                  "region_hint": ctx.home}}
    ident = ctx.client("sts").get_caller_identity()
    d["meta"]["account_id"] = ident["Account"]
    d["meta"]["caller_arn"] = ident["Arn"]
    log("Caller %s in account %s" % (ident["Arn"], ident["Account"]))

    org = ctx.call("organizations", "describe_organization")
    if not org:
        raise SystemExit("ERROR: account is not in an AWS Organization or organizations:DescribeOrganization denied.")
    d["organization"] = org["Organization"]
    if d["organization"].get("MasterAccountId") != ident["Account"]:
        raise SystemExit("ERROR: account %s is not the Organizations management account (%s). This assessment runs only in the "
                         "management (Control Tower) account and never connects to member accounts. Open CloudShell in account %s "
                         "and run it again." % (ident["Account"], d["organization"].get("MasterAccountId"),
                                                d["organization"].get("MasterAccountId")))

    collect_landing_zone(ctx, d)
    collect_org_tree(ctx, d)
    collect_policies(ctx, d)
    collect_controls(ctx, d)
    collect_cloudformation(ctx, d)
    collect_iam(ctx, d)
    if not args.skip_identity_center:
        collect_identity_center(ctx, d)
    collect_org_services(ctx, d)
    collect_mgmt_workloads(ctx, d, args)
    collect_drift(ctx, d, args)
    collect_ops_health(ctx, d, args)
    collect_lifecycle(ctx, d, args)
    d["collection_errors"] = ctx.errors
    return json.loads(json.dumps(d, default=jdefault))


def collect_landing_zone(ctx, d):
    log("Locating Control Tower landing zone ...")
    regions = [ctx.home]
    try:
        regions += [r for r in ctx.session.get_available_regions("controltower") if r != ctx.home]
    except Exception:  # noqa: BLE001
        pass
    lz_arn, lz_region = None, None
    for r in regions:
        lzs = ctx.paginate("controltower", "list_landing_zones", "landingZones", region=r, quiet=("*",))
        if lzs:
            lz_arn, lz_region = lzs[0]["arn"], r
            break
    d["landing_zone"] = None
    if not lz_arn:
        log("No landing zone returned by the Control Tower API.")
        d["meta"]["home_region"] = ctx.home
        return
    ctx.home = lz_region
    d["meta"]["home_region"] = lz_region
    log("Landing zone found in %s" % lz_region)
    lz = ctx.call("controltower", "get_landing_zone", landingZoneIdentifier=lz_arn)
    d["landing_zone"] = (lz or {}).get("landingZone") or {"arn": lz_arn}
    d["landing_zone_operations"] = ctx.paginate("controltower", "list_landing_zone_operations",
                                                "landingZoneOperations", quiet=("*",))[:20]
    d["baselines"] = ctx.paginate("controltower", "list_baselines", "baselines")
    eb = None
    try:
        eb = []
        c = ctx.client("controltower")
        params = {"includeChildren": True}
        while True:
            resp = c.list_enabled_baselines(**params)
            eb.extend(resp.get("enabledBaselines", []))
            if not resp.get("nextToken"):
                break
            params["nextToken"] = resp["nextToken"]
    except Exception:  # noqa: BLE001 - older SDKs lack includeChildren
        eb = ctx.paginate("controltower", "list_enabled_baselines", "enabledBaselines")
    d["enabled_baselines"] = eb


def collect_org_tree(ctx, d):
    log("Walking organization tree ...")
    roots = ctx.paginate("organizations", "list_roots", "Roots")
    ous, acct_parent = {}, {}

    def walk(parent_id, path, depth):
        for ou in ctx.paginate("organizations", "list_organizational_units_for_parent",
                               "OrganizationalUnits", ParentId=parent_id):
            p = path + "/" + ou["Name"]
            ous[ou["Id"]] = dict(ou, ParentId=parent_id, Path=p, Depth=depth)
            walk(ou["Id"], p, depth + 1)
        for acc in ctx.paginate("organizations", "list_accounts_for_parent", "Accounts", ParentId=parent_id):
            acct_parent[acc["Id"]] = parent_id

    for r in roots:
        walk(r["Id"], "Root", 1)
    d["roots"] = roots
    d["ous"] = ous
    d["account_parent"] = acct_parent
    d["accounts"] = ctx.paginate("organizations", "list_accounts", "Accounts")
    log("  %d OUs, %d accounts" % (len(ous), len(d["accounts"])))


def collect_policies(ctx, d):
    log("Collecting organization policies (SCP/RCP/...) ...")
    enabled = {}
    for r in d.get("roots", []):
        for pt in r.get("PolicyTypes", []):
            enabled[pt["Type"]] = pt["Status"]
    d["policy_types_enabled"] = enabled
    policies = []
    for ptype in POLICY_TYPES:
        if ptype != "SERVICE_CONTROL_POLICY" and enabled.get(ptype) != "ENABLED":
            continue
        lst = ctx.paginate("organizations", "list_policies", "Policies", Filter=ptype, quiet=("*",))

        def detail(p, ptype=ptype):
            desc = ctx.call("organizations", "describe_policy", PolicyId=p["Id"])
            targets = ctx.paginate("organizations", "list_targets_for_policy", "Targets", PolicyId=p["Id"])
            return dict(p, Type=ptype, Content=((desc or {}).get("Policy") or {}).get("Content"), Targets=targets)

        policies.extend(ctx.pmap(detail, lst, workers=4))
    d["policies"] = policies
    log("  %d policies" % len(policies))


def collect_controls(ctx, d):
    if not d.get("landing_zone"):
        d["enabled_controls"], d["control_catalog"] = [], []
        return
    log("Collecting Control Catalog and enabled controls ...")
    cat = ctx.paginate("controlcatalog", "list_controls", "Controls", quiet=("*",))
    d["control_catalog"] = [{k: c.get(k) for k in ("Arn", "Aliases", "Name", "Description", "Behavior",
                                                   "Severity", "Implementation")} for c in cat]

    def per_ou(ou):
        res = ctx.paginate("controltower", "list_enabled_controls", "enabledControls",
                           targetIdentifier=ou["Arn"],
                           quiet=("ValidationException", "ResourceNotFoundException"))
        for r in res:
            r["_ou_id"] = ou["Id"]
        return res

    out = []
    for lst in ctx.pmap(per_ou, d.get("ous", {}).values(), workers=4):
        out.extend(lst)
    d["enabled_controls"] = out
    log("  %d enabled controls, %d catalog entries" % (len(out), len(cat)))


def collect_cloudformation(ctx, d):
    log("Collecting CloudFormation stacks and StackSets in %s ..." % ctx.home)
    statuses = ["CREATE_IN_PROGRESS", "CREATE_FAILED", "CREATE_COMPLETE", "ROLLBACK_IN_PROGRESS",
                "ROLLBACK_FAILED", "ROLLBACK_COMPLETE", "DELETE_IN_PROGRESS", "DELETE_FAILED",
                "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS", "UPDATE_COMPLETE",
                "UPDATE_FAILED", "UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_FAILED",
                "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE",
                "REVIEW_IN_PROGRESS", "IMPORT_IN_PROGRESS", "IMPORT_COMPLETE",
                "IMPORT_ROLLBACK_IN_PROGRESS", "IMPORT_ROLLBACK_FAILED", "IMPORT_ROLLBACK_COMPLETE"]
    d["stacks"] = ctx.paginate("cloudformation", "list_stacks", "StackSummaries", StackStatusFilter=statuses)
    sets = ctx.paginate("cloudformation", "list_stack_sets", "Summaries", Status="ACTIVE")

    def detail(s):
        name = s["StackSetName"]
        desc = ctx.call("cloudformation", "describe_stack_set", StackSetName=name) or {}
        ss = desc.get("StackSet", {})
        ss.pop("TemplateBody", None)
        inst = ctx.paginate("cloudformation", "list_stack_instances", "Summaries", StackSetName=name)
        ops = ctx.call("cloudformation", "list_stack_set_operations", StackSetName=name, MaxResults=5) or {}
        return dict(s, Detail=ss, Instances=inst, RecentOperations=ops.get("Summaries", []))

    d["stacksets"] = ctx.pmap(detail, sets, workers=4)
    log("  %d stacks, %d StackSets, %d stack instances" % (
        len(d["stacks"]), len(d["stacksets"]), sum(len(s["Instances"]) for s in d["stacksets"])))


def collect_iam(ctx, d):
    log("Collecting management-account IAM ...")
    iam = {}
    iam["summary"] = (ctx.call("iam", "get_account_summary") or {}).get("SummaryMap", {})
    try:
        iam["password_policy"] = ctx.client("iam").get_account_password_policy()["PasswordPolicy"]
    except Exception as e:  # noqa: BLE001
        code = e.response.get("Error", {}).get("Code") if hasattr(e, "response") else None
        iam["password_policy"] = None if code == "NoSuchEntity" else "unknown"
        if code != "NoSuchEntity":
            ctx._record("iam.get_account_password_policy", e, ())
    feats = ctx.call("iam", "list_organizations_features", quiet=("*",))
    iam["org_features"] = (feats or {}).get("EnabledFeatures") if feats is not None else None
    iam["aliases"] = (ctx.call("iam", "list_account_aliases") or {}).get("AccountAliases", [])
    saml = []
    for sp in (ctx.call("iam", "list_saml_providers") or {}).get("SAMLProviderList", []):
        det = ctx.call("iam", "get_saml_provider", SAMLProviderArn=sp["Arn"]) or {}
        m = re.search(r'entityID="([^"]+)"', det.get("SAMLMetadataDocument") or "")
        saml.append({"Name": sp["Arn"].split("/")[-1], "Arn": sp["Arn"], "EntityId": m.group(1) if m else "",
                     "ValidUntil": det.get("ValidUntil")})
    iam["saml_providers"] = saml
    iam["oidc_providers"] = [p["Arn"].split("oidc-provider/")[-1] for p in
                             (ctx.call("iam", "list_open_id_connect_providers") or {}).get("OpenIDConnectProviderList", [])]
    iam["directories"] = [{k: x.get(k) for k in ("DirectoryId", "Name", "Type", "Size", "Stage")}
                          for x in (ctx.call("ds", "describe_directories", quiet=("*",)) or {}).get("DirectoryDescriptions", [])]

    # credential report
    report = None
    for _ in range(15):
        g = ctx.call("iam", "generate_credential_report")
        if g is None:
            break
        if g.get("State") == "COMPLETE":
            r = ctx.call("iam", "get_credential_report")
            if r:
                content = r["Content"]
                report = list(csv.DictReader(io.StringIO(content.decode("utf-8") if isinstance(content, bytes) else content)))
            break
        time.sleep(2)
    iam["credential_report"] = report

    # authorization details (users, groups, roles, local managed policies) in one paginated API
    auth = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    try:
        c = ctx.client("iam")
        for page in c.get_paginator("get_account_authorization_details").paginate(
                Filter=["User", "Role", "Group", "LocalManagedPolicy"]):
            for k in auth:
                auth[k].extend(page.get(k, []))
    except Exception as e:  # noqa: BLE001
        ctx._record("iam.get_account_authorization_details", e, ())
    iam["auth"] = auth
    d["iam"] = iam
    log("  %d users, %d roles, %d customer managed policies" % (
        len(auth["UserDetailList"]), len(auth["RoleDetailList"]), len(auth["Policies"])))


def collect_identity_center(ctx, d):
    log("Collecting IAM Identity Center ...")
    sso = {"instances": [], "permission_sets": [], "user_count": None, "group_count": None}
    insts = ctx.paginate("sso-admin", "list_instances", "Instances", quiet=("*",))
    sso["instances"] = insts
    if insts:
        inst = insts[0]
        arn, store = inst["InstanceArn"], inst.get("IdentityStoreId")
        ps_arns = ctx.paginate("sso-admin", "list_permission_sets", "PermissionSets", InstanceArn=arn)

        def ps_detail(ps_arn):
            p = (ctx.call("sso-admin", "describe_permission_set", InstanceArn=arn,
                          PermissionSetArn=ps_arn) or {}).get("PermissionSet", {"PermissionSetArn": ps_arn})
            p["ManagedPolicies"] = [m.get("Name") for m in ctx.paginate(
                "sso-admin", "list_managed_policies_in_permission_set", "AttachedManagedPolicies",
                InstanceArn=arn, PermissionSetArn=ps_arn)]
            p["CustomerManagedPolicies"] = [m.get("Name") for m in ctx.paginate(
                "sso-admin", "list_customer_managed_policy_references_in_permission_set",
                "CustomerManagedPolicyReferences", InstanceArn=arn, PermissionSetArn=ps_arn, quiet=("*",))]
            ip = ctx.call("sso-admin", "get_inline_policy_for_permission_set", InstanceArn=arn,
                          PermissionSetArn=ps_arn) or {}
            p["InlinePolicy"] = ip.get("InlinePolicy") or ""
            p["Accounts"] = ctx.paginate("sso-admin", "list_accounts_for_provisioned_permission_set",
                                         "AccountIds", InstanceArn=arn, PermissionSetArn=ps_arn)
            return p

        sso["permission_sets"] = ctx.pmap(ps_detail, ps_arns, workers=4)
        if store:
            users = ctx.paginate("identitystore", "list_users", "Users", IdentityStoreId=store, quiet=("*",))
            sso["user_count"] = len(users)
            sso["users_with_external_ids"] = sum(1 for u in users if u.get("ExternalIds"))
            sso["external_id_issuers"] = dict(Counter(e.get("Issuer", "") for u in users for e in (u.get("ExternalIds") or [])))
            sso["group_count"] = len(ctx.paginate("identitystore", "list_groups", "Groups", IdentityStoreId=store, quiet=("*",)))
    d["identity_center"] = sso


def collect_org_services(ctx, d):
    log("Collecting org trusted access, delegated admins, CloudTrail and security services ...")
    s = {}
    s["service_access"] = ctx.paginate("organizations", "list_aws_service_access_for_organization",
                                       "EnabledServicePrincipals")
    das = ctx.paginate("organizations", "list_delegated_administrators", "DelegatedAdministrators")
    for da in das:
        da["Services"] = [x["ServicePrincipal"] for x in ctx.paginate(
            "organizations", "list_delegated_services_for_account", "DelegatedServices", AccountId=da["Id"])]
    s["delegated_admins"] = das
    trails = (ctx.call("cloudtrail", "describe_trails", includeShadowTrails=True) or {}).get("trailList", [])
    for t in trails:
        st = ctx.call("cloudtrail", "get_trail_status", region=t.get("HomeRegion"), Name=t["TrailARN"], quiet=("*",)) or {}
        t["IsLogging"] = st.get("IsLogging")
        t["LatestDeliveryError"] = st.get("LatestDeliveryError")
    s["trails"] = trails
    s["guardduty_detectors"] = ctx.paginate("guardduty", "list_detectors", "DetectorIds", quiet=("*",))
    hub = ctx.call("securityhub", "describe_hub", quiet=("*",))
    s["securityhub_enabled_mgmt"] = bool(hub)
    s["access_analyzers"] = ctx.paginate("accessanalyzer", "list_analyzers", "analyzers", quiet=("*",))
    s["config_recorders"] = (ctx.call("config", "describe_configuration_recorders", quiet=("*",)) or {}).get("ConfigurationRecorders", [])
    s["config_aggregators"] = ctx.paginate("config", "describe_configuration_aggregators", "ConfigurationAggregators", quiet=("*",))
    d["org_services"] = s


def bl_drift(eb):
    """Enabled-baseline drift: the API reports per-type status (inheritance / source), no top-level status."""
    ds = (eb or {}).get("driftStatusSummary") or {}
    if ds.get("driftStatus"):
        return ds["driftStatus"]
    types = ds.get("types") or {}
    if any((v or {}).get("status") == "DRIFTED" for v in types.values()):
        return "DRIFTED"
    return "IN_SYNC" if types else ""


# --------------------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------------------
class Findings:
    def __init__(self):
        self.items = []
        self.counter = Counter()

    def add(self, sev, cat, resource, title, detail, rec, urls):
        prefix = {"Landing Zone": "LZ", "Organization": "ORG", "Accounts": "ACC", "Baselines": "BSL",
                  "Controls": "CTL", "SCP": "SCP", "RCP": "RCP", "Org Policies": "POL",
                  "CloudFormation": "CFN", "IAM": "IAM", "Identity Center": "SSO",
                  "Org Services": "SVC", "Mgmt Account": "MGT", "Drift": "DRF"}.get(cat, "GEN")
        self.counter[prefix] += 1
        self.items.append({"id": "%s-%03d" % (prefix, self.counter[prefix]), "severity": sev,
                           "category": cat, "resource": resource, "title": title, "detail": detail,
                           "recommendation": rec, "urls": [DOCS[u] if u in DOCS else u for u in urls]})

    def sorted(self):
        return sorted(self.items, key=lambda f: (SEV_RANK[f["severity"]], f["category"], f["id"]))


def analyze_policy_doc(content):
    """Statement-level analysis for SCP/RCP JSON."""
    try:
        doc = json.loads(content or "{}")
    except ValueError:
        return {"error": "unparseable", "statements": [], "flags": set(), "exemptions": []}
    rows, flags, exemptions = [], set(), []
    for i, st in enumerate(as_list(doc.get("Statement"))):
        eff = st.get("Effect", "")
        acts, nacts = as_list(st.get("Action")), as_list(st.get("NotAction"))
        res, nres = as_list(st.get("Resource")), as_list(st.get("NotResource"))
        cond = st.get("Condition") or {}
        cond_txt = json.dumps(cond)
        ckeys = set()
        for op, kv in cond.items():
            if isinstance(kv, dict):
                ckeys.update(k.lower() for k in kv)
        notes = []
        if eff == "Allow":
            if "*" in acts and (not res or "*" in res) and not cond:
                flags.add("allow_all")
                notes.append("Allow * (FullAWSAccess-style)")
            else:
                flags.add("allow_list")
                notes.append("Allow-list statement")
        elif eff == "Deny":
            if nacts:
                flags.add("notaction_deny")
                notes.append("Deny with NotAction (denies everything except listed)")
            if ("*" in acts or nacts) and not cond:
                flags.add("deny_all_uncond")
                notes.append("Unconditional deny of all/most actions")
            if "aws:requestedregion" in ckeys:
                flags.add("region_restriction")
                notes.append("Region restriction (aws:RequestedRegion)")
            if any(a.lower() in ("organizations:leaveorganization", "organizations:*") for a in acts):
                flags.add("deny_leave_org")
                notes.append("Prevents leaving the organization")
            if "aws:principalarn" in ckeys and re.search(r":root\"", cond_txt):
                for op in cond:
                    if "not" not in op.lower() and "aws:PrincipalArn".lower() in json.dumps(cond[op]).lower():
                        flags.add("root_restriction")
                        notes.append("Restricts root user")
                        break
            for op, kv in cond.items():
                if not isinstance(kv, dict):
                    continue
                opl = op.lower()
                if "not" in opl and ("like" in opl or "equals" in opl):
                    for k, v in kv.items():
                        if k.lower() in ("aws:principalarn", "aws:principaltag/*") or k.lower().startswith("aws:principaltag"):
                            exemptions.extend("%s=%s" % (k, x) for x in as_list(v))
            if "AWSControlTowerExecution" in cond_txt:
                notes.append("Exempts AWSControlTowerExecution")
            if not cond:
                notes.append("No condition")
        rows.append({"#": i + 1, "Sid": st.get("Sid", ""), "Effect": eff,
                     "Action": ", ".join(acts) if acts else ("NOT: " + ", ".join(nacts) if nacts else ""),
                     "Resource": ", ".join(res) if res else ("NOT: " + ", ".join(nres) if nres else ""),
                     "Condition": cond_txt if cond else "", "Notes": "; ".join(notes)})
    return {"statements": rows, "flags": flags, "exemptions": exemptions,
            "minified_len": len(json.dumps(doc, separators=(",", ":"))), "doc": doc}


def scp_may_block_ct(analysis):
    """Heuristic: customer Deny statements touching services Control Tower uses with no CT role exemption."""
    hits = []
    for st in as_list(analysis.get("doc", {}).get("Statement")):
        if st.get("Effect") != "Deny":
            continue
        if "AWSControlTowerExecution" in json.dumps(st.get("Condition") or {}):
            continue
        acts = [a.lower() for a in as_list(st.get("Action"))]
        broad = bool(st.get("NotAction")) or "*" in acts or any(
            a.split(":")[0] in CT_SERVICE_PREFIXES for a in acts)
        if broad:
            hits.append(st.get("Sid") or "(no Sid)")
    return hits


def trust_entries(doc):
    out = []
    for st in as_list(norm_doc(doc).get("Statement")):
        if st.get("Effect") != "Allow":
            continue
        p = st.get("Principal")
        cond = st.get("Condition") or {}
        if p == "*":
            out.append(("AWS", "*", cond))
        elif isinstance(p, dict):
            for t, v in p.items():
                for x in as_list(v):
                    out.append((t, x, cond))
    return out


def principal_account(v):
    m = re.search(r"(?:iam::)?(\d{12})", v or "")
    return m.group(1) if m else None


def doc_is_admin(doc):
    for st in as_list(norm_doc(doc).get("Statement")):
        if st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        acts, res = as_list(st.get("Action")), as_list(st.get("Resource"))
        if "*" in acts and "*" in res:
            return True
        if st.get("NotAction") and "*" in res:
            return True
    return False


ADMIN_MANAGED = {"AdministratorAccess"}
PRIV_MANAGED = {"AdministratorAccess", "PowerUserAccess", "IAMFullAccess", "AWSOrganizationsFullAccess"}


def analyze(d, stale_days=STALE_DAYS):
    F = Findings()
    T = {}  # table name -> {title, columns, rows}

    def table(name, title, rows, columns=None):
        cols = columns or (list(rows[0].keys()) if rows else [])
        T[name] = {"title": title, "columns": cols, "rows": rows}

    meta = d.get("meta", {})
    mgmt = d.get("organization", {}).get("MasterAccountId") or meta.get("account_id")
    lz = d.get("landing_zone") or {}
    manifest = lz.get("manifest") or {}
    ous = d.get("ous", {})
    accounts = d.get("accounts", [])
    acct_by_id = {a["Id"]: a for a in accounts}
    acct_parent = d.get("account_parent", {})
    roots = d.get("roots", [])
    root_ids = {r["Id"] for r in roots}
    log_acct = (manifest.get("centralizedLogging") or {}).get("accountId")
    audit_acct = (manifest.get("securityRoles") or {}).get("accountId")
    sec_ou_name = ((manifest.get("organizationStructure") or {}).get("security") or {}).get("name")
    sandbox_ou_name = ((manifest.get("organizationStructure") or {}).get("sandbox") or {}).get("name")

    def target_name(tid):
        if tid in root_ids:
            return "Root"
        if tid in ous:
            return ous[tid]["Path"]
        if tid in acct_by_id:
            return "%s (%s)" % (acct_by_id[tid]["Name"], tid)
        return tid

    def chain(aid):
        out, p = [aid], acct_parent.get(aid)
        while p:
            out.append(p)
            p = ous[p]["ParentId"] if p in ous else None
        return list(reversed(out))

    def ou_chain(ou_id):
        out, p = [], ou_id
        while p:
            out.append(p)
            p = ous[p]["ParentId"] if p in ous else None
        return list(reversed(out))

    # ---------------------------------------------------------------- landing zone
    if not lz:
        F.add("HIGH", "Landing Zone", "Control Tower",
              "No Control Tower landing zone found via the API",
              "controltower:ListLandingZones returned nothing in any region tried (home hint %s). Either Control "
              "Tower is not deployed, the caller lacks controltower:* read permissions, or this is not the "
              "management account. Control-Tower-specific checks were skipped; Organizations/IAM checks still ran."
              % meta.get("region_hint"),
              "Confirm Control Tower is set up in this management account and re-run with --home-region set to "
              "the Control Tower home region and controltower:List*/Get* permissions.",
              ["ct_lz_api", "ct_bp"])
    else:
        ver, latest = lz.get("version"), lz.get("latestAvailableVersion")
        status = lz.get("status")
        drift = (lz.get("driftStatus") or {}).get("status")
        if status and status != "ACTIVE":
            F.add("INFO" if status == "PROCESSING" else "HIGH", "Landing Zone", lz.get("arn"), "Landing zone status is %s" % status,
                  "The landing zone is not ACTIVE. Operations such as enrolling accounts or enabling controls may fail.",
                  "Review the latest landing zone operation in the Control Tower console and resolve the failure, "
                  "then run Update/Repair landing zone.", ["ct_troubleshoot", "ct_update"])
        if drift == "DRIFTED":
            F.add("HIGH", "Landing Zone", lz.get("arn"), "Landing zone has drifted",
                  "Control Tower reports landing-zone drift (e.g. OU moved/deleted, SCP edited, shared account moved).",
                  "Identify the drift type in the Control Tower console / notifications and run 'Reset' (repair) of the "
                  "landing zone. Avoid editing Control Tower managed resources outside Control Tower.",
                  ["ct_drift", "ct_orgs_guidance"])
        if ver and latest and version_tuple(ver) < version_tuple(latest):
            F.add("MEDIUM", "Landing Zone", lz.get("arn"),
                  "Landing zone version %s is behind latest %s" % (ver, latest),
                  "Newer landing zone versions add features, fixes and updated baselines.",
                  "Review the release notes (4.0 is a major architecture change: optional integrations, no mandatory "
                  "Security OU), then update the landing zone and re-register OUs / update accounts so the new baseline "
                  "reaches all enrolled accounts.", ["ct_update", "ct_release", "ct_lz4"])
        regions = manifest.get("governedRegions") or []
        if meta.get("home_region") and regions and meta["home_region"] not in regions:
            F.add("MEDIUM", "Landing Zone", "governedRegions", "Home region not listed in governed regions",
                  "Home region %s; governed: %s" % (meta["home_region"], ", ".join(regions)),
                  "Ensure the home region is governed.", ["ct_bp"])
        cl = manifest.get("centralizedLogging") or {}
        if manifest and cl.get("enabled") is False:
            F.add("MEDIUM", "Landing Zone", "centralizedLogging", "Centralized logging is disabled in the landing zone",
                  "The manifest has centralizedLogging.enabled = false, so the CT organization trail / log archive "
                  "configuration is not managed by Control Tower.",
                  "Enable centralized logging or document the equivalent organization trail and log archive design.",
                  ["ct_logging", "trail_org"])
        cfgs = cl.get("configurations") or {}
        if cl and cl.get("enabled", True) and not cfgs.get("kmsKeyArn"):
            F.add("MEDIUM", "Landing Zone", "centralizedLogging.kmsKeyArn",
                  "Landing zone logs are not encrypted with a customer managed KMS key",
                  "No kmsKeyArn in the manifest: CloudTrail/Config logs use SSE-S3 rather than a customer managed key.",
                  "Configure a customer managed KMS key for the landing zone (key policy must allow CloudTrail and "
                  "Config) through the landing zone settings.", ["ct_kms", "ct_manifest"])
        ret = ((cfgs.get("loggingBucket") or {}).get("retentionDays"))
        if ret is not None and int(ret) < 365:
            F.add("LOW", "Landing Zone", "loggingBucket.retentionDays",
                  "Log retention is %s days" % ret,
                  "Many compliance frameworks expect at least one year of audit log retention.",
                  "Confirm retention against the customer's compliance requirements and adjust in landing zone settings.",
                  ["ct_logging"])
        am = manifest.get("accessManagement") or {}
        if manifest and am.get("enabled") is False:
            F.add("INFO", "Landing Zone", "accessManagement", "Control Tower is not managing IAM Identity Center",
                  "accessManagement.enabled = false: workforce access is self-managed (external IdP or custom).",
                  "Make sure an equivalent, centrally managed federation approach is in place.", ["sso", "ct_bp"])
        bk = manifest.get("backup")
        if manifest and (not bk or not bk.get("enabled")):
            F.add("LOW", "Landing Zone", "backup", "AWS Backup integration is not enabled in the landing zone",
                  "Landing zone 3.3+ can deploy central and local backup vaults and backup policies.",
                  "Evaluate enabling the Control Tower AWS Backup integration for workload accounts.", ["ct_backup"])
        for op in (d.get("landing_zone_operations") or [])[:1]:
            if op.get("status") == "FAILED":
                F.add("HIGH", "Landing Zone", op.get("operationIdentifier", ""),
                      "Most recent landing zone operation (%s) FAILED" % op.get("operationType"),
                      json.dumps(op), "Investigate the failure in the Control Tower console and retry the operation.",
                      ["ct_troubleshoot"])

        man_rows = []

        def flat(prefix, v):
            if isinstance(v, dict):
                for k, x in v.items():
                    flat(prefix + "." + k if prefix else k, x)
            else:
                man_rows.append({"Setting": prefix, "Value": ", ".join(map(str, v)) if isinstance(v, list) else str(v)})
        flat("", manifest)
        table("lz_manifest", "Landing zone manifest", man_rows, ["Setting", "Value"])
        table("lz_operations", "Recent landing zone operations",
              [{"Operation": o.get("operationType"), "Status": o.get("status"),
                "Id": o.get("operationIdentifier")} for o in d.get("landing_zone_operations") or []],
              ["Operation", "Status", "Id"])

    # ---------------------------------------------------------------- baselines / registration
    bl_name = {b["arn"]: b.get("name") for b in d.get("baselines") or []}
    registered_ous, enrolled_accts, bl_rows = set(), {}, []
    ct_versions = defaultdict(list)
    for eb in d.get("enabled_baselines") or []:
        tgt = eb.get("targetIdentifier", "")
        name = bl_name.get(eb.get("baselineIdentifier"), control_short_id(eb.get("baselineIdentifier")))
        st = (eb.get("statusSummary") or {}).get("status")
        drift = bl_drift(eb)
        tid = id_from_arn(tgt)
        is_ou = ":ou/" in tgt
        if name == "AWSControlTowerBaseline":
            if is_ou:
                registered_ous.add(tid)
                ct_versions[eb.get("baselineVersion")].append(tid)
            elif ":account/" in tgt:
                enrolled_accts[tid] = "Enabled baseline (%s)" % st
        bl_rows.append({"Baseline": name, "Version": eb.get("baselineVersion"), "Target": target_name(tid),
                        "Target type": "OU" if is_ou else "Account", "Status": st, "Drift": drift or "",
                        "Parent": target_name(id_from_arn(eb.get("parentIdentifier", ""))) if eb.get("parentIdentifier") else ""})
        if st == "FAILED":
            F.add("HIGH", "Baselines", target_name(tid), "%s baseline FAILED on %s" % (name, target_name(tid)),
                  json.dumps(eb.get("statusSummary")),
                  "Inspect the failed baseline operation, fix the cause (often an SCP or a manual change) and re-register "
                  "the OU / update the account.", ["ct_baselines", "ct_troubleshoot"])
        if drift == "DRIFTED":
            F.add("HIGH", "Baselines", target_name(tid), "%s baseline drifted on %s" % (name, target_name(tid)),
                  "Baseline resources differ from the expected Control Tower configuration.",
                  "Reset the enabled baseline (re-register OU or update account) to remediate.", ["ct_drift", "ct_baselines"])
    if len(ct_versions) > 1:
        newest = max(ct_versions, key=version_tuple)
        behind = [target_name(o) for v, lst in ct_versions.items() if v != newest for o in lst]
        F.add("MEDIUM", "Baselines", "AWSControlTowerBaseline",
              "%d OU(s) run an older AWSControlTowerBaseline version than %s" % (len(behind), newest),
              "Behind: " + "; ".join(behind),
              "Re-register / update the enabled baseline on these OUs so every OU runs the same baseline version.",
              ["ct_baselines", "ct_update"])
    table("baselines", "Enabled baselines", bl_rows,
          ["Baseline", "Version", "Target", "Target type", "Status", "Drift", "Parent"])

    # ---------------------------------------------------------------- policies
    policies = d.get("policies") or []
    pol_by_target = defaultdict(list)
    for p in policies:
        for t in p.get("Targets", []):
            pol_by_target[t["TargetId"]].append(p)
    # fallback for registration if baselines API returned nothing
    if not d.get("enabled_baselines"):
        for p in policies:
            if p["Name"].startswith("aws-guardrails-"):
                for t in p.get("Targets", []):
                    if t["TargetId"] in ous:
                        registered_ous.add(t["TargetId"])
        for c in d.get("enabled_controls") or []:
            registered_ous.add(c.get("_ou_id"))

    # stack-instance enrollment evidence
    baseline_instance_accts = defaultdict(list)
    for ss in d.get("stacksets") or []:
        if ss["StackSetName"].startswith("AWSControlTowerBP-BASELINE"):
            for i in ss.get("Instances", []):
                baseline_instance_accts[i["Account"]].append(i)
    for aid in baseline_instance_accts:
        enrolled_accts.setdefault(aid, "CT baseline StackSet instances")
    if version_tuple(lz.get("version") or "0") >= (4, 0):
        # LZ 4.0: an OU/account is governed when ANY Control Tower baseline or control is enabled on it
        for eb in d.get("enabled_baselines") or []:
            t = eb.get("targetIdentifier", "")
            if ":ou/" in t:
                registered_ous.add(id_from_arn(t))
            elif ":account/" in t:
                enrolled_accts.setdefault(id_from_arn(t), "Governed (4.0): enabled baseline")
        ctl_ous = {c.get("_ou_id") for c in d.get("enabled_controls") or [] if c.get("_ou_id")}
        registered_ous |= ctl_ous
        for aid, par in acct_parent.items():
            if par in ctl_ous:
                enrolled_accts.setdefault(aid, "Governed (4.0): controls on parent OU")

    # ---------------------------------------------------------------- OUs
    ou_rows = []
    for ou_id, ou in sorted(ous.items(), key=lambda x: x[1]["Path"]):
        n_acc = sum(1 for a, p in acct_parent.items() if p == ou_id)
        n_child = sum(1 for o in ous.values() if o["ParentId"] == ou_id)
        scps = [p["Name"] for p in pol_by_target.get(ou_id, []) if p["Type"] == "SERVICE_CONTROL_POLICY"]
        ou_rows.append({"OU": ou["Path"], "OU Id": ou_id, "Depth": ou["Depth"], "Registered": "Yes" if ou_id in registered_ous else "No",
                        "Accounts (direct)": n_acc, "Child OUs": n_child, "SCPs attached": len(scps),
                        "SCP names": "; ".join(scps)})
        if lz and ou_id not in registered_ous and n_acc:
            F.add("MEDIUM", "Organization", ou["Path"], "OU '%s' with %d account(s) is not registered with Control Tower" % (ou["Path"], n_acc),
                  "Accounts in unregistered OUs receive no Control Tower baseline or controls.",
                  "Register the OU (and its parents) with Control Tower, or move the accounts to a registered OU.",
                  ["ct_register_ou", "ct_bp"])
        if ou["Depth"] > 5:
            F.add("LOW", "Organization", ou["Path"], "OU nesting depth %d exceeds Control Tower supported depth" % ou["Depth"],
                  "Control Tower supports registering nested OUs up to 5 levels.", "Flatten the OU hierarchy.",
                  ["ct_register_ou", "org_ous"])
    table("ous", "Organizational units", ou_rows)
    root_accts = [a for a, p in acct_parent.items() if p in root_ids and a != mgmt]
    if root_accts:
        F.add("MEDIUM", "Organization", "Root", "%d account(s) sit directly under the Root" % len(root_accts),
              ", ".join(target_name(a) for a in root_accts),
              "Move member accounts into OUs that reflect their function so Control Tower and SCPs apply consistently.",
              ["org_ous", "ct_enroll"])
    if lz and sec_ou_name:
        sec_ids = [o for o, v in ous.items() if v["Name"] == sec_ou_name and v["ParentId"] in root_ids]
        for so in sec_ids:
            extra = [a for a, p in acct_parent.items() if p == so and a not in (log_acct, audit_acct)]
            if extra:
                F.add("LOW", "Organization", ous[so]["Path"], "Security OU contains accounts other than Log Archive and Audit",
                      ", ".join(target_name(a) for a in extra),
                      "Keep the Control Tower Security OU for the shared security accounts; place security tooling "
                      "accounts in a separate OU if required.", ["org_ous", "ct_bp"])

    # ---------------------------------------------------------------- accounts
    acc_rows = []
    for a in sorted(accounts, key=lambda x: x["Name"].lower()):
        aid = a["Id"]
        state = a.get("State") or a.get("Status")
        parent = acct_parent.get(aid)
        role = "Management" if aid == mgmt else "Log Archive" if aid == log_acct else "Audit" if aid == audit_acct else "Member"
        inst = baseline_instance_accts.get(aid, [])
        bad = [i for i in inst if i.get("Status") != "CURRENT"]
        ch = chain(aid)
        eff = []
        for lvl in ch:
            for p in pol_by_target.get(lvl, []):
                if p["Type"] == "SERVICE_CONTROL_POLICY":
                    eff.append("%s@%s" % (p["Name"], "Account" if lvl == aid else target_name(lvl)))
        enrolled = "N/A (management)" if aid == mgmt else ("Yes" if aid in enrolled_accts else "No")
        acc_rows.append({"Account Id": aid, "Name": a["Name"], "Email": a.get("Email"), "State": state,
                         "Joined": short_date(a.get("JoinedTimestamp")), "Join method": a.get("JoinedMethod"),
                         "CT role": role, "OU": target_name(parent) if parent else "",
                         "OU registered": "Yes" if parent in registered_ous else ("Root" if parent in root_ids else "No"),
                         "Enrolled": enrolled, "Evidence": enrolled_accts.get(aid, ""),
                         "CT stack instances": len(inst), "Instances not CURRENT": len(bad),
                         "SCPs in effect": 0 if aid == mgmt else len(eff),
                         "SCP chain": "Not affected by SCPs (management account)" if aid == mgmt else "; ".join(eff)})
        if not lz or aid == mgmt:
            continue
        if state == "SUSPENDED" or state in ("PENDING_CLOSURE", "CLOSED"):
            pth = (target_name(parent) or "").lower()
            if not any(k in pth for k in ("suspend", "quarantine", "closed", "decom")):
                F.add("LOW", "Accounts", target_name(aid), "Account is %s but not in a suspended/quarantine OU" % state,
                      "Closed/suspended accounts left in workload OUs clutter governance and reporting.",
                      "Move it to a Suspended OU with a deny-all SCP until AWS removes it.", ["org_suspended"])
            continue
        if parent in registered_ous and aid not in enrolled_accts:
            F.add("MEDIUM", "Accounts", target_name(aid), "Account in registered OU is not enrolled",
                  "No enabled baseline or CT baseline stack instances found for the account.",
                  "Enroll the account (or re-register the OU) so the Control Tower baseline is applied.", ["ct_enroll"])
        elif parent not in registered_ous and parent not in root_ids:
            F.add("MEDIUM", "Accounts", target_name(aid), "Account is not governed by Control Tower",
                  "Its OU '%s' is not registered." % target_name(parent),
                  "Register the OU or move the account to a registered OU.", ["ct_register_ou", "ct_enroll"])
        if bad:
            F.add("HIGH", "Accounts", target_name(aid),
                  "%d Control Tower baseline stack instance(s) not CURRENT" % len(bad),
                  "; ".join("%s/%s %s %s" % (i.get("StackSetId", "").split(":")[0], i.get("Region"), i.get("Status"),
                                              i.get("StatusReason") or "") for i in bad[:6]),
                  "Resolve the stack instance failure (often an SCP or deleted resource) and update the account "
                  "from Control Tower (Update account / Re-register OU).", ["ct_troubleshoot", "cfn_ss_trouble"])
    table("accounts", "Accounts", acc_rows)

    # ---------------------------------------------------------------- controls
    catalog = d.get("control_catalog") or []
    cat_map = {}
    for c in catalog:
        cat_map[c.get("Arn")] = c
        cat_map[control_short_id(c.get("Arn"))] = c
        for al in c.get("Aliases") or []:
            cat_map[al] = c
        impl = (c.get("Implementation") or {}).get("Identifier")
        if impl:
            cat_map[impl] = c

    def control_info(ident):
        sid = control_short_id(ident)
        c = cat_map.get(ident) or cat_map.get(sid) or {}
        beh = c.get("Behavior")
        if not beh:
            if ".PR." in sid:
                beh = "PROACTIVE"
            elif sid.startswith("SH.") or "DETECT" in sid or sid.endswith(("_CHECK", "_ENABLED", "_PROHIBITED")) and "RESTRICT" not in sid:
                beh = "DETECTIVE"
            elif "RESTRICT" in sid or "DISALLOW" in sid or ".PV." in sid or "REGION_DENY" in sid:
                beh = "PREVENTIVE"
            else:
                beh = "UNKNOWN"
        aliases = c.get("Aliases") or []
        return {"id": sid, "name": c.get("Name") or sid, "behavior": beh, "severity": c.get("Severity") or "",
                "impl": (c.get("Implementation") or {}).get("Type") or "", "aliases": aliases}

    ctl_rows, beh_count, ou_ctl_ids = [], Counter(), defaultdict(set)
    region_deny_enabled = False
    for c in d.get("enabled_controls") or []:
        info = control_info(c.get("controlIdentifier"))
        ou_id = c.get("_ou_id") or id_from_arn(c.get("targetIdentifier"))
        st = (c.get("statusSummary") or {}).get("status")
        drift = (c.get("driftStatusSummary") or {}).get("driftStatus")
        beh_count[info["behavior"]] += 1
        ids = {info["id"]} | set(info["aliases"])
        ou_ctl_ids[ou_id] |= ids
        if any("REGION_DENY" in x.upper() or "MULTISERVICE.PV.1" in x.upper() for x in ids) or "region" in info["name"].lower() and "deny" in info["name"].lower():
            region_deny_enabled = True
        ctl_rows.append({"OU": target_name(ou_id), "Control": info["id"], "Aliases": ", ".join(info["aliases"]),
                         "Name": info["name"], "Behavior": info["behavior"], "Severity": info["severity"],
                         "Implementation": info["impl"], "Status": st, "Drift": drift or ""})
        if st == "FAILED":
            F.add("HIGH", "Controls", "%s @ %s" % (info["id"], target_name(ou_id)), "Enabled control in FAILED state",
                  info["name"], "Review the control operation error, fix the cause and re-enable / reset the control.",
                  ["ct_troubleshoot", "ct_controls"])
        if drift == "DRIFTED":
            F.add("MEDIUM", "Controls", "%s @ %s" % (info["id"], target_name(ou_id)), "Enabled control has drifted",
                  info["name"], "Reset the enabled control (ResetEnabledControl) or re-register the OU.", ["ct_drift"])
    table("controls", "Enabled controls (elective / strongly recommended)", ctl_rows,
          ["OU", "Control", "Aliases", "Name", "Behavior", "Severity", "Implementation", "Status", "Drift"])

    if lz:
        for ou_id in sorted(registered_ous, key=lambda o: target_name(o)):
            if ou_id not in ous:
                continue
            # controls on parent OUs also govern child OUs' accounts
            inherited = set()
            for o in ou_chain(ou_id):
                inherited |= ou_ctl_ids.get(o, set())
            missing = [k for k in CT_STRONGLY_RECOMMENDED if k not in inherited]
            if missing and ous[ou_id]["Name"] != sec_ou_name:
                F.add("MEDIUM", "Controls", ous[ou_id]["Path"],
                      "%d strongly recommended control(s) not enabled" % len(missing),
                      "; ".join("%s (%s)" % (m, CT_STRONGLY_RECOMMENDED[m]) for m in missing),
                      "Enable the strongly recommended controls on this OU (or a parent OU) unless there is a documented "
                      "exception.", ["ct_strongly"])
        if not beh_count.get("PROACTIVE"):
            F.add("LOW", "Controls", "Organization", "No proactive controls are enabled",
                  "Proactive controls use CloudFormation hooks to block non-compliant resources before deployment.",
                  "Evaluate enabling relevant proactive controls for OUs that deploy with CloudFormation.", ["ct_proactive"])

    # mandatory controls inferred from CT-managed SCP statement Sids
    mand_rows = []
    for p in policies:
        if p["Type"] != "SERVICE_CONTROL_POLICY" or not p["Name"].startswith("aws-guardrails-"):
            continue
        a = analyze_policy_doc(p.get("Content"))
        for s in a["statements"]:
            sid = (s["Sid"] or "").upper()
            mand = CT_MANDATORY_SCP_SIDS.get(sid)
            if not mand and "REGION" in sid and "DENY" in sid:
                region_deny_enabled = True
            mand_rows.append({"SCP": p["Name"], "Sid": s["Sid"], "Mandatory control": mand or "",
                              "Classification": "Mandatory (preventive)" if mand else "Elective / strongly recommended (preventive)",
                              "Effect": s["Effect"], "Targets": "; ".join(target_name(t["TargetId"]) for t in p.get("Targets", []))})
    table("ct_scp_controls", "Preventive controls implemented in Control Tower SCPs (incl. mandatory)", mand_rows,
          ["SCP", "Sid", "Mandatory control", "Classification", "Effect", "Targets"])

    # ---------------------------------------------------------------- SCP / RCP analysis
    pol_rows, stmt_rows, matrix_rows, other_rows = [], [], [], []
    hashes = defaultdict(list)
    for p in sorted(policies, key=lambda x: (x["Type"], x["Name"])):
        ptype = p["Type"]
        tgts = p.get("Targets", [])
        ct_managed = p["Name"].startswith("aws-guardrails-")
        if ptype not in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
            other_rows.append({"Type": ptype, "Name": p["Name"], "Id": p["Id"], "AWS managed": p.get("AwsManaged"),
                               "Targets": "; ".join(target_name(t["TargetId"]) for t in tgts)})
            continue
        cat = "SCP" if ptype == "SERVICE_CONTROL_POLICY" else "RCP"
        a = analyze_policy_doc(p.get("Content"))
        hashes[hashlib.sha256(json.dumps(a.get("doc"), sort_keys=True).encode()).hexdigest()].append(p["Name"])
        tgt_ids = {t["TargetId"] for t in tgts}
        affected = []
        for acc in accounts:
            aid = acc["Id"]
            if aid == mgmt:
                continue
            lv = [x for x in chain(aid) if x in tgt_ids]
            if lv:
                affected.append(aid)
                for x in lv:
                    matrix_rows.append({"Policy type": cat, "Policy": p["Name"], "Policy Id": p["Id"],
                                        "CT managed": "Yes" if ct_managed else "No", "Account Id": aid,
                                        "Account": acc["Name"], "Attached at": target_name(x),
                                        "Attachment": "Direct" if x == aid else "Inherited"})
        size = a.get("minified_len", 0)
        pol_rows.append({"Type": cat, "Name": p["Name"], "Id": p["Id"], "AWS managed": p.get("AwsManaged"),
                         "CT managed": "Yes" if ct_managed else "No", "Description": p.get("Description", ""),
                         "Statements": len(a["statements"]), "Size (chars)": size,
                         "Size % of quota": round(100.0 * size / SCP_SIZE_LIMIT, 1),
                         "Targets": len(tgts), "Target names": "; ".join(target_name(t["TargetId"]) for t in tgts),
                         "Accounts affected": len(affected), "Flags": ", ".join(sorted(a["flags"])),
                         "Exemptions": "; ".join(a["exemptions"])})
        for s in a["statements"]:
            stmt_rows.append(dict({"Policy type": cat, "Policy": p["Name"]}, **s))
        res = "%s %s" % (cat, p["Name"])
        if a.get("error"):
            F.add("MEDIUM", cat, res, "Policy content could not be parsed", "", "Review the policy JSON.", ["org_scp_syntax"])
            continue
        if not tgts and not p.get("AwsManaged"):
            F.add("LOW", cat, res, "Policy is not attached to any target",
                  "Unattached policies add clutter and may be mistaken for active guardrails.",
                  "Attach it where intended or delete it.", ["org_scp"])
        if size > 0.9 * SCP_SIZE_LIMIT:
            F.add("MEDIUM" if size <= SCP_SIZE_LIMIT else "HIGH", cat, res,
                  "Policy uses %d of %d characters (%.0f%%)" % (size, SCP_SIZE_LIMIT, 100.0 * size / SCP_SIZE_LIMIT),
                  "Policies close to the size quota cannot be extended.",
                  "Consolidate statements, use wildcards carefully, or split into another policy (mind the 5-per-target quota).",
                  ["org_quotas"])
        direct_accts = [t for t in tgts if t.get("Type") == "ACCOUNT"]
        if direct_accts and not ct_managed and not p.get("AwsManaged"):
            F.add("LOW", cat, res, "Policy attached directly to %d account(s)" % len(direct_accts),
                  "; ".join(target_name(t["TargetId"]) for t in direct_accts),
                  "Prefer attaching policies to OUs; direct account attachments are hard to reason about and consume "
                  "per-account quota.", ["org_scp", "org_ous"])
        if "deny_all_uncond" in a["flags"] and not ct_managed:
            names = " ".join(target_name(t["TargetId"]).lower() for t in tgts)
            quarantine = any(k in names for k in ("suspend", "quarantine", "closed", "decom", "jail"))
            F.add("INFO" if quarantine else "HIGH", cat, res,
                  "Unconditional deny of all (or nearly all) actions",
                  "Targets: %s. Accounts affected: %d." % ("; ".join(target_name(t["TargetId"]) for t in tgts), len(affected)),
                  "Confirm this is an intentional quarantine policy; otherwise add conditions/exemptions or scope the actions.",
                  ["org_scp_eval", "org_scp_examples"])
        broad = [e for e in a["exemptions"] if re.search(r"=(\*|arn:aws:iam::\*:(role/)?\*)$", e)]
        if broad and tgts:
            F.add("HIGH", cat, res, "Principal exemption is so broad that the deny is ineffective",
                  "; ".join(broad), "Narrow exemptions to specific break-glass / pipeline roles.", ["org_scp_examples"])
        if cat == "SCP" and not ct_managed and tgts and lz and "region_restriction" in a["flags"]:
            F.add("LOW", "SCP", res, "Customer SCP restricts Regions instead of the Control Tower Region deny control",
                  "Control Tower guidance recommends its own Region deny capability rather than custom region SCPs, "
                  "which can block Control Tower in governed Regions.",
                  "Migrate to AWS-GR_REGION_DENY or CT.MULTISERVICE.PV.1 (supports exempted principals/actions).",
                  ["ct_guidance", "ct_region_deny", "ct_ou_region_deny"])
        if cat == "SCP" and not ct_managed and tgts:
            hits = scp_may_block_ct(a)
            reg_tgts = [t for t in tgts if t["TargetId"] in registered_ous or t["TargetId"] in root_ids]
            if hits and reg_tgts and lz:
                F.add("MEDIUM", "SCP", res, "Customer SCP may block Control Tower operations",
                      "Deny statements %s touch services Control Tower manages and do not exempt "
                      "arn:aws:iam::*:role/AWSControlTowerExecution. Attached to registered targets: %s"
                      % (", ".join(hits), "; ".join(target_name(t["TargetId"]) for t in reg_tgts)),
                      "Add an ArnNotLike aws:PrincipalArn exemption for AWSControlTowerExecution (and CT stack set roles) "
                      "or confirm the actions do not affect Control Tower resources; otherwise enrollment/updates can fail.",
                      ["ct_guidance", "org_scp_examples"])
    for h, names in hashes.items():
        if len(names) > 1:
            F.add("LOW", "SCP", ", ".join(names), "Policies have identical content",
                  "Duplicate policies increase maintenance and quota usage.", "Consolidate into one policy.", ["org_scp"])

    # per-target quota + FullAWSAccess / allow analysis
    tgt_rows = []
    for tid, plist in pol_by_target.items():
        by_type = Counter(p["Type"] for p in plist)
        for ptype, n in by_type.items():
            if ptype not in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
                continue
            cat = "SCP" if ptype == "SERVICE_CONTROL_POLICY" else "RCP"
            names = [p["Name"] for p in plist if p["Type"] == ptype]
            tgt_rows.append({"Target": target_name(tid), "Target Id": tid, "Policy type": cat, "Count": n,
                             "Quota": POLICIES_PER_TARGET_LIMIT, "Policies": "; ".join(names)})
            if n >= POLICIES_PER_TARGET_LIMIT:
                F.add("MEDIUM", cat, target_name(tid), "%s quota reached on target (%d/%d)" % (cat, n, POLICIES_PER_TARGET_LIMIT),
                      "; ".join(names),
                      "Control Tower needs free SCP slots to enable new preventive controls. Consolidate customer policies "
                      "or move some to a parent OU.", ["org_quotas", "ct_controls"])
            elif n == POLICIES_PER_TARGET_LIMIT - 1 and cat == "SCP":
                F.add("LOW", cat, target_name(tid), "%s quota nearly reached (%d/%d)" % (cat, n, POLICIES_PER_TARGET_LIMIT),
                      "; ".join(names), "Plan consolidation before adding more policies.", ["org_quotas"])
            if cat == "SCP":
                allows = [p for p in plist if p["Type"] == ptype and "allow_all" in analyze_policy_doc(p.get("Content"))["flags"]]
                any_allow = [p for p in plist if p["Type"] == ptype and analyze_policy_doc(p.get("Content"))["flags"] & {"allow_all", "allow_list"}]
                if not any_allow:
                    F.add("HIGH", "SCP", target_name(tid), "No Allow SCP attached at this level",
                          "SCPs attached here contain only Deny statements, so every account at or below this target "
                          "has no effective permissions.", "Attach FullAWSAccess (or an explicit allow-list) at this level.",
                          ["org_scp_eval"])
                elif not allows:
                    F.add("INFO", "SCP", target_name(tid), "Allow-list SCP strategy at this level (no FullAWSAccess)",
                          "Only explicitly allowed services are usable below this target.",
                          "Ensure the allow-list includes all services Control Tower and workloads require.", ["org_scp_eval"])
    table("policy_targets", "Policies per target (quota usage)", sorted(tgt_rows, key=lambda r: -r["Count"]))

    scp_types = d.get("policy_types_enabled") or {}
    if scp_types.get("RESOURCE_CONTROL_POLICY") != "ENABLED":
        F.add("LOW", "RCP", "Root", "Resource control policies (RCPs) are not enabled",
              "RCPs set organization-wide maximum permissions on resources (S3, STS, KMS, SQS, Secrets Manager...), "
              "complementing SCPs for a data perimeter.",
              "Evaluate enabling RCPs, starting with data-perimeter patterns such as restricting access to principals "
              "in the organization.", ["org_rcp"])
    pol_flags = set()
    for p in policies:
        if p["Type"] == "SERVICE_CONTROL_POLICY" and p.get("Targets"):
            pol_flags |= analyze_policy_doc(p.get("Content"))["flags"]
    if lz and not region_deny_enabled and "region_restriction" not in pol_flags:
        F.add("MEDIUM", "SCP", "Organization", "No Region restriction found",
              "Neither the Control Tower Region deny control nor a customer SCP using aws:RequestedRegion is in place.",
              "Enable the Control Tower Region deny control: AWS-GR_REGION_DENY (landing zone setting) or the OU-level "
              "CT.MULTISERVICE.PV.1 control, to limit use to governed regions.", ["ct_region_deny", "ct_ou_region_deny"])
    if "deny_leave_org" not in pol_flags:
        F.add("LOW", "SCP", "Organization", "No SCP prevents accounts from leaving the organization",
              "organizations:LeaveOrganization is not denied by any attached SCP.",
              "Add a deny for organizations:LeaveOrganization at the Root or top-level OUs.", ["org_scp_examples"])
    if "root_restriction" not in pol_flags and not any("RESTRICT_ROOT_USER" in r["Control"] for r in ctl_rows):
        F.add("MEDIUM", "SCP", "Organization", "No SCP/control restricts root user actions in member accounts",
              "Neither AWS-GR_RESTRICT_ROOT_USER nor a customer SCP denying arn:aws:iam::*:root was found.",
              "Enable 'Disallow actions as a root user' or use centralized root access management.",
              ["ct_strongly", "iam_root_central"])

    table("policies", "SCPs and RCPs", pol_rows)
    table("policy_statements", "SCP / RCP statements", stmt_rows)
    table("policy_account_matrix", "SCP / RCP -> affected accounts (direct and inherited)", matrix_rows)
    table("other_policies", "Other organization policies (tag, backup, AI opt-out, declarative, chat)", other_rows,
          ["Type", "Name", "Id", "AWS managed", "Targets"])
    table("policy_types", "Policy types enabled at Root",
          [{"Policy type": k, "Status": v} for k, v in sorted(scp_types.items())], ["Policy type", "Status"])

    # ---------------------------------------------------------------- CloudFormation
    def stack_class(name):
        n = name or ""
        if "AWSControlTower" in n or n.startswith("aws-controltower"):
            return "Control Tower"
        if "CustomControlTower" in n:
            return "CfCT"
        if n.lower().startswith("aft-") or "AFT" in n:
            return "AFT"
        return "Customer"

    stack_rows = []
    for s in d.get("stacks") or []:
        cls = stack_class(s["StackName"])
        drift = (s.get("DriftInformation") or {}).get("StackDriftStatus")
        stack_rows.append({"Stack": s["StackName"], "Class": cls, "Status": s["StackStatus"],
                           "Drift": drift, "Created": short_date(s.get("CreationTime")),
                           "Updated": short_date(s.get("LastUpdatedTime")), "Reason": s.get("StackStatusReason", "")})
        if re.search(r"FAILED|ROLLBACK_COMPLETE$", s["StackStatus"]) and cls != "Customer":
            F.add("HIGH", "CloudFormation", s["StackName"], "%s stack in %s" % (cls, s["StackStatus"]),
                  s.get("StackStatusReason", ""), "Investigate stack events and fix/re-run the deployment.", ["cfn_ss_trouble"])
        if drift == "DRIFTED":
            F.add("MEDIUM", "CloudFormation", s["StackName"], "Stack has drifted", cls,
                  "Review drift details and remediate.", ["cfn_drift"])
    if any(stack_class(s["StackName"]) == "CfCT" for s in d.get("stacks") or []):
        F.add("INFO", "CloudFormation", "CfCT", "Customizations for AWS Control Tower (CfCT) is deployed",
              "", "Keep the CfCT solution up to date and ensure its manifest is under source control.", ["ct_cfct"])
    if any(stack_class(s["StackName"]) == "AFT" for s in d.get("stacks") or []) or \
            any(stack_class(s["StackSetName"]) == "AFT" for s in d.get("stacksets") or []):
        F.add("INFO", "CloudFormation", "AFT", "Account Factory for Terraform (AFT) footprint detected",
              "", "Keep AFT on a current release.", ["ct_aft"])
    table("stacks", "CloudFormation stacks (home region, management account)", stack_rows)

    ss_rows, inst_rows = [], []
    for ss in d.get("stacksets") or []:
        det = ss.get("Detail", {})
        name = ss["StackSetName"]
        cls = stack_class(name)
        insts = ss.get("Instances", [])
        status_c = Counter(i.get("Status") for i in insts)
        drift_c = Counter(i.get("DriftStatus") for i in insts)
        dd = det.get("StackSetDriftDetectionDetails") or {}
        last_op = (ss.get("RecentOperations") or [{}])[0] if ss.get("RecentOperations") else {}
        ss_rows.append({"StackSet": name, "Class": cls, "Permission model": ss.get("PermissionModel") or det.get("PermissionModel"),
                        "Instances": len(insts), "CURRENT": status_c.get("CURRENT", 0),
                        "OUTDATED": status_c.get("OUTDATED", 0), "INOPERABLE": status_c.get("INOPERABLE", 0),
                        "Drifted instances": drift_c.get("DRIFTED", 0),
                        "Accounts": len({i["Account"] for i in insts}), "Regions": ", ".join(sorted({i["Region"] for i in insts})),
                        "StackSet drift": dd.get("DriftStatus", "NOT_CHECKED"),
                        "Last drift check": short_date(dd.get("LastDriftCheckTimestamp")),
                        "Last operation": "%s %s" % (last_op.get("Action", ""), last_op.get("Status", "")),
                        "Execution role": det.get("ExecutionRoleName", "")})
        for i in insts:
            inst_rows.append({"StackSet": name, "Class": cls, "Account Id": i["Account"],
                              "Account": acct_by_id.get(i["Account"], {}).get("Name", ""), "Region": i["Region"],
                              "Status": i.get("Status"), "Detailed": (i.get("StackInstanceStatus") or {}).get("DetailedStatus"),
                              "Drift": i.get("DriftStatus"), "Reason": i.get("StatusReason", "")})
        bad = [i for i in insts if i.get("Status") in ("OUTDATED", "INOPERABLE")]
        if bad and cls != "Customer":
            F.add("HIGH", "CloudFormation", name, "%d stack instance(s) OUTDATED/INOPERABLE" % len(bad),
                  "; ".join("%s/%s %s" % (target_name(i["Account"]), i["Region"], i.get("Status")) for i in bad[:8]),
                  "Find the failed operation in StackSet operations, fix the root cause (SCP, missing role, manual "
                  "deletion) and update the affected accounts from Control Tower.", ["cfn_ss_trouble", "ct_troubleshoot"])
        elif bad:
            F.add("MEDIUM", "CloudFormation", name, "%d customer stack instance(s) OUTDATED/INOPERABLE" % len(bad),
                  "", "Investigate StackSet operations and fix failed instances.", ["cfn_ss_trouble"])
        if drift_c.get("DRIFTED") or dd.get("DriftStatus") == "DRIFTED":
            F.add("MEDIUM", "CloudFormation", name, "StackSet drift detected (%d drifted instances)" % drift_c.get("DRIFTED", 0),
                  "", "Review drift details; for Control Tower StackSets remediate via Control Tower (update account / reset) "
                      "rather than editing resources.", ["cfn_ss_drift", "ct_drift"])
        if last_op.get("Status") == "FAILED":
            F.add("HIGH" if cls != "Customer" else "MEDIUM", "CloudFormation", name, "Last StackSet operation FAILED",
                  "%s %s" % (last_op.get("Action"), last_op.get("OperationId")), "Inspect operation results per account/region.",
                  ["cfn_ss_trouble"])
    ct_unchecked = [r["StackSet"] for r in ss_rows if r["Class"] == "Control Tower" and r["StackSet drift"] == "NOT_CHECKED"]
    if ct_unchecked:
        F.add("LOW", "CloudFormation", "%d Control Tower StackSets" % len(ct_unchecked),
              "Drift detection has never been run on Control Tower StackSets",
              ", ".join(ct_unchecked[:10]) + (" ..." if len(ct_unchecked) > 10 else ""),
              "Run StackSet drift detection periodically (read-only) to surface out-of-band changes in member accounts.",
              ["cfn_ss_drift", "ct_drift"])
    table("stacksets", "CloudFormation StackSets", ss_rows)
    table("stack_instances", "StackSet instances", inst_rows)

    # ---------------------------------------------------------------- IAM
    iam = d.get("iam") or {}
    summ = iam.get("summary") or {}
    cred = iam.get("credential_report") or []
    root = next((r for r in cred if r.get("user") == "<root_account>"), None)
    if summ.get("AccountMFAEnabled") == 0:
        F.add("CRITICAL", "IAM", "root (management)", "Root user MFA is not enabled in the management account",
              "The management account root user can manage the entire organization.",
              "Enable a phishing-resistant MFA device (or multiple) on the root user immediately.", ["iam_root_mfa", "org_mgmt_bp"])
    if summ.get("AccountAccessKeysPresent"):
        F.add("CRITICAL", "IAM", "root (management)", "Root user access keys exist in the management account",
              "", "Delete root access keys and use roles instead.", ["iam_root", "org_mgmt_bp"])
    if root:
        ds = days_since(root.get("password_last_used"))
        if ds is not None and ds < stale_days:
            F.add("MEDIUM", "IAM", "root (management)", "Root user signed in %d day(s) ago" % ds,
                  "Root should only be used for tasks that require it.",
                  "Review CloudTrail for root activity and confirm it was a root-only task.", ["iam_root"])
    feats = iam.get("org_features")
    if feats is not None and "RootCredentialsManagement" not in feats:
        F.add("MEDIUM", "IAM", "Organization", "Centralized root access management is not enabled",
              "Enabled features: %s" % (", ".join(feats) or "none"),
              "Enable centralized root access (RootCredentialsManagement and RootSessions) to remove member-account "
              "root credentials and perform privileged root tasks centrally.", ["iam_root_central"])
    pp = iam.get("password_policy")
    if iam and pp is None:
        F.add("MEDIUM", "IAM", "password policy", "No IAM password policy in the management account",
              "", "Set a strong password policy (or eliminate IAM users with console access).", ["iam_pwd"])
    elif isinstance(pp, dict) and pp.get("MinimumPasswordLength", 0) < 14:
        F.add("LOW", "IAM", "password policy", "Minimum password length is %s" % pp.get("MinimumPasswordLength"),
              json.dumps(pp), "Use at least 14 characters and require complexity.", ["iam_pwd"])

    auth = iam.get("auth") or {}
    local_pol = {}
    for p in auth.get("Policies", []):
        doc = next((v.get("Document") for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
        local_pol[p["Arn"]] = {"name": p["PolicyName"], "doc": norm_doc(doc), "attach": p.get("AttachmentCount", 0)}
    groups = {g["GroupName"]: g for g in auth.get("GroupDetailList", [])}

    def principal_admin(attached, inline):
        names = [m["PolicyName"] for m in attached]
        priv = sorted(set(names) & PRIV_MANAGED)
        admin = bool(set(names) & ADMIN_MANAGED)
        for m in attached:
            lp = local_pol.get(m["PolicyArn"])
            if lp and doc_is_admin(lp["doc"]):
                admin = True
                priv.append(m["PolicyName"] + "(*:*)")
        for ip in inline:
            if doc_is_admin(ip.get("PolicyDocument")):
                admin = True
                priv.append(ip.get("PolicyName", "inline") + "(inline *:*)")
        return admin, priv

    cred_by_user = {r["user"]: r for r in cred}
    user_rows = []
    for u in auth.get("UserDetailList", []):
        name = u["UserName"]
        r = cred_by_user.get(name, {})
        attached = list(u.get("AttachedManagedPolicies", []))
        inline = list(u.get("UserPolicyList", []))
        for g in u.get("GroupList", []):
            gd = groups.get(g, {})
            attached += gd.get("AttachedManagedPolicies", [])
            inline += gd.get("GroupPolicyList", [])
        admin, priv = principal_admin(attached, inline)
        k1a, k2a = r.get("access_key_1_active") == "true", r.get("access_key_2_active") == "true"
        k1age = days_since(r.get("access_key_1_last_rotated")) if k1a else None
        k2age = days_since(r.get("access_key_2_last_rotated")) if k2a else None
        console = r.get("password_enabled") == "true"
        last_use = [x for x in (r.get("password_last_used"), r.get("access_key_1_last_used_date"),
                                r.get("access_key_2_last_used_date")) if parse_dt(x)]
        last = max(last_use, key=lambda x: parse_dt(x)) if last_use else None
        user_rows.append({"User": name, "Created": short_date(u.get("CreateDate")), "Console": console,
                          "MFA": r.get("mfa_active"), "Password last used": short_date(r.get("password_last_used")),
                          "Key1 active": k1a, "Key1 age (d)": k1age, "Key1 last used": short_date(r.get("access_key_1_last_used_date")),
                          "Key2 active": k2a, "Key2 age (d)": k2age, "Groups": ", ".join(u.get("GroupList", [])),
                          "Managed policies": ", ".join(m["PolicyName"] for m in attached),
                          "Inline policies": ", ".join(i.get("PolicyName", "") for i in inline),
                          "Admin": admin, "Privileged": ", ".join(priv), "Last activity": short_date(last)})
        res = "IAM user %s" % name
        if console and r.get("mfa_active") != "true":
            F.add("HIGH", "IAM", res, "Console user without MFA in the management account", "",
                  "Enforce MFA or remove console access; prefer IAM Identity Center for human access.", ["iam_mfa", "sso"])
        for k, age in (("1", k1age), ("2", k2age)):
            if age is not None and age > stale_days:
                F.add("MEDIUM", "IAM", res, "Access key %s is %d days old" % (k, age), "",
                      "Rotate or remove long-lived access keys; use roles / temporary credentials.", ["iam_keys"])
        if (console or k1a or k2a) and (last is None or days_since(last) > stale_days) and \
                (days_since(u.get("CreateDate")) or 0) > stale_days:
            F.add("MEDIUM", "IAM", res, "Credentials unused for more than %d days" % stale_days, "",
                  "Disable or delete unused credentials.", ["iam_last_access"])
        if admin:
            F.add("HIGH", "IAM", res, "IAM user has administrator access in the management account",
                  ", ".join(priv), "Replace with Identity Center permission sets or a tightly controlled break-glass role.",
                  ["org_mgmt_bp", "iam_bp"])
    if user_rows:
        F.add("LOW", "IAM", "%d IAM users" % len(user_rows), "IAM users exist in the management account",
              ", ".join(r["User"] for r in user_rows[:20]),
              "Minimise IAM users in the management account; use IAM Identity Center for people and roles for workloads. "
              "Keep at most documented break-glass users.", ["org_mgmt_bp", "sso"])
    table("iam_users", "IAM users (management account)", user_rows)

    org_acct_ids = {a["Id"] for a in accounts}
    role_names = set()
    role_rows, unused_roles, admin_roles = [], [], []
    for r in auth.get("RoleDetailList", []):
        name, path = r["RoleName"], r.get("Path", "/")
        role_names.add(name)
        cls = ("Service-linked" if path.startswith("/aws-service-role/") else
               "Identity Center" if name.startswith("AWSReservedSSO_") else
               "Control Tower" if name in CT_REQUIRED_ROLES or name.startswith(("AWSControlTower", "aws-controltower-")) else
               "AFT" if name.startswith(("AWSAFT", "aft-")) else
               "CfCT" if "CustomControlTower" in name else
               "Organizations" if name == "OrganizationAccountAccessRole" else
               "StackSets" if "StackSet" in name or name.startswith("stacksets-exec-") else "Customer")
        trust = trust_entries(r.get("AssumeRolePolicyDocument"))
        ext, notes = [], []
        for t, v, cond in trust:
            ckeys = {k.lower() for op in cond.values() if isinstance(op, dict) for k in op}
            if t == "AWS":
                if v == "*":
                    if not cond:
                        F.add("CRITICAL", "IAM", "role %s" % name, "Role trust policy allows any AWS principal ('*') without conditions",
                              "", "Restrict the Principal to specific accounts/roles and add aws:PrincipalOrgID or sts:ExternalId conditions.",
                              ["iam_confused_deputy", "iam_bp"])
                    notes.append("Principal * (%s)" % ("conditions: " + ",".join(sorted(ckeys)) if cond else "NO CONDITION"))
                    continue
                acct = principal_account(v)
                if acct and acct != mgmt and acct not in org_acct_ids:
                    ext.append(acct)
                    if "sts:externalid" not in ckeys and cls not in ("Service-linked",):
                        F.add("HIGH", "IAM", "role %s" % name, "Role trusts external account %s without sts:ExternalId" % acct,
                              v, "Confirm the third party, require sts:ExternalId, and scope permissions to least privilege.",
                              ["iam_third_party", "iam_confused_deputy"])
            elif t == "Federated":
                notes.append("Federated: %s" % v.split("/")[-1])
        attached = r.get("AttachedManagedPolicies", [])
        inline = r.get("RolePolicyList", [])
        admin, priv = principal_admin(attached, inline)
        lu = (r.get("RoleLastUsed") or {}).get("LastUsedDate")
        unused_days = days_since(lu) if lu else days_since(r.get("CreateDate"))
        never = not lu
        role_rows.append({"Role": name, "Category": cls, "Path": path, "Created": short_date(r.get("CreateDate")),
                          "Last used": short_date(lu) or "Never/unknown", "Days since use": unused_days,
                          "Last used region": (r.get("RoleLastUsed") or {}).get("Region", ""),
                          "Trusted principals": "; ".join("%s:%s" % (t, v) for t, v, _ in trust),
                          "External accounts": ", ".join(sorted(set(ext))),
                          "Managed policies": ", ".join(m["PolicyName"] for m in attached),
                          "Inline policies": ", ".join(i.get("PolicyName", "") for i in inline),
                          "Admin": admin, "Privileged": ", ".join(priv),
                          "Permissions boundary": (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn", ""),
                          "Notes": "; ".join(notes)})
        if cls in ("Customer", "StackSets", "Organizations") and unused_days is not None and unused_days > stale_days:
            unused_roles.append("%s (%s)" % (name, "never used" if never else "%dd" % unused_days))
        if admin and cls == "Customer":
            admin_roles.append(name)
        if name in CT_REQUIRED_ROLES:
            svc = CT_REQUIRED_ROLES[name]
            if not any(t == "Service" and svc in as_list(v) or v == svc for t, v, _ in trust):
                F.add("HIGH", "IAM", "role %s" % name, "Control Tower role trust does not reference %s" % svc,
                      "; ".join("%s:%s" % (t, v) for t, v, _ in trust),
                      "Restore the role's trust policy to the Control Tower default.", ["ct_roles"])
    if lz and auth.get("RoleDetailList"):
        lz4 = version_tuple(lz.get("version") or "0") >= (4, 0)
        cl_on = (manifest.get("centralizedLogging") or {}).get("enabled", not lz4)
        for rn, svc in CT_REQUIRED_ROLES.items():
            if rn == "AWSControlTowerConfigAggregatorRoleForOrganizations" and lz4:
                continue
            if rn == "AWSControlTowerCloudTrailRole" and not cl_on:
                continue
            if rn not in role_names:
                F.add("HIGH", "IAM", "role %s" % rn, "Control Tower service role is missing",
                      "Expected role trusted by %s." % svc,
                      "Recreate the role exactly as documented; Control Tower operations depend on it.", ["ct_lz_roles", "ct_roles"])
    if unused_roles:
        F.add("LOW", "IAM", "%d roles" % len(unused_roles), "Customer roles unused for more than %d days" % stale_days,
              ", ".join(unused_roles[:40]) + (" ..." if len(unused_roles) > 40 else ""),
              "Review with last-accessed data and remove roles that are no longer needed.", ["iam_last_access"])
    if admin_roles:
        F.add("MEDIUM", "IAM", "%d roles" % len(admin_roles), "Customer roles with administrator access in the management account",
              ", ".join(admin_roles), "Limit admin roles in the management account to documented break-glass and "
                                      "pipeline roles; apply least privilege.", ["org_mgmt_bp", "iam_bp"])
    table("iam_roles", "IAM roles (management account)", role_rows)

    pol_rows2 = []
    for arn, p in local_pol.items():
        adm = doc_is_admin(p["doc"])
        pol_rows2.append({"Policy": p["name"], "Arn": arn, "Attachments": p["attach"], "Grants *:*": adm})
        if adm and p["attach"]:
            F.add("MEDIUM", "IAM", "policy %s" % p["name"], "Customer managed policy grants full administrator (*:*)",
                  "Attached %d time(s)." % p["attach"], "Replace with scoped permissions.", ["iam_bp"])
    unattached = [r["Policy"] for r in pol_rows2 if not r["Attachments"]]
    if unattached:
        F.add("INFO", "IAM", "%d policies" % len(unattached), "Unattached customer managed policies",
              ", ".join(unattached[:30]), "Delete policies that are no longer used.", ["iam_bp"])
    table("iam_policies", "Customer managed IAM policies", pol_rows2)

    # ---------------------------------------------------------------- Identity Center
    sso = d.get("identity_center")
    if sso is not None:
        ps_rows = []
        if not sso.get("instances"):
            F.add("MEDIUM", "Identity Center", "Organization",
                  "IAM Identity Center instance not found in the home region",
                  "Identity Center may be in another region, use an external IdP directly, or not be enabled.",
                  "Use IAM Identity Center (with your IdP) for workforce access across the organization.", ["sso"])
        for p in sso.get("permission_sets", []):
            dur = p.get("SessionDuration") or ""
            m = re.match(r"PT(?:(\d+)H)?(?:(\d+)M)?", dur)
            hours = (int(m.group(1) or 0) + int(m.group(2) or 0) / 60.0) if m else 0
            admin = "AdministratorAccess" in p.get("ManagedPolicies", []) or (
                p.get("InlinePolicy") and doc_is_admin(p["InlinePolicy"]))
            accts = p.get("Accounts", [])
            ps_rows.append({"Permission set": p.get("Name"), "Description": p.get("Description", ""),
                            "Session duration": dur, "Managed policies": ", ".join(p.get("ManagedPolicies", [])),
                            "Customer managed refs": ", ".join(p.get("CustomerManagedPolicies", [])),
                            "Inline": "Yes" if p.get("InlinePolicy") else "No", "Admin": bool(admin),
                            "Provisioned accounts": len(accts),
                            "Includes management account": mgmt in accts})
            if hours > 8:
                F.add("LOW", "Identity Center", p.get("Name"), "Session duration %s exceeds 8 hours" % dur, "",
                      "Use shorter sessions for privileged permission sets.", ["sso_session"])
            if admin and mgmt in accts:
                F.add("MEDIUM", "Identity Center", p.get("Name"),
                      "Administrator permission set is provisioned to the management account", "",
                      "Restrict who is assigned admin in the management account; delegate day-to-day administration "
                      "(Identity Center, security services) to member accounts.", ["org_mgmt_bp", "sso_ps"])
        table("permission_sets", "IAM Identity Center permission sets", ps_rows)
        table("identity_center", "IAM Identity Center",
              [{"Instance": i.get("InstanceArn"), "Identity store": i.get("IdentityStoreId"),
                "Status": i.get("Status", ""), "Users": sso.get("user_count"), "Groups": sso.get("group_count")}
               for i in sso.get("instances", [])])

    # ---------------------------------------------------------------- Org services
    svc = d.get("org_services") or {}
    trails = svc.get("trails") or []
    org_trails = [t for t in trails if t.get("IsOrganizationTrail")]
    trail_rows = [{"Trail": t.get("Name"), "Home region": t.get("HomeRegion"), "Organization": t.get("IsOrganizationTrail"),
                   "Multi-region": t.get("IsMultiRegionTrail"), "Logging": t.get("IsLogging"),
                   "Log validation": t.get("LogFileValidationEnabled"), "KMS": t.get("KmsKeyId", ""),
                   "Bucket": t.get("S3BucketName"), "Delivery error": t.get("LatestDeliveryError") or ""} for t in trails]
    table("trails", "CloudTrail trails", trail_rows)
    if svc and not org_trails:
        F.add("HIGH", "Org Services", "CloudTrail", "No organization CloudTrail trail found",
              "Neither a Control Tower nor customer organization trail is visible from the management account.",
              "Enable Control Tower centralized logging or create an organization trail to the Log Archive account.",
              ["trail_org", "ct_logging"])
    for t in org_trails:
        if t.get("IsLogging") is False:
            F.add("HIGH", "Org Services", t.get("Name"), "Organization trail is not logging", "",
                  "Start logging and investigate why it stopped.", ["trail_org"])
        if t.get("LogFileValidationEnabled") is False:
            F.add("MEDIUM", "Org Services", t.get("Name"), "Log file validation disabled on organization trail", "",
                  "Enable log file integrity validation.", ["trail_validation"])

    das = svc.get("delegated_admins") or []
    da_map = defaultdict(list)
    for da in das:
        for sp in da.get("Services", []):
            da_map[sp].append(da["Id"])
    table("delegated_admins", "Delegated administrators",
          [{"Account Id": da["Id"], "Account": da.get("Name"), "Services": ", ".join(da.get("Services", [])),
            "Since": short_date(da.get("DelegationEnabledDate"))} for da in das])
    table("trusted_access", "Services with trusted access to Organizations",
          [{"Service principal": s["ServicePrincipal"], "Enabled": short_date(s.get("DateEnabled"))}
           for s in svc.get("service_access") or []])
    if svc:
        for sp, label in (("guardduty.amazonaws.com", "GuardDuty"), ("securityhub.amazonaws.com", "Security Hub"),
                          ("access-analyzer.amazonaws.com", "IAM Access Analyzer")):
            owners = da_map.get(sp)
            if not owners:
                F.add("MEDIUM" if sp != "access-analyzer.amazonaws.com" else "LOW", "Org Services", label,
                      "%s has no delegated administrator" % label, "",
                      "Delegate %s administration to the Audit (security tooling) account and enable it organization-wide."
                      % label, {"GuardDuty": ["gd_org"], "Security Hub": ["sh_org"],
                                "IAM Access Analyzer": ["iam_access_analyzer"]}[label] + ["sra"])
            elif audit_acct and audit_acct not in owners:
                F.add("INFO", "Org Services", label, "%s delegated admin is not the Control Tower Audit account" % label,
                      "Delegated to: %s" % ", ".join(target_name(o) for o in owners),
                      "Confirm this matches the intended security tooling account design.", ["sra"])
        if svc.get("guardduty_detectors") is not None and not svc.get("guardduty_detectors"):
            F.add("LOW", "Org Services", "GuardDuty (management)", "GuardDuty not enabled in the management account (home region)",
                  "", "Enable GuardDuty in the management account too; it is not covered automatically.", ["gd_org"])
    table("security_services", "Security services in the management account (home region)",
          [{"Check": "GuardDuty detectors", "Value": ", ".join(svc.get("guardduty_detectors") or []) or "none"},
           {"Check": "Security Hub enabled", "Value": svc.get("securityhub_enabled_mgmt")},
           {"Check": "Access Analyzers", "Value": ", ".join("%s (%s)" % (a.get("name"), a.get("type")) for a in svc.get("access_analyzers") or []) or "none"},
           {"Check": "Config recorders", "Value": ", ".join(r.get("name", "") for r in svc.get("config_recorders") or []) or "none"},
           {"Check": "Config aggregators", "Value": ", ".join(a.get("ConfigurationAggregatorName", "") for a in svc.get("config_aggregators") or []) or "none"}],
          ["Check", "Value"])

    analysis_errors = []

    def guard(label, fn, *a):
        try:
            return fn(*a)
        except Exception as e:  # noqa: BLE001 - keep the report; show the failure in the Errors table
            import traceback
            tb = traceback.extract_tb(e.__traceback__)[-1]
            analysis_errors.append({"call": "analysis: " + label, "code": type(e).__name__,
                                    "message": "%s (line %s in %s)" % (str(e)[:250], tb.lineno, tb.name)})
            log("WARNING: analysis step '%s' failed: %s: %s (line %s). Continuing." % (label, type(e).__name__, e, tb.lineno))
            return {}

    mgmt_scan = guard("management account", analyze_mgmt, d, F, table, manifest.get("governedRegions"), target_name)
    drift_stats = guard("drift", analyze_drift, d, F, table, {
        "registered_ous": registered_ous, "ous": ous, "acct_parent": acct_parent, "root_ids": root_ids,
        "policies": policies, "pol_by_target": pol_by_target, "manifest": manifest, "target_name": target_name,
        "mgmt": mgmt, "log_acct": log_acct, "audit_acct": audit_acct, "sec_ou_name": sec_ou_name,
        "baseline_instance_accts": baseline_instance_accts, "lz": lz, "catalog_info": control_info})
    ops_stats = guard("operational health", analyze_ops_health, d, F, table, {"target_name": target_name, "audit_acct": audit_acct, "mgmt": mgmt,
                                                 "manifest": manifest})
    lc_stats = guard("lifecycle", analyze_lifecycle, d, F, table, {"lz": lz, "manifest": manifest, "target_name": target_name,
                                               "accounts": accounts, "baseline_instance_accts": baseline_instance_accts,
                                               "registered_ous": registered_ous, "pol_by_target": pol_by_target})
    _icx = {"target_name": target_name, "ous": ous, "accounts": accounts, "matrix": matrix_rows, "manifest": manifest,
            "pol_by_target": pol_by_target, "root_ids": root_ids, "registered_ous": registered_ous, "acct_parent": acct_parent,
            "mgmt": mgmt, "lz": lz, "catalog_info": control_info, "home": meta.get("home_region"), "audit_acct": audit_acct}
    ins_stats = guard("SCP insights", analyze_insights, d, F, table, _icx)
    guard("governance overview", analyze_overview, d, table, _icx)

    table("errors", "Collection errors / access gaps",
          [{"Call": e["call"], "Code": e["code"], "Message": e["message"]} for e in (d.get("collection_errors") or []) + analysis_errors],
          ["Call", "Code", "Message"])

    stats = {
        "lz_version": lz.get("version"), "lz_latest": lz.get("latestAvailableVersion"),
        "lz_status": lz.get("status"), "lz_drift": (lz.get("driftStatus") or {}).get("status"),
        "home_region": meta.get("home_region"), "governed_regions": manifest.get("governedRegions") or [],
        "ous": len(ous), "ous_registered": len([o for o in registered_ous if o in ous]),
        "accounts": len(accounts),
        "accounts_enrolled": len([a for a in accounts if a["Id"] in enrolled_accts and a["Id"] != mgmt]),
        "controls": len(d.get("enabled_controls") or []), "controls_by_behavior": dict(beh_count),
        "scps": len([p for p in policies if p["Type"] == "SERVICE_CONTROL_POLICY"]),
        "scps_ct": len([p for p in policies if p["Type"] == "SERVICE_CONTROL_POLICY" and p["Name"].startswith("aws-guardrails-")]),
        "rcps": len([p for p in policies if p["Type"] == "RESOURCE_CONTROL_POLICY"]),
        "stacksets": len(d.get("stacksets") or []),
        "stacksets_ct": len([s for s in d.get("stacksets") or [] if stack_class(s["StackSetName"]) == "Control Tower"]),
        "stack_instances": len(inst_rows),
        "stack_instances_bad": len([i for i in inst_rows if i["Status"] != "CURRENT"]),
        "log_archive": target_name(log_acct) if log_acct else "", "audit": target_name(audit_acct) if audit_acct else "",
        "mgmt": target_name(mgmt), "sec_ou": sec_ou_name, "sandbox_ou": sandbox_ou_name,
        "registered_ous": registered_ous, "pol_by_target": pol_by_target, "mgmt_scan": mgmt_scan,
        "drift": drift_stats, "ops": ops_stats, "lifecycle": lc_stats, "insights": ins_stats,
    }
    return F.sorted(), T, stats


# --------------------------------------------------------------------------------------
# Output: CSV
# --------------------------------------------------------------------------------------
def write_csvs(outdir, findings, tables):
    paths = []
    p = os.path.join(outdir, "findings.csv")
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Id", "Severity", "Category", "Resource", "Title", "Detail", "Recommendation", "Reference URLs"])
        for x in findings:
            w.writerow([x["id"], x["severity"], x["category"], x["resource"], x["title"], x["detail"],
                        x["recommendation"], " | ".join(x["urls"])])
    paths.append(p)
    for name, t in tables.items():
        if not t["rows"]:
            continue
        p = os.path.join(outdir, name + ".csv")
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=t["columns"], extrasaction="ignore")
            w.writeheader()
            for r in t["rows"]:
                w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in t["columns"]})
        paths.append(p)
    return paths


# --------------------------------------------------------------------------------------
# Output: HTML
# --------------------------------------------------------------------------------------
E = html.escape

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2433;--mute:#5b6577;--line:#e3e7ee;--acc:#232f3e;--link:#0b63c5;
--crit:#8b1a1a;--high:#c4372b;--med:#d9822b;--low:#2f7fb8;--info:#6b7685;--ok:#22863a}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink)}
header{background:var(--acc);color:#fff;padding:18px 28px}header h1{margin:0;font-size:20px}header .sub{opacity:.8;font-size:13px;margin-top:4px}
main{max-width:1500px;margin:0 auto;padding:18px 24px 60px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 16px}
button{background:#fff;border:1px solid var(--line);border-radius:6px;padding:5px 10px;cursor:pointer;font-size:12.5px}
button:hover{border-color:var(--acc)}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px;margin-bottom:18px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.tile .k{font-size:12px;color:var(--mute)}.tile .v{font-size:22px;font-weight:600;margin-top:2px}.tile .s{font-size:12px;color:var(--mute)}
details.sec{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:12px 0;overflow:hidden}
details.sec>summary{padding:12px 16px;font-weight:600;font-size:15px;cursor:pointer;list-style:none;display:flex;align-items:center;gap:10px}
details.sec>summary::-webkit-details-marker{display:none}details.sec>summary::before{content:'\\25B6';font-size:11px;color:var(--mute)}details.sec[open]>summary::before{content:'\\25BC'}
details.sec>.body{padding:4px 16px 16px;border-top:1px solid var(--line)}
details.sub{border:1px solid var(--line);border-radius:8px;margin:8px 0;background:#fcfcfd}
details.sub>summary{padding:8px 12px;cursor:pointer}details.sub>.body{padding:6px 12px 12px}
.count{font-weight:400;color:var(--mute);font-size:13px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600;color:#fff;white-space:nowrap}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}.INFO{background:var(--info)}
.pill{display:inline-block;padding:0 7px;border-radius:6px;font-size:11.5px;border:1px solid var(--line);background:#f3f5f8;margin:1px}
.yes{color:var(--ok);font-weight:600}.no{color:var(--high);font-weight:600}
.tblwrap{overflow:auto;max-height:620px;border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{position:sticky;top:0;background:#eef1f5;cursor:pointer;white-space:nowrap;z-index:1}tr:hover td{background:#f7f9fc}
td{max-width:520px;word-break:break-word}
.ttools{display:flex;gap:8px;align-items:center;margin:8px 0}.ttools input{padding:5px 8px;border:1px solid var(--line);border-radius:6px;min-width:260px}
pre{background:#0f1720;color:#e6edf3;padding:10px;border-radius:8px;overflow:auto;font-size:12px;max-height:420px}
a{color:var(--link)}ul.tree{list-style:none;padding-left:18px;margin:4px 0}ul.tree li{margin:3px 0}
.bars{display:flex;gap:6px;align-items:flex-end;height:90px;margin:8px 0 4px}.bar{width:58px;text-align:center;font-size:11px;color:var(--mute)}
.bar div{border-radius:5px 5px 0 0;margin-bottom:3px}
.sevfilter label{margin-right:10px;font-size:13px}
.finding .meta{color:var(--mute);font-size:12px}.finding p{margin:6px 0}
.note{color:var(--mute);font-size:12.5px}
.scorecards{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px;margin:6px 0 8px}.score{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:#fcfcfd}.score .k{font-size:12px;color:var(--mute)}.score .v{font-size:26px;font-weight:700}.score .v span{font-size:13px;color:var(--mute);font-weight:400}.score .s{font-size:11.5px;color:var(--mute)}.score.overall{border-width:2px}.meter{height:6px;background:#edf0f4;border-radius:4px;margin:4px 0}.meter i{display:block;height:100%;border-radius:4px}h3.phase{margin:18px 0 6px;font-size:15px;border-bottom:2px solid var(--line);padding-bottom:4px}details.rec>summary{display:flex;flex-wrap:wrap;gap:6px;align-items:center}.cmd{position:relative}.cmd pre{margin:4px 0;white-space:pre-wrap}.cmd button{position:absolute;top:6px;right:6px;font-size:11px;padding:2px 8px}.finding.hl>details{outline:2px solid var(--med)}
.archwrap{overflow:auto;border:1px solid var(--line);border-radius:8px;background:#fff;max-height:900px}.archwrap svg{display:block;transform-origin:0 0}
"""

JS = """
function toggleAll(o){document.querySelectorAll('details').forEach(d=>d.open=o)}
function filt(inp,id){const q=inp.value.toLowerCase();document.querySelectorAll('#'+id+' tbody tr').forEach(tr=>{tr.style.display=tr.innerText.toLowerCase().includes(q)?'':'none'})}
function csvCell(s){s=(s||'').replace(/\\s+\\n/g,'\\n').trim();return '"'+s.replace(/"/g,'""')+'"'}
function exp(id,name){const t=document.getElementById(id);const rows=[];t.querySelectorAll('tr').forEach(tr=>{if(tr.style.display==='none')return;rows.push([...tr.children].map(c=>csvCell(c.textContent)).join(','))});
const b=new Blob(['\\ufeff'+rows.join('\\r\\n')],{type:'text/csv'});const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=name+'.csv';a.click()}
function sortT(th){const t=th.closest('table'),i=[...th.parentNode.children].indexOf(th),tb=t.tBodies[0];const asc=th.dataset.asc!=='1';th.dataset.asc=asc?'1':'0';
const rs=[...tb.rows];rs.sort((a,b)=>{let x=a.cells[i].innerText,y=b.cells[i].innerText;const nx=parseFloat(x),ny=parseFloat(y);
if(!isNaN(nx)&&!isNaN(ny)&&/^-?[\\d.]+$/.test(x.trim())&&/^-?[\\d.]+$/.test(y.trim()))return asc?nx-ny:ny-nx;return asc?x.localeCompare(y):y.localeCompare(x)});rs.forEach(r=>tb.appendChild(r))}
function sev(){const on=[...document.querySelectorAll('.sevfilter input:checked')].map(i=>i.value);const q=(document.getElementById('fq').value||'').toLowerCase();
document.querySelectorAll('.finding').forEach(f=>{f.style.display=(on.includes(f.dataset.sev)&&f.innerText.toLowerCase().includes(q))?'':'none'})}

function goF(id){const sec=document.getElementById('findings');sec.open=true;const f=document.getElementById('f-'+id);if(!f)return false;f.style.display='';const dd=f.querySelector('details');dd.open=true;f.classList.add('hl');f.scrollIntoView({behavior:'smooth',block:'center'});setTimeout(()=>f.classList.remove('hl'),2500);return false}
function cp(b){navigator.clipboard.writeText(b.previousElementSibling.innerText).then(()=>{b.innerText='Copied';setTimeout(()=>b.innerText='Copy',1200)})}
function goT(id){const t=document.getElementById(id);if(!t)return false;let e=t;while(e){if(e.tagName==='DETAILS')e.open=true;e=e.parentElement}
t.scrollIntoView({behavior:'smooth',block:'start'});return false}
function expAll(list){list.forEach((x,i)=>setTimeout(()=>exp(x[0],x[1]),i*350))}
let zf=1;function zsvg(){return document.querySelector('#archwrap svg')}
function zm(f){const s=zsvg();zf*=f;const vb=s.viewBox.baseVal;s.setAttribute('width',vb.width*zf);s.setAttribute('height',vb.height*zf)}
function zfit(){const s=zsvg(),w=document.getElementById('archwrap').clientWidth-4;zf=w/s.viewBox.baseVal.width;zm(1)}
function svgText(){const s=zsvg().cloneNode(true);const vb=zsvg().viewBox.baseVal;s.setAttribute('width',vb.width);s.setAttribute('height',vb.height);return new XMLSerializer().serializeToString(s)}
function dl(href,name){const a=document.createElement('a');a.href=href;a.download=name;a.click()}
function dlSvg(){dl(URL.createObjectURL(new Blob([svgText()],{type:'image/svg+xml'})),'ct-architecture.svg')}
function dlPng(){const vb=zsvg().viewBox.baseVal,img=new Image(),sc=2;img.onload=()=>{const c=document.createElement('canvas');c.width=vb.width*sc;c.height=vb.height*sc;
const g=c.getContext('2d');g.fillStyle='#fff';g.fillRect(0,0,c.width,c.height);g.drawImage(img,0,0,c.width,c.height);dl(c.toDataURL('image/png'),'ct-architecture.png')};
img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svgText())}
window.addEventListener('load',()=>{if(zsvg()&&zsvg().viewBox.baseVal.width>document.getElementById('archwrap').clientWidth)zfit()});
"""


def cell(v):
    if v is True:
        return '<span class="yes">Yes</span>'
    if v is False:
        return '<span class="no">No</span>'
    if v is None:
        return ""
    s = str(v)
    if s in ("PASS", "FAIL"):
        return '<span class="%s">%s</span>' % ("yes" if s == "PASS" else "no", s)
    if s in ("WARN", "MANUAL"):
        return '<span style="color:var(--med);font-weight:600;white-space:nowrap">%s</span>' % s
    if s.startswith("http"):
        return '<a href="%s" target="_blank" rel="noopener">%s</a>' % (E(s), E(s))
    return E(s)


RENDERED_TABLES = []


def html_table(name, t, note=""):
    if t and t.get("rows") and not name.startswith(("st_", "am_", "controls_")) and name not in [x[0] for x in RENDERED_TABLES]:
        RENDERED_TABLES.append((name, t.get("title") or name.replace("_", " ").capitalize(), len(t["rows"])))
    if not t or not t["rows"]:
        return '<p class="note">No data.%s</p>' % (" " + E(note) if note else "")
    tid = "t_" + name
    head = "".join('<th onclick="sortT(this)">%s</th>' % E(c) for c in t["columns"])
    body = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % cell(r.get(c)) for c in t["columns"]) for r in t["rows"])
    return ('<div class="ttools"><input placeholder="Filter %d rows..." oninput="filt(this,\'%s\')">'
            '<button onclick="exp(\'%s\',\'%s\')">Export CSV</button><span class="note">%s</span></div>'
            '<div class="tblwrap"><table id="%s"><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>'
            % (len(t["rows"]), tid, tid, name, E(note), tid, head, body))


def section(title, inner, count=None, open_=False, sid=""):
    c = ' <span class="count">(%s)</span>' % E(str(count)) if count is not None else ""
    return '<details class="sec" id="%s"%s><summary>%s%s</summary><div class="body">%s</div></details>' % (
        sid, " open" if open_ else "", E(title), c, inner)


def sub(title, inner, open_=False):
    return '<details class="sub"%s><summary>%s</summary><div class="body">%s</div></details>' % (
        " open" if open_ else "", title, inner)


# --------------------------------------------------------------------------------------
# Architecture diagram (SVG, generated from collected data)
# --------------------------------------------------------------------------------------
IDP_VENDORS = [("microsoftonline", "Microsoft Entra ID"), ("sts.windows.net", "Microsoft Entra ID"),
               ("login.microsoft", "Microsoft Entra ID"), ("okta", "Okta"), ("google", "Google Workspace"),
               ("pingone", "Ping Identity"), ("pingidentity", "Ping Identity"), ("onelogin", "OneLogin"),
               ("jumpcloud", "JumpCloud"), ("auth0", "Auth0"), ("cyberark", "CyberArk"), ("duosecurity", "Cisco Duo"),
               ("/adfs", "Microsoft AD FS"), ("keycloak", "Keycloak")]


def infer_idp(d):
    """Best-effort identity source detection (the identity source itself is not exposed by a public API)."""
    sso = d.get("identity_center") or {}
    iam = d.get("iam") or {}
    issuers = sso.get("external_id_issuers") or {}
    saml = iam.get("saml_providers") or []
    dirs = iam.get("directories") or []
    hay = " ".join(list(issuers) + [p.get("EntityId", "") for p in saml] + [p.get("Name", "") for p in saml]).lower()
    vendor = next((v for k, v in IDP_VENDORS if k in hay), None)
    if not sso.get("instances"):
        src, conf = ("IAM SAML federation (no Identity Center found)" if saml else "No Identity Center instance found"), "inferred"
    elif sso.get("users_with_external_ids"):
        src, conf = "External IdP, users provisioned via SCIM", "inferred from user ExternalIds"
    elif any((x.get("Type") or "") in ("MicrosoftAD", "ADConnector", "SharedMicrosoftAD") for x in dirs):
        src, conf = "Active Directory (AWS Directory Service)", "inferred from Directory Service"
        vendor = vendor or "Active Directory"
    elif sso.get("user_count") == 0:
        src, conf = "Unknown (no users in identity store)", "inferred"
    else:
        src, conf = "Identity Center directory (built-in)", "inferred: no external IDs on users"
    return {"vendor": vendor or ("External IdP" if "External" in src else "Identity Center directory" if "built-in" in src else "Unknown"),
            "source": src, "confidence": conf, "issuers": issuers,
            "saml": saml, "oidc": iam.get("oidc_providers") or [], "directories": dirs}


def _t(x, y, s, size=12, weight="normal", fill="#232F3E", anchor="start", italic=False):
    return '<text x="%.1f" y="%.1f" font-size="%d" font-weight="%s" fill="%s" text-anchor="%s"%s>%s</text>' % (
        x, y, size, weight, fill, anchor, ' font-style="italic"' if italic else "", E(str(s)))


def _trunc(s, n):
    s = str(s or "")
    return s if len(s) <= n else s[:n - 1] + "…"


def render_architecture(d, T, stats):
    C = {"ink": "#232F3E", "mute": "#5B6577", "line": "#C9D1DC", "mgmt": "#E7157B", "sec": "#DD344C",
         "idc": "#DD344C", "ou": "#7B2FBE", "ok": "#1D8102", "bad": "#D13212", "warn": "#E07B00",
         "log": "#3F8624", "acct": "#F7F8FA", "idp": "#2E73B8", "bg": "#FFFFFF"}
    ous, acct_parent = d.get("ous", {}), d.get("account_parent", {})
    accounts = {a["Id"]: a for a in d.get("accounts", [])}
    roots = d.get("roots", [])
    root_id = roots[0]["Id"] if roots else "r-root"
    reg, pbt = stats["registered_ous"], stats["pol_by_target"]
    acc_rows = {r["Account Id"]: r for r in (T.get("accounts") or {}).get("rows", [])}
    ctl_by_ou = Counter(c.get("_ou_id") or id_from_arn(c.get("targetIdentifier")) for c in d.get("enabled_controls") or [])
    lz = d.get("landing_zone") or {}
    manifest = lz.get("manifest") or {}
    mgmt = d.get("organization", {}).get("MasterAccountId")
    idp = infer_idp(d)
    sso = d.get("identity_center") or {}
    svc = d.get("org_services") or {}
    das = svc.get("delegated_admins") or []
    da_by_acct = {x["Id"]: [s.split(".")[0] for s in x.get("Services", [])] for x in das}
    org_trail = next((t for t in svc.get("trails") or [] if t.get("IsOrganizationTrail")), None)

    COLW, GAP, PAD, HDR, CH, CG, MAXA = 270, 22, 10, 34, 40, 6, 12
    kids = defaultdict(list)
    for oid, o in ous.items():
        kids[o["ParentId"]].append(oid)
    accs_of = defaultdict(list)
    for aid, p in acct_parent.items():
        accs_of[p].append(aid)
    for k in kids:
        kids[k].sort(key=lambda o: ous[o]["Name"].lower())
    for k in accs_of:
        accs_of[k].sort(key=lambda a: (a != mgmt, accounts.get(a, {}).get("Name", "").lower()))

    def n_scp(tid):
        return sum(1 for p in pbt.get(tid, []) if p["Type"] == "SERVICE_CONTROL_POLICY")

    def n_rcp(tid):
        return sum(1 for p in pbt.get(tid, []) if p["Type"] == "RESOURCE_CONTROL_POLICY")

    def measure(oid):
        n = len(accs_of.get(oid, []))
        h = HDR + PAD + min(n, MAXA) * (CH + CG) + ((CH + CG) if n > MAXA else 0)
        for k in kids.get(oid, []):
            h += measure(k) + CG
        return h + PAD - (CG if (n or kids.get(oid)) else 0)

    parts, positions = [], {}

    def chip(aid, x, y, w):
        a = accounts.get(aid, {})
        row = acc_rows.get(aid, {})
        role = row.get("CT role", "Member")
        state = a.get("State") or a.get("Status") or ""
        stroke = {"Management": C["mgmt"], "Log Archive": C["log"], "Audit": C["sec"]}.get(role, C["line"])
        fill = {"Management": "#FDEAF3", "Log Archive": "#EEF6E9", "Audit": "#FCEBEC"}.get(role, C["acct"])
        dash = ' stroke-dasharray="4 3"' if state and state != "ACTIVE" else ""
        enrolled = row.get("Enrolled", "")
        dot = C["ok"] if enrolled == "Yes" else (C["mute"] if enrolled.startswith("N/A") else C["bad"])
        bad = row.get("Instances not CURRENT") or 0
        sub = aid
        if role == "Log Archive":
            sub += " · Log Archive: central CloudTrail/Config logs"
        elif role != "Member":
            sub += " · " + role
        if da_by_acct.get(aid):
            sub += " · DA: " + ",".join(da_by_acct[aid])
        if state and state != "ACTIVE":
            sub += " · " + state
        tip = "%s (%s)\nRole: %s\nState: %s\nEnrolled: %s\nSCPs in effect: %s\nCT stack instances not CURRENT: %s" % (
            a.get("Name", aid), aid, role, state, enrolled, row.get("SCPs in effect", ""), bad)
        positions[aid] = (x, y, w, CH)
        parts.append('<g><title>%s</title><rect x="%.1f" y="%.1f" width="%.1f" height="%d" rx="6" fill="%s" stroke="%s" stroke-width="1.3"%s/>'
                     % (E(tip), x, y, w, CH, fill, stroke, dash))
        parts.append('<circle cx="%.1f" cy="%.1f" r="4.5" fill="%s"/>' % (x + 12, y + 14, dot))
        parts.append(_t(x + 22, y + 17, _trunc(a.get("Name", aid), int((w - 40) / 6.6)), 12, "600"))
        parts.append(_t(x + 22, y + 32, _trunc(sub, int((w - 30) / 5.6)), 10, fill=C["mute"]))
        if bad:
            parts.append('<rect x="%.1f" y="%.1f" width="18" height="14" rx="3" fill="%s"/>' % (x + w - 24, y + 6, C["bad"]))
            parts.append(_t(x + w - 15, y + 17, "!", 11, "bold", "#fff", "middle"))
        parts.append("</g>")

    def draw_ou(oid, x, y, w):
        h = measure(oid)
        o = ous[oid]
        r = oid in reg
        drifted = oid in ((stats.get("drift") or {}).get("drifted_ous") or set())
        col = C["warn"] if drifted else (C["ou"] if r else C["mute"])
        parts.append('<g><title>%s</title><rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="8" fill="%s" stroke="%s" stroke-width="1.5"%s/>'
                     % (E("%s\n%s\nRegistered: %s\nSCPs attached: %d\nEnabled controls: %d" % (o["Path"], oid, "Yes" if r else "No", n_scp(oid), ctl_by_ou.get(oid, 0))),
                        x, y, w, h, "#FBF8FE" if r else "#FAFAFA", col, "" if r else ' stroke-dasharray="6 4"'))
        parts.append('<path d="M%.1f %.1f h%.1f a8 8 0 0 1 8 8 v%d h-%.1f v-%d a8 8 0 0 1 8 -8z" fill="%s"/>' % (
            x + 8, y, w - 16, HDR - 8, w, HDR - 8, col))
        parts.append(_t(x + 10, y + 15, _trunc("OU  " + o["Name"], int((w - 20) / 7)), 12, "bold", "#fff"))
        badges = "%s%s · %d SCP%s · %d ctl" % ("DRIFTED · " if drifted else "", "Registered" if r else "NOT registered", n_scp(oid),
                                                         " · %d RCP" % n_rcp(oid) if n_rcp(oid) else "", ctl_by_ou.get(oid, 0))
        parts.append(_t(x + 10, y + 28, _trunc(badges, int((w - 20) / 5.4)), 10, fill="#F3E9FB" if r else "#EEE"))
        parts.append("</g>")
        cy = y + HDR + PAD
        al = accs_of.get(oid, [])
        for aid in al[:MAXA]:
            chip(aid, x + PAD, cy, w - 2 * PAD)
            cy += CH + CG
        if len(al) > MAXA:
            parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%d" rx="6" fill="#fff" stroke="%s" stroke-dasharray="3 3"/>' % (
                x + PAD, cy, w - 2 * PAD, CH, C["line"]))
            parts.append(_t(x + w / 2, cy + 24, "+ %d more accounts (see Accounts table)" % (len(al) - MAXA), 11, fill=C["mute"], anchor="middle"))
            cy += CH + CG
        for k in kids.get(oid, []):
            kh = measure(k)
            draw_ou(k, x + PAD, cy, w - 2 * PAD)
            cy += kh + CG
        return h

    # ---------------- columns: accounts directly under root first, then top-level OUs
    cols = []
    if accs_of.get(root_id):
        cols.append(("__root__", None))
    cols += [(o, None) for o in kids.get(root_id, [])]
    per_row = max(1, min(len(cols), 6))
    W = max(1240, per_row * (COLW + GAP) + GAP)
    X0 = 0

    # ---------------- top band
    TOP_Y, TOP_H = 50, 176
    out_parts = []
    idp_w, idc_w = 270, 320
    LINK = 120
    mg_x = GAP + idp_w + LINK + idc_w + LINK
    mg_w = W - mg_x - GAP
    # IdP box
    vendor = idp["vendor"]
    out_parts.append('<rect x="%d" y="%d" width="%d" height="%d" rx="10" fill="#EEF4FB" stroke="%s" stroke-width="1.6"/>' % (GAP, TOP_Y, idp_w, TOP_H, C["idp"]))
    out_parts.append('<rect x="%d" y="%d" width="%d" height="30" rx="10" fill="%s"/><rect x="%d" y="%d" width="%d" height="12" fill="%s"/>' % (
        GAP, TOP_Y, idp_w, C["idp"], GAP, TOP_Y + 18, idp_w, C["idp"]))
    out_parts.append(_t(GAP + 12, TOP_Y + 20, "Identity provider", 13, "bold", "#fff"))
    yy = TOP_Y + 52
    out_parts.append(_t(GAP + 12, yy, _trunc(vendor, 34), 15, "bold"))
    for line in [_trunc(idp["source"], 44), "(%s)" % _trunc(idp["confidence"], 40)] + \
            (["Issuer: " + _trunc(", ".join(list(idp["issuers"])[:2]), 34)] if idp["issuers"] else []) + \
            (["IAM SAML providers: %d (%s)" % (len(idp["saml"]), _trunc(", ".join(p["Name"] for p in idp["saml"]), 18))] if idp["saml"] else []) + \
            (["IAM OIDC providers: %d" % len(idp["oidc"])] if idp["oidc"] else []):
        yy += 17
        out_parts.append(_t(GAP + 12, yy, line, 11, fill=C["mute"], italic=line.startswith("(")))
    # Identity Center box
    idc_x = GAP + idp_w + LINK
    inst = (sso.get("instances") or [{}])[0] if sso.get("instances") else {}
    am = (manifest.get("accessManagement") or {}).get("enabled")
    out_parts.append('<rect x="%d" y="%d" width="%d" height="%d" rx="10" fill="#FDF0F1" stroke="%s" stroke-width="1.6"/>' % (idc_x, TOP_Y, idc_w, TOP_H, C["idc"]))
    out_parts.append('<rect x="%d" y="%d" width="%d" height="30" rx="10" fill="%s"/><rect x="%d" y="%d" width="%d" height="12" fill="%s"/>' % (
        idc_x, TOP_Y, idc_w, C["idc"], idc_x, TOP_Y + 18, idc_w, C["idc"]))
    out_parts.append(_t(idc_x + 12, TOP_Y + 20, "AWS IAM Identity Center", 13, "bold", "#fff"))
    lines = ["Instance: %s" % (_trunc(id_from_arn(inst.get("InstanceArn")), 30) if inst else "not found in home region"),
             "Identity store: %s" % (inst.get("IdentityStoreId") or "-"),
             "Users: %s  ·  Groups: %s" % (sso.get("user_count") if sso.get("user_count") is not None else "-",
                                               sso.get("group_count") if sso.get("group_count") is not None else "-"),
             "Permission sets: %d" % len(sso.get("permission_sets") or []),
             "Admin permission sets: %d" % sum(1 for r in (T.get("permission_sets") or {}).get("rows", []) if r.get("Admin")),
             "Managed by Control Tower: %s" % ({True: "Yes", False: "No (self-managed)"}.get(am, "n/a"))]
    yy = TOP_Y + 50
    for line in lines:
        out_parts.append(_t(idc_x + 12, yy, line, 11.5, fill=C["ink"]))
        yy += 18
    # Management account box
    out_parts.append('<rect x="%d" y="%d" width="%d" height="%d" rx="10" fill="#FFF7FB" stroke="%s" stroke-width="1.8"/>' % (mg_x, TOP_Y, mg_w, TOP_H, C["mgmt"]))
    out_parts.append('<rect x="%d" y="%d" width="%d" height="30" rx="10" fill="%s"/><rect x="%d" y="%d" width="%d" height="12" fill="%s"/>' % (
        mg_x, TOP_Y, mg_w, C["mgmt"], mg_x, TOP_Y + 18, mg_w, C["mgmt"]))
    out_parts.append(_t(mg_x + 12, TOP_Y + 20, "Management account  \u00b7  %s" % _trunc(stats["mgmt"], 48), 13, "bold", "#fff"))
    _wl = (stats.get("mgmt_scan") or {}).get("customer_workloads")
    if _wl is not None:
        out_parts.append(_t(mg_x + mg_w - 12, TOP_Y + 20, ("\u26a0 %d customer workload resources" % _wl) if _wl else "\u2713 no customer workloads",
                            11.5, "bold", "#FFE7A3" if _wl else "#D6F5D6", "end"))
    half = (mg_w - 36) / 2
    # inner service tiles
    def tile(x, y, w, h, title, rows, color):
        out_parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%d" rx="7" fill="#fff" stroke="%s"/>' % (x, y, w, h, color))
        out_parts.append('<rect x="%.1f" y="%.1f" width="4" height="%d" rx="2" fill="%s"/>' % (x, y, h, color))
        out_parts.append(_t(x + 12, y + 17, title, 12, "bold", color))
        yy2 = y + 33
        for r_, colr in rows:
            out_parts.append(_t(x + 12, yy2, _trunc(r_, int((w - 20) / 5.9)), 11, fill=colr))
            yy2 += 15
    drift = stats["lz_drift"]
    ver_behind = stats["lz_version"] and stats["lz_latest"] and version_tuple(stats["lz_version"]) < version_tuple(stats["lz_latest"])
    tile(mg_x + 12, TOP_Y + 40, half, 126, "AWS Control Tower", [
        ("Landing zone v%s%s" % (stats["lz_version"] or "n/a", " (latest %s)" % stats["lz_latest"] if ver_behind else " (current)"),
         C["warn"] if ver_behind else C["ok"]),
        ("Status %s · drift %s" % (stats["lz_status"] or "n/a", drift or "n/a"), C["bad"] if drift == "DRIFTED" else C["ink"]),
        ("Home %s · governed: %s" % (stats["home_region"], ", ".join(stats["governed_regions"]) or "-"), C["ink"]),
        ("Controls enabled: %d (P %d / D %d / Pro %d)" % (stats["controls"], stats["controls_by_behavior"].get("PREVENTIVE", 0),
                                                         stats["controls_by_behavior"].get("DETECTIVE", 0), stats["controls_by_behavior"].get("PROACTIVE", 0)), C["ink"]),
        ("StackSets: %d CT · %d instance issues" % (stats["stacksets_ct"], stats["stack_instances_bad"]),
         C["bad"] if stats["stack_instances_bad"] else C["ink"]),
    ], C["mgmt"])
    tile(mg_x + 24 + half, TOP_Y + 40, half, 126, "AWS Organizations", [
        ("%s · all features" % d.get("organization", {}).get("Id", ""), C["ink"]),
        ("OUs %d (registered %d) · accounts %d" % (stats["ous"], stats["ous_registered"], stats["accounts"]), C["ink"]),
        ("SCPs %d (CT-managed %d) · RCPs %d" % (stats["scps"], stats["scps_ct"], stats["rcps"]), C["ink"]),
        ("Org trail: %s → Log Archive" % ((org_trail or {}).get("Name") or "none found"), C["ink"] if org_trail else C["bad"]),
        ("Delegated admins: %d accounts" % len(das), C["ink"]),
    ], C["ou"])

    # arrows top band
    defs = ('<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">'
            '<path d="M0 0L10 5L0 10z" fill="%s"/></marker>'
            '<filter id="sh" x="-5%%" y="-5%%" width="110%%" height="120%%"><feDropShadow dx="0" dy="1" stdDeviation="1.5" flood-opacity=".12"/></filter></defs>' % C["ink"])

    def arrow(x1, y1, x2, y2, label="", dashed=False, color=None):
        color = color or C["ink"]
        s = '<path d="M%.1f %.1f L%.1f %.1f" stroke="%s" stroke-width="1.6" fill="none" marker-end="url(#ah)"%s/>' % (
            x1, y1, x2, y2, color, ' stroke-dasharray="6 4"' if dashed else "")
        if label:
            mx, my = (x1 + x2) / 2, (y1 + y2) / 2
            lw = max(len(l) for l in label.split("\n")) * 6 + 10
            lines_ = label.split("\n")
            s += '<rect x="%.1f" y="%.1f" width="%d" height="%d" rx="4" fill="#fff" stroke="%s"/>' % (
                mx - lw / 2, my - 9 - 7 * (len(lines_) - 1), lw, 16 + 13 * (len(lines_) - 1), C["line"])
            for i, l in enumerate(lines_):
                s += _t(mx, my + 3 - 7 * (len(lines_) - 1) + 13 * i, l, 10, "600", C["mute"], "middle")
        return s

    fed = "SCIM + SAML 2.0" if "SCIM" in idp["source"] else ("AD trust" if "Active" in idp["source"] else "SAML / built-in")
    out_parts.append(arrow(GAP + idp_w, TOP_Y + TOP_H / 2, idc_x - 2, TOP_Y + TOP_H / 2, fed))
    out_parts.append(arrow(idc_x + idc_w, TOP_Y + TOP_H / 2, mg_x - 2, TOP_Y + TOP_H / 2, "org instance\nin mgmt account"))

    # root bar
    ROOT_Y = TOP_Y + TOP_H + 70
    out_parts.append('<rect x="%d" y="%d" width="%d" height="44" rx="8" fill="%s"/>' % (GAP, ROOT_Y, W - 2 * GAP, C["ink"]))
    root_scps = [p["Name"] for p in pbt.get(root_id, []) if p["Type"] == "SERVICE_CONTROL_POLICY"]
    root_rcps = [p["Name"] for p in pbt.get(root_id, []) if p["Type"] == "RESOURCE_CONTROL_POLICY"]
    out_parts.append(_t(GAP + 14, ROOT_Y + 19, "Organization Root  (%s)" % root_id, 13, "bold", "#fff"))
    out_parts.append(_t(GAP + 14, ROOT_Y + 35, _trunc("SCPs: %s%s" % (", ".join(root_scps) or "none",
                                                               "   ·   RCPs: " + ", ".join(root_rcps) if root_rcps else ""), int((W - 60) / 5.8)), 10.5, fill="#D5DBE3"))
    out_parts.append(arrow(mg_x + 12 + half / 2, TOP_Y + TOP_H, mg_x + 12 + half / 2, ROOT_Y - 2,
                           "governs: baselines, controls, SCPs", color=C["mgmt"]))
    out_parts.append(arrow(idc_x + idc_w / 2, TOP_Y + TOP_H, idc_x + idc_w / 2, ROOT_Y - 2,
                           "permission sets → account access", dashed=True, color=C["idc"]))

    # columns: masonry packing (each OU goes into the currently shortest column)
    y0 = ROOT_Y + 44 + 40
    colw = (W - GAP * (per_row + 1)) / per_row
    slot_y = [y0] * per_row
    for cid, _ in cols:
        i = min(range(per_row), key=lambda k: (slot_y[k], k))
        x, y = GAP + i * (colw + GAP), slot_y[i]
        if y == y0:
            parts.append('<path d="M%.1f %.1f V%.1f" stroke="%s" stroke-width="1.4" marker-end="url(#ah)"/>' % (
                x + colw / 2, ROOT_Y + 46, y - 2, C["ink"]))
        else:  # org-chart bus line in the column gutter from the Root bar
            bx = x - GAP / 2
            parts.append('<path d="M%.1f %.1f V%.1f H%.1f" stroke="%s" stroke-width="1.2" fill="none" marker-end="url(#ah)"/>' % (
                bx, ROOT_Y + 46, y + 17, x - 2, C["ink"]))
        if cid == "__root__":
            al = accs_of.get(root_id, [])
            h = HDR + PAD + len(al) * (CH + CG) - CG + PAD
            parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="8" fill="#fff" stroke="%s" stroke-width="1.5"/>' % (x, y, colw, h, C["ink"]))
            parts.append('<path d="M%.1f %.1f h%.1f a8 8 0 0 1 8 8 v%d h-%.1f v-%d a8 8 0 0 1 8 -8z" fill="%s"/>' % (
                x + 8, y, colw - 16, HDR - 8, colw, HDR - 8, C["ink"]))
            parts.append(_t(x + 10, y + 15, "Accounts under Root", 12, "bold", "#fff"))
            parts.append(_t(x + 10, y + 28, "Not in any OU", 10, fill="#D5DBE3"))
            cy = y + HDR + PAD
            for aid in al:
                chip(aid, x + PAD, cy, colw - 2 * PAD)
                cy += CH + CG
        else:
            h = draw_ou(cid, x, y, colw)
        slot_y[i] = y + h + 30
    body_bottom = max(slot_y)
    out_parts_late = ""

    # legend
    LY = body_bottom + 4
    leg = ['<rect x="%d" y="%d" width="%d" height="64" rx="8" fill="#F7F8FA" stroke="%s"/>' % (GAP, LY, W - 2 * GAP, C["line"])]
    lx = GAP + 14
    leg.append(_t(lx, LY + 20, "Legend", 12, "bold"))
    items = [("rect", C["ou"], "Registered OU", ""), ("rect", C["warn"], "Drifted OU", ""), ("rect", C["mute"], "Unregistered OU", "6 4"),
             ("chip", C["mgmt"], "Management", ""), ("chip", C["log"], "Log Archive", ""), ("chip", C["sec"], "Audit", ""),
             ("dot", C["ok"], "Enrolled", ""), ("dot", C["bad"], "Not enrolled", ""), ("bang", C["bad"], "CT stack instance issue", ""),
             ("chip", C["line"], "Suspended / closed", "4 3")]
    ix = lx
    iy = LY + 44
    for kind, col, label, dash in items:
        if kind in ("rect", "chip"):
            leg.append('<rect x="%d" y="%d" width="22" height="14" rx="3" fill="#fff" stroke="%s" stroke-width="1.6"%s/>' % (
                ix, iy - 11, col, ' stroke-dasharray="%s"' % dash if dash else ""))
        elif kind == "dot":
            leg.append('<circle cx="%d" cy="%d" r="5" fill="%s"/>' % (ix + 11, iy - 4, col))
        else:
            leg.append('<rect x="%d" y="%d" width="18" height="14" rx="3" fill="%s"/>' % (ix + 2, iy - 11, col) + _t(ix + 11, iy, "!", 11, "bold", "#fff", "middle"))
        leg.append(_t(ix + 28, iy, label, 11, fill=C["mute"]))
        ix += 40 + len(label) * 6.4
    leg.append(_t(W - GAP - 14, LY + 20, "DA = delegated administrator  ·  ctl = enabled controls  ·  hover any box for details", 10.5, fill=C["mute"], anchor="end"))
    H = LY + 64 + GAP

    title = ('<rect width="%d" height="%d" fill="#fff"/>' % (W, H) +
             _t(GAP, 30, "AWS Control Tower architecture  ·  %s" % d.get("organization", {}).get("Id", ""), 17, "bold") +
             _t(W - GAP, 30, "Generated %s UTC from live configuration" % d.get("meta", {}).get("generated_utc", "")[:16].replace("T", " "),
                11, fill=C["mute"], anchor="end"))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
            'font-family="Amazon Ember, Helvetica Neue, Arial, sans-serif">%s%s%s%s%s%s</svg>' % (
                W, H, W, H, defs, title, "".join(out_parts), "".join(parts), out_parts_late, "".join(leg)))


# --------------------------------------------------------------------------------------
# Action plan: rule-based recommendations triggered by the combined results of all checks
# --------------------------------------------------------------------------------------
DOMAIN_OF = {
    "IAM": "Identity & access", "Identity Center": "Identity & access",
    "Landing Zone": "Landing zone health", "Baselines": "Landing zone health", "CloudFormation": "Landing zone health",
    "Controls": "Guardrails (controls & policies)", "SCP": "Guardrails (controls & policies)",
    "RCP": "Guardrails (controls & policies)", "Org Policies": "Guardrails (controls & policies)",
    "Organization": "Account structure & enrollment", "Accounts": "Account structure & enrollment",
    "Org Services": "Logging & security services", "Mgmt Account": "Management account hygiene", "Drift": "Landing zone health",
}
DOMAINS = ["Landing zone health", "Account structure & enrollment", "Guardrails (controls & policies)",
           "Identity & access", "Logging & security services", "Management account hygiene"]
SEV_WEIGHT = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}
PHASE = {"CRITICAL": "Now (0-7 days)", "HIGH": "Now (0-7 days)", "MEDIUM": "Next (30 days)", "LOW": "Later (90 days)", "INFO": "Later (90 days)"}
PRIORITY = {"CRITICAL": "P1", "HIGH": "P1", "MEDIUM": "P2", "LOW": "P3", "INFO": "P3"}

# Each rule: findings matching any (category, title-regex) pair trigger it; "when" adds data-driven triggers.
# Commands use {lz_arn} {region} {org_id} {mgmt} {audit} {log} placeholders filled from the collected data.
REC_RULES = [
    {"id": "R01", "title": "Lock down the management account root user",
     "domain": "Identity & access", "effort": "S", "owner": "Security / account owner",
     "match": [("IAM", r"^Root user (MFA|access keys)"), ("IAM", r"^Root user signed in")],
     "why": "The management account root user can change or remove every guardrail in the organization and is not restricted by SCPs.",
     "steps": ["Enable at least one phishing-resistant MFA device (FIDO2 / hardware key) on the root user, ideally two held by different custodians.",
               "Delete any root access keys.",
               "Store root credentials in a break-glass procedure and alert on root sign-in (EventBridge rule on ConsoleLogin by Root).",
               "Review CloudTrail for the recent root activity flagged in the evidence."],
     "commands": [], "urls": ["iam_root_mfa", "iam_root", "org_mgmt_bp"]},
    {"id": "R02", "title": "Turn on centralized root access for member accounts",
     "domain": "Identity & access", "effort": "S", "owner": "Security",
     "match": [("IAM", r"Centralized root access"), ("SCP", r"restricts root user")],
     "why": "Removes long-term root credentials from member accounts and lets the management account run privileged root tasks with short-term sessions.",
     "steps": ["Enable trusted access for IAM in Organizations.",
               "Enable RootCredentialsManagement and RootSessions.",
               "Delete root credentials in member accounts, then optionally delegate IAM administration to the security account."],
     "commands": ["aws organizations enable-aws-service-access --service-principal iam.amazonaws.com",
                  "aws iam enable-organizations-root-credentials-management",
                  "aws iam enable-organizations-root-sessions"],
     "urls": ["iam_root_central"]},
    {"id": "R03", "title": "Repair landing zone, baseline and control drift or failures",
     "domain": "Landing zone health", "effort": "M", "owner": "Cloud platform team",
     "match": [("Landing Zone", r"drifted|status is|operation .*FAILED"), ("Baselines", r"FAILED|drifted"),
               ("Controls", r"FAILED state|has drifted|Control operation failed")],
     "why": "Drift or failed operations put Control Tower in an unknown state: compliance reporting is unreliable and enrollments or updates can fail.",
     "steps": ["Identify the drift type in the Control Tower console (Landing zone settings / Organization page) or SNS drift notifications.",
               "Undo the out-of-band change when it is known (moved OU/account, edited CT SCP), otherwise reset.",
               "Reset the landing zone, then reset the affected enabled baselines and controls.",
               "Re-run this assessment to confirm the drift is cleared."],
     "commands": ["aws controltower reset-landing-zone --landing-zone-identifier {lz_arn} --region {region}",
                  "aws controltower list-enabled-baselines --include-children --region {region} --query \"enabledBaselines[?driftStatusSummary.driftStatus=='DRIFTED']\"",
                  "aws controltower reset-enabled-baseline --enabled-baseline-identifier <enabled-baseline-arn> --region {region}",
                  "aws controltower reset-enabled-control --enabled-control-identifier <enabled-control-arn> --region {region}"],
     "urls": ["ct_drift", "ct_orgs_guidance", "ct_troubleshoot"]},
    {"id": "R04", "title": "Upgrade the landing zone and align OU baseline versions",
     "domain": "Landing zone health", "effort": "M", "owner": "Cloud platform team",
     "match": [("Landing Zone", r"behind latest|legacy version|predates version selection"), ("Baselines", r"older AWSControlTowerBaseline")],
     "why": "Newer landing zone versions deliver fixes and features; OUs on older baselines run different governance from the rest of the org.",
     "steps": ["Read the release notes and the version migration guide (landing zone 4.0 changes the architecture).",
               "Export the current manifest, adjust it for the target version and update the landing zone in a change window.",
               "Update every enabled AWSControlTowerBaseline to the latest version (re-register OUs), then update accounts with issues."],
     "commands": ["aws controltower get-landing-zone --landing-zone-identifier {lz_arn} --region {region} --query landingZone.manifest > manifest.json",
                  "aws controltower update-landing-zone --landing-zone-identifier {lz_arn} --version <target> --manifest file://manifest.json --region {region}",
                  "aws controltower update-enabled-baseline --enabled-baseline-identifier <enabled-baseline-arn> --baseline-version <target> --region {region}"],
     "urls": ["ct_update", "ct_release", "ct_lz4", "ct_baselines"]},
    {"id": "R05", "title": "Fix Control Tower StackSet and account setup failures",
     "domain": "Landing zone health", "effort": "M", "owner": "Cloud platform team",
     "match": [("CloudFormation", r"OUTDATED|INOPERABLE|FAILED|ROLLBACK"), ("Accounts", r"stack instance")],
     "why": "Accounts with OUTDATED or INOPERABLE baseline stack instances are missing parts of the Control Tower baseline (logging, Config, roles).",
     "steps": ["Open the failed StackSet operation and read the per-account/region status reason.",
               "Fix the root cause: typically a customer SCP blocking AWSControlTowerExecution, a deleted CT resource, or a missing role.",
               "Update the account from Control Tower (or re-register the OU) to redeploy the baseline."],
     "commands": ["aws cloudformation list-stack-set-operations --stack-set-name <stackset> --region {region}",
                  "aws cloudformation list-stack-set-operation-results --stack-set-name <stackset> --operation-id <operation-id> --region {region}"],
     "urls": ["cfn_ss_trouble", "ct_troubleshoot"]},
    {"id": "R06", "title": "Bring ungoverned OUs and accounts under Control Tower",
     "domain": "Account structure & enrollment", "effort": "M", "owner": "Cloud platform team",
     "match": [("Organization", r"not registered|directly under the Root|nesting depth"),
               ("Accounts", r"not enrolled|not governed")],
     "why": "Accounts outside registered OUs receive no baseline, no mandatory controls and no centralized logging from Control Tower.",
     "steps": ["Agree the target OU structure (Security, Infrastructure, Workloads Prod/Non-prod, Sandbox, Suspended, Policy Staging).",
               "Register the unregistered OUs (parents first). Registration enrolls their accounts.",
               "Move accounts that sit under the Root into the right OU, then enroll any account that failed to enroll."],
     "commands": ["aws controltower list-baselines --region {region} --query \"baselines[?name=='AWSControlTowerBaseline'].arn\"",
                  "aws controltower enable-baseline --baseline-identifier <AWSControlTowerBaseline-arn> --baseline-version <version> --target-identifier arn:aws:organizations::{mgmt}:ou/{org_id}/<ou-id> --parameters '[{{\"key\":\"IdentityCenterEnabledBaselineArn\",\"value\":\"<identity-center-enabled-baseline-arn>\"}}]' --region {region}",
                  "aws organizations move-account --account-id <account-id> --source-parent-id <root-id> --destination-parent-id <ou-id>"],
     "urls": ["ct_register_ou", "ct_enroll", "org_ous"]},
    {"id": "R07", "title": "Enable the strongly recommended and proactive controls",
     "domain": "Guardrails (controls & policies)", "effort": "M", "owner": "Security + platform",
     "match": [("Controls", r"strongly recommended|No proactive")],
     "why": "Strongly recommended controls cover common high-risk misconfigurations (root use, public S3/RDS/EBS snapshots, open SSH/ports, encryption).",
     "steps": ["Review the missing controls per OU listed in the evidence; record any deliberate exceptions.",
               "Enable them on the top-level OUs (they are inherited by nested OUs).",
               "Pilot proactive controls on OUs that deploy with CloudFormation, then expand."],
     "commands": ["aws controlcatalog list-controls --region {region} --query \"Controls[?contains(to_string(Aliases), 'AWS-GR_RESTRICTED_SSH')]\"",
                  "aws controltower enable-control --control-identifier <control-arn> --target-identifier arn:aws:organizations::{mgmt}:ou/{org_id}/<ou-id> --region {region}"],
     "urls": ["ct_strongly", "ct_proactive", "ct_controls"]},
    {"id": "R08", "title": "Restrict Regions with the Control Tower Region deny control",
     "domain": "Guardrails (controls & policies)", "effort": "S", "owner": "Cloud platform team",
     "match": [("SCP", r"No Region restriction|restricts Regions instead|allows Regions that Control Tower does not govern"), ("Mgmt Account", r"enabled Region\(s\) are not governed")],
     "why": "Limits the attack surface and data residency to governed Regions; the native controls exempt Control Tower's own roles, unlike most custom SCPs.",
     "steps": ["Confirm the list of Regions the business needs (all must be governed Regions).",
               "Enable the landing zone Region deny setting, or CT.MULTISERVICE.PV.1 per OU with exempted principals/actions.",
               "Retire custom region-restriction SCPs once the native control is active."],
     "commands": ["aws controltower enable-control --control-identifier <CT.MULTISERVICE.PV.1-control-arn> --target-identifier arn:aws:organizations::{mgmt}:ou/{org_id}/<ou-id> --parameters '[{{\"key\":\"AllowedRegions\",\"value\":[\"{region}\"]}}]' --region {region}"],
     "urls": ["ct_region_deny", "ct_ou_region_deny", "ct_guidance"]},
    {"id": "R09", "title": "Fix SCPs that are risky or could break Control Tower",
     "domain": "Guardrails (controls & policies)", "effort": "M", "owner": "Security",
     "match": [("SCP", r"Unconditional deny|exemption is so broad|No Allow SCP|may block Control Tower"),
               ("RCP", r"Unconditional deny|exemption is so broad")],
     "why": "These SCPs either block everything, exempt everyone (doing nothing), or deny actions Control Tower needs in member accounts.",
     "steps": ["Confirm deny-all policies are only on Suspended/quarantine OUs.",
               "Narrow principal exemptions to specific break-glass and pipeline roles.",
               "Add an ArnNotLike aws:PrincipalArn exemption for arn:aws:iam::*:role/AWSControlTowerExecution where the deny touches CT-managed services.",
               "Test changes in a Policy Staging OU before attaching to production OUs."],
     "commands": ["aws organizations describe-policy --policy-id <policy-id>",
                  "aws organizations update-policy --policy-id <policy-id> --content file://policy.json"],
     "urls": ["org_scp_eval", "org_scp_examples", "ct_guidance"]},
    {"id": "R10", "title": "Add the baseline protective SCP statements",
     "domain": "Guardrails (controls & policies)", "effort": "S", "owner": "Security",
     "match": [("SCP", r"leaving the organization")],
     "why": "Prevents member accounts from leaving the organization and escaping all guardrails and billing control.",
     "steps": ["Add a statement denying organizations:LeaveOrganization to an existing customer SCP at the Root or top-level OUs (avoid using a new SCP slot)."],
     "commands": [], "urls": ["org_scp_examples"]},
    {"id": "R11", "title": "Free up SCP quota and clean up policy hygiene",
     "domain": "Guardrails (controls & policies)", "effort": "S", "owner": "Security",
     "match": [("SCP", r"quota|characters|not attached|identical content|attached directly"),
               ("RCP", r"quota|characters|not attached|attached directly")],
     "why": "Control Tower needs free SCP slots on each OU to enable new preventive controls; duplicate or unattached policies cause confusion.",
     "steps": ["Consolidate customer SCPs per OU (max 5 per target including FullAWSAccess and CT-managed policies).",
               "Move account-level attachments to OUs.",
               "Delete unattached and duplicate policies after confirming they are not referenced by pipelines (CfCT/AFT)."],
     "commands": ["aws organizations list-policies-for-target --target-id <ou-id> --filter SERVICE_CONTROL_POLICY",
                  "aws organizations delete-policy --policy-id <unused-policy-id>"],
     "urls": ["org_quotas", "org_scp"]},
    {"id": "R12", "title": "Start a data perimeter with resource control policies (RCPs)",
     "domain": "Guardrails (controls & policies)", "effort": "M", "owner": "Security",
     "match": [("RCP", r"not enabled")],
     "why": "RCPs cap what external principals can do with S3, STS, KMS, SQS and Secrets Manager resources, complementing SCPs.",
     "steps": ["Enable the RCP policy type at the Root.",
               "Start with Control Tower RCP controls or an 'only principals in my organization' pattern, tested in Policy Staging."],
     "commands": ["aws organizations enable-policy-type --root-id <root-id> --policy-type RESOURCE_CONTROL_POLICY"],
     "urls": ["org_rcp"]},
    {"id": "R13", "title": "Remove IAM users and long-lived keys from the management account",
     "domain": "Identity & access", "effort": "M", "owner": "IAM / identity team",
     "match": [("IAM", r"^Console user without MFA|^Access key|Credentials unused|IAM users exist|IAM user has administrator"),
               ("IAM", r"password policy|Minimum password length")],
     "why": "Long-lived credentials in the management account are the highest-value target in the organization.",
     "steps": ["Move human access to IAM Identity Center; keep at most documented break-glass users with MFA.",
               "Replace workload access keys with roles (OIDC for CI/CD, IAM Roles Anywhere for on-premises).",
               "Deactivate, then delete, unused keys and users; set a strong password policy for any that remain."],
     "commands": ["aws iam list-access-keys --user-name <user>",
                  "aws iam update-access-key --user-name <user> --access-key-id <key-id> --status Inactive",
                  "aws iam update-account-password-policy --minimum-password-length 14 --require-symbols --require-numbers --require-uppercase-characters --require-lowercase-characters"],
     "urls": ["org_mgmt_bp", "iam_keys", "sso"]},
    {"id": "R14", "title": "Tighten privileged roles and cross-account trust",
     "domain": "Identity & access", "effort": "M", "owner": "IAM / identity team",
     "match": [("IAM", r"trust policy allows any|trusts external account|roles with administrator|grants full administrator")],
     "why": "Over-broad trust or admin roles in the management account give organization-wide control to whoever can assume them.",
     "steps": ["Remove Principal '*' trusts or add aws:PrincipalOrgID / sts:ExternalId conditions.",
               "Validate each external account with its owner; require sts:ExternalId for third parties.",
               "Scope admin roles to least privilege using IAM Access Analyzer policy generation and last-accessed data."],
     "commands": ["aws iam get-role --role-name <role> --query Role.AssumeRolePolicyDocument",
                  "aws iam update-assume-role-policy --role-name <role> --policy-document file://trust.json"],
     "urls": ["iam_confused_deputy", "iam_third_party", "iam_last_access"]},
    {"id": "R15", "title": "Restore the Control Tower service roles",
     "domain": "Identity & access", "effort": "S", "owner": "Cloud platform team",
     "match": [("IAM", r"Control Tower service role is missing|Control Tower role trust")],
     "why": "Control Tower operations (updates, enrollments, control changes) fail without its service roles and correct trust policies.",
     "steps": ["Recreate the missing roles in the /service-role/ path with the documented trust and policies.",
               "Reset the landing zone afterwards."],
     "commands": ["aws iam get-role --role-name AWSControlTowerAdmin"], "urls": ["ct_lz_roles", "ct_roles"]},
    {"id": "R16", "title": "Remove unused roles and policies",
     "domain": "Identity & access", "effort": "S", "owner": "IAM / identity team",
     "match": [("IAM", r"roles unused|Unattached customer managed")],
     "why": "Unused permissions are standing risk with no business value.",
     "steps": ["Confirm with owners using last-accessed data, tag for deletion, then delete after a grace period."],
     "commands": ["aws iam generate-service-last-accessed-details --arn <role-arn>"], "urls": ["iam_last_access"]},
    {"id": "R17", "title": "Harden IAM Identity Center",
     "domain": "Identity & access", "effort": "S", "owner": "IAM / identity team",
     "match": [("Identity Center", r".")],
     "why": "Workforce access is the main path into every account; admin access to the management account should be rare and short-lived.",
     "steps": ["Limit who has admin permission sets in the management account; consider delegating Identity Center administration to a member account.",
               "Set session duration to 8 hours or less for privileged permission sets (1-2 hours for admin).",
               "Connect the corporate IdP with SCIM if users are still managed in the built-in directory."],
     "commands": ["aws sso-admin update-permission-set --instance-arn <instance-arn> --permission-set-arn <ps-arn> --session-duration PT4H --region {region}"],
     "urls": ["sso_ps", "sso_session", "sso"]},
    {"id": "R18", "title": "Make organization logging complete and tamper-evident",
     "domain": "Logging & security services", "effort": "M", "owner": "Security",
     "match": [("Org Services", r"CloudTrail|trail|Log file validation"),
               ("Landing Zone", r"KMS|retention|Centralized logging")],
     "why": "Audit logs are the evidence for every investigation; they must cover all accounts, be encrypted with a customer key and be retained long enough.",
     "steps": ["Ensure the Control Tower organization trail is enabled and logging; enable log file validation.",
               "Configure a customer managed KMS key for the landing zone (key policy for CloudTrail and Config).",
               "Set retention to meet compliance needs (often 1 year or more) in landing zone settings."],
     "commands": ["aws cloudtrail get-trail-status --name <trail-arn>",
                  "aws controltower update-landing-zone --landing-zone-identifier {lz_arn} --version <current> --manifest file://manifest-with-kms.json --region {region}"],
     "urls": ["trail_org", "ct_kms", "ct_logging"]},
    {"id": "R19", "title": "Delegate security services to the Audit account",
     "domain": "Logging & security services", "effort": "M", "owner": "Security",
     "match": [("Org Services", r"delegated admin|GuardDuty not enabled|administered from the management account")],
     "why": "Organization-wide GuardDuty, Security Hub and Access Analyzer managed from the Audit account gives central detection without using the management account.",
     "steps": ["Register the Audit account ({audit}) as delegated administrator for GuardDuty, Security Hub and IAM Access Analyzer.",
               "Enable auto-enable for all existing and new accounts and governed Regions.",
               "Also enable GuardDuty in the management account itself."],
     "commands": ["aws guardduty enable-organization-admin-account --admin-account-id {audit} --region {region}",
                  "aws securityhub enable-organization-admin-account --admin-account-id {audit} --region {region}",
                  "aws organizations register-delegated-administrator --account-id {audit} --service-principal access-analyzer.amazonaws.com"],
     "urls": ["gd_org", "sh_org", "iam_access_analyzer", "sra"]},
    {"id": "R20", "title": "Enable the Control Tower AWS Backup integration",
     "domain": "Landing zone health", "effort": "M", "owner": "Cloud platform team",
     "match": [("Landing Zone", r"AWS Backup")],
     "why": "Gives central and local backup vaults and organization backup policies, managed with the landing zone.",
     "steps": ["Prepare a Backup Administrator account, a Central Backup account and a multi-Region KMS key.",
               "Enable backup in landing zone settings, then on each OU that needs it, and tag resources for backup plans."],
     "commands": [], "urls": ["ct_backup"]},
    {"id": "R21", "title": "Clean up suspended and closed accounts",
     "domain": "Account structure & enrollment", "effort": "S", "owner": "Cloud platform team",
     "match": [("Accounts", r"SUSPENDED|PENDING_CLOSURE|CLOSED")],
     "why": "Keeps governance reporting accurate and blocks any residual use.",
     "steps": ["Create a Suspended OU with a deny-all SCP (do not register it with Control Tower), and move these accounts there."],
     "commands": ["aws organizations move-account --account-id <account-id> --source-parent-id <current-parent> --destination-parent-id <suspended-ou-id>"],
     "urls": ["org_suspended"]},
    {"id": "R22", "title": "Schedule drift detection for StackSets",
     "domain": "Landing zone health", "effort": "S", "owner": "Cloud platform team",
     "match": [("CloudFormation", r"Drift detection has never|drift detected|has drifted"),
               ("Drift", r"older than 30 days|not being evaluated")],
     "why": "Out-of-band changes in member accounts are invisible until drift detection runs.",
     "steps": ["Run StackSet drift detection monthly (e.g. EventBridge Scheduler + Lambda) and alert on DRIFTED instances."],
     "commands": ["aws cloudformation detect-stack-set-drift --stack-set-name <stackset> --region {region}"],
     "urls": ["cfn_ss_drift"]},
    {"id": "R24", "title": "Move workloads out of the management account",
     "domain": "Management account hygiene", "effort": "L", "owner": "Workload owners + platform team",
     "match": [("Mgmt Account", r"[Ww]orkload|supporting resources|Spend in services")],
     "why": "SCPs and RCPs never apply to the management account, so anything running there is outside your guardrails and shares an account with organization-wide privileges.",
     "steps": ["Review the 'Customer workload' rows of the management account inventory and assign an owner to each.",
               "Vend target member accounts with Account Factory in the right workload OU.",
               "Redeploy from IaC (or migrate data: share snapshots/AMIs, DMS for databases), cut over DNS, then decommission in the management account.",
               "Restrict management-account access to a small admin group and alert on new compute/data resources (EventBridge on CloudTrail create events).",
               "Re-run this assessment to confirm the inventory only shows Control Tower, governance tooling and AWS defaults."],
     "commands": ["aws resourcegroupstaggingapi get-resources --region {region} --query 'ResourceTagMappingList[].ResourceARN'",
                  "aws ce get-cost-and-usage --time-period Start=<yyyy-mm-01>,End=<yyyy-mm-dd> --granularity MONTHLY --metrics UnblendedCost --group-by Type=DIMENSION,Key=USAGE_TYPE --filter '{{\"Dimensions\":{{\"Key\":\"LINKED_ACCOUNT\",\"Values\":[\"{mgmt}\"]}}}}'"],
     "urls": ["org_mgmt_bp", "org_ous_mgmt", "ct_enroll"]},
    {"id": "R25", "title": "Harden management account baseline settings",
     "domain": "Management account hygiene", "effort": "S", "owner": "Security",
     "match": [("Mgmt Account", r"Block Public Access|Security groups allow|EBS encryption|alternate contact")],
     "why": "The management account is the most privileged account in the organization; basic account-level protections should all be on.",
     "steps": ["Enable all four S3 account-level Block Public Access settings.",
               "Remove internet-open admin/database security group rules; use Session Manager instead of SSH/RDP.",
               "Enable EBS encryption by default in every enabled Region.",
               "Set Security, Operations and Billing alternate contacts to monitored distribution lists."],
     "commands": ["aws s3control put-public-access-block --account-id {mgmt} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                  "aws ec2 enable-ebs-encryption-by-default --region <region>",
                  "aws account put-alternate-contact --alternate-contact-type SECURITY --email-address <security-dl@example.com> --name <name> --phone-number <phone> --title <title>",
                  "aws ec2 revoke-security-group-ingress --group-id <sg-id> --ip-permissions IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{{CidrIp=0.0.0.0/0}}] --region <region>"],
     "urls": ["s3_bpa", "vpc_sg", "ebs_default", "acct_contacts"]},
    {"id": "R26", "title": "Put cost guardrails on the organization",
     "domain": "Management account hygiene", "effort": "S", "owner": "FinOps / platform",
     "match": [("Mgmt Account", r"Budgets|Anomaly")],
     "why": "Budgets and anomaly alerts catch runaway spend and are often the first signal of compromised credentials.",
     "steps": ["Create an organization monthly cost budget with forecast and actual alerts.",
               "Create a Cost Anomaly Detection monitor for AWS services (and linked accounts) with an alert subscription."],
     "commands": ["aws ce create-anomaly-monitor --anomaly-monitor '{{\"MonitorName\":\"all-services\",\"MonitorType\":\"DIMENSIONAL\",\"MonitorDimension\":\"SERVICE\"}}'",
                  "aws budgets create-budget --account-id {mgmt} --budget file://budget.json --notifications-with-subscribers file://notifications.json"],
     "urls": ["budgets", "anomaly"]},
    {"id": "R27", "title": "Delegate IAM Identity Center administration out of the management account",
     "domain": "Management account hygiene", "effort": "S", "owner": "IAM / identity team",
     "match": [("Mgmt Account", r"Identity Center administration is not delegated")],
     "why": "Day-to-day identity administration then no longer requires access to the management account.",
     "steps": ["Choose a member account (e.g. Shared Services in an Infrastructure OU) and register it as delegated administrator.",
               "Move administrators' permission sets to that account; keep management-account assignments for break-glass only."],
     "commands": ["aws organizations register-delegated-administrator --account-id <shared-services-account-id> --service-principal sso.amazonaws.com"],
     "urls": ["sso_delegated", "sra_mgmt"]},
    {"id": "R28", "title": "Investigate out-of-band changes to Control Tower-managed resources",
     "domain": "Landing zone health", "effort": "M", "owner": "Security + platform",
     "match": [("Drift", r"^Out-of-band")],
     "why": "Changes made outside Control Tower (by people or non-Control Tower automation) are the main cause of drift and can silently remove guardrails.",
     "steps": ["Review each event in the Drift section with the person who made it and confirm it was authorised.",
               "Reverse unauthorised changes, then reset the affected landing zone, OU baseline or control.",
               "Restrict organizations:*Policy*, organizations:MoveAccount, CloudTrail and Control Tower role changes in the management account to a small admin role.",
               "Alert on these API calls with an EventBridge rule on the management account's CloudTrail events."],
     "commands": ["aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=DetachPolicy --region us-east-1 --max-results 50"],
     "urls": ["ct_drift", "ct_orgs_guidance", "trail_lookup"]},
    {"id": "R29", "title": "Repair structural drift in the landing zone",
     "domain": "Landing zone health", "effort": "M", "owner": "Cloud platform team",
     "match": [("Drift", r"Security OU|moved out of the Security OU|Trusted access|managed SCP|moved to an unregistered OU|without a Control Tower managed SCP")],
     "why": "Moved shared accounts, detached or misplaced Control Tower SCPs and disabled trusted access break Control Tower's assumptions and its compliance reporting.",
     "steps": ["Move shared accounts back to the Security OU and enrolled accounts back to registered OUs (or register those OUs).",
               "Detach Control Tower managed SCPs from targets Control Tower does not manage.",
               "Reset the landing zone to restore trusted access and managed SCPs, then re-register affected OUs."],
     "commands": ["aws controltower reset-landing-zone --landing-zone-identifier {lz_arn} --region {region}",
                  "aws organizations list-aws-service-access-for-organization"],
     "urls": ["ct_drift", "ct_orgs_guidance"]},
    {"id": "R30", "title": "Repair Account Factory provisioned products",
     "domain": "Account structure & enrollment", "effort": "M", "owner": "Cloud platform team",
     "match": [("Accounts", r"Account Factory provisioned products|different Account Factory product versions")],
     "why": "A TAINTED or ERROR Account Factory product blocks account updates, blueprint updates and can block landing zone updates.",
     "steps": ["Open each provisioned product in Service Catalog and read the status message.",
               "Fix the cause (missing AWSControlTowerExecution role, SCP, manually added default VPC, closed account).",
               "Run Update account from the Control Tower console or Service Catalog; terminate products for closed accounts.",
               "After landing zone updates, update all accounts so they use the current product version."],
     "commands": ["aws servicecatalog search-provisioned-products --access-level-filter Key=Account,Value=self --filters SearchQuery=status:TAINTED --region {region}",
                  "aws servicecatalog describe-provisioned-product --id <provisioned-product-id> --region {region}"],
     "urls": ["ct_af_update", "ct_af_external", "ct_update_accounts"]},
    {"id": "R31", "title": "Fix failing governance pipelines (CfCT / AFT / LZA)",
     "domain": "Landing zone health", "effort": "M", "owner": "Cloud platform team",
     "match": [("CloudFormation", r"Governance pipeline")],
     "why": "When the customization pipeline fails, new and existing accounts silently stop receiving the organization's baseline customizations.",
     "steps": ["Open the failed execution, find the failing stage/action and fix the manifest, template or permissions.",
               "Re-run the pipeline and confirm it succeeds; add a notification rule for failed executions."],
     "commands": ["aws codepipeline list-pipeline-executions --pipeline-name <pipeline> --max-results 5 --region {region}"],
     "urls": ["ct_cfct", "ct_aft"]},
    {"id": "R32", "title": "Adopt organization policy types beyond SCPs",
     "domain": "Guardrails (controls & policies)", "effort": "S", "owner": "Security + platform",
     "match": [("Org Policies", r"AI services opt-out|declarative policy|backup policy|tag policy")],
     "why": "AI opt-out, declarative, tag and backup policies enforce data-use, configuration, tagging and backup baselines that SCPs cannot.",
     "steps": ["Decide the customer's position on AI service data use and attach an AI services opt-out policy at the Root if required.",
               "Pilot an EC2 declarative policy (block public AMI/snapshot sharing, VPC block public access, IMDSv2 defaults) in a staging OU.",
               "Add tag and backup policies aligned with the cost-allocation and backup strategy."],
     "commands": ["aws organizations enable-policy-type --root-id <root-id> --policy-type AISERVICES_OPT_OUT_POLICY",
                  "aws organizations create-policy --type DECLARATIVE_POLICY_EC2 --name ec2-baseline --description \"EC2 baseline\" --content file://ec2-declarative.json"],
     "urls": ["org_ai_optout", "org_declarative", "org_tag_policy"]},
    {"id": "R33", "title": "Work down IAM Access Analyzer findings",
     "domain": "Identity & access", "effort": "M", "owner": "Security",
     "match": [("IAM", r"Active IAM Access Analyzer")],
     "why": "Active findings are resources shared outside the zone of trust or permissions nobody uses.",
     "steps": ["Triage external/public findings first: remove unintended access, archive intended access with a reason.",
               "Then remove unused roles, keys and permissions flagged by the unused-access analyzer."],
     "commands": ["aws accessanalyzer list-findings-v2 --analyzer-arn <analyzer-arn> --filter '{{\"status\":{{\"eq\":[\"ACTIVE\"]}}}}' --region {region}"],
     "urls": ["aa_review", "aa_remediate"]},
    {"id": "R34", "title": "Turn on automatic account enrollment",
     "domain": "Landing zone health", "effort": "S", "owner": "Cloud platform team",
     "match": [("Landing Zone", r"auto-enrollment")],
     "why": "With auto-enrollment, accounts moved into or between registered OUs receive the destination OU's baselines and controls instead of drifting.",
     "steps": ["Confirm the landing zone is on 3.1 or later and not drifted.",
               "Enable 'automatically enroll accounts' in landing zone settings, or call UpdateLandingZone with remediationTypes INHERITANCE_DRIFT.",
               "Resolve existing inheritance drift manually: the setting is not retroactive."],
     "commands": ["aws controltower update-landing-zone --landing-zone-identifier {lz_arn} --version <current-version> --manifest file://manifest.json --remediation-types INHERITANCE_DRIFT --region {region}"],
     "urls": ["ct_auto_enroll", "ct_configure_auto"]},
    {"id": "R35", "title": "Clear landing zone upgrade blockers",
     "domain": "Landing zone health", "effort": "M", "owner": "Cloud platform team",
     "match": [("Landing Zone", r"update has \d+ blocker|upgrade prerequisite|still managed by Control Tower")],
     "why": "Landing zone updates do not roll back; starting one with known blockers can leave the landing zone in an indeterminate state.",
     "steps": ["Work through every FAIL and MANUAL item in the Upgrade readiness checklist.",
               "Terminate provisioned products of closed/suspended accounts, reset drift, wait for running operations to finish.",
               "For 4.0: move AWSControlTowerCloudTrailRole to the managed policy AWSControlTowerCloudTrailRolePolicy first.",
               "Run the update in a change window, then update/re-register OUs and accounts."],
     "commands": ["aws servicecatalog terminate-provisioned-product --provisioned-product-id <pp-id> --region {region}",
                  "aws iam attach-role-policy --role-name AWSControlTowerCloudTrailRole --policy-arn arn:aws:iam::aws:policy/service-role/AWSControlTowerCloudTrailRolePolicy"],
     "urls": ["ct_troubleshoot", "ct_about_updates", "ct_lz4_changes"]},
    {"id": "R36", "title": "Update accounts so baselines cover every governed Region",
     "domain": "Account structure & enrollment", "effort": "S", "owner": "Cloud platform team",
     "match": [("Accounts", r"missing baseline resources in governed")],
     "why": "Accounts not updated after a governed-Region change lack logging/Config baselines there and block new detective controls on their OUs.",
     "steps": ["Re-register the affected OUs (or Update account for individual accounts).", "Re-run this assessment to confirm coverage."],
     "commands": ["aws controltower reset-enabled-baseline --enabled-baseline-identifier <ou-enabled-baseline-arn> --region {region}"],
     "urls": ["ct_region_how", "ct_update_accounts"]},
    {"id": "R37", "title": "Review control recommendations from the Control Catalog",
     "domain": "Guardrails (controls & policies)", "effort": "M", "owner": "Security",
     "match": [("Controls", r"Critical/high severity controls|not found in the current Control Catalog")],
     "why": "New critical/high-severity controls are added to the catalog regularly; legacy controls may be deprecated.",
     "steps": ["Review the Control recommendations table with the security team.",
               "Enable chosen controls on top-level OUs (detective first, then preventive/proactive after testing).",
               "Replace enabled controls that are no longer in the catalog."],
     "commands": ["aws controlcatalog list-controls --region {region} --query \"Controls[?Severity=='CRITICAL'].[Name,Arn]\""],
     "urls": ["ct_controls", "ct_release"]},
    {"id": "R38", "title": "Alert on Control Tower lifecycle events",
     "domain": "Landing zone health", "effort": "S", "owner": "Cloud platform team",
     "match": [("Landing Zone", r"lifecycle events")],
     "why": "Lifecycle events show whether account creation, updates and control/OU operations succeeded; without alerting, failures go unnoticed.",
     "steps": ["Create an EventBridge rule in the home Region for source aws.controltower (CreateManagedAccount, UpdateManagedAccount, EnableGuardrail, RegisterOrganizationalUnit ...).",
               "Send it to SNS/chat or to automation (e.g. account vending follow-up)."],
     "commands": ["aws events put-rule --name ct-lifecycle-events --event-pattern '{{\"source\":[\"aws.controltower\"]}}' --region {region}"],
     "urls": ["ct_lifecycle"]},
    {"id": "R39", "title": "Add preventive encryption guardrails",
     "domain": "Guardrails (controls & policies)", "effort": "M", "owner": "Security",
     "match": [("SCP", r"No preventive encryption")],
     "why": "Detective controls only report unencrypted resources after they exist; preventive guardrails stop them being created.",
     "steps": ["Deny ec2:DisableEbsEncryptionByDefault and kms:ScheduleKeyDeletion (with break-glass exemptions) in an existing customer SCP.",
               "Require TLS to data stores with an RCP condition on aws:SecureTransport.",
               "Enable Control Tower proactive/preventive encryption controls on workload OUs after testing."],
     "commands": ["aws controlcatalog list-controls --region {region} --query \"Controls[?contains(Name, 'encrypt')].[Name,Behavior,Arn]\""],
     "urls": ["ct_controls", "org_scp_examples", "org_rcp"]},
    {"id": "R23", "title": "Close assessment visibility gaps",
     "domain": None, "effort": "S", "owner": "Assessment operator",
     "match": [], "when": lambda d, st: bool(d.get("collection_errors")),
     "why": "Some API calls failed, so related checks may be incomplete or show false 'not configured' findings.",
     "steps": ["Review the 'Collection errors' section, grant the missing read permissions (or run from the Control Tower home region), and re-run."],
     "commands": [], "urls": ["ct_roles"]},
]


def build_action_plan(d, findings, stats):
    lz = d.get("landing_zone") or {}
    manifest = lz.get("manifest") or {}
    fill = {"lz_arn": lz.get("arn") or "<landing-zone-arn>", "region": stats.get("home_region") or "<home-region>",
            "org_id": d.get("organization", {}).get("Id", "<org-id>"),
            "mgmt": d.get("organization", {}).get("MasterAccountId", "<mgmt-account>"),
            "audit": (manifest.get("securityRoles") or {}).get("accountId") or "<audit-account-id>",
            "log": (manifest.get("centralizedLogging") or {}).get("accountId") or "<log-archive-account-id>"}
    triggered, passed, used = [], [], set()
    for rule in REC_RULES:
        ev = [f for f in findings if any((c is None or f["category"] == c) and re.search(rx, f["title"], re.I)
                                         for c, rx in rule["match"])]
        ev = [f for f in ev if f["severity"] != "INFO" or len(ev) == 1]
        extra = rule.get("when", lambda *_: False)(d, stats)
        if not ev and not extra:
            passed.append(rule)
            continue
        used.update(f["id"] for f in ev)
        top = min((f["severity"] for f in ev), key=lambda s: SEV_RANK[s]) if ev else "LOW"
        triggered.append(dict(rule, severity=top, priority=PRIORITY[top], phase=PHASE[top], evidence=ev,
                              steps=[x.format(**fill) for x in rule["steps"]],
                              commands=[x.format(**fill) for x in rule["commands"]],
                              urls=[DOCS.get(u, u) for u in rule["urls"]]))
    triggered.sort(key=lambda r: (SEV_RANK[r["severity"]], -len(r["evidence"]), r["id"]))
    unmapped = [f for f in findings if f["id"] not in used and f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
    domains = []
    for dom in DOMAINS:
        fs = [f for f in findings if DOMAIN_OF.get(f["category"]) == dom]
        c = Counter(f["severity"] for f in fs)
        score = max(0, 100 - sum(SEV_WEIGHT[s] * n for s, n in c.items()))
        domains.append({"Domain": dom, "Score": score, "Rating": "Good" if score >= 85 else "Needs attention" if score >= 60 else "At risk",
                        "Critical": c.get("CRITICAL", 0), "High": c.get("HIGH", 0), "Medium": c.get("MEDIUM", 0), "Low": c.get("LOW", 0),
                        "Actions": sum(1 for r in triggered if r["domain"] == dom)})
    overall = round(sum(x["Score"] for x in domains) / len(domains)) if domains else 0
    return {"triggered": triggered, "passed": passed, "unmapped": unmapped, "domains": domains, "overall": overall}


def plan_tables(plan):
    rows = [{"Id": r["id"], "Priority": r["priority"], "Phase": r["phase"], "Severity": r["severity"],
             "Domain": r["domain"] or "Assessment", "Recommendation": r["title"], "Effort": r["effort"], "Owner": r["owner"],
             "Why": r["why"], "Triggered by": ", ".join(f["id"] for f in r["evidence"]) or "data condition",
             "Evidence": " | ".join("%s: %s (%s)" % (f["id"], f["title"], f["resource"]) for f in r["evidence"]),
             "Steps": " | ".join("%d. %s" % (i + 1, s) for i, s in enumerate(r["steps"])),
             "Example commands": " | ".join(r["commands"]), "References": " | ".join(r["urls"])}
            for r in plan["triggered"]]
    cols = ["Id", "Priority", "Phase", "Severity", "Domain", "Recommendation", "Effort", "Owner", "Why", "Triggered by",
            "Evidence", "Steps", "Example commands", "References"]
    return ({"title": "Action plan (triggered recommendations)", "columns": cols, "rows": rows},
            {"title": "Domain scores", "columns": ["Domain", "Score", "Rating", "Critical", "High", "Medium", "Low", "Actions"],
             "rows": plan["domains"]})


def render_action_plan(plan):
    o = []
    ov = plan["overall"]
    rag = "var(--ok)" if ov >= 85 else "var(--med)" if ov >= 60 else "var(--high)"
    o.append("<div class='scorecards'><div class='score overall'><div class='k'>Overall posture score</div>"
             "<div class='v' style='color:%s'>%d<span>/100</span></div><div class='s'>%d actions triggered &middot; %d checks passed</div></div>"
             % (rag, ov, len(plan["triggered"]), len(plan["passed"])))
    for dm in plan["domains"]:
        c = "var(--ok)" if dm["Score"] >= 85 else "var(--med)" if dm["Score"] >= 60 else "var(--high)"
        o.append("<div class='score'><div class='k'>%s</div><div class='v' style='color:%s'>%d</div>"
                 "<div class='meter'><i style='width:%d%%;background:%s'></i></div><div class='s'>%s &middot; C%d H%d M%d L%d &middot; %d actions</div></div>"
                 % (E(dm["Domain"]), c, dm["Score"], dm["Score"], c, dm["Rating"], dm["Critical"], dm["High"], dm["Medium"], dm["Low"], dm["Actions"]))
    o.append("</div><p class='note'>Score = 100 minus 25 per Critical, 10 per High, 4 per Medium, 1 per Low finding in that area. "
             "Recommendations are triggered by rules over the findings and collected data; each one lists the findings that triggered it.</p>")
    for phase in ("Now (0-7 days)", "Next (30 days)", "Later (90 days)"):
        recs = [r for r in plan["triggered"] if r["phase"] == phase]
        if not recs:
            continue
        o.append("<h3 class='phase'>%s <span class='count'>(%d)</span></h3>" % (E(phase), len(recs)))
        for r in recs:
            ev = "".join("<li><a href='#' onclick=\"return goF('%s')\">%s</a> <span class='badge %s'>%s</span> %s &mdash; <span class='note'>%s</span></li>"
                         % (f["id"], f["id"], f["severity"], f["severity"], E(f["title"]), E(str(f["resource"]))) for f in r["evidence"]) \
                or "<li>Triggered by collected data (see Why).</li>"
            steps = "".join("<li>%s</li>" % E(s) for s in r["steps"])
            cmds = ("<p><b>Example commands</b> <span class='note'>(review and adapt before running: they change the environment)</span></p>"
                    + "".join("<div class='cmd'><pre>%s</pre><button onclick='cp(this)'>Copy</button></div>" % E(c) for c in r["commands"])) if r["commands"] else ""
            refs = "".join("<li><a href='%s' target='_blank' rel='noopener'>%s</a></li>" % (E(u), E(u)) for u in r["urls"])
            o.append("<details class='sub rec'><summary><span class='badge %s'>%s</span> <b>%s &mdash; %s</b> "
                     "<span class='pill'>%s</span><span class='pill'>Effort %s</span><span class='pill'>%s</span>"
                     "<span class='note'>%d finding(s)</span></summary><div class='body'><p><b>Why:</b> %s</p>"
                     "<p><b>Triggered by:</b></p><ul>%s</ul><p><b>Steps:</b></p><ol>%s</ol>%s<p><b>References:</b></p><ul>%s</ul></div></details>"
                     % (r["severity"], r["priority"], r["id"], E(r["title"]), E(r["domain"] or "Assessment"), r["effort"], E(r["owner"]),
                        len(r["evidence"]), E(r["why"]), ev, steps, cmds, refs))
    if plan["unmapped"]:
        o.append(sub("Findings not covered by a recommendation rule (%d): review individually" % len(plan["unmapped"]),
                     "<ul>%s</ul>" % "".join("<li><a href='#' onclick=\"return goF('%s')\">%s</a> %s</li>" % (f["id"], f["id"], E(f["title"]))
                                             for f in plan["unmapped"])))
    o.append(sub("Checks with no action needed (%d)" % len(plan["passed"]),
                 "<ul>%s</ul>" % "".join("<li><span class='yes'>&#10003;</span> %s &mdash; %s</li>" % (r["id"], E(r["title"])) for r in plan["passed"])))
    return "".join(o)


# --------------------------------------------------------------------------------------
# Management account: workload inventory + hygiene risk checks
# --------------------------------------------------------------------------------------
WL_QUIET = ("EndpointConnectionError", "OptInRequired", "UnrecognizedClientException", "InvalidClientTokenId",
            "AuthFailure", "SubscriptionRequiredException", "UnsupportedOperation", "InvalidAction",
            "ConnectTimeoutError", "ReadTimeoutError", "ConnectionClosedError", "UnknownEndpoint")
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 6379: "Redis", 9200: "OpenSearch", 27017: "MongoDB"}
CLASS_RULES = [
    ("CfCT", r"customcontroltower|custom-control-tower"),
    ("Control Tower", r"aws-?controltower|awscontroltower|controltower"),
    ("AFT", r"(^|[^a-z0-9])aft-|awsaft"),
    ("Landing Zone Accelerator", r"awsaccelerator|aws-accelerator"),
    ("Identity Center", r"awsreservedsso|aws-sso"),
    ("Security tooling", r"guardduty|securityhub|security-hub|inspector|macie|access-analyzer|amazon-detective"),
    ("AWS service artifact", r"^cf-templates-|aws-sam-cli-managed|cdk-hnb659fds|^config-bucket|aws-quicksetup|"
                             r"^aws-cloudtrail-logs|elasticbeanstalk-[a-z0-9-]+-\d{12}$|^aws-glue-assets|^sagemaker-[a-z0-9-]+-\d{12}$"),
]
HIGH_TYPES = {"EC2 Instance", "RDS DB instance", "RDS DB cluster", "EKS cluster", "ECS cluster", "Lambda function",
              "DynamoDB table", "Redshift cluster", "OpenSearch domain", "SageMaker endpoint", "SageMaker notebook",
              "Load balancer", "Classic load balancer", "API Gateway REST API", "API Gateway HTTP/WebSocket API",
              "CloudFront distribution", "ElastiCache cluster", "EFS file system", "Elastic Beanstalk environment",
              "NAT gateway", "Transit gateway"}
EXPECTED_MGMT_SPEND = {
    "AWS CloudTrail", "AWS Config", "AWS CloudFormation", "AWS Key Management Service", "Amazon Simple Storage Service",
    "AmazonCloudWatch", "Amazon CloudWatch", "Amazon Simple Notification Service", "AWS Lambda", "Amazon Simple Queue Service",
    "AWS Service Catalog", "AWS Control Tower", "AWS Organizations", "Tax", "AWS Security Hub", "Amazon GuardDuty",
    "AWS Cost Explorer", "Amazon EventBridge", "CloudWatch Events", "AWS Systems Manager", "AWS Support (Business)",
    "AWS Support (Enterprise)", "AWS Support (Developer)", "AWS Support (Enterprise On-Ramp)", "AWS Budgets",
    "AWS IAM Access Analyzer", "AWS Step Functions", "AWS Backup", "Savings Plans for AWS Compute usage",
    "AWS Secrets Manager", "Amazon Inspector", "AWS Glue", "AWS Data Transfer", "AWS Billing Conductor", "Refund", "Credit",
}


def _tg(lst):
    if isinstance(lst, dict):
        return lst
    out = {}
    for t in lst or []:
        k = t.get("Key", t.get("key"))
        if k is not None:
            out[k] = t.get("Value", t.get("value", ""))
    return out


def _res(region, svc, rtype, rid, name="", tags=None, extra=""):
    return {"Region": region, "Service": svc, "Type": rtype, "Id": rid, "Name": name or rid, "Tags": tags or {}, "Extra": extra}


def _open_ports(perm):
    """Admin ports exposed to 0.0.0.0/0 or ::/0 by one security group permission."""
    world = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])) or \
        any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
    if not world:
        return []
    if perm.get("IpProtocol") == "-1":
        return ["ALL ports"]
    lo, hi = perm.get("FromPort"), perm.get("ToPort")
    if lo is None:
        return []
    return ["%s/%d" % (n, p) for p, n in ADMIN_PORTS.items() if lo <= p <= hi]


def scan_region(ctx, r):
    out, extra = [], {"region": r}

    def P(svc, op, key, **kw):
        return ctx.paginate(svc, op, key, region=r, quiet=WL_QUIET, **kw)

    def Cc(svc, op, **kw):
        return ctx.call(svc, op, region=r, quiet=WL_QUIET, **kw) or {}

    for res in P("ec2", "describe_instances", "Reservations"):
        for i in res.get("Instances", []):
            st = (i.get("State") or {}).get("Name")
            if st == "terminated":
                continue
            tg = _tg(i.get("Tags"))
            out.append(_res(r, "EC2", "EC2 Instance", i["InstanceId"], tg.get("Name", ""), tg,
                            "%s %s%s" % (i.get("InstanceType"), st, " public-ip" if i.get("PublicIpAddress") else "")))
    for v in P("ec2", "describe_vpcs", "Vpcs"):
        tg = _tg(v.get("Tags"))
        out.append(_res(r, "VPC", "VPC", v["VpcId"], tg.get("Name", ""), tg, "default" if v.get("IsDefault") else v.get("CidrBlock", "")))
    for n in P("ec2", "describe_nat_gateways", "NatGateways"):
        if n.get("State") in ("available", "pending"):
            tg = _tg(n.get("Tags"))
            out.append(_res(r, "VPC", "NAT gateway", n["NatGatewayId"], tg.get("Name", ""), tg))
    for t in P("ec2", "describe_transit_gateways", "TransitGateways"):
        if t.get("State") != "deleted":
            tg = _tg(t.get("Tags"))
            out.append(_res(r, "VPC", "Transit gateway", t["TransitGatewayId"], tg.get("Name", ""), tg))
    for a in Cc("ec2", "describe_addresses").get("Addresses", []):
        tg = _tg(a.get("Tags"))
        out.append(_res(r, "EC2", "Elastic IP", a.get("AllocationId") or a.get("PublicIp"), tg.get("Name", ""), tg, a.get("PublicIp", "")))
    sg_open = []
    for g in P("ec2", "describe_security_groups", "SecurityGroups"):
        ports = sorted({p for perm in g.get("IpPermissions", []) for p in _open_ports(perm)})
        if ports:
            sg_open.append({"Region": r, "Group": g["GroupId"], "Name": g.get("GroupName"), "VPC": g.get("VpcId"),
                            "Open to internet": ", ".join(ports)})
    extra["sg_open"] = sg_open
    extra["ebs_default_encryption"] = Cc("ec2", "get_ebs_encryption_by_default").get("EbsEncryptionByDefault")
    for f in P("lambda", "list_functions", "Functions"):
        out.append(_res(r, "Lambda", "Lambda function", f["FunctionName"], f["FunctionName"], {}, f.get("Runtime", "")))
    for x in P("rds", "describe_db_instances", "DBInstances"):
        out.append(_res(r, "RDS", "RDS DB instance", x["DBInstanceIdentifier"], "", _tg(x.get("TagList")),
                        "%s%s" % (x.get("Engine"), " PUBLIC" if x.get("PubliclyAccessible") else "")))
    for x in P("rds", "describe_db_clusters", "DBClusters"):
        out.append(_res(r, "RDS", "RDS DB cluster", x["DBClusterIdentifier"], "", _tg(x.get("TagList")), x.get("Engine", "")))
    for t in P("dynamodb", "list_tables", "TableNames"):
        out.append(_res(r, "DynamoDB", "DynamoDB table", t))
    for c in P("ecs", "list_clusters", "clusterArns"):
        out.append(_res(r, "ECS", "ECS cluster", c.split("/")[-1]))
    for c in P("eks", "list_clusters", "clusters"):
        out.append(_res(r, "EKS", "EKS cluster", c))
    for x in P("ecr", "describe_repositories", "repositories"):
        out.append(_res(r, "ECR", "ECR repository", x["repositoryName"]))
    for x in P("elbv2", "describe_load_balancers", "LoadBalancers"):
        out.append(_res(r, "ELB", "Load balancer", x["LoadBalancerName"], "", {}, "%s %s" % (x.get("Type"), x.get("Scheme"))))
    for x in P("elb", "describe_load_balancers", "LoadBalancerDescriptions"):
        out.append(_res(r, "ELB", "Classic load balancer", x["LoadBalancerName"], "", {}, x.get("Scheme", "")))
    for x in P("apigateway", "get_rest_apis", "items"):
        out.append(_res(r, "API Gateway", "API Gateway REST API", x["id"], x.get("name", ""), x.get("tags") or {}))
    for x in P("apigatewayv2", "get_apis", "Items"):
        out.append(_res(r, "API Gateway", "API Gateway HTTP/WebSocket API", x["ApiId"], x.get("Name", ""), x.get("Tags") or {}))
    for q in P("sqs", "list_queues", "QueueUrls"):
        out.append(_res(r, "SQS", "SQS queue", q.split("/")[-1]))
    for t in P("sns", "list_topics", "Topics"):
        out.append(_res(r, "SNS", "SNS topic", t["TopicArn"].split(":")[-1]))
    for x in P("secretsmanager", "list_secrets", "SecretList"):
        out.append(_res(r, "Secrets Manager", "Secret", x["Name"], x["Name"], _tg(x.get("Tags"))))
    aliases = {}
    for a in P("kms", "list_aliases", "Aliases"):
        if a.get("TargetKeyId"):
            aliases.setdefault(a["TargetKeyId"], a["AliasName"])
    for k in P("kms", "list_keys", "Keys"):
        km = Cc("kms", "describe_key", KeyId=k["KeyId"]).get("KeyMetadata") or {}
        if km.get("KeyManager") == "CUSTOMER" and km.get("KeyState") not in ("PendingDeletion", "PendingReplicaDeletion"):
            out.append(_res(r, "KMS", "KMS customer managed key", km.get("Arn", k["KeyId"]),
                            aliases.get(k["KeyId"], "") or km.get("Description", ""), {}, km.get("KeyState", "")))
    for x in P("redshift", "describe_clusters", "Clusters"):
        out.append(_res(r, "Redshift", "Redshift cluster", x["ClusterIdentifier"], "", _tg(x.get("Tags"))))
    for x in Cc("opensearch", "list_domain_names").get("DomainNames", []):
        out.append(_res(r, "OpenSearch", "OpenSearch domain", x["DomainName"]))
    for x in P("sagemaker", "list_endpoints", "Endpoints"):
        out.append(_res(r, "SageMaker", "SageMaker endpoint", x["EndpointName"]))
    for x in P("sagemaker", "list_notebook_instances", "NotebookInstances"):
        out.append(_res(r, "SageMaker", "SageMaker notebook", x["NotebookInstanceName"], "", {}, x.get("NotebookInstanceStatus", "")))
    for x in P("stepfunctions", "list_state_machines", "stateMachines"):
        out.append(_res(r, "Step Functions", "State machine", x["name"]))
    for x in P("kinesis", "list_streams", "StreamNames"):
        out.append(_res(r, "Kinesis", "Kinesis stream", x))
    for x in Cc("elasticbeanstalk", "describe_environments").get("Environments", []):
        if x.get("Status") != "Terminated":
            out.append(_res(r, "Elastic Beanstalk", "Elastic Beanstalk environment", x["EnvironmentName"], "", {}, x.get("ApplicationName", "")))
    for x in P("codebuild", "list_projects", "projects"):
        out.append(_res(r, "CodeBuild", "CodeBuild project", x))
    for x in P("codepipeline", "list_pipelines", "pipelines"):
        out.append(_res(r, "CodePipeline", "CodePipeline pipeline", x["name"]))
    for x in P("elasticache", "describe_cache_clusters", "CacheClusters"):
        out.append(_res(r, "ElastiCache", "ElastiCache cluster", x["CacheClusterId"], "", {}, x.get("Engine", "")))
    for x in P("efs", "describe_file_systems", "FileSystems"):
        out.append(_res(r, "EFS", "EFS file system", x["FileSystemId"], x.get("Name", ""), _tg(x.get("Tags"))))
    for x in P("events", "list_rules", "Rules"):
        out.append(_res(r, "EventBridge", "EventBridge rule", x["Name"], x["Name"], {}, x.get("State", "")))
    for x in P("cloudformation", "list_stacks", "StackSummaries",
               StackStatusFilter=["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE",
                                  "ROLLBACK_COMPLETE", "CREATE_FAILED", "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED"]):
        if not x.get("ParentId"):
            out.append(_res(r, "CloudFormation", "CloudFormation stack", x["StackName"], x["StackName"], {}, x.get("StackStatus", "")))
    return out, extra


def collect_mgmt_workloads(ctx, d, args):
    log("Scanning management account for workloads and account-level risks ...")
    m = {}
    regions = []
    try:
        c = ctx.client("account")
        params = {"RegionOptStatusContains": ["ENABLED", "ENABLED_BY_DEFAULT"]}
        while True:
            resp = c.list_regions(**params)
            regions += [x["RegionName"] for x in resp.get("Regions", [])]
            if not resp.get("NextToken"):
                break
            params["NextToken"] = resp["NextToken"]
    except Exception as e:  # noqa: BLE001
        ctx._record("account.list_regions", e, ())
        regions = [x["RegionName"] for x in (ctx.call("ec2", "describe_regions") or {}).get("Regions", [])]
    m["enabled_regions"] = sorted(set(regions))
    scan = m["enabled_regions"]
    if args.scan_regions:
        scan = [x.strip() for x in args.scan_regions.split(",") if x.strip()]
    m["scanned_regions"] = scan
    resources, extras = [], []
    if not args.skip_workload_scan:
        for res, ex in ctx.pmap(lambda r: scan_region(ctx, r), scan, workers=min(8, max(1, len(scan)))):
            resources += res
            extras.append(ex)
        buckets = (ctx.call("s3", "list_buckets") or {}).get("Buckets", [])
        for b in buckets:
            resources.append(_res("global", "S3", "S3 bucket", b["Name"]))
        for z in ctx.paginate("route53", "list_hosted_zones", "HostedZones", quiet=("*",)):
            resources.append(_res("global", "Route 53", "Hosted zone", z["Id"].split("/")[-1], z.get("Name", ""), {},
                                  "private" if (z.get("Config") or {}).get("PrivateZone") else "public"))
        try:
            for page in ctx.client("cloudfront", "us-east-1").get_paginator("list_distributions").paginate():
                for x in (page.get("DistributionList") or {}).get("Items", []) or []:
                    resources.append(_res("global", "CloudFront", "CloudFront distribution", x["Id"], x.get("DomainName", "")))
        except Exception as e:  # noqa: BLE001
            ctx._record("cloudfront.list_distributions", e, WL_QUIET)
    m["resources"] = resources
    m["region_settings"] = extras
    pab = None
    try:
        pab = ctx.client("s3control").get_public_access_block(AccountId=d["meta"]["account_id"])["PublicAccessBlockConfiguration"]
    except Exception as e:  # noqa: BLE001
        code = e.response.get("Error", {}).get("Code") if hasattr(e, "response") else None
        pab = {} if code == "NoSuchPublicAccessBlockConfiguration" else None
        if code != "NoSuchPublicAccessBlockConfiguration":
            ctx._record("s3control.get_public_access_block", e, ())
    m["s3_account_pab"] = pab
    contacts = {}
    for t in ("SECURITY", "BILLING", "OPERATIONS"):
        try:
            ac = ctx.client("account").get_alternate_contact(AlternateContactType=t)["AlternateContact"]
            contacts[t] = {"Name": ac.get("Name"), "Email": ac.get("EmailAddress")}
        except Exception as e:  # noqa: BLE001
            code = e.response.get("Error", {}).get("Code") if hasattr(e, "response") else None
            contacts[t] = None if code == "ResourceNotFoundException" else "unknown"
            if code != "ResourceNotFoundException":
                ctx._record("account.get_alternate_contact", e, ())
    m["alternate_contacts"] = contacts
    acct = d["meta"]["account_id"]
    b = ctx.call("budgets", "describe_budgets", region="us-east-1", quiet=("NotFoundException",), AccountId=acct, default=None)
    m["budgets"] = [x.get("BudgetName") for x in (b or {}).get("Budgets", [])] if b is not None else []
    am = ctx.call("ce", "get_anomaly_monitors", region="us-east-1", quiet=("*",))
    m["anomaly_monitors"] = [x.get("MonitorName") for x in (am or {}).get("AnomalyMonitors", [])] if am is not None else None
    rp = ctx.call("organizations", "describe_resource_policy", quiet=("ResourcePolicyNotFoundException",))
    m["org_resource_policy"] = ((rp or {}).get("ResourcePolicy") or {}).get("Content")
    m["spend"] = None
    if not args.skip_cost_explorer:
        end = NOW.date()
        start = end - dt.timedelta(days=30)
        ce = ctx.call("ce", "get_cost_and_usage", region="us-east-1", quiet=("DataUnavailableException",),
                      TimePeriod={"Start": start.isoformat(), "End": end.isoformat()}, Granularity="MONTHLY",
                      Metrics=["UnblendedCost"], GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
                      Filter={"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": [acct]}})
        if ce:
            tot = defaultdict(float)
            unit = "USD"
            for period in ce.get("ResultsByTime", []):
                for g in period.get("Groups", []):
                    amt = g["Metrics"]["UnblendedCost"]
                    tot[g["Keys"][0]] += float(amt.get("Amount", 0))
                    unit = amt.get("Unit", unit)
            m["spend"] = {"start": start.isoformat(), "end": end.isoformat(), "unit": unit, "by_service": dict(tot)}
    d["mgmt_account"] = m
    log("  %d resources across %d regions" % (len(resources), len(scan)))


def classify_resource(r, ct_arns):
    if r["Type"] == "VPC" and r["Extra"] == "default":
        return "AWS default"
    if r["Id"] in ct_arns:
        return "Control Tower"
    hay = " ".join([str(r["Name"]), str(r["Id"])] + ["%s=%s" % kv for kv in r["Tags"].items()]).lower()
    for label, rx in CLASS_RULES:
        if re.search(rx, hay):
            return label
    return "Customer workload"


def analyze_mgmt(d, F, table, governed, target_name):
    m = d.get("mgmt_account")
    if not m:
        return {}
    lz = d.get("landing_zone") or {}
    manifest = lz.get("manifest") or {}
    ct_arns = {((manifest.get("centralizedLogging") or {}).get("configurations") or {}).get("kmsKeyArn")}
    gov = set(governed or [])
    rows = []
    for r in m.get("resources", []):
        cls = classify_resource(r, ct_arns)
        rows.append({"Region": r["Region"], "Governed region": "global" if r["Region"] == "global" else ("Yes" if r["Region"] in gov else ("No" if gov else "n/a")),
                     "Service": r["Service"], "Type": r["Type"], "Name": r["Name"], "Id": r["Id"], "Details": r["Extra"],
                     "Classification": cls, "Tags": "; ".join("%s=%s" % kv for kv in list(r["Tags"].items())[:6])})
    rows.sort(key=lambda x: (x["Classification"] != "Customer workload", x["Service"], x["Region"], x["Name"]))
    table("mgmt_inventory", "Management account resource inventory", rows,
          ["Classification", "Service", "Type", "Name", "Id", "Region", "Governed region", "Details", "Tags"])
    summ = Counter((x["Classification"], x["Type"]) for x in rows)
    table("mgmt_inventory_summary", "Inventory summary",
          [{"Classification": c, "Resource type": t, "Count": n} for (c, t), n in sorted(summ.items(), key=lambda x: (x[0][0] != "Customer workload", -x[1]))],
          ["Classification", "Resource type", "Count"])

    cw = [x for x in rows if x["Classification"] == "Customer workload"]
    hi = [x for x in cw if x["Type"] in HIGH_TYPES]
    lo = [x for x in cw if x["Type"] not in HIGH_TYPES]

    def summarize(lst):
        c = Counter(x["Type"] for x in lst)
        return "; ".join("%s x%d" % (t, n) for t, n in c.most_common())

    if hi:
        F.add("HIGH", "Mgmt Account", "%d resources" % len(hi), "Customer workloads (compute/data) are running in the management account",
              summarize(hi) + ". Examples: " + ", ".join("%s (%s)" % (x["Name"], x["Region"]) for x in hi[:8]),
              "SCPs never apply to the management account, so these workloads run without organization guardrails and any "
              "compromise sits next to organization-wide privileges. Migrate them to member accounts in a workload OU and "
              "decommission them here.", ["org_mgmt_bp", "org_ous_mgmt", "org_ous"])
    if lo:
        F.add("MEDIUM", "Mgmt Account", "%d resources" % len(lo), "Customer-created supporting resources found in the management account",
              summarize(lo), "Confirm owners. Move anything that is not organization-management tooling to member accounts; "
                             "delete what is unused. Default VPCs are excluded.", ["org_mgmt_bp"])
    ungov = [x for x in cw if x["Governed region"] == "No"]
    if ungov:
        F.add("HIGH", "Mgmt Account", "%d resources" % len(ungov), "Workload resources in Regions not governed by Control Tower",
              summarize(ungov) + " in " + ", ".join(sorted({x["Region"] for x in ungov})),
              "Resources in ungoverned Regions are outside Control Tower logging and controls. Remove them or govern the Region.",
              ["org_mgmt_bp", "ct_region_deny"])
    tooling = Counter(x["Classification"] for x in rows if x["Classification"] in ("CfCT", "AFT", "Landing Zone Accelerator"))
    if tooling:
        F.add("INFO", "Mgmt Account", ", ".join(tooling), "Governance automation runs in the management account",
              "; ".join("%s: %d resources" % kv for kv in tooling.items()),
              "Expected for CfCT/LZA. AFT should live in a dedicated AFT management account; keep these pipelines' "
              "access tightly controlled.", ["ct_cfct", "ct_aft"])

    # spend
    sp = m.get("spend")
    if sp and sp.get("by_service"):
        srows = [{"Service": k, "Cost (%s)" % sp["unit"]: round(v, 2), "Expected in mgmt account": k in EXPECTED_MGMT_SPEND}
                 for k, v in sorted(sp["by_service"].items(), key=lambda x: -x[1]) if abs(v) >= 0.01]
        table("mgmt_spend", "Management account spend by service (%s to %s)" % (sp["start"], sp["end"]), srows)
        unexpected = [(k, v) for k, v in sp["by_service"].items() if k not in EXPECTED_MGMT_SPEND and v >= 1.0]
        if unexpected:
            unexpected.sort(key=lambda x: -x[1])
            F.add("MEDIUM", "Mgmt Account", "Cost Explorer", "Spend in services that indicate workloads in the management account",
                  "; ".join("%s %.2f %s" % (k, v, sp["unit"]) for k, v in unexpected[:12]) + " (last 30 days, management account only)",
                  "Identify the resources behind this spend (Cost Explorer by resource / usage type) and move them to member accounts. "
                  "Note: Reserved Instance or Savings Plans purchases made in the payer account also appear here.",
                  ["org_mgmt_bp"])
    else:
        table("mgmt_spend", "Management account spend by service", [], ["Service"])

    # hygiene checks
    checks = []

    def chk(name, ok, value, sev=None, title=None, rec=None, urls=None):
        checks.append({"Check": name, "Status": "PASS" if ok else ("UNKNOWN" if ok is None else "FAIL"), "Value": value})
        if ok is False and sev:
            F.add(sev, "Mgmt Account", name, title, str(value), rec, urls)

    pab = m.get("s3_account_pab")
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    chk("S3 account-level Block Public Access", None if pab is None else all((pab or {}).get(k) for k in keys),
        "unknown" if pab is None else ", ".join("%s=%s" % (k, (pab or {}).get(k, False)) for k in keys),
        "HIGH", "S3 Block Public Access is not fully enabled at account level",
        "Enable all four account-level Block Public Access settings in the management account.", ["s3_bpa"])
    sgs = [x for ex in m.get("region_settings", []) for x in ex.get("sg_open", [])]
    table("mgmt_open_sgs", "Security groups open to the internet on admin/data ports", sgs, ["Region", "Group", "Name", "VPC", "Open to internet"])
    chk("Security groups open to 0.0.0.0/0 on admin/DB ports", not sgs, "%d group(s)" % len(sgs),
        "HIGH", "Security groups allow internet access to admin or database ports",
        "Remove 0.0.0.0/0 and ::/0 rules for these ports; use Systems Manager Session Manager for admin access.", ["vpc_sg"])
    ebs_off = [ex["region"] for ex in m.get("region_settings", []) if ex.get("ebs_default_encryption") is False]
    chk("EBS encryption by default (scanned regions)", not ebs_off, ("off in: " + ", ".join(ebs_off)) if ebs_off else "on everywhere scanned",
        "LOW", "EBS encryption by default is off in %d region(s)" % len(ebs_off),
        "Enable EBS encryption by default in every Region (one setting per Region).", ["ebs_default"])
    ac = m.get("alternate_contacts") or {}
    for t, sev in (("SECURITY", "MEDIUM"), ("OPERATIONS", "LOW"), ("BILLING", "LOW")):
        v = ac.get(t)
        chk("%s alternate contact" % t.title(), None if v == "unknown" else bool(v),
            (v or {}).get("Email") if isinstance(v, dict) else (v or "missing"),
            sev, "%s alternate contact is not set on the management account" % t.title(),
            "Set the alternate contact to a monitored distribution list so AWS can reach the right team.", ["acct_contacts"])
    en = set(m.get("enabled_regions") or [])
    extra_regions = sorted(en - gov) if gov else []
    chk("Enabled Regions not governed by Control Tower", not extra_regions, ", ".join(extra_regions) or "none",
        "LOW" if extra_regions else None, "%d enabled Region(s) are not governed by Control Tower" % len(extra_regions),
        "Govern the Regions you use and block the rest with the Region deny control; disable unused opt-in Regions.",
        ["ct_region_deny", "acct_regions"])
    bud = m.get("budgets")
    chk("AWS Budgets configured", bool(bud), ", ".join(bud or []) or "none", "LOW", "No AWS Budgets are configured in the management account",
        "Create at least an organization-level monthly cost budget with alerts.", ["budgets"])
    mon = m.get("anomaly_monitors")
    chk("Cost Anomaly Detection monitors", None if mon is None else bool(mon), "unknown" if mon is None else (", ".join(mon) or "none"),
        "LOW", "No Cost Anomaly Detection monitors", "Create an AWS services monitor with alert subscriptions; unexpected "
                                                     "spend is often the first sign of compromised credentials.", ["anomaly"])
    das = (d.get("org_services") or {}).get("delegated_admins") or []
    sso_da = [x for x in das if "sso.amazonaws.com" in x.get("Services", [])]
    chk("IAM Identity Center delegated administrator", bool(sso_da), ", ".join(target_name(x["Id"]) for x in sso_da) or "none",
        "LOW", "IAM Identity Center administration is not delegated to a member account",
        "Delegate day-to-day Identity Center administration to a member account (e.g. Shared Services) to reduce the "
        "number of people who need management-account access.", ["sso_delegated", "sra_mgmt"])
    rp = m.get("org_resource_policy")
    checks.append({"Check": "Organizations delegation (resource) policy", "Status": "INFO", "Value": "present" if rp else "none"})
    if rp:
        F.add("INFO", "Mgmt Account", "Organizations resource policy", "Organizations delegation policy is configured",
              _trunc(rp, 400), "Review which accounts can manage policies or read the organization through it.", ["org_services"])
    table("mgmt_checks", "Management account hygiene checks", checks, ["Check", "Status", "Value"])
    return {"customer_workloads": len(cw), "customer_workloads_high": len(hi), "regions_scanned": len(m.get("scanned_regions") or []),
            "inventory_total": len(rows)}


# --------------------------------------------------------------------------------------
# Drift: Control Tower API drift, structural drift, CloudFormation drift, out-of-band changes
# --------------------------------------------------------------------------------------
CT_ACTOR_RX = re.compile(r"awscontroltower|aws-controltower|AWSServiceRoleForAWSControlTower", re.I)
AUTOMATION_RX = re.compile(r"customcontroltower|custom-control-tower|awsaft|aft-|awsaccelerator", re.I)
AWS_SERVICE_INVOKERS = {"controltower.amazonaws.com", "servicecatalog.amazonaws.com", "cloudformation.amazonaws.com",
                        "sso.amazonaws.com", "organizations.amazonaws.com", "config.amazonaws.com"}
HIGH_DRIFT_EVENTS = {"StopLogging", "DeleteTrail", "DisableAWSServiceAccess", "RemoveAccountFromOrganization",
                     "DeleteRole", "DeleteStackSet", "DeleteOrganizationalUnit", "DisablePolicyType"}


def collect_drift(ctx, d, args):
    home = ctx.home
    days = max(1, min(90, args.drift_lookback_days))
    out = {"lookback_days": days, "events": [], "detection": None}
    if not args.skip_cloudtrail_lookup:
        log("Looking up out-of-band changes to Control Tower resources in CloudTrail (%d days) ..." % days)
        groups = [("us-east-1", ["MoveAccount", "DetachPolicy", "UpdatePolicy", "DeletePolicy", "DeleteOrganizationalUnit",
                                 "UpdateOrganizationalUnit", "RemoveAccountFromOrganization", "DisableAWSServiceAccess",
                                 "DisablePolicyType", "DeleteRole", "UpdateAssumeRolePolicy", "DetachRolePolicy",
                                 "PutRolePolicy", "DeleteRolePolicy", "AttachRolePolicy"]),
                  (home, ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "UpdateStackSet", "DeleteStackSet",
                          "DeleteStackInstances", "UpdateStackInstances", "StopStackSetOperation"])]
        start = NOW - dt.timedelta(days=days)
        jobs = [(r, n) for r, names in groups for n in names]

        def look(job):
            r, n = job
            evs = ctx.paginate("cloudtrail", "lookup_events", "Events", region=r,
                               LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": n}],
                               StartTime=start, EndTime=NOW, PaginationConfig={"MaxItems": 300})
            rows = []
            for e in evs:
                try:
                    ce = json.loads(e.get("CloudTrailEvent") or "{}")
                except ValueError:
                    ce = {}
                ui = ce.get("userIdentity") or {}
                actor = ui.get("arn") or (ui.get("sessionContext") or {}).get("sessionIssuer", {}).get("arn") or ui.get("principalId") or e.get("Username", "")
                rows.append({"time": ce.get("eventTime") or str(e.get("EventTime")), "event": n, "source": ce.get("eventSource"),
                             "region": r, "actor": actor, "invokedBy": ui.get("invokedBy", ""), "type": ui.get("type", ""),
                             "sourceIP": ce.get("sourceIPAddress", ""), "error": ce.get("errorCode", ""),
                             "request": ce.get("requestParameters") or {}})
            return rows

        for rows in ctx.pmap(look, jobs, workers=2):  # LookupEvents is limited to 2 TPS per Region
            out["events"] += rows
        log("  %d candidate events" % len(out["events"]))
    if args.run_drift_detection:
        out["detection"] = run_drift_detection(ctx, d, args)
    d["drift"] = out


def run_drift_detection(ctx, d, args):
    """Starts CloudFormation drift detection (no resource changes) and collects resource-level drift."""
    scope_all = args.drift_detection_scope == "all"
    sets = [s for s in d.get("stacksets") or [] if scope_all or s["StackSetName"].startswith("AWSControlTower")]
    stacks = [s for s in d.get("stacks") or [] if (scope_all or "AWSControlTower" in s["StackName"])
              and not re.search(r"_IN_PROGRESS$|DELETE", s.get("StackStatus", ""))]
    log("Running drift detection on %d StackSet(s) and %d stack(s); this can take several minutes ..." % (len(sets), len(stacks)))
    deadline = time.time() + args.drift_timeout
    cfn = ctx.client("cloudformation")
    res = {"stacksets": [], "stacks": [], "resource_drifts": []}

    def one_set(ss):
        name = ss["StackSetName"]
        r = {"StackSet": name, "OperationId": "", "Status": "", "Note": ""}
        try:
            op = cfn.detect_stack_set_drift(StackSetName=name, OperationPreferences={"FailureTolerancePercentage": 100,
                                                                                    "MaxConcurrentPercentage": 100})["OperationId"]
            r["OperationId"] = op
        except Exception as e:  # noqa: BLE001
            r["Status"], r["Note"] = "NOT_STARTED", (e.response["Error"]["Code"] if hasattr(e, "response") else str(e))[:120]
            return r
        while time.time() < deadline:
            o = (ctx.call("cloudformation", "describe_stack_set_operation", StackSetName=name, OperationId=op) or {}).get("StackSetOperation", {})
            r["Status"] = o.get("Status", "?")
            if r["Status"] not in ("RUNNING", "QUEUED", "STOPPING"):
                break
            time.sleep(10)
        else:
            r["Note"] = "timed out waiting; results may be partial"
        det = (ctx.call("cloudformation", "describe_stack_set", StackSetName=name) or {}).get("StackSet", {})
        ss["Detail"]["StackSetDriftDetectionDetails"] = det.get("StackSetDriftDetectionDetails", {})
        ss["Instances"] = ctx.paginate("cloudformation", "list_stack_instances", "Summaries", StackSetName=name)
        drifted = [i for i in ss["Instances"] if i.get("DriftStatus") == "DRIFTED"][:50]
        for i in drifted:
            for rd in ctx.paginate("cloudformation", "list_stack_instance_resource_drifts", "Summaries",
                                   StackSetName=name, StackInstanceAccount=i["Account"], StackInstanceRegion=i["Region"],
                                   OperationId=op, StackInstanceResourceDriftStatuses=["MODIFIED", "DELETED"]):
                res["resource_drifts"].append({"Source": "StackSet " + name, "Account": i["Account"], "Region": i["Region"],
                                               "Resource": rd.get("LogicalResourceId"), "Physical id": rd.get("PhysicalResourceId"),
                                               "Type": rd.get("ResourceType"), "Drift": rd.get("StackResourceDriftStatus") or rd.get("StackInstanceResourceDriftStatus"),
                                               "Differences": "; ".join("%s %s: expected %s, actual %s" % (
                                                   p.get("DifferenceType"), p.get("PropertyPath"), _trunc(p.get("ExpectedValue"), 60),
                                                   _trunc(p.get("ActualValue"), 60)) for p in rd.get("PropertyDifferences", [])[:5])})
        return r

    res["stacksets"] = ctx.pmap(one_set, sets, workers=4)
    for st in stacks:
        name = st["StackName"]
        r = {"Stack": name, "Status": "", "Note": ""}
        try:
            did = cfn.detect_stack_drift(StackName=name)["StackDriftDetectionId"]
            while time.time() < deadline:
                s2 = cfn.describe_stack_drift_detection_status(StackDriftDetectionId=did)
                if s2.get("DetectionStatus") != "DETECTION_IN_PROGRESS":
                    r["Status"] = s2.get("StackDriftStatus", "")
                    break
                time.sleep(5)
            st.setdefault("DriftInformation", {})["StackDriftStatus"] = r["Status"] or "UNKNOWN"
            if r["Status"] == "DRIFTED":
                for rd in ctx.paginate("cloudformation", "describe_stack_resource_drifts", "StackResourceDrifts", StackName=name,
                                       StackResourceDriftStatusFilters=["MODIFIED", "DELETED"]):
                    res["resource_drifts"].append({"Source": "Stack " + name, "Account": d["meta"]["account_id"], "Region": ctx.home,
                                                   "Resource": rd.get("LogicalResourceId"), "Physical id": rd.get("PhysicalResourceId"),
                                                   "Type": rd.get("ResourceType"), "Drift": rd.get("StackResourceDriftStatus"),
                                                   "Differences": "; ".join("%s %s" % (p.get("DifferenceType"), p.get("PropertyPath"))
                                                                            for p in rd.get("PropertyDifferences", [])[:5])})
        except Exception as e:  # noqa: BLE001
            r["Status"], r["Note"] = "NOT_STARTED", (e.response["Error"]["Code"] if hasattr(e, "response") else str(e))[:120]
        res["stacks"].append(r)
    return res


def analyze_drift(d, F, table, cx):
    """cx: registered_ous, ous, acct_parent, root_ids, policies, pol_by_target, manifest, target_name, mgmt,
    log_acct, audit_acct, sec_ou_name, baseline_instance_accts, lz, catalog_info"""
    tn = cx["target_name"]
    lz, manifest = cx["lz"], cx["manifest"]
    reg, ous = cx["registered_ous"], cx["ous"]
    register, coverage = [], []

    def add(layer, resource, status, dtype, method, last="", note=""):
        register.append({"Layer": layer, "Resource": resource, "Drift status": status, "Drift type / detail": dtype,
                         "Detected by": method, "Last checked": last, "Note": note})

    # 1) landing zone
    if lz:
        st = (lz.get("driftStatus") or {}).get("status") or "UNKNOWN"
        coverage.append({"Layer": "Landing zone", "Checked": 1, "In sync": int(st == "IN_SYNC"), "Drifted": int(st == "DRIFTED"),
                         "Unknown / not checking": int(st not in ("IN_SYNC", "DRIFTED")), "Method": "Control Tower API (continuous)"})
        if st != "IN_SYNC":
            add("Landing zone", lz.get("arn", ""), st, "Landing zone drift (see console for type)", "Control Tower API")
    # 2) baselines
    bc = Counter()
    for eb in d.get("enabled_baselines") or []:
        ds = eb.get("driftStatusSummary") or {}
        st = bl_drift(eb) or "UNKNOWN"
        bc[st] += 1
        if st != "IN_SYNC":
            types = ", ".join("%s=%s" % (k, (v or {}).get("status")) for k, v in (ds.get("types") or {}).items()) or "-"
            add("Baseline", tn(id_from_arn(eb.get("targetIdentifier", ""))), st, types, "Control Tower API")
    if d.get("enabled_baselines"):
        coverage.append({"Layer": "Enabled baselines (OUs + accounts)", "Checked": sum(bc.values()), "In sync": bc["IN_SYNC"],
                         "Drifted": bc["DRIFTED"], "Unknown / not checking": sum(v for k, v in bc.items() if k not in ("IN_SYNC", "DRIFTED")),
                         "Method": "Control Tower API (inheritance / source drift)"})
    # 3) controls
    cc = Counter()
    for c in d.get("enabled_controls") or []:
        ds = c.get("driftStatusSummary") or {}
        st = ds.get("driftStatus") or "UNKNOWN"
        cc[st] += 1
        if st != "IN_SYNC":
            types = ", ".join("%s=%s" % (k, (v or {}).get("status")) for k, v in (ds.get("types") or {}).items()) or "-"
            add("Control", "%s @ %s" % (cx["catalog_info"](c.get("controlIdentifier"))["id"], tn(c.get("_ou_id") or id_from_arn(c.get("targetIdentifier")))),
                st, types, "Control Tower API")
    if d.get("enabled_controls"):
        coverage.append({"Layer": "Enabled controls", "Checked": sum(cc.values()), "In sync": cc["IN_SYNC"], "Drifted": cc["DRIFTED"],
                         "Unknown / not checking": sum(v for k, v in cc.items() if k not in ("IN_SYNC", "DRIFTED")),
                         "Method": "Control Tower API (inheritance / resource drift)"})
        if cc.get("NOT_CHECKING") or cc.get("UNKNOWN"):
            F.add("LOW", "Drift", "%d controls" % (cc.get("NOT_CHECKING", 0) + cc.get("UNKNOWN", 0)),
                  "Drift is not being evaluated for some enabled controls",
                  "NOT_CHECKING: %d, UNKNOWN: %d" % (cc.get("NOT_CHECKING", 0), cc.get("UNKNOWN", 0)),
                  "Older control types may not support drift reporting; consider resetting/updating them to current versions.",
                  ["ct_drift"])

    # 4) structural drift (independent checks)
    struct = 0
    if lz:
        ct_pols = [p for p in cx["policies"] if p["Type"] == "SERVICE_CONTROL_POLICY" and p["Name"].startswith("aws-guardrails-")]
        ct_ids = {p["Id"] for p in ct_pols}
        no_scp = []
        for ou_id in sorted(reg, key=tn):
            if ou_id in ous and not any(p["Id"] in ct_ids for p in cx["pol_by_target"].get(ou_id, [])):
                struct += 1
                no_scp.append(tn(ou_id))
                add("Structure", tn(ou_id), "POSSIBLE DRIFT", "Registered OU has no Control Tower managed SCP (aws-guardrails-*)",
                    "Assessment check", note="Expected if the OU has no SCP-based controls; otherwise SCP_DETACHED drift")
        if no_scp:
            F.add("LOW", "Drift", "%d registered OUs" % len(no_scp), "Registered OUs without a Control Tower managed SCP (possible detached SCP)",
                  "; ".join(no_scp), "Heuristic: compare with the Control Tower console. If an aws-guardrails-* SCP was detached, "
                                     "re-register the OU or reset its baseline; otherwise no action.", ["ct_drift", "ct_orgs_guidance"])
        for p in ct_pols:
            for t in p.get("Targets", []):
                tid = t["TargetId"]
                if tid not in reg:
                    struct += 1
                    add("Structure", "%s -> %s" % (p["Name"], tn(tid)), "DRIFTED", "Control Tower SCP attached to an unregistered target",
                        "Assessment check")
                    F.add("MEDIUM", "Drift", "%s -> %s" % (p["Name"], tn(tid)), "Control Tower managed SCP attached outside Control Tower",
                          "aws-guardrails-* policies should only be attached by Control Tower to registered OUs.",
                          "Detach the policy from this target (Control Tower will not manage it there) and use customer SCPs instead.",
                          ["ct_orgs_guidance", "ct_drift"])
        lz4 = version_tuple(lz.get("version") or "0") >= (4, 0)
        sec = cx["sec_ou_name"]
        if sec and not lz4:
            sec_ids = [o for o, v in ous.items() if v["Name"] == sec and v["ParentId"] in cx["root_ids"]]
            if not sec_ids:
                struct += 1
                add("Structure", "Security OU '%s'" % sec, "DRIFTED", "Security OU from the manifest not found under Root", "Assessment check")
                F.add("HIGH", "Drift", "Security OU", "Control Tower Security OU is missing or renamed",
                      "Manifest expects '%s' under Root." % sec, "Restore the OU name/location or update the landing zone manifest, then reset.",
                      ["ct_drift"])
            for role, aid in (("Log Archive", cx["log_acct"]), ("Audit", cx["audit_acct"])):
                if aid and sec_ids and cx["acct_parent"].get(aid) not in sec_ids:
                    struct += 1
                    add("Structure", "%s account %s" % (role, tn(aid)), "DRIFTED", "Shared account moved out of the Security OU", "Assessment check")
                    F.add("HIGH", "Drift", tn(aid), "%s account has been moved out of the Security OU" % role,
                          "Now under %s." % tn(cx["acct_parent"].get(aid)), "Move it back to the Security OU and reset the landing zone.",
                          ["ct_drift"])
        sp = {s["ServicePrincipal"] for s in (d.get("org_services") or {}).get("service_access") or []}
        if (d.get("org_services") or {}).get("service_access") is not None and d.get("org_services"):
            need = {"controltower.amazonaws.com": True,
                    "sso.amazonaws.com": (manifest.get("accessManagement") or {}).get("enabled", False),
                    "cloudtrail.amazonaws.com": (manifest.get("centralizedLogging") or {}).get("enabled", False),
                    "config.amazonaws.com": (not lz4) or (manifest.get("config") or {}).get("enabled", False)}
            for svc, req in need.items():
                if req and svc not in sp:
                    struct += 1
                    add("Structure", svc, "DRIFTED", "Trusted access disabled for a service Control Tower relies on", "Assessment check")
                    F.add("HIGH", "Drift", svc, "Trusted access for %s is disabled" % svc,
                          "Control Tower requires trusted access for this service with the current landing zone settings.",
                          "Reset the landing zone to restore trusted access (do not re-enable manually unless instructed).", ["ct_drift"])
        for aid in cx["baseline_instance_accts"]:
            p = cx["acct_parent"].get(aid)
            if p and p not in reg and p not in cx["root_ids"] and aid != cx["mgmt"]:
                struct += 1
                add("Structure", tn(aid), "DRIFTED", "Enrolled account moved to unregistered OU %s" % tn(p), "Assessment check")
                F.add("MEDIUM", "Drift", tn(aid), "Enrolled account was moved to an unregistered OU",
                      "Account has Control Tower baseline stack instances but now sits in %s." % tn(p),
                      "Move it back to a registered OU (or register the OU) and update the account.", ["ct_drift", "ct_register_ou"])
    coverage.append({"Layer": "Structural integrity (OUs, SCPs, shared accounts, trusted access)", "Checked": "6 checks",
                     "In sync": "-", "Drifted": struct, "Unknown / not checking": "-", "Method": "Assessment checks (this script)"})

    # 5) CloudFormation drift
    ic, stale = Counter(), []
    for ss in d.get("stacksets") or []:
        dd = (ss.get("Detail") or {}).get("StackSetDriftDetectionDetails") or {}
        last = dd.get("LastDriftCheckTimestamp")
        for i in ss.get("Instances", []):
            ic[i.get("DriftStatus") or "NOT_CHECKED"] += 1
        nd = sum(1 for i in ss.get("Instances", []) if i.get("DriftStatus") == "DRIFTED")
        if nd or dd.get("DriftStatus") == "DRIFTED":
            add("StackSet", ss["StackSetName"], "DRIFTED", "%d drifted instance(s)" % nd, "CloudFormation drift detection", short_date(last))
        age = days_since(last)
        if ss["StackSetName"].startswith("AWSControlTower") and (age is None or age > 30):
            stale.append(ss["StackSetName"])
    if d.get("stacksets"):
        coverage.append({"Layer": "StackSet instances", "Checked": sum(ic.values()), "In sync": ic["IN_SYNC"], "Drifted": ic["DRIFTED"],
                         "Unknown / not checking": ic["NOT_CHECKED"] + ic["UNKNOWN"], "Method": "CloudFormation drift detection (on demand)"})
    if stale:
        F.add("LOW", "Drift", "%d Control Tower StackSets" % len(stale), "StackSet drift results are older than 30 days or missing",
              ", ".join(stale[:10]), "Re-run this assessment with --run-drift-detection, or schedule StackSet drift detection.",
              ["cfn_ss_drift"])
    sc = Counter()
    for s in d.get("stacks") or []:
        stt = (s.get("DriftInformation") or {}).get("StackDriftStatus") or "NOT_CHECKED"
        sc[stt] += 1
        if stt == "DRIFTED":
            add("Stack (mgmt)", s["StackName"], "DRIFTED", "", "CloudFormation drift detection",
                short_date((s.get("DriftInformation") or {}).get("LastCheckTimestamp")))
    if d.get("stacks"):
        coverage.append({"Layer": "Stacks in management account (home Region)", "Checked": sum(sc.values()), "In sync": sc["IN_SYNC"],
                         "Drifted": sc["DRIFTED"], "Unknown / not checking": sc["NOT_CHECKED"] + sc["UNKNOWN"],
                         "Method": "CloudFormation drift detection (on demand)"})

    # 6) out-of-band changes from CloudTrail
    dr = d.get("drift") or {}
    ct_pol_ids = {p["Id"] for p in cx["policies"] if p["Name"].startswith("aws-guardrails-")} | {"p-FullAWSAccess"}
    trail_names = {t.get("Name") for t in (d.get("org_services") or {}).get("trails") or [] if t.get("IsOrganizationTrail")}
    req_sps = {"controltower.amazonaws.com", "sso.amazonaws.com", "cloudtrail.amazonaws.com", "config.amazonaws.com",
               "member.org.stacksets.cloudformation.amazonaws.com", "stacksets.cloudformation.amazonaws.com"}
    pol_name = {p["Id"]: p["Name"] for p in cx["policies"]}
    oob = []
    for e in dr.get("events", []):
        rq = e.get("request") or {}
        n = e["event"]
        rel = False
        if n in ("DetachPolicy", "UpdatePolicy", "DeletePolicy"):
            rel = rq.get("policyId") in ct_pol_ids
        elif n in ("MoveAccount", "RemoveAccountFromOrganization", "DisablePolicyType"):
            rel = True
        elif n in ("DeleteOrganizationalUnit", "UpdateOrganizationalUnit"):
            rel = rq.get("organizationalUnitId") in reg or rq.get("organizationalUnitId") not in ous
        elif n == "DisableAWSServiceAccess":
            rel = rq.get("servicePrincipal") in req_sps
        elif e.get("source") == "iam.amazonaws.com":
            rel = bool(CT_ACTOR_RX.search(str(rq.get("roleName", ""))) or rq.get("roleName") in CT_REQUIRED_ROLES)
        elif e.get("source") == "cloudtrail.amazonaws.com":
            nm = str(rq.get("name") or rq.get("trailName") or "")
            rel = "controltower" in nm.lower() or nm.split("/")[-1] in trail_names
        elif e.get("source") == "cloudformation.amazonaws.com":
            rel = str(rq.get("stackSetName", "")).startswith("AWSControlTower")
        if not rel:
            continue
        actor = e.get("actor") or ""
        who = ("Control Tower / AWS service" if CT_ACTOR_RX.search(actor) or e.get("invokedBy") in AWS_SERVICE_INVOKERS or e.get("type") == "AWSService"
               else "Automation (CfCT/AFT/LZA)" if AUTOMATION_RX.search(actor) else "Out-of-band (human / other)")
        if rq.get("policyId"):
            target = pol_name.get(rq["policyId"], rq["policyId"]) + ((" \u2190 " + tn(rq["targetId"])) if rq.get("targetId") else "")
        elif rq.get("accountId"):
            target = tn(rq["accountId"]) + ((" \u2192 " + tn(rq["destinationParentId"])) if rq.get("destinationParentId") else "")
        else:
            t0 = rq.get("organizationalUnitId") or rq.get("roleName") or rq.get("stackSetName") or rq.get("name") or rq.get("servicePrincipal") or ""
            target = tn(t0) if t0 else ""
        row = {"Time (UTC)": (e.get("time") or "")[:19].replace("T", " "), "Event": n, "Target": target,
               "Detail": _trunc(json.dumps(rq), 160), "Actor": actor, "Actor class": who, "Source IP": e.get("sourceIP", ""),
               "Result": ("FAILED: " + e["error"]) if e.get("error") else "succeeded", "Region": e.get("region")}
        oob.append(row)
    oob.sort(key=lambda r: r["Time (UTC)"], reverse=True)
    table("drift_events", "Changes to Control Tower-managed resources (CloudTrail, last %s days)" % dr.get("lookback_days", 90), oob,
          ["Time (UTC)", "Event", "Target", "Actor class", "Actor", "Result", "Source IP", "Region", "Detail"])
    bad = [r for r in oob if r["Actor class"] == "Out-of-band (human / other)"]
    for ev, rows in sorted(defaultdict(list, {k: [r for r in bad if r["Event"] == k] for k in {r["Event"] for r in bad}}).items()):
        ok = [r for r in rows if r["Result"] == "succeeded"]
        sev = ("HIGH" if ev in HIGH_DRIFT_EVENTS else "MEDIUM") if ok else "LOW"
        F.add(sev, "Drift", "%s x%d" % (ev, len(rows)),
              "Out-of-band %s on Control Tower-managed resources%s" % (ev, "" if ok else " (attempted, failed)"),
              "; ".join("%s by %s on %s" % (r["Time (UTC)"], r["Actor"].split("/")[-1] or r["Actor"], r["Target"]) for r in rows[:6]),
              "Confirm the change was authorised. Changes made outside Control Tower cause drift; reverse them or reset the "
              "affected landing zone / OU / control, and restrict who can perform these actions in the management account.",
              ["ct_drift", "ct_orgs_guidance", "trail_lookup"])
    coverage.append({"Layer": "Out-of-band changes (CloudTrail %s days)" % dr.get("lookback_days", 90),
                     "Checked": len(oob), "In sync": len(oob) - len(bad), "Drifted": len(bad), "Unknown / not checking": "-",
                     "Method": "CloudTrail LookupEvents" if dr.get("events") is not None and d.get("drift") else "not run"})

    det = dr.get("detection") or {}
    table("drift_detection_runs", "Drift detection runs started by this assessment",
          [dict(Target="StackSet " + x["StackSet"], **{k: v for k, v in x.items() if k != "StackSet"}) for x in det.get("stacksets", [])] +
          [dict(Target="Stack " + x["Stack"], **{k: v for k, v in x.items() if k != "Stack"}) for x in det.get("stacks", [])],
          ["Target", "Status", "OperationId", "Note"])
    table("drift_resources", "Resource-level drift (from drift detection)", det.get("resource_drifts", []),
          ["Source", "Account", "Region", "Resource", "Type", "Physical id", "Drift", "Differences"])
    order = {"DRIFTED": 0, "POSSIBLE DRIFT": 1, "UNKNOWN": 2, "NOT_CHECKING": 3}
    register.sort(key=lambda r: (order.get(r["Drift status"], 9), r["Layer"]))
    table("drift_register", "Drift register (everything not in sync)", register,
          ["Layer", "Resource", "Drift status", "Drift type / detail", "Detected by", "Last checked", "Note"])
    table("drift_coverage", "Drift coverage by layer", coverage,
          ["Layer", "Checked", "In sync", "Drifted", "Unknown / not checking", "Method"])
    drifted_ous = {id_from_arn(eb.get("targetIdentifier", "")) for eb in d.get("enabled_baselines") or []
                   if bl_drift(eb) == "DRIFTED"}
    drifted_ous |= {c.get("_ou_id") for c in d.get("enabled_controls") or [] if (c.get("driftStatusSummary") or {}).get("driftStatus") == "DRIFTED"}
    return {"drifted_items": sum(1 for r in register if r["Drift status"] == "DRIFTED"),
            "possible": sum(1 for r in register if r["Drift status"] == "POSSIBLE DRIFT"),
            "oob_changes": len(bad), "drifted_ous": drifted_ous, "detection_ran": bool(det)}


def render_drift(d, T, stats):
    ds = stats.get("drift") or {}
    dr = d.get("drift") or {}
    tiles = [("Drifted items", ds.get("drifted_items", 0)), ("Possible drift", ds.get("possible", 0)),
             ("Out-of-band changes (%sd)" % dr.get("lookback_days", 90), ds.get("oob_changes", 0)),
             ("Landing zone", stats.get("lz_drift") or "n/a")]
    o = ["<div class='scorecards'>"]
    for k, v in tiles:
        bad = (isinstance(v, int) and v > 0) or v == "DRIFTED"
        o.append("<div class='score'><div class='k'>%s</div><div class='v' style='color:%s'>%s</div></div>" % (
            E(k), "var(--high)" if bad else "var(--ok)", E(str(v))))
    o.append("</div>")
    if not ds.get("detection_ran"):
        o.append("<p class='note'>CloudFormation drift results come from the last drift detection run (if any). For fresh, "
                 "resource-level results re-run with <code>--run-drift-detection</code>. This starts drift-detection operations on "
                 "the Control Tower StackSets and management-account stacks; it does not change resources, but avoid running it "
                 "while Control Tower operations are in progress.</p>")
    o.append(sub("Drift coverage by layer", html_table("drift_coverage", T.get("drift_coverage")), open_=True))
    o.append(sub("Drift register (everything not in sync)", html_table("drift_register", T.get("drift_register")), open_=True))
    o.append(sub("Changes to Control Tower-managed resources (CloudTrail)", html_table(
        "drift_events", T.get("drift_events"), "Actor class 'Out-of-band' = not Control Tower, an AWS service, or CfCT/AFT/LZA automation")))
    if ds.get("detection_ran"):
        o.append(sub("Drift detection runs", html_table("drift_detection_runs", T.get("drift_detection_runs"))))
        o.append(sub("Resource-level drift", html_table("drift_resources", T.get("drift_resources")), open_=True))
    return "".join(o)


# --------------------------------------------------------------------------------------
# Management-account operational health: security service coverage per Region, Account Factory,
# control operations, Identity Center provisioning, governance pipelines, org policy types,
# IAM Access Analyzer findings. All read-only, management account only.
# --------------------------------------------------------------------------------------
GOV_PIPELINE_RX = re.compile(r"custom-control-tower|customcontroltower|^aft-|awsaccelerator", re.I)


def collect_ops_health(ctx, d, args):
    log("Collecting security-service coverage, Account Factory, control operations, Identity Center provisioning ...")
    o = {}
    manifest = (d.get("landing_zone") or {}).get("manifest") or {}
    regions = manifest.get("governedRegions") or [ctx.home]
    o["regions"] = regions

    # 1) GuardDuty / Security Hub delegated admin per governed Region (callable from the management account)
    def per_region(r):
        gd = ctx.paginate("guardduty", "list_organization_admin_accounts", "AdminAccounts", region=r, quiet=WL_QUIET)
        sh = ctx.paginate("securityhub", "list_organization_admin_accounts", "AdminAccounts", region=r, quiet=WL_QUIET)
        return {"region": r,
                "guardduty": [{"account": a.get("AdminAccountId"), "status": a.get("AdminStatus")} for a in gd],
                "securityhub": [{"account": a.get("AccountId"), "status": a.get("Status")} for a in sh]}
    o["security_services"] = ctx.pmap(per_region, regions, workers=min(6, len(regions)))

    # 2) Account Factory provisioned products (Service Catalog, home Region)
    pps, params = [], {"AccessLevelFilter": {"Key": "Account", "Value": "self"}, "PageSize": 100}
    try:
        c = ctx.client("servicecatalog")
        while True:
            resp = c.search_provisioned_products(**params)
            pps += resp.get("ProvisionedProducts", [])
            if not resp.get("NextPageToken"):
                break
            params["PageToken"] = resp["NextPageToken"]
    except Exception as e:  # noqa: BLE001
        ctx._record("servicecatalog.search_provisioned_products", e, ())
    o["provisioned_products"] = [{k: p.get(k) for k in ("Name", "Id", "Type", "Status", "StatusMessage", "CreatedTime",
                                                         "ProductName", "ProvisioningArtifactName", "PhysicalId")} for p in pps]

    # 3) Control Tower control operations (most recent first; capped)
    ops = []
    if d.get("landing_zone"):
        ops = ctx.paginate("controltower", "list_control_operations", "controlOperations",
                           quiet=("ValidationException",), PaginationConfig={"MaxItems": 500})
    o["control_operations"] = ops

    # 4) Identity Center provisioning health
    sso = d.get("identity_center") or {}
    inst = (sso.get("instances") or [{}])[0] if sso.get("instances") else None
    ps_status = {"failed_provisioning": [], "failed_assignments": [], "outdated": []}
    if inst:
        arn = inst["InstanceArn"]
        for x in ctx.paginate("sso-admin", "list_permission_set_provisioning_status", "PermissionSetsProvisioningStatus",
                              InstanceArn=arn, Filter={"Status": "FAILED"}):
            det = (ctx.call("sso-admin", "describe_permission_set_provisioning_status", InstanceArn=arn,
                            ProvisionPermissionSetRequestId=x["RequestId"]) or {}).get("PermissionSetProvisioningStatus", {})
            ps_status["failed_provisioning"].append({"RequestId": x["RequestId"], "Created": x.get("CreatedDate"),
                                                     "Account": det.get("AccountId"), "PermissionSetArn": det.get("PermissionSetArn"),
                                                     "Reason": det.get("FailureReason")})
        for x in ctx.paginate("sso-admin", "list_account_assignment_creation_status", "AccountAssignmentsCreationStatus",
                              InstanceArn=arn, Filter={"Status": "FAILED"}):
            ps_status["failed_assignments"].append({"RequestId": x.get("RequestId"), "Created": x.get("CreatedDate")})
        for p in sso.get("permission_sets", []):
            if not p.get("PermissionSetArn"):
                continue
            acc = ctx.paginate("sso-admin", "list_accounts_for_provisioned_permission_set", "AccountIds", InstanceArn=arn,
                               PermissionSetArn=p["PermissionSetArn"], ProvisioningStatus="LATEST_PERMISSION_SET_NOT_PROVISIONED")
            if acc:
                ps_status["outdated"].append({"PermissionSet": p.get("Name"), "PermissionSetArn": p["PermissionSetArn"], "Accounts": acc})
    o["sso_provisioning"] = ps_status

    # 5) Governance pipelines (CfCT / AFT / LZA) in the home Region
    pipes = []
    for pl in ctx.paginate("codepipeline", "list_pipelines", "pipelines", quiet=WL_QUIET):
        if GOV_PIPELINE_RX.search(pl["name"]):
            ex = (ctx.call("codepipeline", "list_pipeline_executions", pipelineName=pl["name"], maxResults=5) or {}).get("pipelineExecutionSummaries", [])
            pipes.append({"name": pl["name"], "executions": [{"status": e.get("status"), "start": e.get("startTime"),
                                                               "updated": e.get("lastUpdateTime")} for e in ex]})
    o["pipelines"] = pipes

    # 7) IAM Access Analyzer findings for analyzers in the management account (home Region)
    aa = []
    for an in (d.get("org_services") or {}).get("access_analyzers") or []:
        if an.get("status") not in (None, "ACTIVE"):
            continue
        fs = ctx.paginate("accessanalyzer", "list_findings_v2", "findings", analyzerArn=an["arn"],
                          filter={"status": {"eq": ["ACTIVE"]}}, PaginationConfig={"MaxItems": 1000})
        aa.append({"analyzer": an.get("name"), "type": an.get("type"), "arn": an.get("arn"),
                   "findings": [{k: f.get(k) for k in ("id", "resource", "resourceType", "resourceOwnerAccount", "findingType", "updatedAt")} for f in fs]})
    o["access_analyzer"] = aa
    d["ops_health"] = o


def analyze_ops_health(d, F, table, cx):
    o = d.get("ops_health")
    if not o:
        return {}
    tn = cx["target_name"]
    audit = cx["audit_acct"]
    mgmt = cx["mgmt"]

    # 1) security services per Region
    rows, gd_missing, sh_missing, gd_admins, sh_admins = [], [], [], set(), set()
    for r in o.get("security_services", []):
        g = ", ".join("%s (%s)" % (tn(a["account"]), a["status"]) for a in r["guardduty"]) or "none"
        s = ", ".join("%s (%s)" % (tn(a["account"]), a["status"]) for a in r["securityhub"]) or "none"
        rows.append({"Region": r["region"], "GuardDuty delegated admin": g, "Security Hub delegated admin": s})
        if not r["guardduty"]:
            gd_missing.append(r["region"])
        if not r["securityhub"]:
            sh_missing.append(r["region"])
        gd_admins |= {a["account"] for a in r["guardduty"]}
        sh_admins |= {a["account"] for a in r["securityhub"]}
    table("security_services_regions", "GuardDuty and Security Hub delegated administrator per governed Region", rows,
          ["Region", "GuardDuty delegated admin", "Security Hub delegated admin"])
    for name, missing, admins, url in (("GuardDuty", gd_missing, gd_admins, "gd_org"), ("Security Hub", sh_missing, sh_admins, "sh_org")):
        if missing and len(missing) < len(rows):
            F.add("MEDIUM", "Org Services", name, "%s delegated administrator missing in %d governed Region(s)" % (name, len(missing)),
                  ", ".join(missing), "Register the same delegated administrator in every governed Region and enable "
                                     "organization auto-enable from that account.", [url, "sra"])
        if len(admins) > 1:
            F.add("MEDIUM", "Org Services", name, "%s has different delegated administrators across Regions" % name,
                  ", ".join(tn(a) for a in admins), "Use one security tooling account (normally Audit) in all Regions.", [url])
        if mgmt in admins:
            F.add("HIGH", "Org Services", name, "%s is administered from the management account" % name, "",
                  "Delegate administration to the Audit account; avoid running security tooling from the management account.",
                  [url, "org_mgmt_bp"])
    if rows:
        F.add("INFO", "Org Services", "auto-enable", "Organization auto-enable settings must be verified from the delegated administrator",
              "GuardDuty/Security Hub auto-enable and member coverage are only readable from the delegated admin account (%s)." % (
                  tn(audit) if audit else "Audit"),
              "Confirm in that account that auto-enable is ON for new and existing accounts in every governed Region.", ["gd_org", "sh_org"])

    # 2) Account Factory
    pps = [p for p in o.get("provisioned_products", []) if p.get("Type") == "CONTROL_TOWER_ACCOUNT"
           or "Account Factory" in str(p.get("ProductName", ""))]
    table("account_factory", "Account Factory provisioned products (Service Catalog)",
          [{"Name": p["Name"], "Status": p["Status"], "Message": _trunc(p.get("StatusMessage") or "", 200),
            "Version": p.get("ProvisioningArtifactName"), "Created": short_date(p.get("CreatedTime")), "Id": p["Id"]} for p in pps],
          ["Name", "Status", "Message", "Version", "Created", "Id"])
    bad = [p for p in pps if p.get("Status") in ("TAINTED", "ERROR")]
    if bad:
        F.add("HIGH", "Accounts", "%d provisioned products" % len(bad), "Account Factory provisioned products are TAINTED or in ERROR",
              "; ".join("%s: %s %s" % (p["Name"], p["Status"], _trunc(p.get("StatusMessage") or "", 90)) for p in bad[:8]),
              "Read the status message, fix the cause, then use Update account (Control Tower console or Service Catalog). "
              "For closed or suspended accounts, terminate the provisioned product before the next landing zone update.",
              ["ct_af_update", "ct_af_external", "ct_troubleshoot"])
    versions = Counter(p.get("ProvisioningArtifactName") for p in pps if p.get("ProvisioningArtifactName"))
    if len(versions) > 1:
        F.add("LOW", "Accounts", "Account Factory", "Accounts were provisioned with different Account Factory product versions",
              ", ".join("%s x%d" % kv for kv in versions.most_common()),
              "After a landing zone update, update accounts so all use the current product version.", ["ct_update_accounts"])

    # 3) control operations: latest operation per (control, target)
    ops = o.get("control_operations", [])
    latest = {}
    for op in sorted(ops, key=lambda x: str(x.get("startTime") or "")):
        latest[(op.get("controlIdentifier"), op.get("targetIdentifier"))] = op
    failed = [op for op in latest.values() if op.get("status") == "FAILED"]
    table("control_operations", "Control Tower control operations (latest per control and target)",
          [{"Started": str(op.get("startTime") or "")[:19].replace("T", " "), "Operation": op.get("operationType"),
            "Status": op.get("status"), "Control": control_short_id(op.get("controlIdentifier")),
            "Target": tn(id_from_arn(op.get("targetIdentifier", ""))), "Message": _trunc(op.get("statusMessage") or "", 200)}
           for op in sorted(latest.values(), key=lambda x: str(x.get("startTime") or ""), reverse=True)],
          ["Started", "Operation", "Status", "Control", "Target", "Message"])
    if failed:
        F.add("MEDIUM", "Controls", "%d control operations" % len(failed), "Control operation failed and was not retried successfully",
              "; ".join("%s %s on %s: %s" % (op.get("operationType"), control_short_id(op.get("controlIdentifier")),
                                             tn(id_from_arn(op.get("targetIdentifier", ""))), _trunc(op.get("statusMessage") or "", 80))
                        for op in failed[:6]),
              "Fix the cause in the status message (often an SCP quota or conflicting SCP) and retry enabling, disabling or "
              "resetting the control.", ["ct_troubleshoot", "ct_controls"])

    # 4) Identity Center provisioning
    sp = o.get("sso_provisioning") or {}
    ps_name = {p.get("PermissionSetArn"): p.get("Name") for p in (d.get("identity_center") or {}).get("permission_sets", [])}
    prow = [{"Issue": "Provisioning failed", "Permission set": ps_name.get(x.get("PermissionSetArn")) or id_from_arn(x.get("PermissionSetArn") or ""),
             "Accounts": tn(x.get("Account") or ""), "Detail": x.get("Reason") or ""} for x in sp.get("failed_provisioning", [])]
    prow += [{"Issue": "Latest version not provisioned", "Permission set": x["PermissionSet"],
              "Accounts": ", ".join(tn(a) for a in x["Accounts"][:10]) + (" ..." if len(x["Accounts"]) > 10 else ""),
              "Detail": "%d account(s)" % len(x["Accounts"])} for x in sp.get("outdated", [])]
    prow += [{"Issue": "Account assignment failed", "Permission set": "", "Accounts": "", "Detail": x.get("RequestId")}
             for x in sp.get("failed_assignments", [])]
    table("sso_provisioning", "IAM Identity Center provisioning issues", prow, ["Issue", "Permission set", "Accounts", "Detail"])
    if sp.get("outdated"):
        F.add("MEDIUM", "Identity Center", "%d permission sets" % len(sp["outdated"]),
              "Permission set changes are not provisioned to all assigned accounts",
              "; ".join("%s (%d accounts)" % (x["PermissionSet"], len(x["Accounts"])) for x in sp["outdated"][:8]),
              "Re-provision the permission sets so every account gets the latest policies (users may otherwise hold stale or "
              "excess permissions).", ["sso_provision", "sso_ps"])
    if sp.get("failed_provisioning") or sp.get("failed_assignments"):
        F.add("MEDIUM", "Identity Center", "provisioning", "Recent Identity Center provisioning or assignment requests failed",
              "%d provisioning, %d assignment failures" % (len(sp.get("failed_provisioning", [])), len(sp.get("failed_assignments", []))),
              "Review the failure reasons (often an SCP or a name conflict with an existing IAM role) and re-provision.",
              ["sso_provision"])

    # 5) governance pipelines
    prow = []
    for p in o.get("pipelines", []):
        ex = p.get("executions") or []
        last = ex[0] if ex else {}
        last_ok = next((e for e in ex if e.get("status") == "Succeeded"), {})
        prow.append({"Pipeline": p["name"], "Last status": last.get("status", "never run"),
                     "Last run": short_date(last.get("start")), "Last success": short_date(last_ok.get("start")) or "-"})
        if last.get("status") in ("Failed", "Stopped"):
            F.add("MEDIUM", "CloudFormation", p["name"], "Governance pipeline's last run %s" % last.get("status").lower(),
                  "Last success: %s" % (short_date(last_ok.get("start")) or "none in last 5 runs"),
                  "Fix the pipeline so customizations (CfCT/AFT/LZA) are actually being applied to new and existing accounts.",
                  ["ct_cfct", "ct_aft"])
    table("gov_pipelines", "Governance pipelines (CfCT / AFT / LZA)", prow, ["Pipeline", "Last status", "Last run", "Last success"])

    # 6) organization policy types
    en = d.get("policy_types_enabled") or {}
    pols = d.get("policies") or []

    def attached(t):
        return [p for p in pols if p["Type"] == t and p.get("Targets")]
    if not attached("AISERVICES_OPT_OUT_POLICY"):
        F.add("LOW", "Org Policies", "Root", "No AI services opt-out policy is attached",
              "Policy type %s." % ("enabled but unused" if en.get("AISERVICES_OPT_OUT_POLICY") == "ENABLED" else "not enabled"),
              "If the customer does not want AWS AI services to store and use content for service improvement, attach an AI "
              "services opt-out policy at the Root.", ["org_ai_optout"])
    if not attached("DECLARATIVE_POLICY_EC2"):
        F.add("LOW", "Org Policies", "Root", "No EC2 declarative policy is attached",
              "Declarative policies enforce settings such as VPC, AMI and snapshot block public access, IMDS defaults and serial "
              "console access organization-wide, even for new accounts.",
              "Evaluate an EC2 declarative policy (or the equivalent Control Tower declarative-policy controls).", ["org_declarative"])
    if not attached("TAG_POLICY"):
        F.add("INFO", "Org Policies", "Root", "No tag policy is attached", "",
              "Consider a tag policy for cost allocation and ownership tags.", ["org_tag_policy"])
    if not attached("BACKUP_POLICY") and not ((cx["manifest"].get("backup") or {}).get("enabled")):
        F.add("LOW", "Org Policies", "Root", "No organization backup policy and no Control Tower backup integration", "",
              "Define backup policies centrally (or enable the Control Tower AWS Backup integration).", ["ct_backup"])

    # 7) IAM Access Analyzer findings
    arows, ext, unused = [], 0, 0
    for a in o.get("access_analyzer", []):
        for f in a["findings"]:
            ft = f.get("findingType") or "ExternalAccess"
            if ft.startswith("Unused"):
                unused += 1
            else:
                ext += 1
            arows.append({"Analyzer": a["analyzer"], "Analyzer type": a["type"], "Finding type": ft,
                          "Resource type": f.get("resourceType"), "Resource": f.get("resource"),
                          "Owner account": tn(f.get("resourceOwnerAccount") or ""), "Updated": short_date(f.get("updatedAt"))})
    table("access_analyzer_findings", "IAM Access Analyzer active findings (analyzers in the management account)", arows,
          ["Finding type", "Resource type", "Resource", "Owner account", "Analyzer", "Analyzer type", "Updated"])
    if ext:
        F.add("HIGH", "IAM", "%d findings" % ext, "Active IAM Access Analyzer external/public access findings",
              "Counted from analyzers in the management account (home Region).",
              "Review each finding; remove unintended access or archive findings that are intended.", ["aa_review", "aa_remediate"])
    if unused:
        F.add("LOW", "IAM", "%d findings" % unused, "Active IAM Access Analyzer unused-access findings", "",
              "Remove unused roles, keys, passwords and permissions flagged by the analyzer.", ["aa_review", "aa_remediate"])
    if not o.get("access_analyzer"):
        F.add("INFO", "IAM", "Access Analyzer", "No Access Analyzer findings readable from the management account",
              "No analyzer exists in the home Region of the management account; organization analyzers normally live in the "
              "delegated administrator account.", "Review findings in the delegated administrator account.", ["aa_review"])
    return {"af_bad": len(bad), "ctl_ops_failed": len(failed), "sso_outdated": len(sp.get("outdated", [])),
            "aa_external": ext, "pipelines": len(o.get("pipelines", []))}


def render_ops_health(T):
    o = sub("Security services: delegated administrator per governed Region", html_table("security_services_regions", T.get("security_services_regions")), open_=True)
    o += sub("Account Factory provisioned products", html_table("account_factory", T.get("account_factory")))
    o += sub("Control operations", html_table("control_operations", T.get("control_operations")))
    o += sub("IAM Identity Center provisioning issues", html_table("sso_provisioning", T.get("sso_provisioning")))
    o += sub("Governance pipelines (CfCT / AFT / LZA)", html_table("gov_pipelines", T.get("gov_pipelines")))
    o += sub("IAM Access Analyzer active findings", html_table("access_analyzer_findings", T.get("access_analyzer_findings")))
    return o


# --------------------------------------------------------------------------------------
# Lifecycle & upgrade: version currency, auto-enrollment, upgrade readiness (blockers),
# post-update completeness (Region coverage), control catalog recommendations, lifecycle alerts
# --------------------------------------------------------------------------------------
LZ_RELEASES = {"4.0": "2025-11-17", "3.3": "2023-12-12", "3.2": "2023-06-09", "3.1": "2023-02-09", "3.0": "2022-07-26",
               "2.9": "2022-04-22", "2.8": "2022-02-10", "2.7": "2021-04-08"}
SEV_ORDER_CAT = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def collect_lifecycle(ctx, d, args):
    if not d.get("landing_zone"):
        d["lifecycle"] = {}
        return
    rules = ctx.paginate("events", "list_rules", "Rules", quiet=WL_QUIET)
    d["lifecycle"] = {"event_rules": [{"Name": r.get("Name"), "State": r.get("State"), "EventPattern": r.get("EventPattern") or "",
                                       "ManagedBy": r.get("ManagedBy", "")} for r in rules]}


def analyze_lifecycle(d, F, table, cx):
    lz = cx["lz"]
    if not lz:
        return {}
    tn = cx["target_name"]
    manifest = cx["manifest"]
    ver, latest = lz.get("version") or "0", lz.get("latestAvailableVersion") or ""
    vt = version_tuple(ver)
    rows = []

    def item(area, check, status, evidence, why):
        rows.append({"Area": area, "Check": check, "Status": status, "Evidence": evidence, "Why it matters": why})

    # --- version currency
    rel = LZ_RELEASES.get(ver)
    age = days_since(rel + "T00:00:00+00:00") if rel else None
    item("Version", "Landing zone version", "PASS" if not latest or vt >= version_tuple(latest) else "FAIL",
         "v%s (released %s)%s" % (ver, rel or "?", "; latest %s" % latest if latest else ""),
         "Updates deliver fixes and new baselines; accounts must be updated after the landing zone.")
    if vt < (3, 0):
        F.add("HIGH", "Landing Zone", "v%s" % ver, "Landing zone runs a legacy version (< 3.0)",
              "Released %s." % (rel or "before 2022"), "Plan an upgrade path to the current version; legacy versions lack the "
              "organization CloudTrail model, landing zone APIs and version selection.", ["ct_config_updates", "ct_update"])
    elif vt < (3, 1):
        F.add("MEDIUM", "Landing Zone", "v%s" % ver, "Landing zone version predates version selection and auto-enrollment (3.1+)",
              "", "Update to 3.1 or later to unlock in-place repair on the current version, version selection and account "
                  "auto-enrollment.", ["ct_config_updates", "ct_auto_enroll"])

    # --- auto-enrollment (remediationTypes)
    rt = lz.get("remediationTypes") or []
    auto = "INHERITANCE_DRIFT" in rt
    item("Settings", "Automatic account enrollment (remediationTypes = INHERITANCE_DRIFT)",
         "PASS" if auto else ("N/A" if vt < (3, 1) else "WARN"), ", ".join(rt) or "not enabled",
         "Accounts moved into or between registered OUs are enrolled automatically instead of creating inheritance drift.")
    if not auto and vt >= (3, 1):
        F.add("LOW", "Landing Zone", "remediationTypes", "Automatic account enrollment (auto-enrollment) is not enabled",
              "remediationTypes is empty, so moving accounts between OUs creates inheritance drift that must be fixed manually.",
              "Enable auto-enrollment in landing zone settings (UpdateLandingZone with remediationTypes INHERITANCE_DRIFT). "
              "It is not retroactive: existing inheritance drift still has to be resolved.", ["ct_auto_enroll", "ct_configure_auto"])

    # --- upgrade readiness (blockers)
    blockers = []
    st = lz.get("status")
    if st == "PROCESSING":
        item("Readiness", "No landing zone operation in progress", "FAIL", "status PROCESSING", "Updates cannot start while an operation runs.")
        blockers.append("landing zone operation in progress")
    else:
        item("Readiness", "No landing zone operation in progress", "PASS" if st in ("ACTIVE", None) else "FAIL", st or "-",
             "Updates cannot start while an operation runs or after a failed one.")
        if st not in ("ACTIVE", None):
            blockers.append("landing zone status %s" % st)
    drift = (lz.get("driftStatus") or {}).get("status")
    item("Readiness", "Landing zone not in drift", "PASS" if drift != "DRIFTED" else "FAIL", drift or "-",
         "Drift must be reset first; Enroll account does not work while the landing zone is drifted.")
    if drift == "DRIFTED":
        blockers.append("landing zone drift")
    bad_states = [a for a in cx["accounts"] if (a.get("State") or a.get("Status")) in ("SUSPENDED", "PENDING_CLOSURE", "CLOSED")]
    pp_names = {p.get("Name") for p in ((d.get("ops_health") or {}).get("provisioned_products") or [])}
    closed_with_ct = [a for a in bad_states if a["Id"] in cx["baseline_instance_accts"] or a.get("Name") in pp_names]
    item("Readiness", "No closed/suspended accounts still managed by Control Tower", "PASS" if not closed_with_ct else "FAIL",
         ", ".join(tn(a["Id"]) for a in closed_with_ct) or "none",
         "Provisioned products for closed or suspended accounts must be removed before a landing zone update.")
    if closed_with_ct:
        blockers.append("%d closed/suspended account(s) still managed" % len(closed_with_ct))
        F.add("HIGH", "Landing Zone", "%d accounts" % len(closed_with_ct),
              "Closed or suspended accounts are still managed by Control Tower (landing zone update blocker)",
              ", ".join(tn(a["Id"]) for a in closed_with_ct),
              "Terminate their Account Factory provisioned products (and clean up orphaned StackSet instances) before updating "
              "the landing zone.", ["ct_troubleshoot", "ct_af_external"])
    tainted = [p for p in ((d.get("ops_health") or {}).get("provisioned_products") or []) if p.get("Status") in ("TAINTED", "ERROR")]
    item("Readiness", "No TAINTED / ERROR Account Factory products", "PASS" if not tainted else "FAIL",
         "%d product(s)" % len(tainted), "Tainted products fail account and blueprint updates.")
    if tainted:
        blockers.append("%d tainted Account Factory product(s)" % len(tainted))
    running = [s["StackSetName"] for s in d.get("stacksets") or [] if s["StackSetName"].startswith("AWSControlTower")
               and any(o.get("Status") in ("RUNNING", "QUEUED", "STOPPING") for o in s.get("RecentOperations") or [])]
    item("Readiness", "No Control Tower StackSet operations running", "PASS" if not running else "WARN",
         ", ".join(running) or "none", "Concurrent StackSet operations cause update failures.")
    roles = {r["RoleName"]: r for r in ((d.get("iam") or {}).get("auth") or {}).get("RoleDetailList", [])}
    missing_roles = [r for r in CT_REQUIRED_ROLES if r not in roles and not (r.endswith("Organizations") and vt >= (4, 0))]
    item("Readiness", "Control Tower service roles present", "PASS" if not missing_roles or not roles else "FAIL",
         ", ".join(missing_roles) or ("all present" if roles else "IAM not readable"), "Updates assume these roles.")
    if missing_roles and roles:
        blockers.append("missing service roles")
    if latest and version_tuple(latest) >= (4, 0) > vt:
        ctr = roles.get("AWSControlTowerCloudTrailRole")
        ok = bool(ctr) and any(m.get("PolicyName") == "AWSControlTowerCloudTrailRolePolicy" for m in ctr.get("AttachedManagedPolicies", []))
        item("Readiness", "4.0 prerequisite: CloudTrail role uses AWSControlTowerCloudTrailRolePolicy (managed)",
             "PASS" if ok else ("FAIL" if ctr else "N/A"),
             ("managed: " + (", ".join(m["PolicyName"] for m in ctr.get("AttachedManagedPolicies", [])) or "none") + "; inline: " +
              (", ".join(p.get("PolicyName", "") for p in ctr.get("RolePolicyList", [])) or "none")) if ctr else "role not found",
             "Required before upgrading to 4.0 through the API.")
        if ctr and not ok:
            blockers.append("CloudTrail role not on managed policy (4.0 prerequisite)")
            F.add("MEDIUM", "Landing Zone", "AWSControlTowerCloudTrailRole",
                  "4.0 upgrade prerequisite not met: CloudTrail role still uses the inline policy",
                  "Attach the AWS managed policy AWSControlTowerCloudTrailRolePolicy (replacing the inline policy) before "
                  "upgrading to landing zone 4.0 via the API.",
                  "Update the role, then upgrade; do not disable service integrations (Config, SecurityRoles) during the upgrade.",
                  ["ct_lz4_changes", "ct_lz4"])
    full = [r for r in (cx["registered_ous"]) if sum(1 for p in cx["pol_by_target"].get(r, []) if p["Type"] == "SERVICE_CONTROL_POLICY") >= POLICIES_PER_TARGET_LIMIT]
    item("Readiness", "Registered OUs have a free SCP slot", "PASS" if not full else "WARN", ", ".join(tn(o) for o in full) or "all OK",
         "Control Tower needs SCP capacity on OUs for new or updated preventive controls.")
    blocking = [f["resource"] for f in F.items if f["title"] == "Customer SCP may block Control Tower operations"]
    item("Readiness", "Customer SCPs on registered OUs do not block AWSControlTowerExecution", "PASS" if not blocking else "WARN",
         "; ".join(str(x) for x in blocking[:5]) or "no blocking statements found",
         "Deny statements without a Control Tower role exemption make baseline and control deployments fail.")
    for label in ("Requester Pays is off on the Log Archive logging bucket",
                  "No customer-created AWS Config resources in the Audit and Log Archive accounts"):
        item("Readiness", label, "MANUAL", "not readable from the management account", "Common landing zone update failure cause.")
    if blockers and latest and vt < version_tuple(latest):
        F.add("MEDIUM", "Landing Zone", "upgrade to %s" % latest, "Landing zone update has %d blocker(s)" % len(blockers),
              "; ".join(blockers), "Clear these before starting the update (see the Upgrade readiness table), then update the "
                                   "landing zone and update/re-register accounts and OUs.", ["ct_troubleshoot", "ct_about_updates"])

    # --- post-update completeness: baseline StackSet Region coverage per enrolled account
    gov = set(manifest.get("governedRegions") or [])
    gaps = defaultdict(set)
    for ss in d.get("stacksets") or []:
        if not ss["StackSetName"].startswith("AWSControlTowerBP-BASELINE"):
            continue
        by_acct = defaultdict(set)
        for i in ss.get("Instances", []):
            by_acct[i["Account"]].add(i["Region"])
        regions_seen = set().union(*by_acct.values()) if by_acct else set()
        if len(regions_seen) <= 1:
            continue  # home-Region-only StackSet
        expect = gov or regions_seen
        for a, rs in by_acct.items():
            miss = expect - rs
            if miss:
                gaps[a] |= miss
    item("Completeness", "Enrolled accounts have baseline resources in every governed Region", "PASS" if not gaps else "FAIL",
         "; ".join("%s: %s" % (tn(a), ",".join(sorted(r))) for a, r in list(gaps.items())[:8]) or "all covered",
         "After adding a governed Region, existing accounts must be updated before new detective controls can apply to their OUs.")
    if gaps:
        F.add("MEDIUM", "Accounts", "%d accounts" % len(gaps), "Enrolled accounts are missing baseline resources in governed Region(s)",
              "; ".join("%s: %s" % (tn(a), ", ".join(sorted(r))) for a, r in list(gaps.items())[:10]),
              "Update these accounts (or re-register their OUs) so Control Tower deploys the baseline to every governed Region.",
              ["ct_region_how", "ct_update_accounts"])

    # --- control catalog recommendations and unknown (legacy/deprecated) enabled controls
    cat = d.get("control_catalog") or []
    enabled_ids = set()
    for c in d.get("enabled_controls") or []:
        i = c.get("controlIdentifier") or ""
        enabled_ids |= {i, control_short_id(i)}
    known = set()
    for c in cat:
        known |= {c.get("Arn"), control_short_id(c.get("Arn"))} | set(c.get("Aliases") or [])
    if cat:
        unknown = sorted({control_short_id(c.get("controlIdentifier")) for c in d.get("enabled_controls") or []
                          if control_short_id(c.get("controlIdentifier")) not in known and c.get("controlIdentifier") not in known})
        item("Controls", "All enabled controls exist in the current Control Catalog", "PASS" if not unknown else "WARN",
             ", ".join(unknown[:10]) or "all found", "Controls missing from the catalog are likely legacy or deprecated.")
        if unknown:
            F.add("LOW", "Controls", "%d controls" % len(unknown), "Enabled controls not found in the current Control Catalog",
                  ", ".join(unknown[:15]), "Check the Control Tower release notes for deprecated controls and replace them "
                                          "with their current equivalents.", ["ct_release", "ct_controls"])
        recs = []
        for c in cat:
            ids = {c.get("Arn"), control_short_id(c.get("Arn"))} | set(c.get("Aliases") or [])
            if ids & enabled_ids:
                continue
            if (c.get("Severity") or "").upper() in ("CRITICAL", "HIGH"):
                recs.append(c)
        recs.sort(key=lambda c: (SEV_ORDER_CAT.get((c.get("Severity") or "").upper(), 9), c.get("Name") or ""))
        table("control_recommendations", "Critical/high severity controls not enabled on any OU (Control Catalog)",
              [{"Severity": c.get("Severity"), "Behavior": c.get("Behavior"), "Control": control_short_id(c.get("Arn")),
                "Aliases": ", ".join((c.get("Aliases") or [])[:2]), "Name": c.get("Name"),
                "Implementation": (c.get("Implementation") or {}).get("Type", "")} for c in recs[:300]],
              ["Severity", "Behavior", "Control", "Aliases", "Name", "Implementation"])
        if recs:
            F.add("LOW", "Controls", "%d controls" % len(recs), "Critical/high severity controls from the Control Catalog are not enabled anywhere",
                  "Examples: " + "; ".join("%s (%s)" % (c.get("Name"), c.get("Severity")) for c in recs[:5]),
                  "Review the 'Control recommendations' table with the security team and enable the relevant ones on "
                  "top-level OUs (start with detective, then preventive/proactive after testing).", ["ct_controls"])

    # --- lifecycle event alerting
    rules = (d.get("lifecycle") or {}).get("event_rules") or []
    lc = [r for r in rules if "aws.controltower" in (r.get("EventPattern") or "") and r.get("State") == "ENABLED"]
    item("Operations", "EventBridge rule for Control Tower lifecycle events (home Region)", "PASS" if lc else "WARN",
         ", ".join(r["Name"] for r in lc) or "none", "Alerts on CreateManagedAccount / UpdateManagedAccount / control operations.")
    if not lc and d.get("lifecycle") is not None and "event_rules" in (d.get("lifecycle") or {}):
        F.add("LOW", "Landing Zone", "EventBridge", "No alerting on Control Tower lifecycle events",
              "No enabled EventBridge rule in the home Region matches source aws.controltower.",
              "Create a rule for Control Tower lifecycle events (account creation/update, control and OU operations) that "
              "notifies the platform team or triggers automation.", ["ct_lifecycle"])

    table("upgrade_readiness", "Lifecycle, upgrade readiness and completeness checklist", rows,
          ["Area", "Check", "Status", "Evidence", "Why it matters"])
    return {"blockers": len(blockers), "auto_enroll": auto, "region_gaps": len(gaps),
            "fails": sum(1 for r in rows if r["Status"] == "FAIL")}


# --------------------------------------------------------------------------------------
# Governance overview + SCP insights: plain-English SCP explanations, themes, SCPs by OU,
# Region restrictions (allowed/denied per account), encryption enforcement, security services
# --------------------------------------------------------------------------------------
NEG_OPS = ("stringnotequals", "stringnotlike", "stringnotequalsignorecase", "arnnotlike", "arnnotequals")
SECURITY_SERVICES = [
    ("guardduty.amazonaws.com", "Amazon GuardDuty"), ("securityhub.amazonaws.com", "AWS Security Hub"),
    ("access-analyzer.amazonaws.com", "IAM Access Analyzer"), ("config.amazonaws.com", "AWS Config"),
    ("config-multiaccountsetup.amazonaws.com", "AWS Config (multi-account rules/conformance packs)"),
    ("inspector2.amazonaws.com", "Amazon Inspector"), ("macie.amazonaws.com", "Amazon Macie"),
    ("detective.amazonaws.com", "Amazon Detective"), ("fms.amazonaws.com", "AWS Firewall Manager"),
    ("securitylake.amazonaws.com", "Amazon Security Lake"), ("cloudtrail.amazonaws.com", "AWS CloudTrail"),
    ("backup.amazonaws.com", "AWS Backup"), ("sso.amazonaws.com", "IAM Identity Center"),
    ("member.org.stacksets.cloudformation.amazonaws.com", "CloudFormation StackSets"),
    ("controltower.amazonaws.com", "AWS Control Tower"), ("ipam.amazonaws.com", "VPC IPAM"),
    ("health.amazonaws.com", "AWS Health (organizational view)"), ("ram.amazonaws.com", "AWS RAM"),
]
ENCRYPT_ACTIONS = {"ec2:disableebsencryptionbydefault", "kms:schedulekeydeletion", "kms:disablekey", "kms:deletealias",
                   "kms:putkeypolicy", "s3:putencryptionconfiguration", "rds:modifydbinstance", "kms:deleteimportedkeymaterial"}
THEME_ORDER = ["Control Tower guardrail", "Region restriction", "Encryption at rest", "Encryption in transit",
               "Root user restriction", "MFA enforcement", "Instance hardening (IMDSv2)", "Organization protection",
               "Logging & security tooling protection",
               "IAM / identity protection", "Public access prevention", "Network protection", "Tag enforcement",
               "Billing & account protection", "Service deny-list", "Quarantine (deny all)", "Allow-list", "Full access", "Other"]


def _cval(x):
    if isinstance(x, bool):
        return "true" if x else "false"
    return x if isinstance(x, str) else json.dumps(x) if isinstance(x, (dict, list)) else str(x)


def _cond_items(cond):
    if not isinstance(cond, dict):
        return
    for op, kv in cond.items():
        if isinstance(kv, dict):
            for k, v in kv.items():
                yield op, str(k), [_cval(x) for x in as_list(v)]


def _summ_actions(acts, limit=4):
    by = defaultdict(list)
    for a in acts:
        svc, _, act = a.partition(":")
        by[svc].append(act or "*")
    parts = []
    for svc, al in by.items():
        if "*" in al:
            parts.append("all %s actions" % svc)
        elif len(al) > limit:
            parts.append("%s (%d actions: %s ...)" % (svc, len(al), ", ".join(al[:3])))
        else:
            parts.append("%s:%s" % (svc, ", ".join(al)))
    return ", ".join(parts[:6]) + (" (+%d more services)" % (len(parts) - 6) if len(parts) > 6 else "")


def _short_principals(vals):
    out = []
    for v in vals:
        m = re.search(r":(role|user)/(.+)$", v)
        if m and m.group(2).strip("/") == "*":
            out.append("ALL %ss (%s)" % (m.group(1), v))
        else:
            out.append(m.group(2) if m else ("root user" if v.endswith(":root") else v))
    return ", ".join(out[:5]) + (" +%d" % (len(out) - 5) if len(out) > 5 else "")


def explain_statement(st):
    eff = st.get("Effect")
    acts, nacts = as_list(st.get("Action")), as_list(st.get("NotAction"))
    res = as_list(st.get("Resource"))
    if nacts:
        ap = "everything except " + _summ_actions(nacts)
    elif "*" in acts:
        ap = "all actions"
    else:
        ap = _summ_actions(acts)
    rp = ""
    nres = as_list(st.get("NotResource"))
    if nres:
        rp = " on everything except " + ", ".join(str(r).split(":")[-1][:60] for r in nres[:3]) + (" ..." if len(nres) > 3 else "")
    elif res and "*" not in res:
        rp = " on " + ", ".join(r.split(":")[-1][:60] for r in res[:3]) + (" ..." if len(res) > 3 else "")
    conds = []
    for op, k, vals in _cond_items(st.get("Condition")):
        opl, kl = op.lower(), k.lower()
        neg = any(n in opl for n in NEG_OPS)
        if kl == "aws:requestedregion":
            conds.append(("when the Region is NOT one of %s" if neg else "when the Region is %s") % ", ".join(vals))
        elif kl == "aws:principalarn":
            conds.append(("unless the caller is %s" if neg else "only when the caller is %s") % _short_principals(vals))
        elif kl == "aws:securetransport":
            conds.append("when the request is not over TLS" if str(vals[0]).lower() == "false" else "when over TLS")
        elif "encrypt" in kl or "kms" in kl:
            if opl.startswith("null"):
                conds.append("when %s is missing" % k)
            elif opl.startswith("bool"):
                conds.append("when %s is %s" % (k, vals[0]))
            else:
                conds.append(("unless %s is %s" if neg else "when %s is %s") % (k, ", ".join(vals)))
        elif kl.startswith("aws:principaltag") or kl.startswith("aws:principalorgid") or kl.startswith("aws:principalaccount"):
            conds.append(("unless %s is %s" if neg else "when %s is %s") % (k, ", ".join(vals)))
        elif kl.startswith("aws:requesttag") or kl == "aws:tagkeys":
            tag = k.split("/")[-1]
            if opl.startswith("null"):
                conds.append("when tag %s is missing" % tag)
            else:
                conds.append("when tag %s %s %s" % (tag, "is not" if neg else "is", ", ".join(vals)))
        elif kl == "aws:multifactorauthpresent":
            conds.append("when MFA is %s" % ("not used" if vals and vals[0] == "false" else "used"))
        elif kl in ("aws:sourceip", "aws:sourcevpc", "aws:sourcevpce"):
            conds.append(("when the request comes from outside %s" if "not" in opl else "when the request comes from %s") % ", ".join(vals))
        elif opl.startswith("null"):
            conds.append("when %s is %s" % (k, "missing" if vals and vals[0] == "true" else "present"))
        else:
            conds.append("when %s %s %s" % (k, op, ", ".join(vals)[:80]))
    verb = "Denies" if eff == "Deny" else "Allows"
    return "%s %s%s%s" % (verb, ap, rp, (" \u2014 " + "; ".join(conds)) if conds else "")


def statement_themes(st, ct_managed):
    themes = set()
    eff = st.get("Effect")
    acts = [a.lower() for a in as_list(st.get("Action"))]
    nacts = as_list(st.get("NotAction"))
    keys = {k.lower() for _, k, _ in _cond_items(st.get("Condition"))}
    ctext = json.dumps(st.get("Condition") or {}).lower()
    svcs = {a.split(":")[0] for a in acts}
    if ct_managed:
        themes.add("Control Tower guardrail")
    if eff == "Allow":
        themes.add("Full access" if "*" in acts and not st.get("Condition") else "Allow-list")
        return themes
    if "aws:requestedregion" in keys:
        themes.add("Region restriction")
    if any("encrypt" in k or "kms" in k for k in keys) or set(acts) & ENCRYPT_ACTIONS:
        themes.add("Encryption at rest")
    if "aws:securetransport" in keys:
        themes.add("Encryption in transit")
    if "aws:multifactorauthpresent" in keys:
        themes.add("MFA enforcement")
    if any("metadata" in k for k in keys) or "ec2:modifyinstancemetadataoptions" in acts:
        themes.add("Instance hardening (IMDSv2)")
    if keys & {"aws:sourceip", "aws:sourcevpc", "aws:sourcevpce"}:
        themes.add("Network protection")
    if "aws:principalarn" in keys and ":root" in ctext and "not" not in json.dumps(list((st.get("Condition") or {}).keys())).lower():
        themes.add("Root user restriction")
    if any(a.startswith("organizations:") for a in acts):
        themes.add("Organization protection")
    if svcs & {"cloudtrail", "config", "guardduty", "securityhub", "access-analyzer", "macie2", "detective", "inspector2",
               "logs", "events", "sns", "lambda"} and not nacts and "*" not in acts:
        themes.add("Logging & security tooling protection")
    if "iam" in svcs or "sts" in svcs or "sso" in svcs:
        themes.add("IAM / identity protection")
    if any("publicaccessblock" in a or "public" in a for a in acts) or "s3:putbucketpolicy" in acts:
        themes.add("Public access prevention")
    if any(x in a for a in acts for x in ("internetgateway", "vpc", "route", "peering", "transitgateway", "natgateway")) or "directconnect" in svcs:
        themes.add("Network protection")
    if any(k.startswith("aws:requesttag") or k == "aws:tagkeys" for k in keys):
        themes.add("Tag enforcement")
    if svcs & {"aws-portal", "account", "billing", "payments", "purchase-orders", "invoicing"}:
        themes.add("Billing & account protection")
    if ("*" in acts or nacts) and not st.get("Condition"):
        themes.add("Quarantine (deny all)")
    if not themes - {"Control Tower guardrail"} and acts and all(a.endswith(":*") for a in acts):
        themes.add("Service deny-list")
    if not themes - {"Control Tower guardrail"}:
        themes.add("Other")
    return themes


def region_rule(st):
    """Allowed Regions if the statement is a Region deny (Deny + aws:RequestedRegion in a negative operator)."""
    if st.get("Effect") != "Deny":
        return None
    for op, k, vals in _cond_items(st.get("Condition")):
        if k.lower() == "aws:requestedregion" and any(n in op.lower() for n in NEG_OPS):
            ex = [v for o, kk, vv in _cond_items(st.get("Condition")) if kk.lower() == "aws:principalarn" for v in vv]
            return {"allowed": vals, "exempt_actions": as_list(st.get("NotAction")), "exempt_principals": ex}
    return None


def analyze_insights(d, F, table, cx):
    tn, ous, accounts = cx["target_name"], cx["ous"], cx["accounts"]
    policies = [p for p in d.get("policies") or [] if p["Type"] in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY")]
    matrix = cx["matrix"]
    acc_by_pol = defaultdict(set)
    for r in matrix:
        acc_by_pol[r["Policy Id"]].add(r["Account Id"])
    manifest = cx["manifest"]
    gov = list(manifest.get("governedRegions") or [])
    enabled_regions = sorted(set(((d.get("mgmt_account") or {}).get("enabled_regions")) or []))

    # --- 1) plain-English purpose per policy + themes
    pol_info, purpose_rows, explain_rows = {}, [], []
    for p in sorted(policies, key=lambda x: (x["Type"], x["Name"])):
        a = analyze_policy_doc(p.get("Content"))
        ct = p["Name"].startswith("aws-guardrails-")
        themes, sentences, regions = set(), [], []
        for i, st in enumerate(as_list(a.get("doc", {}).get("Statement"))):
            t = statement_themes(st, ct)
            themes |= t
            sent = explain_statement(st)
            sentences.append(sent)
            rr = region_rule(st)
            if rr:
                regions.append(dict(rr, sid=st.get("Sid", "")))
            explain_rows.append({"Policy": p["Name"], "#": i + 1, "Sid": st.get("Sid", ""), "Plain English": sent,
                                 "Themes": ", ".join(x for x in THEME_ORDER if x in t)})
        pol_info[p["Id"]] = {"themes": themes, "sentences": sentences, "regions": regions, "ct": ct, "name": p["Name"]}
        theme_txt = ", ".join(x for x in THEME_ORDER if x in themes and x != "Control Tower guardrail")
        notes = []
        if ct:
            notes.append("Control Tower managed: do not edit or detach (causes drift)")
        if not p.get("Targets"):
            notes.append("not attached to anything")
        if any(re.search(r"=(\*|arn:aws:iam::\*:(role/)?\*)$", e) for e in a.get("exemptions", [])):
            notes.append("exempts ALL principals/roles: deny has no effect")
        if "Quarantine (deny all)" in themes:
            notes.append("blocks everything: only for suspended/quarantine OUs")
        if "Allow-list" in themes:
            notes.append("allow-list: services not listed are blocked")
        if a.get("minified_len", 0) > 0.9 * SCP_SIZE_LIMIT:
            notes.append("near the 5,120-character size quota")
        purpose_rows.append({"Policy": p["Name"], "Type": "SCP" if p["Type"] == "SERVICE_CONTROL_POLICY" else "RCP",
                             "Managed by": "Control Tower" if ct else ("AWS" if p.get("AwsManaged") else "Customer"),
                             "What it does": theme_txt or "-",
                             "Summary": " | ".join(sentences[:3]) + (" | (+%d more statements)" % (len(sentences) - 3) if len(sentences) > 3 else ""),
                             "Attached to": "; ".join(tn(t["TargetId"]) for t in p.get("Targets", [])) or "not attached",
                             "Accounts affected": len(acc_by_pol.get(p["Id"], ())), "Notes": "; ".join(notes) or "-"})
    table("scp_purpose", "What each SCP / RCP does (plain English)", purpose_rows,
          ["Policy", "Type", "Managed by", "What it does", "Attached to", "Accounts affected", "Notes", "Summary"])
    table("scp_explained", "Every statement explained", explain_rows, ["Policy", "#", "Sid", "Plain English", "Themes"])

    # --- 2) SCPs by OU (direct + inherited) with notes
    pbt = cx["pol_by_target"]
    root_ids = cx["root_ids"]

    def chain_ou(oid):
        out, p = [], oid
        while p:
            out.append(p)
            p = ous[p]["ParentId"] if p in ous else None
        return list(reversed(out))

    targets = [r for r in root_ids] + sorted(ous, key=lambda o: ous[o]["Path"])
    by_ou = []
    for tid in targets:
        ch = chain_ou(tid)
        direct = [p for p in pbt.get(tid, []) if p["Type"] == "SERVICE_CONTROL_POLICY"]
        inherited = [(lvl, p) for lvl in ch[:-1] for p in pbt.get(lvl, []) if p["Type"] == "SERVICE_CONTROL_POLICY"]
        th = set()
        for p in direct + [p for _, p in inherited]:
            th |= (pol_info.get(p["Id"]) or {}).get("themes", set())
        notes = []
        if not any("Full access" in (pol_info.get(p["Id"]) or {}).get("themes", ()) or "Allow-list" in (pol_info.get(p["Id"]) or {}).get("themes", ()) for p in direct):
            notes.append("no Allow SCP at this level")
        if "Quarantine (deny all)" in th:
            notes.append("deny-all in effect")
        if tid in ous and tid not in cx["registered_ous"]:
            notes.append("OU not registered with Control Tower")
        if len(direct) >= POLICIES_PER_TARGET_LIMIT:
            notes.append("SCP quota full (%d/%d)" % (len(direct), POLICIES_PER_TARGET_LIMIT))
        n_acc = sum(1 for a, par in cx["acct_parent"].items() if par == tid)
        by_ou.append({"OU": tn(tid), "Accounts (direct)": n_acc,
                      "SCPs attached here": "; ".join(p["Name"] for p in direct) or "-",
                      "Inherited SCPs": "; ".join("%s (from %s)" % (p["Name"], tn(l)) for l, p in inherited) or "-",
                      "Protections in effect": ", ".join(x for x in THEME_ORDER if x in th and x not in ("Full access", "Allow-list", "Control Tower guardrail")) or "-",
                      "Notes": "; ".join(notes) or "-"})
    for a in accounts:
        direct = [p for p in pbt.get(a["Id"], []) if p["Type"] == "SERVICE_CONTROL_POLICY" and not p.get("AwsManaged")]
        if direct and a["Id"] != cx["mgmt"]:
            by_ou.append({"OU": "Account: " + tn(a["Id"]), "Accounts (direct)": 1, "SCPs attached here": "; ".join(p["Name"] for p in direct),
                          "Inherited SCPs": "(see parent OU)", "Protections in effect": ", ".join(
                              x for x in THEME_ORDER if any(x in (pol_info.get(p["Id"]) or {}).get("themes", ()) for p in direct)),
                          "Notes": "attached directly to an account"})
    table("scp_by_ou", "SCPs by OU: attached, inherited and what they enforce", by_ou,
          ["OU", "Accounts (direct)", "SCPs attached here", "Inherited SCPs", "Protections in effect", "Notes"])

    # --- 3) Region restrictions: per policy and effective per account
    reg_rows = []
    for pid, info in pol_info.items():
        for rr in info["regions"]:
            allowed = sorted(set(rr["allowed"]))
            denied = [r for r in enabled_regions if r not in allowed and not any(re.fullmatch(a.replace("*", ".*"), r) for a in allowed)]
            reg_rows.append({"Policy": info["name"], "Sid": rr["sid"], "Allowed Regions": ", ".join(allowed),
                             "Denied Regions (of enabled)": ", ".join(denied) if enabled_regions else "all Regions not listed",
                             "Exempt actions (global services)": _summ_actions(rr["exempt_actions"]) if rr["exempt_actions"] else "-",
                             "Exempt principals": _short_principals(rr["exempt_principals"]) or "-",
                             "Accounts affected": len(acc_by_pol.get(pid, ()))})
            not_gov = [r for r in allowed if gov and "*" not in r and r not in gov]
            if not_gov and cx["lz"]:
                F.add("MEDIUM", "SCP", info["name"], "SCP allows Regions that Control Tower does not govern",
                      "Allowed but not governed: %s" % ", ".join(not_gov),
                      "Govern these Regions in the landing zone (so logging, Config and controls apply) or remove them from the allow list.",
                      ["ct_region_deny", "ct_region_how"])
    table("region_restrictions", "Region restrictions (from SCPs, including the Control Tower Region deny SCP)", reg_rows,
          ["Policy", "Sid", "Allowed Regions", "Denied Regions (of enabled)", "Exempt actions (global services)", "Exempt principals", "Accounts affected"])
    acct_rows = []
    pol_by_id = {p["Id"]: p for p in policies}
    acc_pols = defaultdict(set)
    for r in matrix:
        if r["Policy type"] == "SCP":
            acc_pols[r["Account Id"]].add(r["Policy Id"])
    for a in accounts:
        if a["Id"] == cx["mgmt"]:
            continue
        allowed = None
        srcs = []
        for pid in acc_pols.get(a["Id"], ()):
            for rr in (pol_info.get(pid) or {}).get("regions", []):
                s = set(rr["allowed"])
                allowed = s if allowed is None else allowed & s
                srcs.append(pol_info[pid]["name"])
        acct_rows.append({"Account": tn(a["Id"]), "Effective allowed Regions": ", ".join(sorted(allowed)) if allowed is not None else "all (no Region SCP)",
                          "Denied Regions (of enabled)": (", ".join(r for r in enabled_regions if r not in allowed) if enabled_regions else "all others")
                          if allowed is not None else "-", "From": ", ".join(sorted(set(srcs))) or "-"})
    table("region_by_account", "Effective Region access per account (SCPs)", acct_rows,
          ["Account", "Effective allowed Regions", "Denied Regions (of enabled)", "From"])

    # --- 4) Encryption enforcement: SCP statements + Control Tower controls
    enc_rows = []
    for p in policies:
        info = pol_info[p["Id"]]
        doc = analyze_policy_doc(p.get("Content")).get("doc", {})
        for i, st in enumerate(as_list(doc.get("Statement"))):
            t = statement_themes(st, info["ct"])
            for th in ("Encryption at rest", "Encryption in transit"):
                if th in t:
                    accs = sorted(acc_by_pol.get(p["Id"], ()))
                    enc_rows.append({"Source": "SCP" if p["Type"] == "SERVICE_CONTROL_POLICY" else "RCP", "Policy / control": p["Name"],
                                     "Type": th, "What it enforces": explain_statement(st),
                                     "Applies to": "; ".join(tn(t2["TargetId"]) for t2 in p.get("Targets", [])) or "not attached",
                                     "Accounts affected": len(accs), "Accounts": ", ".join(tn(x) for x in accs[:15]) + (" ..." if len(accs) > 15 else "")})
    subtree = defaultdict(set)
    for aid, par in cx["acct_parent"].items():
        p = par
        while p:
            subtree[p].add(aid)
            p = ous[p]["ParentId"] if p in ous else None
    for c in d.get("enabled_controls") or []:
        info = cx["catalog_info"](c.get("controlIdentifier"))
        if re.search(r"encrypt|kms|tls|ssl|https", info["name"], re.I):
            ou = c.get("_ou_id") or id_from_arn(c.get("targetIdentifier"))
            accs = sorted(subtree.get(ou, ()))
            enc_rows.append({"Source": "Control Tower %s control" % info["behavior"].lower(), "Policy / control": "%s (%s)" % (info["name"], info["id"]),
                             "Type": "Encryption in transit" if re.search(r"tls|ssl|https", info["name"], re.I) else "Encryption at rest",
                             "What it enforces": info["name"], "Applies to": tn(ou), "Accounts affected": len(accs),
                             "Accounts": ", ".join(tn(x) for x in accs[:15]) + (" ..." if len(accs) > 15 else "")})
    table("encryption_controls", "Encryption enforcement (SCPs, RCPs and Control Tower controls) and accounts affected", enc_rows,
          ["Source", "Policy / control", "Type", "What it enforces", "Applies to", "Accounts affected", "Accounts"])
    if cx["lz"] and not any(r["Source"] in ("SCP", "RCP") or "preventive" in r["Source"] or "proactive" in r["Source"] for r in enc_rows):
        F.add("LOW", "SCP", "Organization", "No preventive encryption enforcement found",
              "No SCP/RCP statement or preventive/proactive Control Tower control enforces encryption at rest or in transit%s." % (
                  " (only detective controls)" if enc_rows else ""),
              "Consider preventive encryption guardrails, e.g. deny disabling EBS default encryption, require TLS (aws:SecureTransport) "
              "via RCPs, and Control Tower proactive encryption controls.", ["ct_controls", "org_scp_examples", "org_rcp"])

    # --- 5) themes x OU matrix
    tm = []
    for row in by_ou:
        if row["OU"].startswith("Account: "):
            continue
        th = row["Protections in effect"]
        tm.append(dict({"OU": row["OU"]}, **{t: ("✓" if t in th else "") for t in THEME_ORDER
                                            if t not in ("Full access", "Allow-list", "Control Tower guardrail", "Other")}))
    table("scp_theme_matrix", "Protection coverage by OU (from SCPs in effect)", tm)
    return {"region_policies": len(reg_rows), "encryption_items": len(enc_rows)}


def analyze_overview(d, table, cx):
    tn = cx["target_name"]
    lz = cx["lz"]
    m = cx["manifest"]
    rows = []

    def row(area, setting, value, accounts=""):
        rows.append({"Area": area, "Setting": setting, "Value": value, "Account(s)": accounts})

    def accounts_in(obj):
        found = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k.lower().endswith("accountid") and isinstance(v, str):
                    found.append(tn(v))
                else:
                    found += accounts_in(v)
        return found

    row("Landing zone", "Version", "%s (latest %s)" % (lz.get("version"), lz.get("latestAvailableVersion")) if lz else "not found")
    row("Landing zone", "Status / drift", "%s / %s" % (lz.get("status"), (lz.get("driftStatus") or {}).get("status")) if lz else "-")
    row("Landing zone", "Home Region", cx["home"])
    row("Landing zone", "Governed Regions (%d)" % len(m.get("governedRegions") or []), ", ".join(m.get("governedRegions") or []) or "-")
    row("Landing zone", "Automatic account enrollment", "on" if "INHERITANCE_DRIFT" in (lz.get("remediationTypes") or []) else "off")
    cl = m.get("centralizedLogging") or {}
    cfg = cl.get("configurations") or {}
    row("Integrations", "Centralized logging (CloudTrail)", "enabled" if cl.get("enabled", bool(cl)) else "disabled",
        tn(cl["accountId"]) if cl.get("accountId") else "")
    row("Integrations", "Log retention (logs / access logs)", "%s / %s days" % ((cfg.get("loggingBucket") or {}).get("retentionDays", "-"),
                                                                            (cfg.get("accessLoggingBucket") or {}).get("retentionDays", "-")))
    row("Integrations", "Landing zone KMS key", cfg.get("kmsKeyArn") or "none (SSE-S3)")
    sr = m.get("securityRoles") or {}
    row("Integrations", "Security roles (Audit account)", "enabled" if sr.get("enabled", bool(sr)) else "disabled", tn(sr["accountId"]) if sr.get("accountId") else "")
    if "config" in m:
        c = m.get("config") or {}
        row("Integrations", "AWS Config integration", "enabled" if c.get("enabled") else "disabled", ", ".join(accounts_in(c)))
    am = m.get("accessManagement") or {}
    row("Integrations", "IAM Identity Center managed by Control Tower", "yes" if am.get("enabled") else "no")
    bk = m.get("backup") or {}
    row("Integrations", "AWS Backup integration", "enabled" if bk.get("enabled") else "disabled", ", ".join(accounts_in(bk)))
    if bk.get("enabled"):
        kms = [v for k, v in (bk.get("configurations") or {}).items() if "kms" in k.lower()]
        row("Integrations", "Backup KMS key", ", ".join(map(str, kms)) or "-")
    bl_name = {b["arn"]: b.get("name") for b in d.get("baselines") or []}
    by_bl = defaultdict(list)
    for eb in d.get("enabled_baselines") or []:
        by_bl[bl_name.get(eb.get("baselineIdentifier"), control_short_id(eb.get("baselineIdentifier")))].append(eb)
    for name in sorted(by_bl):
        ebs = by_bl[name]
        ou_t = [tn(id_from_arn(e["targetIdentifier"])) for e in ebs if ":ou/" in e.get("targetIdentifier", "")]
        ac_t = [tn(id_from_arn(e["targetIdentifier"])) for e in ebs if ":account/" in e.get("targetIdentifier", "")]
        st = Counter((e.get("statusSummary") or {}).get("status") for e in ebs)
        row("Baselines", name, "%d target(s): %d OU, %d account; versions %s; status %s" % (
            len(ebs), len(ou_t), len(ac_t), ", ".join(sorted({str(e.get("baselineVersion")) for e in ebs})),
            ", ".join("%s %d" % kv for kv in st.items())), "; ".join(ou_t[:8] + ac_t[:4]))
    table("lz_overview", "Landing zone, integrations and baselines at a glance", rows, ["Area", "Setting", "Value", "Account(s)"])

    # security services overview
    svc = d.get("org_services") or {}
    sp = {s["ServicePrincipal"] for s in svc.get("service_access") or []}
    das = defaultdict(list)
    for x in svc.get("delegated_admins") or []:
        for s in x.get("Services", []):
            das[s].append(x["Id"])
    per_region = {r["region"]: r for r in ((d.get("ops_health") or {}).get("security_services") or [])}
    audit = cx["audit_acct"]
    srows = []
    known = {p for p, _ in SECURITY_SERVICES}
    for p, name in SECURITY_SERVICES + [(x, x) for x in sorted((sp | set(das)) - known)]:
        if p not in sp and p not in das and p not in ("guardduty.amazonaws.com", "securityhub.amazonaws.com", "access-analyzer.amazonaws.com"):
            continue
        admins = das.get(p, [])
        cov = ""
        key = {"guardduty.amazonaws.com": "guardduty", "securityhub.amazonaws.com": "securityhub"}.get(p)
        if key and per_region:
            ok = [r for r, v in per_region.items() if v.get(key)]
            cov = "%d/%d governed Regions" % (len(ok), len(per_region))
        srows.append({"Service": name, "Trusted access": "yes" if p in sp else "no",
                      "Delegated administrator": ", ".join(tn(a) for a in admins) or "none",
                      "Is Audit account": ("yes" if audit in admins else "no") if admins else "-",
                      "Region coverage (delegated admin)": cov or "-", "Service principal": p})
    table("security_overview", "Security & governance services: trusted access and delegated administrators", srows,
          ["Service", "Trusted access", "Delegated administrator", "Is Audit account", "Region coverage (delegated admin)", "Service principal"])

    # org at a glance
    acc = cx["accounts"]
    states = Counter(a.get("State") or a.get("Status") for a in acc)
    glance = [{"Item": "Accounts (total)", "Value": len(acc)},
              {"Item": "Accounts by state", "Value": ", ".join("%s %d" % kv for kv in states.items())},
              {"Item": "OUs (total / registered)", "Value": "%d / %d" % (len(cx["ous"]), len([o for o in cx["registered_ous"] if o in cx["ous"]]))},
              {"Item": "Accounts directly under Root", "Value": sum(1 for a, p in cx["acct_parent"].items() if p in cx["root_ids"])},
              {"Item": "Enabled controls", "Value": len(d.get("enabled_controls") or [])},
              {"Item": "SCPs / RCPs", "Value": "%d / %d" % (sum(1 for p in d.get("policies") or [] if p["Type"] == "SERVICE_CONTROL_POLICY"),
                                                          sum(1 for p in d.get("policies") or [] if p["Type"] == "RESOURCE_CONTROL_POLICY"))}]
    table("org_glance", "Organization at a glance", glance, ["Item", "Value"])
    ou_rows = []
    for oid, o in sorted(cx["ous"].items(), key=lambda x: x[1]["Path"]):
        al = [a for a, p in cx["acct_parent"].items() if p == oid]
        ou_rows.append({"OU": o["Path"], "Registered": "Yes" if oid in cx["registered_ous"] else "No", "Accounts": len(al),
                        "Account names": ", ".join(tn(a) for a in sorted(al, key=tn))})
    table("ou_accounts", "Accounts in each OU", ou_rows, ["OU", "Registered", "Accounts", "Account names"])


def render_overview(T):
    o = sub("Organization at a glance", html_table("org_glance", T.get("org_glance")), open_=True)
    o += sub("Landing zone, integrations (logging, Config, Backup, Identity Center) and baselines",
             html_table("lz_overview", T.get("lz_overview")), open_=True)
    o += sub("Security & governance services: trusted access and delegated administrators",
             html_table("security_overview", T.get("security_overview")), open_=True)
    o += sub("Accounts in each OU", html_table("ou_accounts", T.get("ou_accounts")))
    return o


def render_scp_insights(T):
    o = sub("SCPs by OU: attached, inherited and what they enforce", html_table("scp_by_ou", T.get("scp_by_ou")), open_=True)
    o += sub("What each SCP / RCP does (plain English)", html_table("scp_purpose", T.get("scp_purpose")), open_=True)
    o += sub("Protection coverage by OU", html_table("scp_theme_matrix", T.get("scp_theme_matrix")))
    o += sub("Region restrictions and denied Regions", html_table("region_restrictions", T.get("region_restrictions"),
             "Denied Regions are computed against the Regions enabled in the management account") +
             html_table("region_by_account", T.get("region_by_account")))
    o += sub("Encryption enforcement and accounts affected", html_table("encryption_controls", T.get("encryption_controls")))
    o += sub("Every statement explained", html_table("scp_explained", T.get("scp_explained")))
    return o


def render_html(d, findings, T, stats):
    del RENDERED_TABLES[:]
    meta = d.get("meta", {})
    org = d.get("organization", {})
    sevc = Counter(f["severity"] for f in findings)
    out = []
    out.append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
               "<title>Control Tower Assessment - %s</title><style>%s</style></head><body>" % (E(meta.get("account_id", "")), CSS))
    out.append("<header><h1>AWS Control Tower Assessment</h1><div class='sub'>Management account %s &middot; Organization %s &middot; "
               "Home region %s &middot; Generated %s UTC &middot; Caller %s &middot; v%s</div></header><main>" % (
                   E(stats["mgmt"]), E(org.get("Id", "")), E(str(stats["home_region"])),
                   E(meta.get("generated_utc", "")[:19].replace("T", " ")), E(meta.get("caller_arn", "")), VERSION))
    out.append("<div class='toolbar'><button onclick='toggleAll(true)'>Expand all</button>"
               "<button onclick='toggleAll(false)'>Collapse all</button><button onclick='window.print()'>Print / PDF</button>"
               "<span style='flex:1'></span><button onclick=\"exp('t_findings','findings')\">Export findings CSV</button>"
               "<button onclick=\"exp('t_action_plan','action_plan')\">Export action plan CSV</button>"
               "<button onclick=\"location.hash='exports';document.getElementById('exports').open=true\">All exports&hellip;</button></div>")

    # tiles
    beh = stats["controls_by_behavior"]
    lzv = stats["lz_version"] or "n/a"
    tiles = [
        ("Landing zone", lzv, "latest %s" % (stats["lz_latest"] or "n/a")),
        ("LZ status / drift", "%s" % (stats["lz_status"] or "n/a"), "drift: %s" % (stats["lz_drift"] or "n/a")),
        ("Governed regions", len(stats["governed_regions"]), ", ".join(stats["governed_regions"][:6])),
        ("OUs registered", "%d / %d" % (stats["ous_registered"], stats["ous"]), ""),
        ("Member accounts enrolled", "%d / %d" % (stats["accounts_enrolled"], max(stats["accounts"] - 1, 0)), "excl. management"),
        ("Enabled controls", stats["controls"], "P %d / D %d / Pro %d" % (beh.get("PREVENTIVE", 0), beh.get("DETECTIVE", 0), beh.get("PROACTIVE", 0))),
        ("SCPs", stats["scps"], "%d Control Tower managed; RCPs %d" % (stats["scps_ct"], stats["rcps"])),
        ("Upgrade blockers", (stats.get("lifecycle") or {}).get("blockers", "n/a"),
         "auto-enrollment %s" % ("on" if (stats.get("lifecycle") or {}).get("auto_enroll") else "off")),
        ("Drift", (stats.get("drift") or {}).get("drifted_items", "n/a"),
         "%s out-of-band changes" % (stats.get("drift") or {}).get("oob_changes", "n/a")),
        ("Mgmt account workloads", (stats.get("mgmt_scan") or {}).get("customer_workloads", "n/a"),
         "%s compute/data resources" % (stats.get("mgmt_scan") or {}).get("customer_workloads_high", "n/a")),
        ("StackSets", stats["stacksets"], "%d CT; %d/%d instances not CURRENT" % (stats["stacksets_ct"], stats["stack_instances_bad"], stats["stack_instances"])),
    ]
    out.append("<div class='tiles'>" + "".join(
        "<div class='tile'><div class='k'>%s</div><div class='v'>%s</div><div class='s'>%s</div></div>" % (E(k), E(str(v)), E(s))
        for k, v, s in tiles) + "</div>")

    # summary + severity bars
    mx = max(sevc.values()) if sevc else 1
    bars = "".join("<div class='bar'><div class='%s' style='height:%dpx'></div>%s<br><b>%d</b></div>" % (
        s, max(4, int(70 * sevc.get(s, 0) / mx)), s, sevc.get(s, 0)) for s in SEVERITIES)
    plan = stats.get("plan") or build_action_plan(d, findings, stats)
    toplist = "".join("<li><span class='badge %s'>%s</span> <b>%s</b> <span class='note'>%s &middot; %s &middot; %d finding(s) &middot; %s</span></li>" % (
        r["severity"], r["priority"], E(r["title"]), E(r["phase"]), E(r["owner"]), len(r["evidence"]), r["id"])
        for r in plan["triggered"][:8]) or "<li>No actions triggered.</li>"
    summ = ("<div style='display:flex;gap:28px;align-items:flex-end;flex-wrap:wrap'><div class='bars'>%s</div>"
            "<div><div class='note'>Overall posture score</div><div style='font-size:34px;font-weight:700'>%d<span class='note'>/100</span></div></div></div>"
            "<h3>Top recommended actions <span class='note'>(full plan in the Action plan section)</span></h3><ol>%s</ol>"
            "<p class='note'>Shared accounts: Management %s &middot; Log Archive %s &middot; Audit %s &middot; Security OU %s &middot; Sandbox OU %s</p>"
            % (bars, plan["overall"], toplist, E(stats["mgmt"]), E(stats["log_archive"] or "n/a"), E(stats["audit"] or "n/a"),
               E(stats["sec_ou"] or "n/a"), E(stats["sandbox_ou"] or "n/a")))
    out.append(section("Executive summary", summ, open_=True, sid="summary"))
    out.append("<!--EXPORT_CENTER-->")
    out.append(section("Action plan: recommendations triggered by the checks", render_action_plan(plan) +
                       sub("Action plan as table", html_table("action_plan", T.get("action_plan"))) +
                       sub("Domain scores as table", html_table("domain_scores", T.get("domain_scores"))),
                       count="%d actions" % len(plan["triggered"]), open_=True, sid="plan"))

    out.append(section("Governance overview: organization, landing zone, integrations & security services",
                       render_overview(T), open_=True, sid="overview"))

    # architecture diagram
    svg = render_architecture(d, T, stats)
    idp = infer_idp(d)
    idp_rows = {"title": "Identity provider detection", "columns": ["Item", "Value"], "rows": [
        {"Item": "Identity source (inferred)", "Value": idp["source"]},
        {"Item": "Provider (inferred)", "Value": idp["vendor"]},
        {"Item": "Basis", "Value": idp["confidence"]},
        {"Item": "SCIM ExternalId issuers", "Value": "; ".join("%s (%d users)" % (k, v) for k, v in idp["issuers"].items()) or "none"},
        {"Item": "IAM SAML providers (mgmt account)", "Value": "; ".join("%s -> %s" % (p["Name"], p["EntityId"]) for p in idp["saml"]) or "none"},
        {"Item": "IAM OIDC providers (mgmt account)", "Value": "; ".join(idp["oidc"]) or "none"},
        {"Item": "Directory Service directories", "Value": "; ".join("%s (%s)" % (x.get("Name"), x.get("Type")) for x in idp["directories"]) or "none"},
    ]}
    arch = ("<div class='ttools'><button onclick='zm(1.2)'>Zoom +</button><button onclick='zm(1/1.2)'>Zoom &minus;</button>"
            "<button onclick='zfit()'>Fit width</button><button onclick='dlSvg()'>Download SVG</button>"
            "<button onclick='dlPng()'>Download PNG</button><span class='note'>Drawn from the collected data. Hover boxes for details. "
            "The identity source is inferred: AWS has no public API that returns it.</span></div>"
            "<div id='archwrap' class='archwrap'>%s</div>" % svg)
    arch += sub("Identity provider detection detail", html_table("idp", idp_rows))
    out.append(section("Architecture diagram", arch, open_=True, sid="architecture"))

    # findings
    fl = []
    for f in findings:
        links = "".join("<li><a href='%s' target='_blank' rel='noopener'>%s</a></li>" % (E(u), E(u)) for u in f["urls"])
        body = ("<div class='finding' id='f-%s' data-sev='%s'><details class='sub'><summary><span class='badge %s'>%s</span> "
                "<b>%s</b> &mdash; %s <span class='note'>%s &middot; %s</span></summary><div class='body'>"
                "%s<p><b>Recommendation:</b> %s</p><p><b>References:</b></p><ul>%s</ul></div></details></div>" % (
                    f["id"], f["severity"], f["severity"], f["severity"], E(f["title"]), E(str(f["resource"])), E(f["category"]), f["id"],
                    ("<p><b>Detail:</b> %s</p>" % E(f["detail"])) if f["detail"] else "", E(f["recommendation"]), links))
        fl.append(body)
    ftools = ("<div class='ttools sevfilter'>%s<input id='fq' placeholder='Search findings...' oninput='sev()'>"
              "<button onclick=\"exp('t_findings','findings')\">Export CSV</button></div>" % "".join(
                  "<label><input type='checkbox' value='%s' checked onchange='sev()'> %s (%d)</label>" % (s, s, sevc.get(s, 0)) for s in SEVERITIES))
    ftable = {"title": "Findings (with recommendations and references)", "columns": ["Id", "Severity", "Category", "Resource", "Title", "Detail", "Recommendation", "References"],
              "rows": [{"Id": f["id"], "Severity": f["severity"], "Category": f["category"], "Resource": f["resource"],
                        "Title": f["title"], "Detail": f["detail"], "Recommendation": f["recommendation"],
                        "References": " | ".join(f["urls"])} for f in findings]}
    out.append(section("Findings & recommendations", ftools + "".join(fl) +
                       sub("Findings as table", html_table("findings", ftable)), count=len(findings), open_=True, sid="findings"))

    # landing zone
    lz = d.get("landing_zone") or {}
    lzi = ("<p><b>ARN:</b> %s<br><b>Version:</b> %s (latest %s) &middot; <b>Status:</b> %s &middot; <b>Drift:</b> %s</p>" % (
        E(lz.get("arn", "n/a")), E(str(lz.get("version"))), E(str(lz.get("latestAvailableVersion"))),
        E(str(lz.get("status"))), E(str((lz.get("driftStatus") or {}).get("status")))) if lz else "<p>No landing zone found.</p>")
    lzi += sub("Manifest settings", html_table("lz_manifest", T.get("lz_manifest")), open_=True)
    lzi += sub("Recent landing zone operations", html_table("lz_operations", T.get("lz_operations")))
    if lz.get("manifest"):
        lzi += sub("Raw manifest JSON", "<pre>%s</pre>" % E(json.dumps(lz["manifest"], indent=2)))
    out.append(section("Landing zone", lzi, sid="lz"))
    _ds = stats.get("drift") or {}
    out.append(section("Drift", render_drift(d, T, stats), count="%d drifted, %d possible, %d out-of-band changes" % (
        _ds.get("drifted_items", 0), _ds.get("possible", 0), _ds.get("oob_changes", 0)), sid="drift"))
    _lc = stats.get("lifecycle") or {}
    if T.get("upgrade_readiness"):
        lci = ("<p class='note'>Version currency, settings, upgrade blockers and post-update completeness. MANUAL items cannot be "
               "read from the management account and must be confirmed before a landing zone update.</p>")
        lci += sub("Lifecycle & upgrade readiness checklist", html_table("upgrade_readiness", T.get("upgrade_readiness")), open_=True)
        lci += sub("Control recommendations: critical/high severity controls not enabled on any OU",
                   html_table("control_recommendations", T.get("control_recommendations")))
        out.append(section("Lifecycle, upgrade readiness & control recommendations", lci,
                           count="%d blocker(s), %d failed check(s)" % (_lc.get("blockers", 0), _lc.get("fails", 0)), sid="lifecycle"))

    # org tree
    ous, acct_parent = d.get("ous", {}), d.get("account_parent", {})
    acct_by_id = {a["Id"]: a for a in d.get("accounts", [])}
    reg, pbt = stats["registered_ous"], stats["pol_by_target"]

    def pols(tid):
        return "".join("<span class='pill' title='%s'>%s</span>" % (E(p["Type"]), E(p["Name"]))
                       for p in pbt.get(tid, []) if p["Type"] in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"))

    def tree(pid):
        items = []
        for oid, o in sorted(ous.items(), key=lambda x: x[1]["Name"]):
            if o["ParentId"] == pid:
                badge = "<span class='badge INFO' style='background:var(--ok)'>Registered</span>" if oid in reg else "<span class='badge MEDIUM'>Not registered</span>"
                items.append("<li>&#128193; <b>%s</b> <span class='note'>%s</span> %s %s%s</li>" % (
                    E(o["Name"]), oid, badge, pols(oid), tree(oid)))
        for aid, p in sorted(acct_parent.items(), key=lambda x: acct_by_id.get(x[0], {}).get("Name", "")):
            if p == pid:
                a = acct_by_id.get(aid, {})
                items.append("<li>&#128100; %s <span class='note'>%s &middot; %s</span> %s</li>" % (
                    E(a.get("Name", aid)), aid, E(a.get("State") or a.get("Status") or ""), pols(aid)))
        return "<ul class='tree'>%s</ul>" % "".join(items) if items else ""

    tr = "".join("<div><b>Root %s</b> %s%s</div>" % (r["Id"], pols(r["Id"]), tree(r["Id"])) for r in d.get("roots", []))
    orgi = sub("OU / account tree (with SCPs & RCPs attached at each level)", tr, open_=True)
    orgi += sub("Organizational units", html_table("ous", T.get("ous")))
    orgi += sub("Enabled baselines", html_table("baselines", T.get("baselines")))
    out.append(section("Organization structure & registration", orgi, count="%d OUs" % stats["ous"], sid="org"))
    out.append(section("Accounts managed by Control Tower", html_table("accounts", T.get("accounts"),
                       "Enrollment evidence = enabled AWSControlTowerBaseline or CT baseline StackSet instances"),
                       count=stats["accounts"], sid="accounts"))

    # controls
    ctl = T.get("controls")
    by_beh = defaultdict(list)
    for r in (ctl or {}).get("rows", []):
        by_beh[r["Behavior"]].append(r)
    ci = ""
    for b in ("PREVENTIVE", "DETECTIVE", "PROACTIVE", "UNKNOWN"):
        if by_beh.get(b):
            ci += sub("%s controls (%d)" % (b.title(), len(by_beh[b])),
                      html_table("controls_" + b.lower(), {"columns": ctl["columns"], "rows": by_beh[b]}))
    ci += sub("All enabled controls", html_table("controls", ctl))
    ci += sub("Preventive controls inside Control Tower SCPs (incl. mandatory)", html_table(
        "ct_scp_controls", T.get("ct_scp_controls"),
        "Mandatory controls are not returned by ListEnabledControls; they are inferred from aws-guardrails-* SCP statement Sids. "
        "Mandatory detective controls are deployed as AWS Config rules via the CT baseline StackSets."))
    out.append(section("Controls (preventive / detective / proactive)", ci, count=stats["controls"], sid="controls"))

    # SCP
    si = render_scp_insights(T)
    si += sub("Policy types enabled", html_table("policy_types", T.get("policy_types")))
    si += sub("Policy summary", html_table("policies", T.get("policies")), open_=True)
    si += sub("Quota use per target", html_table("policy_targets", T.get("policy_targets")))
    si += sub("Policy &rarr; affected accounts matrix", html_table("policy_account_matrix", T.get("policy_account_matrix"),
              "The management account is never affected by SCPs/RCPs"))
    si += sub("All statements", html_table("policy_statements", T.get("policy_statements")))
    per = []
    for p in sorted(d.get("policies") or [], key=lambda x: (x["Type"], x["Name"])):
        if p["Type"] not in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
            continue
        a = analyze_policy_doc(p.get("Content"))
        rows = [r for r in T["policy_account_matrix"]["rows"] if r["Policy Id"] == p["Id"]]
        st = {"columns": ["#", "Sid", "Effect", "Action", "Resource", "Condition", "Notes"], "rows": a["statements"]}
        am = {"columns": ["Account Id", "Account", "Attached at", "Attachment"], "rows": rows}
        inner = ("<p>%s</p><p><b>Targets:</b> %s</p><p><b>Flags:</b> %s</p>" % (
            E(p.get("Description", "")),
            ", ".join(E(f"{t['Name']} ({t['Type']})") for t in p.get("Targets", [])) or "none",
            ", ".join("<span class='pill'>%s</span>" % E(x) for x in sorted(a["flags"])) or "none"))
        inner += sub("Statements (%d)" % len(a["statements"]), html_table("st_" + p["Id"], st), open_=True)
        inner += sub("Affected accounts (%d)" % len({r['Account Id'] for r in rows}), html_table("am_" + p["Id"], am))
        inner += sub("Policy JSON", "<pre>%s</pre>" % E(json.dumps(a.get("doc"), indent=2)))
        tag = "CT managed" if p["Name"].startswith("aws-guardrails-") else ("AWS managed" if p.get("AwsManaged") else "Customer")
        per.append(sub("<b>%s</b> <span class='pill'>%s</span> <span class='pill'>%s</span> <span class='note'>%d targets &middot; %d accounts</span>" % (
            E(p["Name"]), "SCP" if p["Type"] == "SERVICE_CONTROL_POLICY" else "RCP", tag, len(p.get("Targets", [])),
            len({r['Account Id'] for r in rows})), inner))
    si += sub("Per-policy detail (%d)" % len(per), "".join(per))
    si += sub("Other organization policies", html_table("other_policies", T.get("other_policies")))
    out.append(section("SCP & RCP analysis", si, count="%d SCPs, %d RCPs" % (stats["scps"], stats["rcps"]), sid="scp"))

    # CFN
    cfi = sub("StackSets", html_table("stacksets", T.get("stacksets")), open_=True)
    cfi += sub("Stack instances", html_table("stack_instances", T.get("stack_instances")))
    cfi += sub("Stacks (management account, home region)", html_table("stacks", T.get("stacks")))
    out.append(section("CloudFormation stacks & StackSets", cfi, count="%d StackSets" % stats["stacksets"], sid="cfn"))

    # IAM
    ii = d.get("iam") or {}
    summ_rows = {"title": "Management account IAM summary", "columns": ["Item", "Value"], "rows": [
        {"Item": "Account alias", "Value": ", ".join(ii.get("aliases") or [])},
        {"Item": "Root MFA enabled", "Value": (ii.get("summary") or {}).get("AccountMFAEnabled") == 1},
        {"Item": "Root access keys present", "Value": bool((ii.get("summary") or {}).get("AccountAccessKeysPresent"))},
        {"Item": "Centralized root access features", "Value": ", ".join(ii.get("org_features") or []) if ii.get("org_features") is not None else "unknown"},
        {"Item": "Password policy", "Value": json.dumps(ii.get("password_policy")) if isinstance(ii.get("password_policy"), dict) else (ii.get("password_policy") or "none")},
        {"Item": "Users / Roles / Groups / Policies", "Value": "%s / %s / %s / %s" % tuple((ii.get("summary") or {}).get(k, "?") for k in ("Users", "Roles", "Groups", "Policies"))},
    ]}
    iami = sub("Account-level", html_table("iam_summary", summ_rows), open_=True)
    iami += sub("IAM users", html_table("iam_users", T.get("iam_users")))
    iami += sub("IAM roles", html_table("iam_roles", T.get("iam_roles")))
    iami += sub("Customer managed policies", html_table("iam_policies", T.get("iam_policies")))
    iami += sub("IAM Identity Center", html_table("identity_center", T.get("identity_center")) +
                html_table("permission_sets", T.get("permission_sets")))
    out.append(section("Management account IAM & Identity Center", iami, sid="iam"))

    ms = stats.get("mgmt_scan") or {}
    if d.get("mgmt_account"):
        mi = ("<p>%s resources inventoried across %s Region(s) + global services. <b>%s customer workload resource(s)</b>, "
              "%s of them compute/data. Everything else is Control Tower, governance tooling, AWS service artifacts or AWS defaults.</p>"
              "<p class='note'>Classification is by name and tag patterns (Control Tower, CfCT, AFT, LZA, security tooling, AWS defaults). "
              "Resource types not scanned are caught by the Cost Explorer spend check.</p>" % (
                  ms.get("inventory_total", 0), ms.get("regions_scanned", 0), ms.get("customer_workloads", 0), ms.get("customer_workloads_high", 0)))
        mi += sub("Hygiene checks", html_table("mgmt_checks", T.get("mgmt_checks")), open_=True)
        mi += sub("Inventory summary by classification", html_table("mgmt_inventory_summary", T.get("mgmt_inventory_summary")), open_=True)
        mi += sub("Full resource inventory", html_table("mgmt_inventory", T.get("mgmt_inventory")))
        mi += sub("Spend by service, last 30 days (management account only)", html_table("mgmt_spend", T.get("mgmt_spend"),
                  "From Cost Explorer filtered to the management account"))
        mi += sub("Security groups open to the internet", html_table("mgmt_open_sgs", T.get("mgmt_open_sgs")))
        out.append(section("Management account: workloads & risk", mi,
                           count="%s customer workload resources" % ms.get("customer_workloads", 0), sid="mgmtwl"))

    svi = sub("Organization CloudTrail", html_table("trails", T.get("trails")), open_=True)
    svi += sub("Delegated administrators", html_table("delegated_admins", T.get("delegated_admins")))
    svi += sub("Trusted access", html_table("trusted_access", T.get("trusted_access")))
    svi += sub("Security services (management account)", html_table("security_services", T.get("security_services")))
    svi += render_ops_health(T)
    out.append(section("Organization services, logging & operational health", svi, sid="svc"))
    out.append(section("Collection errors / access gaps", html_table("errors", T.get("errors"),
                       "Calls that failed; results in related sections may be incomplete"),
                       count=len(T.get("errors", {}).get("rows", [])), sid="errors"))
    out.append("<p class='note'>Read-only assessment. Findings are heuristics: validate against the customer's design "
               "decisions before acting. Documentation links point to AWS public documentation.</p>")
    out.append("</main><script>%s</script></body></html>" % JS)
    rows = "".join("<tr><td>%s</td><td>%d</td><td><a href='#' onclick=\"return goT('t_%s')\">View</a></td>"
                   "<td><button onclick=\"exp('t_%s','%s')\">Export CSV</button></td></tr>" % (E(title), n, name, name, name)
                   for name, title, n in RENDERED_TABLES)
    ids = ",".join("['t_%s','%s']" % (name, name) for name, _, _ in RENDERED_TABLES)
    center = ("<p class='note'>Every table in this report can be exported. Exports include only the rows currently shown, so filter "
              "a table first to export a subset. Exports open in Excel (UTF-8 CSV).</p>"
              "<div class='ttools'><button onclick=\"expAll([%s])\">Export all %d tables</button>"
              "<span class='note'>Your browser may ask once to allow multiple downloads.</span></div>"
              "<div class='tblwrap'><table><thead><tr><th>Table</th><th>Rows</th><th></th><th></th></tr></thead><tbody>%s</tbody></table></div>"
              % (ids, len(RENDERED_TABLES), rows))
    html_out = "".join(out).replace("<!--EXPORT_CENTER-->", section("Export center (CSV)", center, count="%d tables" % len(RENDERED_TABLES), sid="exports"), 1)
    return html_out


# --------------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Read-only AWS Control Tower assessment (run in the management account).")
    ap.add_argument("--home-region", help="Control Tower home region (auto-detected if omitted)")
    ap.add_argument("--profile", help="AWS CLI profile (not needed in CloudShell)")
    ap.add_argument("--output-dir", default=".", help="Parent folder for the report folder (default: .)")
    ap.add_argument("--workers", type=int, default=8, help="Parallel API workers (default 8)")
    ap.add_argument("--stale-days", type=int, default=STALE_DAYS, help="Days before credentials/roles count as unused")
    ap.add_argument("--skip-identity-center", action="store_true", help="Skip IAM Identity Center collection")
    ap.add_argument("--skip-workload-scan", action="store_true", help="Skip the multi-Region resource inventory of the management account")
    ap.add_argument("--scan-regions", help="Comma-separated Regions for the workload scan (default: all enabled Regions)")
    ap.add_argument("--skip-cost-explorer", action="store_true", help="Skip the Cost Explorer spend lookup (USD 0.01 per API request)")
    ap.add_argument("--drift-lookback-days", type=int, default=90, help="CloudTrail look-back for out-of-band changes (max 90)")
    ap.add_argument("--skip-cloudtrail-lookup", action="store_true", help="Skip the CloudTrail out-of-band change lookup")
    ap.add_argument("--run-drift-detection", action="store_true",
                    help="Start CloudFormation drift detection on Control Tower StackSets/stacks (starts operations; changes no resources)")
    ap.add_argument("--drift-detection-scope", choices=["ct", "all"], default="ct", help="StackSets/stacks to drift-check (default ct)")
    ap.add_argument("--drift-timeout", type=int, default=900, help="Max seconds to wait for drift detection (default 900)")
    ap.add_argument("--from-json", help="Re-render report from an existing raw.json (no AWS calls)")
    ap.add_argument("--no-zip", action="store_true", help="Do not create a zip of the output folder")
    ap.add_argument("--csv", action="store_true", help="Also write every table as a CSV file (default: HTML only; export from the report)")
    args = ap.parse_args()

    if args.from_json:
        with open(args.from_json, encoding="utf-8") as f:
            d = json.load(f)
    else:
        if boto3 is None:
            raise SystemExit("boto3 is required (preinstalled in CloudShell): pip3 install boto3")
        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        home = args.home_region or session.region_name or os.environ.get("AWS_REGION") or "us-east-1"
        ctx = Ctx(session, home, args.workers)
        t0 = time.time()
        d = collect(ctx, args)
        log("Collection finished in %.0fs (%d API errors recorded)" % (time.time() - t0, len(ctx.errors)))
        early = os.path.join(args.output_dir, "ct-assessment-%s-%s-raw.json" % (d["meta"]["account_id"], NOW.strftime("%Y%m%dT%H%M%SZ")))
        with open(early, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1, default=jdefault)
        log("Raw data saved to %s (re-render anytime with --from-json, no AWS calls)" % early)

    log("Analyzing ...")
    findings, tables, stats = analyze(d, args.stale_days)
    stats["plan"] = build_action_plan(d, findings, stats)
    tables["action_plan"], tables["domain_scores"] = plan_tables(stats["plan"])
    stamp = NOW.strftime("%Y%m%dT%H%M%SZ")
    outdir = os.path.join(args.output_dir, "ct-assessment-%s-%s" % (d.get("meta", {}).get("account_id", "unknown"), stamp))
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "raw.json"), "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1, default=jdefault)
    csvs = write_csvs(outdir, findings, tables) if args.csv else []
    with open(os.path.join(outdir, "architecture.svg"), "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n' + render_architecture(d, tables, stats))
    report = os.path.join(outdir, "report.html")
    with open(report, "w", encoding="utf-8") as f:
        f.write(render_html(d, findings, tables, stats))
    zpath = None
    if not args.no_zip:
        zpath = outdir.rstrip("/") + ".zip"
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for fn in sorted(os.listdir(outdir)):
                z.write(os.path.join(outdir, fn), os.path.join(os.path.basename(outdir), fn))
    sevc = Counter(f["severity"] for f in findings)
    print("\nControl Tower assessment complete")
    print("  Findings : " + ", ".join("%s %d" % (s, sevc.get(s, 0)) for s in SEVERITIES))
    print("  Posture  : %d/100, %d recommended actions (%d to do now)" % (
        stats["plan"]["overall"], len(stats["plan"]["triggered"]),
        sum(1 for r in stats["plan"]["triggered"] if r["phase"].startswith("Now"))))
    print("  Report   : %s" % os.path.abspath(report))
    print("  CSVs     : %s" % ("%d files in %s" % (len(csvs), os.path.abspath(outdir)) if csvs else
                                   "none written (export any table from the report, or re-run with --csv)"))
    if zpath:
        print("  Zip      : %s" % os.path.abspath(zpath))
        print("  CloudShell: Actions > Download file > %s" % os.path.abspath(zpath))


if __name__ == "__main__":
    main()
