# ADR 0014: A read-only cloud connector, AWS first

- **Status:** accepted
- **Extended by:** [ADR 0026](0026-files-of-other-tools.md), for Azure and Google Cloud
- **Date:** 2026-12-05

## Context

Pinkward finds what an organization exposes from public records, its own uploads and the
tests it authorizes. Much of today's exposure lives in a cloud account instead, where no outside
view sees the reason for it: a storage bucket whose policy lets anyone read it, a firewall rule
(an AWS *security group*) that lets the whole internet reach SSH or a database, a database created
with a public address. AWS's own controls name exactly these (R13.2: S3.1, S3.8, EC2.13, EC2.14,
EC2.19, RDS.2), and reading files from badly configured storage is a documented technique of real
groups (R13.5, T1530).

The cloud provider already knows all of it. Asking its API, with credentials the owner gives,
sends no packet to the organization's systems and needs no testing window.

## Decision

### 1. What it reads, and nothing else

Only these read-only calls, listed with their IAM actions (R13.4), which make up the minimal
policy shown in the product and in the README:

| Service | Calls | IAM actions |
|---------|-------|-------------|
| STS | `GetCallerIdentity`; `AssumeRole` in role mode | none needed (R13.3); `sts:AssumeRole` on the platform's side |
| EC2 | `DescribeRegions`, `DescribeInstances`, `DescribeSecurityGroups`, `DescribeAddresses` | `ec2:` the same names |
| Elastic Load Balancing | `DescribeLoadBalancers` (current and classic) | `elasticloadbalancing:DescribeLoadBalancers` |
| RDS | `DescribeDBInstances` | `rds:DescribeDBInstances` |
| S3 | `ListBuckets`, `GetBucketLocation`, `GetPublicAccessBlock`, `GetBucketPolicyStatus`, `GetBucketAcl`, `GetBucketOwnershipControls` | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketOwnershipControls` |
| S3 Control | `GetPublicAccessBlock` for the account | `s3:GetAccountPublicAccessBlock` |

No object is listed or read, no policy document is stored, and no tag but `Name` is kept.

### 2. Credentials: in the environment, or a role the platform assumes; never in the database

- **The platform's identity** is in the environment only: `CLOUD_AWS_ACCESS_KEY_ID`,
  `CLOUD_AWS_SECRET_ACCESS_KEY` and, for temporary keys, `CLOUD_AWS_SESSION_TOKEN`. The names are
  the connector's own, so keys that a host keeps for something else are never picked up. Without
  them the connector is off and the page says how to turn it on.
- **Role (recommended).** The owner creates a role in their account that trusts the platform's
  identity with an *external ID*. The platform generates the external ID, one per connected
  account, and the trust policy must require it (`sts:ExternalId`), which keeps another customer
  of the same platform from making it read this account (the confused deputy, R13.3). So the
  account is connected first, the page shows both policies with its external ID, and the role's
  ARN is pasted once the role exists. Before the first check, *Test the connection* also asks
  for the role **without** the external ID: if AWS accepts, the trust policy lacks the condition
  and the platform refuses to use the role. Pasting another role asks for the test again. Every
  check assumes the role for 15 minutes (the minimum) with a **session policy** that allows only
  the actions of section 1, so the session can never do more, even if the role was given broader
  rights such as `ReadOnlyAccess`, which can read every file (R13.3: a session's permissions are
  the intersection of the role's and the session policy's).
- **Keys of the account itself**, for a platform that serves one organization: the platform's
  keys read the account directly, only for the organization named in `CLOUD_AWS_KEYS_ORGANIZATION`
  (its address name). Without it the keys are used only to assume roles, so one customer can never
  read another one's account with them.
- **The account number is declared and checked**: every check compares it with the account the
  credentials answer for (`GetCallerIdentity`) and stops if they differ.
- AWS's default credential chain is never used: no configuration or credential files, profiles,
  instance or container metadata endpoints, single sign-on or `credential_process` commands, and
  endpoint addresses configured outside the code are ignored.

### 3. Every request goes through the outbound guard

botocore (AWS's own library for Python) only builds, signs and parses the requests. Sending them
is the job of `core/netsafe.py`, like every other outside API (ADR 0013): HTTPS on port 443 to a
host name, public addresses only, the checked address pinned, TLS verified, no redirects, bounded
size and time. botocore's own HTTP client is replaced on every client.

netsafe allows the AWS endpoints only while the connector is configured: STS, EC2, Elastic Load
Balancing, RDS, S3 and S3 Control in each region of the commercial partition that botocore knows
(34 today), with one more label only where AWS puts a bucket name or an account number in the
host name. Anything else is refused before a connection is opened, and so are FIPS, dual-stack
and other endpoint variants, which the connector does not enable.

### 4. What counts as exposed

- **Storage** (R13.1). A bucket is public through its policy when S3 says its policy status is
  public and `RestrictPublicBuckets` is off, and through its access control list (ACL) when it
  grants anything to *AllUsers* or *AuthenticatedUsers* (any AWS customer), `IgnorePublicAcls` is
  off and ACLs are not disabled by the *bucket owner enforced* setting. A Block Public Access
  setting counts when either the account or the bucket turns it on (the most restrictive
  combination applies). A grant of `WRITE`, `WRITE_ACP` or `FULL_CONTROL` means anyone can also
  write or change permissions.
- **Firewall rules.** A security group rule is open to anyone when its source is `0.0.0.0/0` or
  `::/0`, as AWS's controls define it (R13.2). Sensitive ports are the 24 of EC2.19 plus every
  port the knowledge base identifies on its own (industrial protocols, Docker, VNC, Redis and the
  rest), with the knowledge base's name for each. Remote administration, databases, industrial
  and medical protocols, cameras and container APIs are *critical*.
- **Machines.** An instance that is running, with a public IPv4 address reached through a rule
  open to `0.0.0.0/0`, or a public IPv6 address reached through one open to `::/0`, on a sensitive
  port. Each address is judged with the rules of its own family.
- **Databases.** An RDS instance with `PubliclyAccessible` (R13.2, RDS.2); *reachable* when one
  of its security groups also opens its port, or all traffic, to anyone.
- Internet-facing load balancers and Elastic IP addresses are added to the inventory as facts.

### 5. Inventory and findings, through the explainable model

Buckets become *cloud storage* assets (`s3://name`); public addresses, *IP address* assets;
internet-facing load balancers and public databases, *host name* assets. Each is tied to the
account that reports it (`Asset.cloud_account`): the account's own API confirms it, so it is shown
and counted like an asset inside a verified scope (ADR 0001) while the account stays connected,
and its findings appear with every other finding. It has no verified scope, so it is never
scanned, posture-checked or looked up in a search engine, because AWS gives a released address to
someone else; every test, check and lookup still requires a verified scope. An asset that
discovery found first, such as the alias target of one of the organization's names, is tied to
the account when a check reports it. When the account is removed, what it reported stops being
shown, like the data of a lapsed scope, and the activity record keeps what happened.

Four change types (ADR 0007) open findings, with the model of ADR 0003 and four new signals:

| Finding | Base | Raised by |
|---------|------|-----------|
| `cloud-storage-public`: storage open to the internet | Urgent (exploitation active, R13.5) | `writable`: anyone can write or change permissions, to Immediate |
| `cloud-firewall-open`: sensitive ports open to anyone on a machine | Planned | `critical_port`, to Urgent |
| `cloud-database-public`: a database with a public address | Planned | `reachable`, to Urgent |
| `cloud-ai-keys`: long-lived keys that can run AI models (added on 2026-12-20, only when an administrator turns on its extra reads; R23) | Planned | `no_alert`: no budget would send an alert, to Urgent |

A finding closes, and counts as *verified fixed*, only when a later check of the same account
read the same service and region completely and no longer sees the problem; a call that failed
never closes anything. When its deadline passes, the retest it schedules is a check of its account
instead of a monitoring run. Security groups that open sensitive ports to anyone while no running
machine or public database uses them are shown on the account's page without a finding: they
expose nothing yet.

### 6. When it runs

A daily job checks every enabled account that is ready (a role after a passed test), and an
analyst can start a check (one at a time per account, six an hour). Connecting, testing, changing
and removing an account are for administrators; its settings stay editable, and it can be turned
off, while its way in is unavailable. A check stops after 15 minutes; each answer is limited to
5 MB and 30 seconds, pages are small, and at most 1,000 buckets and 2,000 of each other resource
are read per check (the page says when a limit was reached). A failed call is recorded with the
permission it needed.

### 7. Ready for Azure and Google Cloud

`cloud/providers/base.py` defines what a provider returns: storage, firewall rules open to
anyone, machines with public addresses, databases, load balancers and addresses, normalized. The
exposure rules, inventory and findings use only those. A new provider implements the reading:

| Here | Azure | Google Cloud |
|------|-------|--------------|
| Bucket policy and ACL, Block Public Access | Storage account `allowBlobPublicAccess` and container access level | Bucket IAM for `allUsers` and `allAuthenticatedUsers`, public access prevention |
| Security group rule from `0.0.0.0/0` or `::/0` | Network security group rule from `*` or `Internet` | VPC firewall rule from `0.0.0.0/0` |
| Public IP of an instance | Public IP address resources | External IP of a VM |
| `PubliclyAccessible` | Public network access of the database server | Cloud SQL authorized network `0.0.0.0/0` |
| Role with an external ID | A service principal with reader rights | A service account with viewer rights, impersonated |

### 8. Training data

The training organization connects a recorded AWS account (account `123456789012`, the number of
AWS's own examples): parsed API answers in `cloud/recordings/aws`, with addresses from the
documentation ranges and names under `example.net`. A test checks every recording against
botocore's description of the call's answer, so a misspelled field fails the build.

## Security limits

| Risk | Handling |
|------|----------|
| The credentials leak or are stored | Environment only; never in the database, logs, pages or error messages; errors keep the AWS error code |
| The platform changes something in the account | Only read calls exist in the code; the session policy denies everything else in role mode; the documented policy grants only reads |
| Reading another customer's account (the confused deputy) | An external ID per account, generated by the platform; a role that accepts no external ID is refused; account numbers checked at every check; direct keys bound to one organization |
| Reading file contents through a broad role | The session policy has no `s3:GetObject`; nothing lists or reads objects |
| The platform pointed elsewhere (SSRF) | netsafe with the AWS host list, registered only while the connector is configured; configured endpoints, metadata services and profiles ignored |
| A failed or partial read closes a real finding | Closing only from complete reads of the same service and region |
| Personal data in cloud names and tags | Only identifiers, the `Name` tag, regions, addresses and the facts above are stored; the last check keeps its resource list, older checks only counts |

## What stays out

- Writing anything to the account, fixing for the owner, and reading objects, logs or tags other
  than `Name`.
- Turning cloud addresses into verified scopes for tests (they are reassigned after release).
- Rules open to large ranges other than `0.0.0.0/0` and `::/0`, managed prefix lists, network ACLs,
  listeners of current load balancers, access points, directory buckets, and accounts of an AWS
  Organization found automatically.
- The China and GovCloud partitions, and Azure and Google Cloud themselves (section 7).

## Consequences

- One new runtime dependency, botocore (with jmespath and python-dateutil), vetted under ADR 0005;
  moto, which imitates AWS, is a development dependency only.
- The minimal policy and the trust policy are shown on the account's page, with its external ID.
