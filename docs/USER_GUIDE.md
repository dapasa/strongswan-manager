# strongswan-manager — User Guide

strongswan-manager (shown in the UI as **VPN Manager**) is the web console for the StrongSwan IPsec VPN nodes. From it you:

- create and operate site-to-site tunnels,
- manage the VPC routes and iptables rules that go with each tunnel,
- register the VPN servers the manager pushes configuration to,
- review the audit trail of every change,
- request temporary elevated access (Tier 2), approved by a lead in Shortcut,
- run packet captures on the VPN nodes.

The manager is the only writer of tunnel configuration on the nodes. Make changes here, not by editing files on the servers: the drift check reports any difference between the two.

> The screenshots come from the dev environment. Names, IP addresses, instance IDs and emails have been replaced with example values.

## Contents

1. [Signing in, roles and permissions](#1-signing-in-roles-and-permissions)
2. [Dashboard](#2-dashboard)
3. [Tunnels](#3-tunnels)
4. [Routes](#4-routes)
5. [IPTables rules](#5-iptables-rules)
6. [Servers](#6-servers)
7. [Audit Log](#7-audit-log)
8. [Users (admin)](#8-users-admin)
9. [Elevated Access (Tier 2)](#9-elevated-access-tier-2)
10. [Packet Captures](#10-packet-captures)
11. [Troubleshooting](#11-troubleshooting)

---

## 1. Signing in, roles and permissions

The manager supports two sign-in modes. The active mode is determined by the server configuration and cannot be changed from the UI.

### Local mode

![Sign-in page](images/01-login.png)

Sign in with your email and password. A session lasts 8 hours by default; after that you are asked to sign in again.

### AWS mode (AUTH_MODE=aws)

The sign-in page shows instructions to open **vvconnect** instead of a username/password form.

1. Open **vvconnect** on your device.
2. Select **VPN Manager** from the app list.
3. vvconnect signs you in automatically — it generates a short-lived presigned AWS credential and delivers it to the manager. No password is required.

Your role and Tier 1 permissions are derived from your AWS IAM Identity Center role at every sign-in. They cannot be changed from the Users screen. AWS permission changes take effect the next time you sign in.

Sessions in aws mode last 60 minutes by default. Sign in again via vvconnect when the session expires.

---

The header has two exit options (both modes):

- **Logout** ends the session in this browser.
- **Sign out everywhere** revokes every active session on all your devices, including this one. Use it if you think a session was left open somewhere.

### Roles

Each user has one role.

In **local mode**: an admin sets the role on the **Users** screen.

In **aws mode**: the role is derived automatically from your AWS IAM Identity Center permission set at sign-in. The mapping is:

| AWS permission set has | Derived role |
|------------------------|--------------|
| `AdministratorAccess` policy | `admin` |
| Any Tier 1 permission (see table below) | `operator` |
| Neither | `viewer` |

| Role | What it can do |
|------|----------------|
| `viewer` | Read-only. Sees tunnels, servers, the dashboard and the audit log, and can run the server drift check. Cannot change anything. |
| `operator` | Everything a viewer can, plus the actions granted by their **Tier 1 permissions** (below). Can test server connections and run header-only packet captures. |
| `admin` | Everything. Manages servers and users and bypasses Tier 1 checks. Admins still need a **Tier 2** grant to run full-payload captures. |

### Tier 1 permissions (standing)

In **local mode**: an admin grants these per operator in **Users → Permissions**. They do not expire.

In **aws mode**: permissions are derived from AWS IAM at every sign-in using `iam:SimulatePrincipalPolicy`. The mapping is:

| Permission | Allows | Derived from (aws mode) |
|------------|--------|-------------------------|
| `tunnels.write` | Create, edit, delete and retry tunnels | `s3:PutObject` on the config bucket `connections/` prefix |
| `tunnels.connect` | Bring tunnels up and down | `ssm:StartSession` on VPN instance(s) |
| `tunnels.psk` | Rotate a tunnel's pre-shared key | `s3:PutObject` on the config bucket `secrets/` prefix |
| `routes.write` | Create, delete and retry VPC routes | `ec2:CreateRoute` on managed route tables |
| `iptables.filter` | Create, edit, retry and delete ACCEPT / DROP / REJECT rules | `s3:PutObject` on the config bucket `iptables-filter/` prefix |
| `iptables.snat` | Create, edit, retry and delete SNAT rules | `s3:PutObject` on the config bucket `snat/` prefix |
| `capture.headers` | Run header-only packet captures and view their output | `s3:PutObject` on the capture bucket `captures/` prefix |

### Tier 2 permissions (temporary, approved)

Tier 2 access is time-limited and needs a lead's approval in Shortcut each time. See [Elevated Access](#9-elevated-access-tier-2). This works the same in both sign-in modes.

| Permission | Allows | Max duration |
|------------|--------|--------------|
| `capture.full` | Full-payload packet captures, and viewing their payload. Patient data may be present. | 4 hours |

The UI hides buttons you are not allowed to use, and the API enforces the same rules. A request without the right permission is rejected even if it is sent outside the UI.

---

## 2. Dashboard

![Dashboard](images/02-dashboard.png)

The dashboard is the landing page. **Refresh** reloads it.

- **Top row**: counts of active tunnels, routes and firewall rules. It also counts *Failed Syncs*, changes that could not be applied to a node, and *Pending Operations*, changes still being applied.
- **Live Tunnel Status**: how many tunnels are UP, DOWN or Unknown, as reported by the nodes.
- **Operational Health**:
  - **Sync Problems**: tunnels whose last sync failed, was partial or is still pending.
  - **PSK Health**: tunnels whose pre-shared key has not been rotated in more than 90 days. The card shows how old the oldest key is.
  - **Reconciler**: tunnels waiting in the automatic retry queue.
- **Recent Activity**: the latest audit entries. **View all** opens the [Audit Log](#7-audit-log).

---

## 3. Tunnels

### Tunnel list

![Tunnel list](images/03-tunnels.png)

| Column | Meaning |
|--------|---------|
| **Status** | Live state reported by the nodes: Up, Down or Unknown. **Live Status** re-checks it now; the line under the title says when it was last checked. |
| **Sync** | Whether the configuration reached each node. Each node shows OK or Fail (for example *Primary: OK \| Secondary: OK*). *syncing…* means a change is still being applied. Hover a failure to see the error. |

- Use the search box and the status filter to narrow the list.
- To check the live state of specific tunnels, tick their checkboxes and press **Check Status** in the toolbar that appears.

Row actions, from left to right:

| Icon | Action | Needs |
|------|--------|-------|
| Eye | Open the tunnel detail | any role |
| Lightning | **Bring up**: initiate the tunnel now | `tunnels.connect` |
| Crossed lightning | **Bring down**: tear the tunnel down. It cuts the customer's traffic immediately; you are asked to confirm. | `tunnels.connect` |
| Pencil | Edit | `tunnels.write` |
| Trash | Delete the tunnel together with its routes and iptables rules. This cannot be undone. | `tunnels.write` |

### Tunnel detail

![Tunnel detail](images/04-tunnel-detail.png)

The detail page has the same actions as the list (**Bring up**, **Bring down**, **Edit**, **Delete**) plus **Rotate PSK**. If the last sync failed, a retry button appears next to the name.

It has three tabs:

- **Info**: the full configuration, when the PSK was last rotated, and who created the tunnel.
- **Routes**: see [Routes](#4-routes).
- **IPTables**: see [IPTables rules](#5-iptables-rules).

### Creating or editing a tunnel

Press **Create Tunnel** on the list, or **Edit** on a tunnel.

![Create tunnel form](images/08-tunnel-form.png)

| Field | Notes |
|-------|-------|
| **Name** * | Unique name. It is also used for the config file names on the nodes. |
| **Description** | Free text. |
| **Peer IP** * | Public IP of the remote VPN endpoint. |
| **IKE Version** | IKEv2 (default) or IKEv1. Use what the peer supports. |
| **Pre-Shared Key** * | Required when creating. When editing, leave it blank to keep the current key; to change it, use **Rotate PSK**. |
| **Local CIDRs** * | Networks on our side. **Add** adds more rows. |
| **Remote CIDRs** * | Networks on the peer's side. Routes must fall inside these. |
| **Local Identity** | Optional. Our public IP or FQDN used as IKE identity. Blank uses the source IP. |
| **Remote Identity** | Optional. The identity the peer presents (IP, FQDN or email). Blank uses the Peer IP. |
| **IKE Lifetime** | In seconds. Default 86400. |
| **Start Action** | *Route-based*: start on traffic (default). *Passive*: wait for the peer to initiate. *Immediate*: start as soon as the config loads. |
| **IKE / ESP Proposals** | Optional cipher suites, e.g. `aes256-sha256-modp2048` / `aes256-sha256`. Must match the peer. |
| **DPD Action / Delay / Timeout** | Dead-peer detection. Defaults: `restart`, 30 s, 150 s. |

On save, the manager writes the configuration to every VPN node and reloads it. The **Sync** column shows the result per node.

### Rotating the pre-shared key

![Rotate PSK dialog](images/07-rotate-psk.png)

**Rotate PSK** (needs `tunnels.psk`) replaces the tunnel's key:

- By default the server generates a new key. Tick **Use a custom PSK** to set one yourself.
- The new key is shown **only once**. Copy it and update the remote peer right away, or the tunnel drops.
- If some node did not take the new key, the dialog says so and the reconciler keeps retrying automatically.

---

## 4. Routes

![Routes tab](images/05-tunnel-routes.png)

A route sends traffic for a remote network through the VPN node, by adding it to the VPC route tables the manager is allowed to change. It needs `routes.write`.

1. Open the tunnel and go to the **Routes** tab.
2. Press **Add Route**.
3. Enter the **Destination CIDR** and, optionally, a description.
4. Press **Create Route**.

The CIDR must be inside one of the tunnel's remote CIDRs (the form lists them under the field). `/0` routes are rejected.

Each route shows a status:

| Status | Meaning |
|--------|---------|
| *Synced* | The route is in every managed route table. |
| *Pending* | The change is still being applied. |
| *Failed* | It could not be applied. Use the retry button. |
| *Deleting…* | It is being removed. |

**Target ENI** is the network interface the route points to. Deleting a route removes it from all AWS route tables.

---

## 5. IPTables rules

![IPTables tab](images/06-tunnel-iptables.png)

Firewall rules on the VPN nodes for traffic that uses the tunnel.

1. Open the tunnel and go to the **IPTables** tab.
2. Press **Add Rule**.
3. Fill in the rule. The box at the top previews the exact `iptables` command that will run.

| Field | Notes |
|-------|-------|
| **Rule Type** | **Filter** (INPUT / FORWARD / OUTPUT) needs `iptables.filter`. **SNAT** (nat / POSTROUTING) needs `iptables.snat` and only appears if you have it. |
| **Chain / Protocol / Action** | Standard iptables chain, protocol and target (ACCEPT, DROP, REJECT). |
| **Source / Destination CIDR** | Optional. For SNAT, the destination must be inside the tunnel's remote CIDRs. |
| **SNAT to (source IP)** | SNAT only. The address traffic is translated to. |
| **Source / Destination Port** | Optional. |
| **Position** | Blank appends the rule at the end of the chain. A number inserts it at that position. |
| **State Match** | Optional conntrack states (NEW, ESTABLISHED, RELATED, INVALID). |
| **Comment** | Optional description. |

Each rule shows a status: *Applied*, *Pending*, *Failed* (hover to see the error) or *Deleting*. The row has **Edit**, **Retry** (when it failed) and **Delete**.

---

## 6. Servers

![Server list](images/09-servers.png)

Servers are the VPN nodes the manager configures.

| Column | Meaning |
|--------|---------|
| **Type** | How the manager reaches the node: SSM or SSH. |
| **Engine** | swanctl or stroke. |
| **Connection** | Instance ID (SSM) or hostname (SSH). |
| **Status** | Whether the manager can reach the node. |
| **Active** | Whether the manager uses this server. |

Row actions:

- **Drift** (any role): checks whether the configuration files on the node match what the manager expects. See below.
- **Test** (operator or admin): tests the connection to the node.
- **Edit / Delete** (admin only).

### Drift check

![Drift report](images/10-server-drift.png)

The drift report compares the configuration files on the node with what the manager would write. It compares file hashes only: file contents and PSKs are never read back.

| Result | Meaning |
|--------|---------|
| *in sync* | The file matches. |
| *drifted* | The file was changed on the node. |
| *missing* | The file is not on the node. |
| *orphans* | Files in the manager's directories that no tunnel owns. |

**Re-check** runs it again. Fix drift from the manager, for example by retrying the tunnel's sync, not by editing files on the node.

### Adding or editing a server (admin)

![Add server form](images/11-server-form.png)

- **Connection Type**:
  - **SSM** (recommended for AWS) needs the **EC2 Instance ID**. Optionally it takes an **IAM Role ARN** and an **AWS Region**; when they are empty, the manager's global settings are used.
  - **SSH** needs a hostname, port, user and private key.
- **IPsec Engine**: *Swanctl* (vici-based) or *Stroke* (legacy `ipsec` daemon). It must match what is installed on the node.
- **Test Connection** checks the details before saving.

---

## 7. Audit Log

![Audit log](images/12-audit.png)

Every change, through the UI or the API, is recorded with who made it, when, and what changed. This covers tunnels, routes, rules, users, logins, access requests and packet captures.

- Filter by date range, user ID, entity type and action, then press **Apply Filters**.
- **Details** shows the recorded data. Secrets such as PSKs are never written to the audit log.

---

## 8. Users (admin)

![User management](images/13-users.png)

Changes on this screen take effect immediately.

- **Role**: change it with the dropdown (`admin`, `operator`, `viewer`). **Not available in aws mode** — the role is derived from AWS IAM at each sign-in.
- **Activate / Deactivate**: a deactivated user cannot sign in or use the API, regardless of their AWS permissions. Use this as a kill switch in aws mode.
- **Revoke sessions**: signs the user out of every device. They can sign in again.
- **Permissions**: opens the dialog below. Available for all non-admin users in both modes.

### Permissions dialog

![Permissions dialog](images/14-user-permissions.png)

- **Tier 1 Permissions**: tick the standing permissions this operator should have (see [the table](#tier-1-permissions-standing)). In **aws mode** the checkboxes are read-only — they reflect the permissions derived from AWS IAM at the user's last sign-in and cannot be changed from the UI.
- **Shortcut Member ID**: the user's Shortcut member UUID. It is **required** for the user to request Tier 2 access: the request card is filed in Shortcut under this member. This field is editable in both modes.

In **aws mode**, the Save button only saves the Shortcut Member ID; permissions are never submitted (the backend rejects them with 409). The Shortcut Member ID is also resolved automatically from the user's AWS session email at first sign-in, but an admin can correct it here if the lookup failed.

---

## 9. Elevated Access (Tier 2)

Tier 2 permissions give temporary access to sensitive actions. Today the only one is `capture.full`. Each grant:

- is requested in the manager,
- is approved by a **lead** in Shortcut,
- expires on its own.

### Before you start

- Your account needs a **Shortcut Member ID**. Ask an admin to set it in **Users → Permissions**.
- You can have only one open request per permission at a time.

### Requesting access

![Elevated access](images/15-elevated-access.png)

1. Go to **Elevated Access**.
2. Pick the **Permission**. The line under it gives the description and the maximum duration.
3. Set the **Duration (hours)**, up to the maximum (4 hours for `capture.full`).
4. Write a **Justification**: what you need and why, with the ticket if there is one. Approvers read it.
5. Press **Submit Request**.

The manager creates a card in Shortcut, in the **Access Requests** workflow, with you as requester. The request appears in the table below as `requested`, with a link to the card. Admins see everyone's requests; other users see only their own.

### Approval (leads)

A lead approves by moving the card to **Approved** in Shortcut. The manager checks open cards every 2 minutes, so the grant starts within about 2 minutes of the approval.

- The approver must be on the configured **lead list** and must **not** be the requester. Otherwise the request becomes `invalid` and no access is granted.
- Moving the card to **Completed** or **Rejected** *before* approving it rejects the request.
- When access is granted, the manager comments on the card with the permission, the user and the expiry time.

### While access is active

The permission works until the expiry time shown in the table. To end it early, move the card out of **Approved**: the manager revokes the access on its next check.

When it expires, the manager comments on the card and moves it to **Completed**.

### Request statuses

| Status | Meaning |
|--------|---------|
| `requested` | Waiting for a lead to approve the card. |
| `active` | Granted. Usable until **Expires**. |
| `rejected` | The card was closed (Completed or Rejected) before it was approved. |
| `invalid` | Approved by someone who is not a lead, or by the requester. |
| `revoked` | The card left Approved, or was deleted, while the access was active. |
| `expired` | The grant reached its expiry time. |

---

## 10. Packet Captures

A packet capture runs `tcpdump` on a VPN node for a short time. The result is stored in a private S3 bucket.

| Mode | What is captured | Needs |
|------|------------------|-------|
| **Headers only** | The first 96 bytes of each packet: addresses, ports and protocol headers, no application data. | `capture.headers` (or admin) |
| **Full payload (Tier 2)** | Whole packets, including application data. **May contain patient data.** | An active `capture.full` grant. This applies to admins too. |

The **Full payload (Tier 2)** option appears in the **Mode** list only while you have an active grant (admins always see it).

![Capture mode](images/16-capture-mode.png)

### Running a capture

1. Go to **Packet Captures**.
2. Pick the **Server** and the **Interface**: `ens5`, `ens6`, or `any` for all interfaces.
3. Set the **Duration** in seconds. The maximum is 300 by default.
4. Pick the **Mode**.
5. Narrow the capture as much as you can. Capture only the traffic you need:
   - **Host filter**: an IP or CIDR.
   - **Port filter**.
   - **Protocol**: tcp, udp or icmp.
6. Press **Start Capture**.

Limits:

- Only one capture can run on a server at a time.
- A capture stops at its duration or at the size limit (50 MB by default), whichever comes first. If it hits the size limit, it keeps what was recorded up to that point.

![Captures list](images/17-captures-list.png)

The **Captures** table refreshes on its own. A capture moves from `running` to `completed` (or `failed`, with the error).

### Viewing and deleting

- **View** shows the decoded capture as text, up to 500 lines.
  - Payload bytes appear only for a full-payload capture, and only while you have an active `capture.full` grant; the output is then marked *Payload visible (Tier 2)*.
  - Without the grant, you cannot view a full-payload capture.
- **Delete** removes the capture and every stored copy of the file from S3. This cannot be undone.

![Delete capture](images/18-capture-delete.png)

Starting, viewing and deleting a capture are all recorded in the [Audit Log](#7-audit-log).

> **Data handling.** Full-payload captures can contain patient data. Request `capture.full` only when headers are not enough, keep the filters tight and the duration short, and **delete the capture as soon as you are done** with it.

---

## 11. Troubleshooting

| Symptom | What to check |
|---------|---------------|
| A button is missing (for example Bring up, Add Route, Rotate PSK) | Your role or Tier 1 permissions do not allow it. Ask an admin. |
| "Your account does not have a Shortcut member ID configured" | An admin must set your Shortcut Member ID in **Users → Permissions**. |
| The request stays `requested` after approval | The manager checks every 2 minutes; wait one cycle. Then make sure the card is in **Approved**, not Completed or Rejected. |
| The request became `invalid` | The approver is not on the lead list, or is the requester. Submit a new request and have another lead approve it. |
| The request became `rejected` | The card was closed before it was approved. Submit a new request. |
| **Full payload (Tier 2)** does not appear | You have no active `capture.full` grant. Check **Elevated Access**: the status must be `active` and **Expires** in the future. Reload the page after the grant starts. |
| "Server already has a running capture" | Wait for that capture to finish, or use the other server. |
| The tunnel's **Sync** shows Fail on a node | Hover it for the error, then retry the sync from the tunnel detail. The reconciler also retries automatically. |
| The drift check shows *missing* or *drifted* | The node's files differ from the manager's. Retry the tunnel's sync; do not edit the files on the node. |
