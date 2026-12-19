# Connecting an IPAM: NetBox or your own intranet API

syschecker reads networks and assigned addresses from an IPAM and uses them in three places:

- **Network page** (*Network & IP addresses*, `/network`): every address reported by the agents shows its name from
  the IPAM (reverse lookup). Addresses inside an IPAM network that are **missing** there or recorded under a
  **different name** are flagged. The **IPAM** tab lists all networks with VLAN, gateway, site and utilisation.
- **Build plan** (*New host*, *Edit build plan*, app): with static IPv4 you choose **“Network from IPAM”** instead of
  typing IP, netmask and gateway. syschecker fills in netmask, gateway and VLAN; **“Next free IP”** suggests an address
  that is free in the IPAM *and* in syschecker. Series skip addresses that are already taken in the IPAM.
- **Before a Proxmox VM is created:** if the address is already in the IPAM under a different name, the **pre-check**
  stops – **no VM is created**. With “register in IPAM” selected, syschecker records the address there with hostname,
  MAC and build plan.

**syschecker never deletes or changes anything in the IPAM.** It reads, and at most creates new addresses.

## Setting up

*Administration → Integrations → IPAM (NetBox, intranet API)* (`/settings/ipam`, admins only):

1. Turn on **Query IPAM** and choose the **system** (NetBox or intranet API).
2. Enter the **address** without `/api` – syschecker adds the path (e.g. `https://netbox.firma.lan`).
3. Enter the **token** or **API key** (see below). It stays in the server's database and is never shown again (the API
   only reports `token_set`); an empty field leaves it unchanged, “delete the saved one” removes it. Ideally use a token just
   for syschecker with the permissions listed below.
4. Optionally enter the **certificate fingerprint** (SHA-256 of the certificate, 64 hex characters) if the IPAM uses a
   self-signed certificate the server does not trust. Without a fingerprint the normal certificate check applies.
5. **Suggest “register in IPAM” for new build plans** – default for new build plans (can be changed in each plan).
6. **Sync every … minutes** (5–1440, default 15).
7. **“Save & test”** – syschecker signs in to the IPAM, fetches networks and addresses and shows how many there are.

### NetBox

- Create a token under *Admin → API tokens*. **Read** access is enough for the network page and build plans; to
  **register** addresses the token also needs `ipam.add_ipaddress`. Classic tokens (`Authorization: Token …`) and the
  new `nbt_…` tokens from NetBox 4.5 (`Authorization: Bearer …`) both work.
- syschecker reads IPv4 **prefixes** (`/api/ipam/prefixes/?family=4`, without status *Container*) and **IP addresses**
  (`/api/ipam/ip-addresses/?family=4`). Network name = prefix description; VLAN and site (scope/site) come from the
  prefix; *reserved* = status *Reserved*.
- **Gateway:** custom field `gateway` (or `default_gateway`, `gw`) on the prefix – otherwise an address in the prefix
  with the role VIP, Anycast, HSRP, VRRP, CARP or GLBP or the tag `gateway`.
- **Name of an address:** DNS name, otherwise the assigned device or VM.
- **Free addresses:** `/api/ipam/prefixes/{id}/available-ips/`.
- **Registering:** `POST /api/ipam/ip-addresses/` with address/prefix length, status *Active*, DNS name = hostname,
  description (build plan, MAC) and the prefix's VRF.

### Intranet API (TEMP intranet)

- Create a **service account** (*Settings → Users*, account type *service account*) and give it an **API key**
  (`tik_…`, shown only once). The account's role needs the permission **`network.view`** (view Network Management);
  to register addresses also **`network.edit`**. syschecker sends it as `X-API-Key`.
- syschecker reads `GET /api/v1/ip-networks` (one network per VLAN: subnet, mask, gateway, VLAN, building and area as
  site, *reserved*) and `GET /api/v1/ip-entries` (address, device name, description, MAC). A gateway of `0.0.0.0`
  counts as “no gateway”.
- **Free addresses** are computed by syschecker: all hosts of the network minus the entries from
  `GET /api/v1/ip-entries?filter[network]=…`, the gateway and the addresses already used in syschecker.
- **Registering:** `POST /api/v1/ip-entries` with `ip_address`, `fk_ip_networks_id`, `device_name` = hostname,
  `description` (build plan, at most 150 characters) and `mac_address`. The API itself checks that the address fits the
  network and is not taken twice.

## Sync

Networks and addresses are fetched in the background every *N* minutes and stored as a snapshot – pages therefore
load without delay and keep working when the IPAM is briefly unreachable (the last error is then shown on the network
page). **“Sync now”** on the IPAM tab fetches a new snapshot immediately; it appears as the task *“Sync IPAM”* under
**Jobs → Server tasks**.

The IPAM is queried **live** every time for “Next free IP” and for the pre-check before a VM is created. When turned
off (*Query IPAM* unticked) the stored snapshot is removed so no stale names are shown.

## Network page

- **“In IPAM” column** in the address list: name from the IPAM; **“missing”** if the address lies in an IPAM network
  but is not recorded there; a hint if a **different name** is recorded.
- **Heading of each subnet:** name and VLAN of the matching IPAM network.
- **IPAM tab:** all networks with prefix, VLAN, gateway, site, number of recorded and seen addresses, missing addresses
  and utilisation in per cent. The number on the tab is the count of missing addresses.

## Build plan

With **static IPv4** (Proxmox, PXE, USB/ISO):

1. Choose **Network from IPAM** – netmask, gateway and (if the network has one) VLAN are filled in; the connection
   then switches to “VLAN (tagged)” (switch it back if the bridge already delivers the VLAN untagged).
2. **Next free IP** – live from the IPAM, skipping addresses that hosts or build plans already use in syschecker. For a
   **series** the button also fills the end of the IP range (as many free addresses as hosts).
3. **Register in IPAM when the VM is created** – on or off.

The build plan remembers the network (`network.ipam`: `network_id`, `label`, `register`). The choice is kept when
editing in the web interface and in the app. DHCP has no IPAM reference.

On the **build plan page** the network table shows whether the address is **registered** in the IPAM, who it is
**assigned to** or whether it is **missing**. **“Register in IPAM”** does this afterwards (operator, with confirmation)
– also for build plans without Proxmox.

## Before a Proxmox VM is created

After choosing the MAC and before reserving the VMID, syschecker asks the IPAM about the address:

| In the IPAM | “register” on | “register” off |
|---|---|---|
| not present | recorded with hostname, MAC, build plan | note in the log, VM is built |
| under the same name | “already in the IPAM as …”, VM is built | VM is built |
| under a **different name** | **stop: no VM** | **stop: no VM** |
| IPAM unreachable | note in the log, VM is built | note in the log, VM is built |

Registering appears as the task *“IPAM: register address”* under **Jobs → Server tasks** (linked to the build plan);
a stop appears in the build plan's log (“Pre-check failed – no VM was created”). syschecker then syncs again.

## Permissions

| What | Role |
|---|---|
| View and change settings, test | Admin |
| Network page with IPAM names, `GET /api/v1/ipam`, `…/lookup` | Viewer |
| Next free IP, start a sync, register a build plan's address | Operator |

## API

All endpoints under `/api/v1` (details in [api.md](api.md)):

| Method and path | Role | Effect |
|---|---|---|
| `GET /ipam` | Viewer | last snapshot: `configured`, `provider`, `fetched_at`, `error`, `networks` (with addresses) |
| `GET /ipam/lookup?ip=10.0.20.7` | Viewer | reverse lookup: name, description and network of an address (`found: false` if missing) |
| `GET /ipam/networks/{id}/free?count=1` | Operator | next free addresses (live) plus `prefixlen`, `gateway`, `vlan` – `502` on IPAM errors |
| `POST /ipam/sync` | Operator | sync now (task under Jobs) |
| `POST /plans/{id}/ipam` | Operator | register a build plan's address – `409` for a different name, `404` without build plan |
| `GET /settings/ipam` | Admin | settings (token only as `token_set`) |
| `PUT /settings/ipam` | Admin | change settings (partial; empty `token` = unchanged, `token_clear` deletes) |
| `POST /settings/ipam/test` | Admin | test the connection and sync |

Build plan with a network from the IPAM via the API:

```json
{"hostname": "web07", "method": "proxmox",
 "network": {"vlan": 20,
             "ipv4": {"mode": "static", "address": "10.0.20.7/24", "gateway": "10.0.20.1"},
             "ipam": {"network_id": "12", "label": "Server · 10.0.20.0/24 · VLAN 20", "register": true}}}
```

## Network access

The syschecker server (container `worker` for the sync, `web` for “Next free IP” and testing) needs **outbound HTTPS
to the IPAM** (port of the address, usually 443). Agents need nothing – see [netzwerk.md](../netzwerk.md) *(German)*.

## Troubleshooting

| Message | Cause |
|---|---|
| `401`/`403` when testing | token wrong, expired or without read access (NetBox) or role without `network.view` (intranet) |
| `403` when registering | token without `ipam.add_ipaddress` (NetBox) or without `network.edit` (intranet) |
| “Intranet API: unexpected response (data missing)” | the address does not point to the API (e.g. to the web interface) |
| certificate error | self-signed certificate: enter the fingerprint or make the CA known to the server ([tls.md](../tls.md) *(German)*) |
| “Network not in the IPAM data – sync first” | network newly created: “Sync now” |
| “No address is free in this network any more.” | all addresses are taken in the IPAM or in syschecker |
