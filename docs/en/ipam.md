# Connecting an IPAM: NetBox or your own API

syschecker reads networks and assigned addresses from an IPAM and uses them in three places:

- **Network page** (*Network & IP addresses*, `/network`): every address reported by the agents shows its name from
  the IPAM (reverse lookup). Addresses inside an IPAM network that are **missing** there or recorded under a
  **different name** are flagged. The **IPAM** tab lists all networks with VLAN, gateway, site and utilisation.
- **Build plan** (*New host*, *Edit build plan*, app): with static IPv4 or IPv6 you choose **“Network from IPAM”**
  instead of typing IP, netmask and gateway. syschecker fills in netmask, gateway and VLAN; **“Next free IP”** suggests an address
  that is free in the IPAM *and* in syschecker. Series skip addresses that are already taken in the IPAM.
- **Before a Proxmox VM is created:** if the address is already in the IPAM under a different name, the **pre-check**
  stops – **no VM is created**. With “register in IPAM” selected, syschecker records the address there with hostname,
  MAC and build plan.

**syschecker never deletes or changes anything in the IPAM.** It reads, and at most creates new addresses.

**IPv4 and IPv6:** both families are synced and offered separately in the build plan – see [IPv6](#ipv6).

## Setting up

*Administration → Integrations → IPAM (NetBox, custom API)* (`/settings/ipam`, admins only):

1. Turn on **Query IPAM** and choose the **system** (NetBox or custom API).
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
- syschecker reads **prefixes** (`/api/ipam/prefixes/`, IPv4 and IPv6, without status *Container*) and **IP
  addresses** (`/api/ipam/ip-addresses/`). Network name = prefix description; VLAN and site (scope/site) come from the
  prefix; *reserved* = status *Reserved*.
- **Gateway:** custom field `gateway` (or `default_gateway`, `gw`) on the prefix – otherwise an address in the prefix
  with the role VIP, Anycast, HSRP, VRRP, CARP or GLBP or the tag `gateway`.
- **Name of an address:** DNS name, otherwise the assigned device or VM.
- **Free addresses:** `/api/ipam/prefixes/{id}/available-ips/`.
- **Registering:** `POST /api/ipam/ip-addresses/` with address/prefix length, status *Active*, DNS name = hostname,
  description (build plan, MAC) and the prefix's VRF.

### Custom API

For anything that is not NetBox: your own tool, another IPAM or a small script that returns JSON. syschecker needs a
**list of networks** and a **list of addresses**. Paths, sign-in and field names are configurable, so the API does not
have to be changed.

| Setting | Default | Meaning |
|---|---|---|
| Sign-in header | `Authorization: Bearer {key}` | `{key}` = token, e.g. also `X-API-Key: {key}` |
| Path of the networks | `/networks` | `GET`, appended to the address |
| Path of the addresses | `/addresses` | `GET` for all addresses, `POST` to register one |
| Addresses of one network | empty | optional, e.g. `/addresses?network={network}` – avoids loading all addresses |

The response is a list, or an object with the list in `data`, `results` or `items`. With the defaults it looks like this:

```json
{"data": [{"id": 1, "prefix": "10.0.10.0/24", "name": "Servers", "vlan": 10, "vlan_name": "srv",
           "gateway": "10.0.10.1", "site": "Site A", "reserved": false}]}
```

```json
{"data": [{"ip": "10.0.10.20", "network_id": 1, "name": "nas-01", "description": "Backup",
           "mac": "aa:bb:cc:dd:ee:01"}]}
```

**Mapping fields:** if the fields are named differently, enter their names. Dots lead into objects (`vlan.id`), several
names are separated by commas: the first non-empty field counts, for the site all are joined (`building, room`).
Required are the network's ID and prefix and the address's IP and device name; everything else may be missing.

- **Network:** as CIDR (`10.0.10.0/24`) or a network address with a separate mask field (`24` or `255.255.255.0`).
- **Network ID** on the address: if it is missing, syschecker assigns the address to the matching network by its value.
- **Gateway:** `0.0.0.0` or `::` counts as “no gateway”.
- **Free addresses** are computed by syschecker: all hosts of the network minus the recorded ones, the gateway and the
  addresses already used in syschecker.
- **Registering:** `POST` to the path of the addresses with the same field names: IP address, network ID, name =
  hostname, description (build plan, at most 150 characters) and MAC. The API should check that the address fits the
  network and is not taken twice.

“Save & test” tells you if no network was recognised and names the fields the API returns.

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

With **static IPv4** (Proxmox, PXE, USB/ISO) – static IPv6 has the same choice below it, see [IPv6](#ipv6):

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

## IPv6

IPv6 networks from the IPAM behave like IPv4 networks, with these differences:

- **Build plan:** under *IPv6 → active – static* there is a separate **“IPv6 network from IPAM”** choice (IPv6
  networks only; the IPv4 choice lists only IPv4 networks). It fills in gateway and VLAN; **“Next free IPv6”** sets the
  address with prefix (e.g. `2001:db8:10::2/64`). The build plan stores the network as `network.ipam6` (`network_id`,
  `label`, `register`) – separate from `network.ipam` for IPv4. “Register in IPAM” and the pre-check cover both
  addresses; both are checked first and then registered, so no half-done state is left behind.
- **Free addresses:** NetBox provides them itself (`available-ips`). With a custom API syschecker counts up from
  the start (`…::1`, `…::2` …) and skips taken addresses, the gateway and addresses used in syschecker.
- **Notation does not matter:** `2001:DB8:0::5` and `2001:db8::5` are the same address – syschecker always compares
  the short form.
- **Network page:** name from the IPAM and “different name” as for IPv4. **There is no “missing in IPAM” for IPv6** –
  automatic addresses (SLAAC, privacy extensions) change and do not belong in the IPAM; link-local (`fe80::`) is
  ignored. Utilisation in per cent is left out for large networks such as `/64`; the number of addresses is shown.
- **Series** only assign IPv4 ranges.

**Custom API and IPv6:** IPv6 networks come from the same list as IPv4, e.g. `"prefix": "2001:db8:10::/64"`. If the mask
has its own field, it is the prefix length for IPv6 (`64`). Addresses may use any notation; when registering, syschecker
sends the short form (`2001:db8:10::30`).

## Before a Proxmox VM is created

After choosing the MAC and before reserving the VMID, syschecker asks the IPAM about the address (with static IPv4
and IPv6 about both):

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
| `GET /ipam` | Viewer | last snapshot: `configured`, `provider`, `fetched_at`, `error`, `networks` (with `family` 4/6 and addresses) |
| `GET /ipam/lookup?ip=10.0.20.7` | Viewer | reverse lookup: name, description and network of an IPv4 or IPv6 address (`found: false` if missing) |
| `GET /ipam/networks/{id}/free?count=1` | Operator | next free addresses (live) plus `family`, `prefixlen`, `gateway`, `vlan` – `502` on IPAM errors |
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

With IPv6 from the IPAM, additionally:

```json
"ipv6": {"mode": "static", "address": "2001:db8:20::7/64", "gateway": "2001:db8:20::1"},
"ipam6": {"network_id": "13", "register": true}
```

## Network access

The syschecker server (container `worker` for the sync, `web` for “Next free IP” and testing) needs **outbound HTTPS
to the IPAM** (port of the address, usually 443). Agents need nothing – see [netzwerk.md](../netzwerk.md) *(German)*.

## Troubleshooting

| Message | Cause |
|---|---|
| `401`/`403` when testing | token wrong, expired or without read access (NetBox) or wrong key or sign-in header (custom API) |
| `403` when registering | token without `ipam.add_ipaddress` (NetBox) or key without write access (custom API) |
| “Custom API: no list in the response” | address or path does not point to the list (e.g. to the web interface) |
| “Custom API: no network recognised” | field names do not match – the message names the fields returned |
| certificate error | self-signed certificate: enter the fingerprint or make the CA known to the server ([tls.md](../tls.md) *(German)*) |
| “Network not in the IPAM data – sync first” | network newly created: “Sync now” |
| “No address is free in this network any more.” | all addresses are taken in the IPAM or in syschecker |
