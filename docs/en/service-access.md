# Service access

A service access is a restricted Linux account. Another system signs in with it over SSH and may run exactly one fixed
command, nothing else. Example: an intranet fetches certificates from a web server.

Only admins can create, change and remove it. It needs Linux agent 0.11.40 or later. It is not available on Windows and
macOS and never on Proxmox nodes.

## Create

*Host → Accounts → Create service access*:

1. Fill in the fields, or paste a [template](#template-format) at the top.
2. **Check and preview:** the agent reads the state of the host. Nothing is changed.
3. Look at the preview: account, key line, sudo rule, script with differences and SHA-256, keys that will be removed.
4. **Apply.** If the host has changed since the preview, the agent stops.

| Field | Rule |
|---|---|
| Account name | lowercase letters, digits, `_` and `-`, at most 32 characters. If the account already exists, the agent refuses |
| SSH keys | 1 to 10 public keys, without options in front |
| Command | path directly under `/usr/local/sbin` or `/usr/local/bin`, without arguments |
| Run as root | sudo without a password, only for this path |
| Pass the request to the script | the script receives the requested text (`$SSH_ORIGINAL_COMMAND`) as **one** argument `$1` |
| Allowed senders | addresses or networks, empty = from anywhere |

For several machines, the same form is in the **profile** and in the **blueprint**. New machines get the access after
packages and users. Existing machines get it under *Host → Desired state → Apply service access*. There the agent
never replaces anything foreign but stops; in that case check and confirm the access once on the host itself.

## What is created on the host

For an account `intranet` with sudo and the request passed on:

```
# /home/intranet/.ssh/authorized_keys
restrict,from="192.0.2.10",command="sudo /usr/local/sbin/intranet-certs \"$SSH_ORIGINAL_COMMAND\"" ssh-ed25519 AAAA… intranet

# /etc/sudoers.d/95-syschecker-dienst-intranet   (root:root, 0440, checked with visudo)
intranet ALL=(root) NOPASSWD: /usr/local/sbin/intranet-certs
```

- System account without a password, shell `/bin/sh`, in no admin group. `restrict` switches off the terminal,
  forwarding and `~/.ssh/rc`.
- If the request is not passed on, the sudo rule ends with `""`. Then sudo allows no arguments either.
- The agent removes other keys in this account once you have confirmed that in the preview.
- If another sudo file allows the account more, the agent creates nothing. It never deletes foreign sudo files.

**Remove** deletes the keys, the sudo rule and the account. The script stays unless you choose *Delete the script too*
and syschecker installed it.

## The script

If the script is in the form or in the template, syschecker places it on the host itself when you apply: `root:root
0755`, checked with its SHA-256. You see the contents and the differences in the preview first. The agent only replaces a
foreign file, or one changed by hand, after you confirm that there.

Without contents the agent only checks that the script exists. If it is missing, add the contents or run the command
shown once as root. In every case neither the script nor a folder above it may be writable for others, otherwise the
agent does not create the access.

> **Warning:** this amounts to root on the host, like users with sudo. Anyone who takes over the syschecker server or an
> admin account can run their own code as root this way. It never works on Proxmox nodes.

Switch it off on individual hosts, then run `systemctl restart syschecker-agent`. The server cannot override this:

```ini
# /etc/syschecker/agent.conf
allow_service_scripts = false
```

With *Run as root*, the other system may do everything the script permits. A script that hands `$1` to other programs
unchecked is a hole. So only accept fixed values:

```bash
#!/bin/bash
set -eu
case "${1:-}" in
  list)            exec ls /etc/example/certs ;;
  "get web.pem")   exec cat /etc/example/certs/web.pem ;;
  *)               echo "not allowed" >&2; exit 1 ;;
esac
```

Called from the other system: `ssh intranet@web01 list`

## Deviations

With every report the agent tells whether everything is still as confirmed. Deviations appear on the host and in the
security baseline. Three cases are critical:

- the same key is also present on the host without the restriction,
- the script or a folder above it is writable for others,
- the account is in an admin group.

If everything is in order, the account does not count as an administrator. CIS checks (OpenSCAP) still rate every
`NOPASSWD` rule as a deviation, including this one. Add an exception with a reason there if needed.

## Template format

Other systems can generate and display the template themselves. syschecker only uses it to fill in the form; nothing is
saved until you have checked it.

```json
{
  "format": "syschecker-service-access",
  "version": 1,
  "name": "intranet",
  "comment": "Fetch certificates",
  "packages": ["sudo"],
  "ssh_keys": ["ssh-ed25519 AAAA… intranet"],
  "from": ["192.0.2.10"],
  "command": {
    "path": "/usr/local/sbin/intranet-certs",
    "sudo": true,
    "pass_original_command": true,
    "sha256": "64 characters, lowercase",
    "script": "#!/bin/bash\n…"
  },
  "files": [
    {"path": "/etc/example/certs.conf", "content": "…", "only_if_missing": true}
  ]
}
```

| Field | Required | Rule |
|---|---|---|
| `format`, `version` | yes | exactly these values |
| `name`, `ssh_keys`, `command.path` | yes | as in the form |
| `comment`, `from`, `packages` | no | text or lists; comment at most 100 characters, at most 20 senders |
| `command.sudo`, `command.pass_original_command` | no | `true` or `false`, default `false` |
| `command.sha256` | with `script` | SHA-256 of the script. Without `script`: only this script is allowed |
| `command.script` | no | text, first line `#!/…`, line endings `\n`, at most 64 KB |
| `files` | no | display only. syschecker does not create these files |

syschecker rejects unknown fields, duplicate fields and other versions. `sha256` is calculated over the UTF-8 bytes of
the script, including the line break at the end.

## API

All fields are in the [API reference](api.md). Except for the list, an admin token is required:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/hosts/{id}/service-access` | service access of the host with deviations |
| POST | `/api/v1/hosts/{id}/service-access/check` | check, returns `check` |
| GET | `/api/v1/hosts/{id}/service-access/checks/{check}` | result of the check (preview) |
| POST | `/api/v1/hosts/{id}/service-access/checks/{check}/recheck` | check again |
| POST | `/api/v1/hosts/{id}/service-access` | apply the checked state: `{"check": 12}` |
| DELETE | `/api/v1/hosts/{id}/service-access/{name}` | remove, with `?remove_script=true` also the script |
| POST | `/api/v1/service-access/template` | check a template, saves nothing |

In profiles and blueprints the entries are a list named `service_access` (in profiles under `install`).

To rule this out on a host entirely, leave `service_access` out of `allowed_jobs` ([security.md](security.md)).
