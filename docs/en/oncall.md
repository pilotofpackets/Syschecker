# On call: alerts, acknowledging, escalation

German original: [../bereitschaft.md](../bereitschaft.md).

*Overview → On call & alerts* (`/oncall`). Critical events – host offline, service failed, disk full, backup failed,
Proxmox problem … – become an **alert** in addition to the normal notifications, and someone has to **acknowledge** it.
If nobody does, syschecker pages more and more people.

While an alert is open, **🚨 1 alert** is shown at the top right of every page.

## Set up (admin)

*On call → Settings*:

| Field | Meaning |
|---|---|
| **Order** | syschecker users of the rotation. Optionally a personal **ntfy topic** per person (see below). |
| **Handover** | weekly (weekday + time) or daily (time), in the server's time zone (*Schedules & maintenance windows*). |
| **Rotation start** | From the handover on this day the first person is on duty, then the next. Empty: fixed reference day. |
| **Steps** | delay from the start of the alert → whom to page. Targets: *on call* (whoever is on duty; nobody scheduled → all admins), *backup* (next person in the rotation, or during an override the person originally scheduled), *machine's team* (for VMs without an agent the VM's team; members of the team under *Machines → Teams*), *everyone in the rotation*, *all admins* or a specific person. At most 5 steps. |
| **Reminder** | after the last step, page everyone paged so far again until someone acknowledges (minutes, 0 = off). |
| **Events** | which events become an alert – all critical ones are preselected. The level of the individual notification counts: "disk full" as a warning (e.g. full only in 13 days) does not become an alert, only the critical level does. If you select events yourself, every notification of those events becomes an alert. |
| **Clients** | what becomes an alert for notebooks and PCs: *same as for servers* or a separate selection. With nothing ticked, clients page nobody. API: `client_kinds` (`null` = same as for servers). |

Default: immediately whoever is on call, after 15 min the backup, after 30 min all admins, then a reminder every
30 min.

## How people are paged

Personally, to every paged person – independent of the channels under *Notifications*:

- **E-mail** to the address in the user account (SMTP as set up under *Notifications*),
- **App** (iPhone/iPad): push to all devices of the person, even if notifications are filtered there (Apple Push must be
  set up, see [../app.md](../app.md)). Like every push **without content**: Apple only gets "alert – please
  acknowledge" or "alert taken over"; the app shows the details under *On call & alerts*,
- **ntfy**, if a topic is set for the person, e.g. `https://ntfy.sh/oncall-anna-7f3k`: message with priority *urgent*
  and an "Open alert" button. In the ntfy app urgent messages can break through "Do not disturb" – good for nights. The
  topic works like a password: whoever knows it can read along. Your own ntfy server works the same way
  (`https://ntfy.example.com/topic`).

E-mail and ntfy contain the title, message and host of the alert plus the link to the alert page – with ntfy.sh this
is stored at the provider; if you don't want that, use your own ntfy server or only e-mail and the app.

The page warns if someone in the rotation has no e-mail address. Every page is recorded in the **timeline** of the
alert – also when a person could not be reached, and why.

## Acknowledge and resolve an alert

- **Acknowledge** ("I'm on it"): no further steps and reminders; the others paged so far get "taken over by …".
- **Resolve**: close the alert, optionally with a note ("restarted the service"). Also possible without acknowledging
  first.
- **Resolved by itself**: when the all-clear arrives – host back online, container back to normal, health problem
  fixed – syschecker closes the alerts of this kind on the host.
- **The same event again** while the alert is open or acknowledged: no new alert, but "×2" on the existing one.
- **No alert** for hosts in maintenance mode and for new machines that are being set up.

Users with the role **operator** and above may acknowledge and resolve, as may everyone in the rotation or entered as
an override (even with the role *viewer*). This works on the web (list or alert page – the link is in every e-mail),
in the app and via the API.

## Overrides

*Add override*: person, from – to (in your time zone, at most 90 days), note. During this time they are on call instead
of the scheduled person; the scheduled person becomes the backup. Operators and members of the rotation may add
overrides; admins, whoever added it and the covering person may delete them.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/v1/oncall` | who is on call (`now`), next shifts, overrides, open alerts, settings |
| PUT | `/api/v1/oncall` | settings (admin; only the given fields) |
| POST/DELETE | `/api/v1/oncall/overrides[/{id}]` | add / delete an override |
| GET | `/api/v1/alerts?status=active` | alerts (`active`, `open`, `acked`, `resolved`, `all`) |
| GET | `/api/v1/alerts/{id}` | an alert with its timeline |
| POST | `/api/v1/alerts/{id}/ack` | acknowledge (409 if already acknowledged or resolved) |
| POST | `/api/v1/alerts/{id}/resolve` | resolve, body `{"note": "…"}` optional |

Details: [api.md](api.md). Resolved alerts stay visible for a year.
