// syschecker-macOS-Agent – meldet das Inventar an den syschecker-Server und führt freigegebene Jobs aus.
//
// JavaScript for Automation (JXA, in macOS eingebaut): /usr/bin/osascript -l JavaScript syschecker-agent.js
// Läuft als LaunchDaemon „de.syschecker.agent“ unter root (KeepAlive). Kein offener Port: der Agent fragt den
// Server per HTTPS (curl). Nur für Clients (Arbeitsplätze, Notebooks) gedacht – macOS 12 oder neuer.
// Installation/Update/Entfernen: install.sh vom syschecker-Server (siehe docs/macos.md).
//
//   --once           ein Durchlauf (Report + Jobs), dann beenden – zum Testen
//   --run-job <datei> interner Aufruf: einen Job in eigenem Prozess ausführen (das Lebenszeichen läuft weiter)
//
// Alle Zugriffe aufs System laufen über das Objekt „sys“ (Shell, Dateien, Pause). Die Auswertung der Ausgaben ist
// reines JavaScript – damit lässt sie sich mit node testen (tests/test_macos_agent.py).

const AGENT_VERSION = '0.2.10-mac';
const DIR = '/Library/Application Support/syschecker';
const PROG = DIR + '/syschecker-agent.js';
const CONF_FILE = DIR + '/agent.json';
const JOB_DIR = DIR + '/jobs';
const LOG_FILE = DIR + '/agent.log';
const UPDATES_CACHE = DIR + '/updates.json';
const APPS_CACHE = DIR + '/apps.json';
const EXTRA_CACHE = DIR + '/extra.json';
const REBOOT_FLAG = DIR + '/reboot-required';
const HEADER_FILE = DIR + '/.auth-header';
const SECLOG_STATE = DIR + '/seclog.json';
const SU_PREFS = '/Library/Preferences/com.apple.SoftwareUpdate';
const SU_MANAGED = '/Library/Managed Preferences/com.apple.SoftwareUpdate';
const ALF = '/usr/libexec/ApplicationFirewall/socketfilterfw';

let sys = null;            // wird in run() (JXA) bzw. von den Tests gesetzt
let conf = null;

// --------------------------------------------------------------------------
// Hilfen
// --------------------------------------------------------------------------

function q(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

function sh(cmd, opts) { return sys.sh(cmd, opts || {}); }

function out(cmd) { const r = sh(cmd); return r.code === 0 ? r.out.trim() : ''; }

function log(msg) {
    try {
        const size = parseInt(out('stat -f %z ' + q(LOG_FILE)) || '0', 10);
        if (size > 2 * 1024 * 1024) sh('mv -f ' + q(LOG_FILE) + ' ' + q(LOG_FILE + '.1'));
        sh("printf '%s\\n' " + q(new Date(sys.now()).toISOString().slice(0, 19) + ' ' + msg) + ' >> ' + q(LOG_FILE));
    } catch (e) { /* Log ist nicht wichtig */ }
}

function readJson(path, fallback) {
    try { const t = sys.read(path); return t ? JSON.parse(t) : fallback; } catch (e) { return fallback; }
}

function writePrivate(path, text) {
    sh('umask 077; : > ' + q(path));
    sys.write(path, text);
    sh('chmod 600 ' + q(path));
}

function nowSec() { return Math.floor(sys.now() / 1000); }

// --------------------------------------------------------------------------
// Server
// --------------------------------------------------------------------------

function readConfig() {
    const c = readJson(CONF_FILE, null);
    if (!c || !c.token) throw new Error('Nicht registriert: ' + CONF_FILE + ' fehlt – install.sh ausführen');
    // Token nie auf der Befehlszeile (wäre in „ps“ für alle sichtbar): curl liest den Header aus einer Datei
    writePrivate(HEADER_FILE, 'Authorization: Bearer ' + c.token + '\n');
    return c;
}

function curlArgs(c) {
    return '/usr/bin/curl -sS --max-time 120 --connect-timeout 15' + (c && c.ca_file ? ' --cacert ' + q(c.ca_file) : '');
}

function request(method, url, body) {
    let cmd = curlArgs(conf) + ' -X ' + method + ' -H @' + q(HEADER_FILE) + " -w '\\n%{http_code}'";
    if (body !== undefined && body !== null) {
        const f = DIR + '/.request.json';
        writePrivate(f, JSON.stringify(body));
        cmd += " -H 'Content-Type: application/json' --data-binary @" + q(f);
    }
    const r = sh(cmd + ' ' + q(url), { stderr: true });
    if (r.code !== 0) { const e = new Error('Server nicht erreichbar: ' + r.out.trim().slice(-200)); e.network = true; throw e; }
    const i = r.out.lastIndexOf('\n');
    const status = parseInt(r.out.slice(i + 1), 10);
    const text = r.out.slice(0, i);
    if (status >= 400) { const e = new Error('HTTP ' + status + ': ' + text.slice(0, 200)); e.status = status; throw e; }
    return text.trim() ? JSON.parse(text) : null;
}

function api(method, path, body, base) {
    const b = base || conf.server_url;
    try {
        return request(method, b + path, body);
    } catch (e) {
        // Server unter neuer Adresse nicht erreichbar: alte Adresse als Rückfall
        if (!e.network || base || !conf.server_url_previous) throw e;
        return request(method, conf.server_url_previous + path, body);
    }
}

// --------------------------------------------------------------------------
// Auswertung von Befehlsausgaben (rein, testbar)
// --------------------------------------------------------------------------

const CODENAMES = { '11': 'Big Sur', '12': 'Monterey', '13': 'Ventura', '14': 'Sonoma', '15': 'Sequoia', '26': 'Tahoe' };

function parseSysctlSec(text) {
    const m = /sec = (\d+)/.exec(text || '');
    return m ? parseInt(m[1], 10) : 0;
}

function parseLoadavg(text) {
    const n = String(text || '').replace(/[{}]/g, ' ').trim().split(/\s+/).map(parseFloat).filter(x => !isNaN(x));
    return n.length >= 3 ? n.slice(0, 3) : [0, 0, 0];
}

function parseVmStat(text) {
    const page = parseInt((/page size of (\d+) bytes/.exec(text || '') || [0, 4096])[1], 10);
    const val = (k) => { const m = new RegExp('Pages ' + k + ':\\s+(\\d+)').exec(text || ''); return m ? parseInt(m[1], 10) : 0; };
    return Math.floor((val('free') + val('inactive') + val('speculative') + val('purgeable')) * page / 1024);
}

// --------------------------------------------------------------------------
// Auslastung: alle 30 s messen (im Akkubetrieb alle 2 min), je Minute Mittel und Spitze; der Bericht nimmt die
// fertigen Minuten mit, was nicht ankam, bleibt bis zu 24 h im Puffer
// --------------------------------------------------------------------------

const METRIC_KEEP = 1440;
const metrics = { minutes: [], cur: null, last: 0, cpu: null };

function parseCpuSum(text, cores) {
    // „ps -A -o %cpu=“: Anteil je Prozess (100 % = ein Kern) – Summe durch Kerne = Auslastung des Rechners
    const sum = String(text || '').split('\n').map(parseFloat).filter(x => !isNaN(x)).reduce((a, b) => a + b, 0);
    return Math.max(0, Math.min(100, sum / Math.max(1, cores || 1)));
}

function metricAdd(at, vals) {
    const minute = Math.floor(at / 60) * 60;
    if (metrics.cur && metrics.cur.ts !== minute) metricClose();
    if (!metrics.cur) metrics.cur = { ts: minute, acc: {} };
    for (const k of Object.keys(vals)) {
        const v = vals[k];
        if (typeof v !== 'number' || isNaN(v)) continue;
        const a = metrics.cur.acc[k] || (metrics.cur.acc[k] = [0, v, 0]);
        a[0] += v; a[1] = Math.max(a[1], v); a[2] += 1;
    }
}

function metricClose() {
    const cur = metrics.cur;
    metrics.cur = null;
    if (!cur || !Object.keys(cur.acc).length) return;
    const item = { ts: cur.ts };
    for (const k of Object.keys(cur.acc)) {
        const [total, peak, n] = cur.acc[k];
        item[k] = Math.round(total / n * 100) / 100;
        if (k === 'cpu' || k === 'mem') item[k + '_max'] = Math.round(peak * 100) / 100;
    }
    metrics.minutes.push(item);
    if (metrics.minutes.length > METRIC_KEEP) metrics.minutes.splice(0, metrics.minutes.length - METRIC_KEEP);
}

function metricTake() {
    if (metrics.cur && metrics.cur.ts < Math.floor(nowSec() / 60) * 60) metricClose();
    return metrics.minutes.slice();
}

function metricAck(items) {
    const sent = {};
    for (const i of items || []) sent[i.ts] = true;
    metrics.minutes = metrics.minutes.filter(m => !sent[m.ts]);
}

function measureLoad() {
    const since = nowSec() - metrics.last;
    if (since < 30) return;
    if (since < 120 && /discharging/.test(out('/usr/bin/pmset -g batt'))) return;   // Akkubetrieb: seltener
    metrics.last = nowSec();
    const cores = parseInt(out('/usr/sbin/sysctl -n hw.ncpu') || '1', 10);
    const memKb = Math.floor(parseInt(out('/usr/sbin/sysctl -n hw.memsize') || '0', 10) / 1024);
    const vals = { cpu: parseCpuSum(out('/bin/ps -A -o %cpu='), cores) };
    metrics.cpu = vals.cpu;
    if (memKb > 0) vals.mem = Math.max(0, Math.min(100, 100 * (memKb - parseVmStat(out('/usr/bin/vm_stat'))) / memKb));
    const load = parseLoadavg(out('/usr/sbin/sysctl -n vm.loadavg'))[0];
    if (load || load === 0) vals.load = load / Math.max(1, cores);
    metricAdd(nowSec(), vals);
}

function parseSwap(text) {
    const num = (k) => { const m = new RegExp(k + ' = ([\\d.]+)M').exec(text || ''); return m ? Math.round(parseFloat(m[1]) * 1024) : 0; };
    return { total: num('total'), free: num('free') };
}

// Schreibgeschützt eingehängte Volumes (Ausgabe von /sbin/mount): Systemabbilder (Cryptex, Simulatoren),
// eingehängte .dmg-Installer – laufen nie voll und sind kein Datenträger, um den man sich kümmern muss
function parseReadOnly(text) {
    const ro = {};
    for (const line of String(text || '').split('\n')) {
        const m = /^\S+ on (.+) \(([^)]*)\)$/.exec(line.trim());
        if (m && /(^|,\s*)read-only(,|$)/.test(m[2])) ro[m[1]] = true;
    }
    return ro;
}

function parseDf(text, readOnly) {
    const ro = readOnly || {};
    const disks = [];
    const lines = String(text || '').split('\n').slice(1);
    const rows = lines.map(l => /^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+%\s+(.+)$/.exec(l.trim())).filter(Boolean);
    const hasData = rows.some(m => m[5] === '/System/Volumes/Data');
    for (const m of rows) {
        const [, dev, blocks, used, avail, mount] = m;
        if (!dev.startsWith('/dev/')) continue;
        if (mount.startsWith('/System/Volumes/') && mount !== '/System/Volumes/Data') continue;
        if (mount.startsWith('/Library/Developer/')) continue;     // Xcode-Simulatoren: schreibgeschützt, immer voll
        if (ro[mount] && mount !== '/' && mount !== '/System/Volumes/Data') continue;   // Abbilder, .dmg
        if (mount === '/' && hasData) continue;              // versiegeltes System; belegt wird das Daten-Volume
        disks.push({ device: dev, mount: mount === '/System/Volumes/Data' ? '/' : mount, fstype: 'apfs',
                     total: parseInt(blocks, 10) * 1024, used: parseInt(used, 10) * 1024, free: parseInt(avail, 10) * 1024 });
    }
    return disks;
}

// löschbarer Speicher (iCloud-Dateien, Caches, lokale Snapshots): „für wichtige Daten verfügbar“ minus wirklich frei
function addPurgeable(disks, cap) {
    if (!cap || !(cap.important > 0) || !(cap.available >= 0)) return disks;
    const root = disks.find(d => d.mount === '/');
    const purgeable = cap.important - cap.available;
    if (root && purgeable > 512 * 1024 * 1024) root.purgeable = purgeable;     // unter 0,5 GB: nicht erwähnen
    return disks;
}

function maskToPrefix(mask) {
    const n = parseInt(mask, 16);
    let bits = 0;
    for (let i = 31; i >= 0; i--) { if (n & (1 << i)) bits++; else break; }
    return bits;
}

function parseIfconfig(text) {
    const ifaces = [];
    let cur = null;
    for (const line of String(text || '').split('\n')) {
        const head = /^([a-zA-Z0-9]+): flags=\w+<([^>]*)> mtu (\d+)/.exec(line);
        if (head) {
            cur = { name: head[1], mac: '', state: head[2].split(',').includes('UP') ? 'up' : 'down',
                    mtu: parseInt(head[3], 10), speed: '', description: '', addresses: [] };
            ifaces.push(cur);
            continue;
        }
        if (!cur) continue;
        let m;
        if ((m = /^\s+ether ([0-9a-f:]{17})/.exec(line))) cur.mac = m[1];
        else if ((m = /^\s+inet (\d+\.\d+\.\d+\.\d+)(?: --> \S+)? netmask (0x[0-9a-f]+)/.exec(line))) {
            cur.addresses.push({ family: 'inet', address: m[1], prefix: maskToPrefix(m[2]),
                                 scope: m[1].startsWith('169.254.') ? 'link' : (m[1].startsWith('127.') ? 'host' : 'global'), dynamic: false });
        } else if ((m = /^\s+inet6 ([0-9a-f:]+)(%\S+)? prefixlen (\d+)/.exec(line))) {
            cur.addresses.push({ family: 'inet6', address: m[1], prefix: parseInt(m[3], 10),
                                 scope: m[1].startsWith('fe80') ? 'link' : (m[1] === '::1' ? 'host' : 'global'), dynamic: false });
        } else if ((m = /^\s+status: (\w+)/.exec(line))) cur.state = m[1] === 'active' ? 'up' : 'down';
        else if ((m = /^\s+media: (.+)$/.exec(line))) cur.speed = m[1].trim();
    }
    // Loopback und interne Apple-Schnittstellen ohne Adresse weglassen (VPN-utun mit Adresse bleibt)
    return ifaces.filter(i => i.name !== 'lo0' && (i.addresses.some(a => a.scope === 'global') || /^en\d+$/.test(i.name)));
}

function parseRoute(text) {
    const gw = /gateway: (\S+)/.exec(text || ''), dev = /interface: (\S+)/.exec(text || '');
    return gw ? { gateway: gw[1], dev: dev ? dev[1] : '' } : null;
}

function parseScutilDns(text) {
    const servers = [], search = [];
    let m;
    const re = /nameserver\[\d+\] : (\S+)/g;
    while ((m = re.exec(text || ''))) if (!servers.includes(m[1])) servers.push(m[1]);
    const rs = /search domain\[\d+\] : (\S+)/g;
    while ((m = rs.exec(text || ''))) if (!search.includes(m[1])) search.push(m[1]);
    return { servers: servers.slice(0, 10), search: search.slice(0, 10) };
}

// DHCP-Antwort („ipconfig getpacket en0“): welche DNS-Server und Suchdomänen der DHCP-Server vorgibt
function parseDhcpPacket(text) {
    const t = String(text || '');
    const list = (key) => {
        const m = new RegExp('^' + key + ' \\([^)]*\\): (.+)$', 'm').exec(t);
        if (!m) return [];
        return m[1].replace(/[{}]/g, ' ').split(/[,\s]+/).map(x => x.trim().replace(/\.$/, '')).filter(Boolean);
    };
    return { servers: list('domain_name_server'), search: list('domain_search').concat(list('domain_name')) };
}

// „networksetup -listnetworkserviceorder“: Gerät (en0) -> Dienstname („Wi-Fi“, „USB 10/100/1000 LAN“)
function parseServiceOrder(text) {
    const map = {};
    let name = '';
    for (const line of String(text || '').split('\n')) {
        const n = /^\((\d+|\*)\)\s+(.+)$/.exec(line.trim());
        if (n) { name = n[2].replace(/^\*/, '').trim(); continue; }
        const d = /Device:\s*([\w.]+)\)/.exec(line);
        if (d && name) map[d[1]] = name;
    }
    return map;
}

// Art der Verbindung aus dem Dienstnamen der Netzwerkeinstellungen
function linkKind(service, name) {
    const s = String(service || '');
    if (/wi-?fi|airport|wlan/i.test(s)) return 'wifi';
    if (/thunderbolt bridge/i.test(s)) return 'bridge';
    if (/ethernet|\blan\b|thunderbolt|usb.*lan|1000|2\.5g|10g/i.test(s)) return 'ethernet';
    if (/iphone|ipad|bluetooth/i.test(s)) return 'tether';
    if (/^utun|^ipsec|^ppp/.test(name || '') || /vpn/i.test(s)) return 'vpn';
    return '';
}

// „ipconfig getsummary en0“: Netzname des WLANs (ohne Ortungsdienste-Freigabe meldet macOS „<redacted>“ – dann leer)
function parseSsid(text) {
    const m = /^\s*SSID\s*:\s*(.+)$/m.exec(String(text || ''));
    const v = m ? m[1].trim() : '';
    return v && !/redacted/i.test(v) ? v.slice(0, 64) : '';
}

// „networksetup -getdnsservers <Dienst>“ / „-getsearchdomains“: fest eingetragene Werte; „There aren't any …“ = keine
function parseManualList(text) {
    const t = String(text || '');
    if (/aren't any|not a recognized/i.test(t)) return [];
    return t.split('\n').map(x => x.trim()).filter(x => x && !/\s/.test(x));
}

// Herkunft je Wert: fest eingetragen hat Vorrang (ersetzt die DHCP-Vorgabe ganz), dann DHCP; nicht zuzuordnen → ''
function sourceOf(values, manual, fromDhcp) {
    if (!values || !values.length) return '';
    if (manual && manual.length) {
        const n = values.filter(v => manual.includes(v)).length;
        if (n === values.length) return 'static';
        if (!fromDhcp) return '';
        const rest = values.filter(v => !manual.includes(v));
        return rest.every(v => fromDhcp.includes(String(v).replace(/\.$/, ''))) ? (n ? 'mixed' : 'dhcp') : '';
    }
    return dnsSource(values, fromDhcp);
}

// Herkunft einer Liste: alle aus DHCP → dhcp, keiner → static, sonst mixed; unbekannt (null) → ''
function dnsSource(values, fromDhcp) {
    if (!values || !values.length || !fromDhcp) return '';
    const n = values.filter(v => fromDhcp.includes(String(v).replace(/\.$/, ''))).length;
    return n === values.length ? 'dhcp' : n === 0 ? 'static' : 'mixed';
}

function parsePs(text) {
    const paths = {};
    for (const line of String(text || '').split('\n')) {
        const m = /^\s*(\d+)\s+(.+)$/.exec(line);
        if (m) paths[m[1]] = m[2].trim();
    }
    return paths;
}

function parseLsof(text, paths) {
    // lsof -F pcPtn: p<pid> c<befehl>, je Datei f<fd> t<IPv4|IPv6> P<protokoll> n<adresse:port>
    const outList = [], seen = {};
    let pid = '', cmd = '', file = null;
    const flush = () => {
        const f = file;
        file = null;
        if (!f || !f.n || f.n.includes('->') || outList.length >= 500) return;    // verbundene UDP-Sockets
        const i = f.n.lastIndexOf(':');
        const port = parseInt(f.n.slice(i + 1), 10);
        if (!(port > 0)) return;
        let addr = f.n.slice(0, i).replace(/^\[|\]$/g, '');
        if (addr === '*') addr = f.t === 'IPv6' ? '::' : '0.0.0.0';
        const p = (f.P || 'tcp').toLowerCase() + (f.t === 'IPv6' || addr.includes(':') ? '6' : '');
        const key = p + '|' + addr + '|' + port;
        if (seen[key]) return;
        seen[key] = true;
        const path = (paths || {})[pid] || '';
        outList.push({ proto: p, address: addr, port: port, process: cmd || path.split('/').pop(), path: path,
                       loopback: addr.startsWith('127.') || addr === '::1' });
    };
    for (const line of String(text || '').split('\n')) {
        const k = line[0], v = line.slice(1);
        if (k === 'p') { flush(); pid = v; cmd = ''; } else if (k === 'c') cmd = v;
        else if (k === 'f') { flush(); file = {}; } else if (file && 'tPn'.includes(k) && k) file[k] = v;
    }
    flush();
    return outList;
}

function parseFirewall(state, blockall, signed, stealth, apps) {
    const s = String(state || '').toLowerCase();
    const enabled = /state = [12]/.test(s) || (/enabled/.test(s) && !/disabled/.test(s));
    const b = String(blockall || '').toLowerCase();
    const blockAll = /state = 2/.test(s) || (!/disabled/.test(b) && /(enabled|set to block all)/.test(b));
    const sig = String(signed || '').split('\n');
    const on = (re) => sig.some(l => re.test(l) && /enabled/i.test(l));
    const rules = [];
    const re = /^\s*\d+\s*:\s*(.+?)\s*\n\s*\(\s*(Allow|Block) incoming connections\s*\)/gim;
    let m;
    while ((m = re.exec(String(apps || '')))) {
        rules.push({ action: m[2].toLowerCase(), direction: 'in', program: m[1].trim(), scope: 'app' });
        if (rules.length >= 1000) break;
    }
    return { type: 'macos', tool: 'socketfilterfw', active: enabled, default_incoming: blockAll ? 'deny' : 'app',
             block_all: blockAll, stealth: /(enabled|is on)/i.test(stealth || '') && !/(disabled|is off)/i.test(stealth || ''),
             allow_signed: on(/built-in/i), allow_signed_downloaded: on(/downloaded/i), rules: rules };
}

function parseSoftwareUpdate(text) {
    // macOS 11+: "* Label: X" + "\tTitle: T, Version: V, Size: S, Recommended: YES, Action: restart,"
    // macOS 10.15: "   * X" + "\tT (V), 1234K [recommended] [restart]"
    const ups = [];
    const lines = String(text || '').split('\n');
    for (let i = 0; i < lines.length; i++) {
        let m = /^\s*\*\s+Label:\s*(.+)$/.exec(lines[i]);
        if (m) {
            const label = m[1].trim(), info = lines[i + 1] || '';
            const field = (k) => { const x = new RegExp(k + ':\\s*([^,]+)').exec(info); return x ? x[1].trim() : ''; };
            const title = field('Title') || label;
            ups.push(update(label, title, field('Version'), field('Recommended').toUpperCase() === 'YES',
                            /restart/i.test(field('Action'))));
            continue;
        }
        m = /^\s+\*\s+(\S.*)$/.exec(lines[i]);
        if (m && !/Label:/.test(lines[i])) {
            const info = lines[i + 1] || '';
            const t = /^\s*(.+?) \(([^)]+)\)/.exec(info);
            ups.push(update(m[1].trim(), t ? t[1] : m[1].trim(), t ? t[2] : '', /\[recommended\]/i.test(info), /\[restart\]/i.test(info)));
        }
    }
    return ups;
}

// Komplettes macOS-Update (auch Punkt-Updates wie 15.3) – Sicherheits-Antworten (RSR, „(a)“) und
// Hintergrund-Sicherheitsverbesserungen gehören nicht dazu
function isOsUpdate(label, title) {
    return /^macos/i.test(label || '') && !/(rapid|background|security|sicherheit|\([a-z]\))/i.test(label + ' ' + (title || ''));
}

function update(label, title, version, recommended, restart) {
    // Apple kennzeichnet Sicherheitsupdates nicht eigens: empfohlene Updates, Sicherheits-Antworten (RSR/BSI) und
    // XProtect/MRT zählen als Sicherheitsupdate – ein komplettes macOS-Update nicht (eigenes Systemupdate)
    const security = !isOsUpdate(label, title) &&
        (recommended || /(security|sicherheit|rapid|background|xprotect|mrt)/i.test(label + ' ' + title));
    return { name: title + (version ? ' ' + version : ''), arch: '', current_version: '', new_version: version || label,
             source: 'Softwareupdate', security: security, label: label, restart: restart };
}

function parseDsclUsers(text, adminText) {
    const admins = String(adminText || '').replace(/^GroupMembership:/, '').trim().split(/\s+/).filter(Boolean);
    const users = [];
    for (const block of String(text || '').split(/\n-\n?/)) {
        const get = (k) => { const m = new RegExp('^' + k + ':\\s*(\\S+)', 'm').exec(block); return m ? m[1] : ''; };
        const name = get('RecordName'), uid = parseInt(get('UniqueID'), 10);
        if (!name || name.startsWith('_') || !(uid >= 500) || uid === 4294967294) continue;
        const shell = get('UserShell');
        users.push({ name: name, uid: uid, admin: admins.includes(name), login: !/(false|nologin)$/.test(shell),
                     system: false, password: 'unknown', groups: admins.includes(name) ? ['admin'] : [], ssh_keys: [] });
    }
    return users;
}

// Nur Programme, die man im Finder unter „Programme“ sieht: /Applications, ~/Applications, /System/Applications
// (und die Apple-Dienstprogramme in CoreServices) – nicht Helfer in Datencontainern (~/Library/Group Containers/
// group.is.workflow…), Caches, Frameworks oder in anderen Apps eingebettete Hilfs-Apps
// Programme, die sich im Herstellerordner unter „Application Support“ installieren (z. B. JDownloader:
// ~/Library/Application Support/JDownloader 2/JDownloader2.app) – nur direkt dort, nicht tiefer
const APP_SUPPORT_APP = /^(\/Users\/[^/]+)?\/Library\/Application Support\/[^/]+\/[^/]+\.app$/;

function isRealApp(path) {
    if (!path) return true;                                  // ältere Ausgaben ohne Pfad: wie bisher
    if (/\.app\/.+\.app$/i.test(path)) return false;          // eingebettet (Foo.app/Contents/…/Bar.app)
    return /^(\/Applications\/|\/System\/Applications\/|\/Users\/[^/]+\/Applications\/|\/System\/Library\/CoreServices\/(Applications\/)?[^/]+\.app$)/.test(path)
        || APP_SUPPORT_APP.test(path);
}

// Rang des Ortes: Programme-Ordner vor Benutzer-Programmen vor CoreServices – gibt es eine App doppelt (Siri, Tipps:
// /System/Applications und /System/Library/CoreServices), zählt eine, immer dieselbe
function appRank(path) {
    if (/^\/(System\/)?Applications\//.test(path)) return 0;
    if (/^\/Users\/[^/]+\/Applications\//.test(path)) return 1;
    return path ? 2 : 3;
}

// Selbst gebaute Apps (Xcode): Build-Ordner (DerivedData, Archives, …/Build/Products/) – nicht installiert, nur gebaut
const DEV_BUILD_PATH = /\/Library\/Developer\/Xcode\/(DerivedData|Archives)\/|\/Build\/Products\/|\/Index\.noindex\//;

function isDevBuildPath(path) {
    return DEV_BUILD_PATH.test(path) && !/\.app\/.+\.app$/i.test(path);      // eingebettete Helfer weiter nicht
}

// Signatur einer App ohne bekannte Herkunft: Entwicklungszertifikat („Apple Development“, „Mac Developer“) oder nur
// lokal signiert (ad hoc) = selbst gebaut; „Developer ID“ = verteilt (installiert)
function devSignature(codesignText) {
    const t = String(codesignText || '');
    if (/^Authority=(Apple Development|Mac Developer):/m.test(t)) return 'dev_certificate';
    if (/Signature=adhoc/.test(t) || /^Authority=Sign to Run Locally/m.test(t)) return 'adhoc';
    return '';
}

function parseApps(json) {
    let items = [];
    try { items = (JSON.parse(json || '{}').SPApplicationsDataType) || []; } catch (e) { items = []; }
    const best = {}, order = [];
    for (const a of items) {
        const name = String(a._name || '').trim();
        const path = String(a.path || '');
        const dev = isDevBuildPath(path);
        if (!name || !(dev || isRealApp(path))) continue;
        const item = { name: name, version: String(a.version || '').trim(), arch: '',
                       source: dev ? 'development' : String(a.obtained_from || ''), path: path.slice(0, 300) };
        if (dev) item.dev = 'build_folder';
        const cur = best[name];
        if (!cur) { best[name] = item; order.push(name); continue; }
        const r = appRank(item.path) - appRank(cur.path);
        if (r < 0 || (r === 0 && (compareVersion(item.version, cur.version) > 0 ||
                                  (compareVersion(item.version, cur.version) === 0 && item.path < cur.path)))) best[name] = item;
    }
    return order.slice(0, 3000).map(n => best[n]);
}

function parseHardware(json) {
    let h = {};
    try { h = ((JSON.parse(json || '{}').SPHardwareDataType) || [])[0] || {}; } catch (e) { h = {}; }
    return { model: h.machine_model || '', name: h.machine_name || '', chip: h.chip_type || h.cpu_type || '',
             serial: h.serial_number || '', uuid: String(h.platform_UUID || '').toLowerCase() };
}

function prefBool(text, dflt) {
    const t = String(text || '').trim();
    if (t === '1' || /^true$/i.test(t)) return true;
    if (t === '0' || /^false$/i.test(t)) return false;
    return dflt;
}

function autoUpdateState(read) {
    // read(key) -> Ausgabe von „defaults read“ (verwaltete Einstellung per MDM hat Vorrang) oder '' wenn nicht gesetzt
    const keys = { AutomaticCheckEnabled: true, AutomaticDownload: true, CriticalUpdateInstall: true,
                   ConfigDataInstall: true, AutomaticallyInstallMacOSUpdates: false };
    const v = {};
    for (const k of Object.keys(keys)) v[k] = prefBool(read(k), keys[k]);
    const enabled = v.AutomaticCheckEnabled && v.AutomaticDownload && v.CriticalUpdateInstall && v.AutomaticallyInstallMacOSUpdates;
    const missing = Object.keys(v).filter(k => !v[k]);
    return { tool: 'Softwareupdate', enabled: enabled, settings: v,
             detail: enabled ? 'prüfen, laden und macOS-/Sicherheitsupdates automatisch installieren'
                             : 'aus: ' + missing.join(', ') };
}

// Sicherheitsprotokoll: ausgewählte Einträge aus „log show“ (Arten wie beim Linux- und Windows-Agent)
const SECLOG_PREDICATE = '((process == "sshd" OR process == "sshd-session") AND (eventMessage CONTAINS "Failed " OR ' +
    'eventMessage CONTAINS "Accepted ")) OR (process == "sudo" AND eventMessage CONTAINS "incorrect password") OR ' +
    '(process == "opendirectoryd" AND eventMessage CONTAINS "Failed to authenticate") OR ' +
    '(process == "sysadminctl" AND (eventMessage CONTAINS[c] "creating user" OR eventMessage CONTAINS[c] "deleting user"))';
const SECLOG_RULES = [
    [/Failed (?:password|publickey|keyboard-interactive\/pam|none) for (?:invalid user )?(\S+) from (\S+)/, 'login_failed'],
    [/Accepted \S+ for (\S+) from (\S+)/, 'login_remote'],
    [/^\s*(\S+) : (?:\d+ )?incorrect password attempts?/, 'sudo_failed'],
    [/Failed to authenticate user <?([^>\s(]+)>?/, 'login_failed'],
    [/creating user (?:record )?'?([^'\s]+)/i, 'user_created'],
    [/deleting user (?:record )?'?([^'\s]+)/i, 'user_deleted'],
];

function logTime(ts) {
    // „2026-10-18 10:00:01.123456+0200“ -> Unix-Sekunden
    const m = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(?:\.\d+)?([+-]\d{2})(\d{2})$/.exec(String(ts || '').trim());
    return m ? Math.floor(Date.parse(m[1] + 'T' + m[2] + m[3] + ':' + m[4]) / 1000) : 0;
}

function parseSecurityLog(ndjson) {
    const events = [];
    for (const line of String(ndjson || '').split('\n')) {
        let e;
        try { e = JSON.parse(line); } catch (err) { continue; }
        const msg = String(e.eventMessage || '');
        const proc = String(e.processImagePath || '').split('/').pop();
        for (const [rx, kind] of SECLOG_RULES) {
            const m = rx.exec(msg);
            if (m) {
                events.push({ ts: logTime(e.timestamp), kind: kind, user: m[1] || '', source: m[2] || '',
                              message: (proc + ': ' + msg).slice(0, 500) });
                break;
            }
        }
    }
    return events.slice(-300);
}

function getSecurityEvents(state) {
    const st = readJson(SECLOG_STATE, {});
    const since = st.since || nowSec() - 3600;
    const until = nowSec();
    const start = out('/bin/date -r ' + since + " '+%Y-%m-%d %H:%M:%S'");
    const r = sh('/usr/bin/log show --style ndjson --start ' + q(start) + ' --predicate ' + q(SECLOG_PREDICATE) + ' | tail -n 3000');
    state.seclogPending = until;
    return parseSecurityLog(r.out).filter(e => !e.ts || e.ts >= since);
}

// --------------------------------------------------------------------------
// Inventar
// --------------------------------------------------------------------------

function cached(path, maxAge, fn, force) {
    const c = readJson(path, null);
    if (!force && c && nowSec() - (c.at || 0) < maxAge) return c.data;
    try {
        const data = fn();
        writePrivate(path, JSON.stringify({ at: nowSec(), data: data }));
        return data;
    } catch (e) {
        log('Abfrage fehlgeschlagen (' + path + '): ' + e.message);
        return c ? c.data : [];
    }
}

function getUpdates(force) {
    // softwareupdate fragt Apple – nur alle 6 Stunden (und nach einem Update-Job)
    return cached(UPDATES_CACHE, 6 * 3600, () => {
        return parseSoftwareUpdate(sh('/usr/sbin/softwareupdate -l', { stderr: true }).out);
    }, force);
}

// system_profiler kennt nur, was macOS registriert hat – manche Programme (z. B. JDownloader mit eigenem Installer)
// fehlen dort. Deshalb die Programme-Ordner zusätzlich direkt durchsuchen (bis 2 Ebenen tief, keine eingebetteten Apps).
function scanAppFolders(apps, users, run, read) {
    const known = {};
    for (const a of apps) if (a.path) known[a.path] = true;
    const dirs = ['/Applications', '/Library/Application Support'].concat(
        users.map(u => u.home + '/Applications'), users.map(u => u.home + '/Library/Application Support'));
    const found = run('/usr/bin/find ' + dirs.map(q).join(' ') + ' -maxdepth 3 -name "*.app" -prune -type d 2>/dev/null')
        .split('\n').filter(p => p && !known[p] && isRealApp(p) && !/\.app\/.+\.app$/i.test(p)).slice(0, 150);
    for (const path of found) {
        let info = {};
        try { info = JSON.parse(run('/usr/bin/plutil -convert json -o - ' + q(path + '/Contents/Info.plist')) || '{}'); } catch (e) { info = {}; }
        const name = String(info.CFBundleDisplayName || info.CFBundleName || path.split('/').pop().replace(/\.app$/i, '')).trim();
        const store = read(path + '/Contents/_MASReceipt/receipt') !== '';
        apps.push({ name: name, version: String(info.CFBundleShortVersionString || info.CFBundleVersion || '').trim(), arch: '',
                    source: store ? 'mac_app_store' : '', path: path.slice(0, 300), bundle_id: String(info.CFBundleIdentifier || ''),
                    found_by: 'folder' });
    }
    return apps;
}

// Bundle-ID je Programm (für den Deinstallations-Befehl: Einstellungen, Caches unter ~/Library); Apples eigene nicht
function addBundleIds(apps, run) {
    let n = 0;
    for (const a of apps) {
        if (a.bundle_id || !a.path || a.source === 'apple' || n >= 300) continue;
        n += 1;
        const id = run('/usr/bin/plutil -extract CFBundleIdentifier raw -o - ' + q(a.path + '/Contents/Info.plist')).trim();
        if (/^[A-Za-z0-9.-]{3,200}$/.test(id)) a.bundle_id = id;
    }
    return apps;
}

// Größe je Programm (du -sk). Teuer bei großen Apps (Xcode) – daher je Pfad mit Änderungszeit zwischengespeichert:
// neu gemessen wird nur, was neu ist oder sich geändert hat, höchstens 60 je Lauf (der Rest kommt beim nächsten).
const SIZES_CACHE = DIR + '/appsizes.json';
function addAppSizes(apps, run, cache) {
    const paths = apps.filter(a => a.path && a.source !== 'apple' && !/^\/System\//.test(a.path)).map(a => a.path);
    const mtimes = {};
    for (let i = 0; i < paths.length; i += 40) {
        for (const line of run('/usr/bin/stat -f "%m %N" ' + paths.slice(i, i + 40).map(q).join(' ') + ' 2>/dev/null').split('\n')) {
            const m = /^(\d+) (.+)$/.exec(line.trim());
            if (m) mtimes[m[2]] = parseInt(m[1], 10);
        }
    }
    const next = {};
    let measured = 0;
    for (const p of paths) {
        if (!(p in mtimes)) continue;
        const c = cache[p];
        if (c && c[0] === mtimes[p]) { next[p] = c; continue; }
        if (measured >= 60) { if (c) next[p] = c; continue; }
        measured += 1;
        const m = /^(\d+)/.exec(run('/usr/bin/nice -n 19 /usr/bin/du -sk ' + q(p) + ' 2>/dev/null').trim());
        if (m) next[p] = [mtimes[p], parseInt(m[1], 10) * 1024];
    }
    for (const a of apps) if (next[a.path]) a.size = next[a.path][1];
    return { apps: apps, cache: next };
}

function markDevBuilds(apps, codesign) {
    // Apps ohne bekannte Herkunft außerhalb der Build-Ordner: Signatur prüfen (höchstens 40)
    let n = 0;
    for (const a of apps) {
        if (a.dev || !a.path || !/^(unknown|)$/.test(a.source) || n >= 60) continue;
        n += 1;
        const sig = codesign(a.path);
        const kind = devSignature(sig);
        if (kind) { a.source = 'development'; a.dev = kind; }
        else if (!a.source) a.source = /^Authority=Developer ID Application/m.test(sig) ? 'identified_developer'
            : /^Authority=Apple Mac OS Application Signing/m.test(sig) ? 'mac_app_store' : /^Authority=Software Signing/m.test(sig) ? 'apple' : 'unknown';
    }
    return apps;
}

function getApps() {
    return cached(APPS_CACHE, 3600, () => {
        const run = (cmd) => out(cmd);
        const apps = scanAppFolders(parseApps(out('/usr/sbin/system_profiler -json -detailLevel mini SPApplicationsDataType')),
                                    homes(), run, path => sys.read(path));
        const done = addBundleIds(markDevBuilds(apps, path => sh('/usr/bin/codesign -dv --verbose=2 ' + q(path), { stderr: true }).out), run);
        const sized = addAppSizes(done, run, readJson(SIZES_CACHE, {}));
        writePrivate(SIZES_CACHE, JSON.stringify(sized.cache));
        return sized.apps;
    });
}

function getNet() {
    const ifaces = parseIfconfig(out('/sbin/ifconfig -a'));
    const flat = [];
    const fromDhcp = { servers: [], search: [] };
    for (const i of ifaces) {
        const pkt = i.addresses.some(a => a.family === 'inet') ? sh('/usr/sbin/ipconfig getpacket ' + q(i.name)) : { code: 1 };
        const dhcp = pkt.code === 0;
        if (dhcp) {
            const p = parseDhcpPacket(pkt.out);
            fromDhcp.servers.push(...p.servers);
            fromDhcp.search.push(...p.search);
        }
        for (const a of i.addresses) {
            if (a.family === 'inet' && dhcp) a.dynamic = true;
            flat.push({ iface: i.name, address: a.address, family: a.family, mac: i.mac });
        }
    }
    const routes = [];
    const r4 = parseRoute(out('/sbin/route -n get default'));
    if (r4) routes.push({ dst: 'default', gateway: r4.gateway, dev: r4.dev, family: 'inet' });
    const r6 = parseRoute(out('/sbin/route -n get -inet6 default'));
    if (r6) routes.push({ dst: 'default', gateway: r6.gateway, dev: r6.dev, family: 'inet6' });
    const paths = parsePs(out('/bin/ps -axo pid=,comm='));
    const listening = parseLsof(out('/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN -iUDP -F pcPtn'), paths);
    const fw = parseFirewall(out(ALF + ' --getglobalstate'), out(ALF + ' --getblockall'), out(ALF + ' --getallowsigned'),
                             out(ALF + ' --getstealthmode'), out(ALF + ' --listapps'));
    const dns = parseScutilDns(out('/usr/sbin/scutil --dns'));
    // fest eingetragene DNS-Server/Suchdomänen der aktiven Verbindung (Systemeinstellungen → Netzwerk → DNS)
    const services = parseServiceOrder(out('/usr/sbin/networksetup -listnetworkserviceorder'));
    const service = r4 ? services[r4.dev] : '';
    // Art der Verbindung (WLAN, LAN, …) aus dem Dienstnamen; beim WLAN der Netzname, sofern macOS ihn herausgibt
    for (const i of ifaces) {
        i.description = services[i.name] || '';
        i.kind = linkKind(i.description, i.name);
        if (i.kind === 'wifi' && i.state === 'up') {
            const ssid = parseSsid(out('/usr/sbin/ipconfig getsummary ' + q(i.name)));
            if (ssid) i.ssid = ssid;
        }
        if (/^autoselect$/i.test(i.speed)) i.speed = '';       // „autoselect“ ist keine Geschwindigkeit
    }
    const manualServers = service ? parseManualList(out('/usr/sbin/networksetup -getdnsservers ' + q(service))) : [];
    const manualSearch = service ? parseManualList(out('/usr/sbin/networksetup -getsearchdomains ' + q(service))) : [];
    dns.servers_source = sourceOf(dns.servers, manualServers, fromDhcp.servers);
    dns.search_source = sourceOf(dns.search, manualSearch, fromDhcp.search);
    dns.servers_dhcp = fromDhcp.servers.filter((v, i, l) => l.indexOf(v) === i).slice(0, 10);
    dns.servers_static = manualServers.slice(0, 10);
    return { flat: flat, net: { interfaces: ifaces, routes: routes, listening: listening, dns: dns, firewall: fw } };
}

function readPref(domain, key) {
    for (const d of [SU_MANAGED, domain]) {
        const r = sh('/usr/bin/defaults read ' + q(d) + ' ' + q(key));
        if (r.code === 0) return r.out.trim();
    }
    return '';
}

function getMacFacts(hw) {
    const guest = prefBool(out('/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled'), false);
    const auto = out('/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser');
    const fv = out('/usr/bin/fdesetup status');
    const gk = out('/usr/sbin/spctl --status');
    const sip = out('/usr/bin/csrutil status');
    const mdm = out('/usr/bin/profiles status -type enrollment');
    return { model: hw.model, model_name: hw.name, chip: hw.chip, serial: hw.serial,
             filevault: fv ? /FileVault is On/i.test(fv) : null, filevault_detail: fv.split('\n')[0] || '',
             gatekeeper: gk ? /assessments enabled/i.test(gk) : null,
             sip: sip ? /status: enabled/i.test(sip) : null,
             guest: guest, auto_login: auto || '',
             ssh: sh('/bin/launchctl print system/com.openssh.sshd').code === 0,
             screen_sharing: sh('/bin/launchctl print system/com.apple.screensharing').code === 0,
             mdm: /MDM enrollment: Yes/i.test(mdm), mdm_detail: mdm.split('\n').filter(Boolean).join('; ').slice(0, 200),
             extra: cached(EXTRA_CACHE, 3600, collectExtras) };
}

// --------------------------------------------------------------------------
// Zusatzinfos (stündlich): Autostart, Hintergrundobjekte, Berechtigungen, Akku, Time Machine, Startsicherheit,
// Konfigurationsprofile, Browser-Erweiterungen, Freigaben, Bluetooth, Drucker – alles nur lesen
// --------------------------------------------------------------------------

function parseCodesign(text) {
    const t = String(text || '');
    if (/not signed at all|code object is not signed/i.test(t)) return { signed: false, authority: '', team: '' };
    const auth = (/^Authority=(.+)$/m.exec(t) || [])[1] || '';
    const team = (/^TeamIdentifier=(.+)$/m.exec(t) || [])[1] || '';
    if (!auth && !team) return { signed: null, authority: '', team: '' };
    return { signed: true, authority: auth.trim(), team: team === 'not set' ? '' : team.trim(),
             apple: /^Software Signing$|Apple/.test(auth) && !/Developer ID/.test(auth) };
}

function parseLaunchPlist(json, file, scope) {
    let p = {};
    try { p = JSON.parse(json || '{}'); } catch (e) { return null; }
    const args = Array.isArray(p.ProgramArguments) ? p.ProgramArguments : [];
    const program = String(p.Program || args[0] || '');
    return { label: String(p.Label || file.split('/').pop().replace(/\.plist$/, '')), program: program.slice(0, 300),
             args: args.slice(1, 6).map(a => String(a).slice(0, 120)), run_at_load: !!p.RunAtLoad,
             keep_alive: !!p.KeepAlive, disabled: !!p.Disabled, scope: scope, file: file };
}

// „sfltool dumpbtm“: Anmelde- und Hintergrundobjekte (Systemeinstellungen → Allgemein → Anmeldeobjekte)
function parseBtm(text) {
    const items = [], seen = {};
    let uid = '', cur = null;
    const flush = () => {
        if (!cur || !cur.name) return;
        const key = uid + '|' + (cur.identifier || cur.name);
        if (seen[key]) return;
        seen[key] = true;
        items.push(cur);
    };
    for (const line of String(text || '').split('\n')) {
        const u = /Records for UID (-?\d+)/.exec(line);
        if (u) { flush(); cur = null; uid = u[1]; continue; }
        if (/^\s*#\d+:\s*$/.test(line)) { flush(); cur = { uid: uid }; continue; }
        const m = /^\s*([A-Za-z ]+):\s*(.*)$/.exec(line);
        if (!m || !cur) continue;
        const k = m[1].trim(), v = m[2].trim();
        if (k === 'Name') cur.name = v.replace(/^\(null\)$/, '');
        else if (k === 'Developer Name') cur.developer = v.replace(/^\(null\)$/, '');
        else if (k === 'Type') cur.type = v.replace(/\s*\(0x[0-9a-f]+\)$/i, '');
        else if (k === 'Disposition') { cur.enabled = /\benabled\b/.test(v); cur.allowed = /\ballowed\b/.test(v); }
        else if (k === 'Identifier') cur.identifier = v;
        else if (k === 'URL') cur.url = v.replace(/^file:\/\//, '');
        else if (k === 'Executable Path') cur.executable = v;
    }
    flush();
    return items.filter(i => i.type && !/^(developer|container)/.test(i.type)).slice(0, 200);
}

const TCC_SERVICES = {
    kTCCServiceSystemPolicyAllFiles: 'full_disk', kTCCServiceAccessibility: 'accessibility',
    kTCCServiceScreenCapture: 'screen_recording', kTCCServiceCamera: 'camera', kTCCServiceMicrophone: 'microphone',
    kTCCServiceAppleEvents: 'automation', kTCCServiceListenEvent: 'input_monitoring', kTCCServicePostEvent: 'input_control',
    kTCCServiceSystemPolicyDesktopFolder: 'desktop', kTCCServiceSystemPolicyDocumentsFolder: 'documents',
    kTCCServiceSystemPolicyDownloadsFolder: 'downloads', kTCCServiceSystemPolicyRemovableVolumes: 'removable',
    kTCCServiceSystemPolicyNetworkVolumes: 'network_volumes', kTCCServiceAddressBook: 'contacts',
    kTCCServiceCalendar: 'calendar', kTCCServiceReminders: 'reminders', kTCCServicePhotos: 'photos',
    kTCCServiceDeveloperTool: 'developer_tools', kTCCServiceSystemPolicyAppBundles: 'app_management',
};

function parseTcc(json, user) {
    let rows = [];
    try { rows = JSON.parse(json || '[]'); } catch (e) { return []; }
    return rows.filter(r => TCC_SERVICES[r.service] && (r.auth_value === 2 || r.auth_value === 3))
        .map(r => ({ service: TCC_SERVICES[r.service], client: String(r.client || '').slice(0, 200),
                     path: Number(r.client_type) === 1, user: user, since: Number(r.last_modified) || 0,
                     limited: r.auth_value === 3 }));
}

function parseBattery(json) {
    let items = [];
    try { items = JSON.parse(json || '{}').SPPowerDataType || []; } catch (e) { return null; }
    const b = items.find(i => i.sppower_battery_health_info || i.sppower_battery_charge_info);
    if (!b) return null;
    const h = b.sppower_battery_health_info || {}, c = b.sppower_battery_charge_info || {};
    const cap = parseInt(String(h.sppower_battery_health_maximum_capacity || '').replace('%', ''), 10);
    return { cycles: Number(h.sppower_battery_cycle_count) || 0, condition: String(h.sppower_battery_health || ''),
             max_capacity: isNaN(cap) ? null : cap,
             charge: Number(c.sppower_battery_state_of_charge) || null,
             charging: /TRUE|yes/i.test(String(c.sppower_battery_is_charging || '')) };
}

function parseTmDestinations(text) {
    const dests = [];
    let cur = null;
    for (const line of String(text || '').split('\n')) {
        const m = /^(\w[\w ]*?)\s*:\s*(.*)$/.exec(line.trim());
        if (/^=+$/.test(line.trim())) { if (cur) dests.push(cur); cur = {}; continue; }
        if (!m) continue;
        cur = cur || {};
        if (m[1] === 'Name') cur.name = m[2];
        else if (m[1] === 'Kind') cur.kind = m[2];
        else if (m[1] === 'Mount Point') cur.mount = m[2];
    }
    if (cur && cur.name) dests.push(cur);
    return dests.filter(d => d.name);
}

// letzte Sicherung: größtes Datum aus „defaults read … Destinations“ (SnapshotDates) bzw. „tmutil latestbackup“
function lastTmBackup(prefsText, latest) {
    let best = 0;
    const re = /(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})( ?[+-]\d{4}|Z)?/g;
    let m;
    while ((m = re.exec(String(prefsText || '')))) {
        const iso = m[1] + 'T' + m[2] + (m[3] ? m[3].trim().replace(/^([+-]\d{2})(\d{2})$/, '$1:$2') : 'Z');
        const t = Date.parse(iso);
        if (!isNaN(t)) best = Math.max(best, Math.floor(t / 1000));
    }
    const l = /(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})/.exec(String(latest || ''));
    if (l) {
        const t = Date.parse(l[1] + '-' + l[2] + '-' + l[3] + 'T' + l[4] + ':' + l[5] + ':' + l[6]);
        if (!isNaN(t)) best = Math.max(best, Math.floor(t / 1000));
    }
    return best || null;
}

function parseProfiles(text) {
    const byKey = {};
    for (const line of String(text || '').split('\n')) {
        const m = /^(\S+?\[\d+\])\s+attribute:\s*(\w+):\s*(.*)$/.exec(line.trim());
        if (!m) continue;
        const p = byKey[m[1]] || (byKey[m[1]] = { scope: m[1].startsWith('_computerlevel') ? 'device' : 'user',
                                                    user: m[1].startsWith('_computerlevel') ? '' : m[1].replace(/\[\d+\]$/, '') });
        if (m[2] === 'name') p.name = m[3];
        else if (m[2] === 'organization') p.organization = m[3];
        else if (m[2] === 'profileIdentifier') p.identifier = m[3];
        else if (m[2] === 'installationDate') p.installed = m[3];
    }
    return Object.values(byKey).filter(p => p.name || p.identifier).slice(0, 100);
}

function chromeName(manifest, messages) {
    let name = String(manifest.name || '');
    const m = /^__MSG_(.+)__$/.exec(name);
    if (m && messages) {
        const key = Object.keys(messages).find(k => k.toLowerCase() === m[1].toLowerCase());
        if (key && messages[key] && messages[key].message) name = String(messages[key].message);
    }
    return name;
}

function parseFirefoxAddons(json) {
    let d = {};
    try { d = JSON.parse(json || '{}'); } catch (e) { return []; }
    return (d.addons || []).filter(a => a.type === 'extension' && a.location !== 'app-system-defaults'
                                         && a.location !== 'app-builtin' && !(a.id || '').endsWith('@mozilla.org'))
        .map(a => ({ id: String(a.id || ''), name: String((a.defaultLocale || {}).name || a.id || ''),
                     version: String(a.version || ''), enabled: !!a.active && !a.userDisabled }));
}

// „pluginkit -mAvvv -p com.apple.Safari.web-extension“: + = eingeschaltet, - = ausgeschaltet
function parsePluginkit(text) {
    const out = [];
    let cur = null;
    for (const line of String(text || '').split('\n')) {
        const h = /^\s*([+\-=!?]?)\s+(\S+)\((.*)\)\s*$/.exec(line);
        if (h && !/=\s/.test(line)) { cur = { id: h[2], version: h[3], enabled: h[1] !== '-', name: '' }; out.push(cur); continue; }
        const m = /^\s*(Display Name|Path)\s*=\s*(.*)$/.exec(line);
        if (m && cur) { if (m[1] === 'Display Name') cur.name = m[2]; else cur.path = m[2]; }
    }
    return out.map(e => ({ id: e.id, name: e.name || e.id, version: e.version, enabled: e.enabled }));
}

function launchdEnabled(text, label) {
    const m = new RegExp('"' + label.replace(/\./g, '\\.') + '"\\s*=>\\s*(\\w+)').exec(String(text || ''));
    if (!m) return null;
    return /^(enabled|false)$/.test(m[1]);              // print-disabled: „=> disabled/true“ heißt aus
}

function parseBluetooth(json) {
    let d = {};
    try { d = (JSON.parse(json || '{}').SPBluetoothDataType || [])[0] || {}; } catch (e) { return null; }
    const names = (list) => (list || []).map(x => Object.keys(x)[0]).filter(Boolean);
    const props = d.controller_properties || {};
    return { on: props.controller_state ? /on/i.test(props.controller_state) : null,
             connected: names(d.device_connected).slice(0, 30), paired: names(d.device_not_connected).slice(0, 30) };
}

function parsePrinters(text, defText) {
    const def = (/destination: (\S+)/.exec(String(defText || '')) || [])[1] || '';
    return String(text || '').split('\n').map(l => /^device for (\S+): (.+)$/.exec(l.trim())).filter(Boolean)
        .map(m => ({ name: m[1], uri: m[2].replace(/\/\/[^@/]*@/, '//').slice(0, 200), default: m[1] === def })).slice(0, 50);
}

// Homebrew: nur die Installationsordner lesen (brew als root ist verboten und würde sich ggf. selbst aktualisieren).
// „find …/Cellar -mindepth 2 -maxdepth 2“ liefert …/Cellar/<formel>/<version>
function parseBrewTree(text, base) {
    const out = {};
    for (const line of String(text || '').split('\n')) {
        if (!line.startsWith(base + '/')) continue;
        const parts = line.slice(base.length + 1).split('/');
        if (parts.length !== 2 || parts[0].startsWith('.') || parts[1].startsWith('.')) continue;
        (out[parts[0]] = out[parts[0]] || []).push(parts[1]);
    }
    return Object.keys(out).sort().map(n => ({ name: n, version: out[n].sort(compareVersion).pop() }));
}

function collectHomebrew(autostart) {
    const prefix = ['/opt/homebrew', '/usr/local'].find(p => sh('/bin/test -d ' + q(p + '/Cellar')).code === 0 ||
                                                               sh('/bin/test -d ' + q(p + '/Caskroom')).code === 0);
    if (!prefix) return null;
    const cellar = prefix + '/Cellar', caskroom = prefix + '/Caskroom';
    const formulae = parseBrewTree(out('/usr/bin/find ' + q(cellar) + ' -mindepth 2 -maxdepth 2 -type d'), cellar).slice(0, 500);
    const services = {};
    for (const a of autostart || []) {
        const m = /^homebrew\.mxcl\.(.+)$/.exec(a.label || '');
        if (m) services[m[1]] = a.scope === 'system_daemon' ? 'system' : 'user';
    }
    for (const f of formulae) {
        let r = {};
        try { r = JSON.parse(sys.read(cellar + '/' + f.name + '/' + f.version + '/INSTALL_RECEIPT.json') || '{}'); } catch (e) { r = {}; }
        f.requested = r.installed_on_request !== false;        // ohne Quittung: als gewünscht zählen
        if (services[f.name]) f.service = services[f.name];
    }
    const casks = parseBrewTree(out('/usr/bin/find ' + q(caskroom) + ' -mindepth 2 -maxdepth 2 -type d'), caskroom).slice(0, 300);
    return { prefix: prefix, formulae: formulae, casks: casks };
}

// Mit dem macOS-Installer installierte Pakete (.pkg, z. B. MySQL, Treiber, Agenten): Quittungen von pkgutil,
// ohne Apples eigene
function parsePkgInfo(text) {
    const get = (k) => ((new RegExp('^' + k + ':\\s*(.*)$', 'm')).exec(String(text || '')) || [])[1] || '';
    const t = parseInt(get('install-time'), 10);
    return { id: get('package-id'), version: get('version'), location: get('location'), installed: isNaN(t) ? null : t };
}

function collectPkgReceipts() {
    const ids = out('/usr/sbin/pkgutil --pkgs').split('\n').map(x => x.trim())
        .filter(x => x && !/^com\.apple\./.test(x)).slice(0, 150);
    return ids.map(id => Object.assign(parsePkgInfo(out('/usr/sbin/pkgutil --pkg-info ' + q(id))), { id: id }));
}

function homes() {
    return parseDsclUsers(out('/usr/bin/dscl . -readall /Users RecordName UniqueID UserShell'), '')
        .map(u => ({ name: u.name, uid: u.uid, home: '/Users/' + u.name }))
        .filter(u => sh('/bin/test -d ' + q(u.home)).code === 0);
}

function collectAutostart(users) {
    const items = [];
    const dirs = [['/Library/LaunchDaemons', 'system_daemon'], ['/Library/LaunchAgents', 'system_agent']]
        .concat(users.map(u => [u.home + '/Library/LaunchAgents', 'user:' + u.name]));
    const sigs = {};
    for (const [dir, scope] of dirs) {
        for (const f of out('/bin/ls ' + q(dir) + ' 2>/dev/null').split('\n').filter(n => /\.plist$/.test(n))) {
            const file = dir + '/' + f;
            const it = parseLaunchPlist(out('/usr/bin/plutil -convert json -o - ' + q(file)), file, scope);
            if (!it) continue;
            if (it.program && items.length < 80) {
                sigs[it.program] = sigs[it.program] || parseCodesign(sh('/usr/bin/codesign -dv --verbose=2 ' + q(it.program), { stderr: true }).out);
                it.signature = sigs[it.program];
            }
            items.push(it);
        }
    }
    return items.slice(0, 150);
}

function collectBrowserExtensions(users, user) {
    const out_ = [];
    const chromium = [['Chrome', 'Google/Chrome'], ['Edge', 'Microsoft Edge'], ['Brave', 'BraveSoftware/Brave-Browser'],
                      ['Chromium', 'Chromium'], ['Vivaldi', 'Vivaldi'], ['Arc', 'Arc/User Data'], ['Opera', 'com.operasoftware.Opera']];
    for (const u of users) {
        const base = u.home + '/Library/Application Support/';
        for (const [browser, dir] of chromium) {
            const found = out('/usr/bin/find ' + q(base + dir) + ' -maxdepth 5 -path "*/Extensions/*/manifest.json" 2>/dev/null');
            const seen = {};
            for (const mf of found.split('\n').filter(Boolean).slice(0, 200)) {
                const m = /\/([^/]+)\/Extensions\/([a-p]{32})\/([^/]+)\/manifest\.json$/.exec(mf);
                if (!m || seen[m[1] + m[2]]) continue;
                seen[m[1] + m[2]] = true;
                let man = {};
                try { man = JSON.parse(sys.read(mf) || '{}'); } catch (e) { continue; }
                let msgs = null;
                if (/^__MSG_/.test(String(man.name || ''))) {
                    const dirp = mf.replace(/manifest\.json$/, '_locales/');
                    for (const loc of [man.default_locale, 'de', 'en'].filter(Boolean)) {
                        try { msgs = JSON.parse(sys.read(dirp + loc + '/messages.json') || 'null'); } catch (e) { msgs = null; }
                        if (msgs) break;
                    }
                }
                out_.push({ browser: browser, user: u.name, profile: m[1], id: m[2], name: chromeName(man, msgs).slice(0, 120),
                            version: String(man.version || '').slice(0, 40) });
            }
        }
        const ffProfiles = out('/bin/ls -d ' + q(base + 'Firefox/Profiles') + '/*/ 2>/dev/null').split('\n').filter(Boolean);
        for (const prof of ffProfiles.slice(0, 10)) {
            for (const a of parseFirefoxAddons(sys.read(prof + 'extensions.json'))) {
                out_.push(Object.assign({ browser: 'Firefox', user: u.name, profile: prof.replace(/\/$/, '').split('/').pop() }, a));
            }
        }
    }
    if (user) {                                       // Safari: Erweiterungen kennt nur der angemeldete Benutzer
        const run = (p) => out('/bin/launchctl asuser ' + q(user.uid) + ' /usr/bin/sudo -u ' + q(user.name) +
                               ' /usr/bin/pluginkit -mAvvv -p ' + p);
        for (const e of parsePluginkit(run('com.apple.Safari.web-extension')).concat(parsePluginkit(run('com.apple.Safari.content-blocker')))) {
            out_.push(Object.assign({ browser: 'Safari', user: user.name, profile: '' }, e));
        }
    }
    return out_.slice(0, 300);
}

function collectExtras() {
    const users = homes();
    const autostart = collectAutostart(users);
    const user = consoleUser();
    // Berechtigungen: TCC-Datenbanken – lesbar nur mit Festplattenvollzugriff für osascript
    const tcc = { readable: false, items: [] };
    const sys1 = sh('/usr/bin/sqlite3 -json ' + q('/Library/Application Support/com.apple.TCC/TCC.db') +
                    ' "SELECT service, client, client_type, auth_value, last_modified FROM access"', { stderr: true });
    if (sys1.code === 0) {
        tcc.readable = true;
        tcc.items = parseTcc(sys1.out, '');
        for (const u of users) {
            const r = sh('/usr/bin/sqlite3 -json ' + q(u.home + '/Library/Application Support/com.apple.TCC/TCC.db') +
                         ' "SELECT service, client, client_type, auth_value, last_modified FROM access"');
            if (r.code === 0) tcc.items = tcc.items.concat(parseTcc(r.out, u.name));
        }
        tcc.items = tcc.items.slice(0, 400);
    } else {
        tcc.error = (sys1.out || '').split('\n')[0].slice(0, 160);
    }
    const arch = out('/usr/bin/uname -m');
    const boot = {};
    if (arch === 'arm64') {
        const b = out('/usr/bin/bputil -d </dev/null');
        const m = /Security Mode:\s*(\w+)/i.exec(b) || /(Full|Reduced|Permissive) Security/i.exec(b);
        boot.security_mode = m ? m[1].toLowerCase() : '';
    } else {
        const fw = out('/usr/sbin/firmwarepasswd -check');
        boot.firmware_password = fw ? /Password Enabled: Yes/i.test(fw) : null;
        const sb = out('/usr/sbin/nvram 94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureBootPolicy');
        boot.security_mode = /%02/.test(sb) ? 'full' : /%01/.test(sb) ? 'medium' : /%00/.test(sb) ? 'none' : '';
    }
    const disabled = out('/bin/launchctl print-disabled system');
    const tmPrefs = out('/usr/bin/defaults read /Library/Preferences/com.apple.TimeMachine');
    return {
        autostart: autostart,
        homebrew: collectHomebrew(autostart),
        installer_packages: collectPkgReceipts(),
        background_items: parseBtm(out('/usr/bin/sfltool dumpbtm')),
        permissions: tcc,
        battery: parseBattery(out('/usr/sbin/system_profiler -json SPPowerDataType')),
        startup_security: boot,
        time_machine: { configured: /Destinations/.test(tmPrefs),
                        auto: /AutoBackup = 1/.test(tmPrefs),
                        destinations: parseTmDestinations(out('/usr/bin/tmutil destinationinfo')),
                        last_backup: lastTmBackup(tmPrefs, out('/usr/bin/tmutil latestbackup')) },
        profiles: parseProfiles(out('/usr/bin/profiles show -all')),
        browser_extensions: collectBrowserExtensions(users, user),
        sharing: { file_sharing: launchdEnabled(disabled, 'com.apple.smbd'),
                   screen_sharing: launchdEnabled(disabled, 'com.apple.screensharing'),
                   remote_login: launchdEnabled(disabled, 'com.openssh.sshd'),
                   remote_management: sh('/usr/bin/pgrep -x ARDAgent').code === 0,
                   internet_sharing: /Enabled = 1/.test(out('/usr/bin/defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT')),
                   printer_sharing: /_share_printers=1/.test(out('/usr/sbin/cupsctl')) },
        bluetooth: parseBluetooth(out('/usr/sbin/system_profiler -json SPBluetoothDataType')),
        printers: parsePrinters(out('/usr/bin/lpstat -v'), out('/usr/bin/lpstat -d')),
        collected_at: nowSec(),
    };
}

function rebootState(bootTime) {
    const flag = readJson(REBOOT_FLAG, null);
    if (flag && flag.boot_time === bootTime) return [flag.reason || 'Softwareupdate'];
    if (flag) sh('rm -f ' + q(REBOOT_FLAG));
    return [];
}

function getReport(state) {
    const hw = parseHardware(out('/usr/sbin/system_profiler -json SPHardwareDataType'));
    const ver = out('/usr/bin/sw_vers -productVersion'), build = out('/usr/bin/sw_vers -buildVersion');
    const major = ver.split('.')[0];
    const boot = parseSysctlSec(out('/usr/sbin/sysctl -n kern.boottime'));
    const net = getNet();
    const memKb = Math.floor(parseInt(out('/usr/sbin/sysctl -n hw.memsize') || '0', 10) / 1024);
    const cores = parseInt(out('/usr/sbin/sysctl -n hw.ncpu') || '1', 10);
    const swap = parseSwap(out('/usr/sbin/sysctl -n vm.swapusage'));
    const reasons = rebootState(boot);
    const local = (out('/usr/sbin/scutil --get LocalHostName') || out('/bin/hostname -s')).toLowerCase();
    const fqdn = out('/bin/hostname').toLowerCase();
    const report = {
        agent_version: AGENT_VERSION, collected_at: nowSec(), agent_update_key: conf.update_key_fp || '',
        machine_id: conf.machine_id, hostname: local, fqdn: fqdn.includes('.') && !fqdn.endsWith('.local') ? fqdn : local,
        os: { id: 'macos', id_like: '', version_id: ver, version_codename: CODENAMES[major] || '',
              pretty_name: 'macOS ' + (CODENAMES[major] ? CODENAMES[major] + ' ' : '') + ver + ' (' + build + ')' },
        kernel: { release: out('/usr/bin/uname -r'), version: build, installed: [] },
        arch: out('/usr/bin/uname -m'), package_manager: 'macos',
        uptime_seconds: boot ? nowSec() - boot : 0, boot_time: boot,
        reboot_required: reasons.length > 0, reboot_reasons: reasons,
        hardware: { cpu: { model: out('/usr/sbin/sysctl -n machdep.cpu.brand_string') || hw.chip, cores: cores },
                    memory_kb: memKb, virtualization: /VirtualMac/i.test(hw.model) ? 'apple' : '', vendor: 'Apple',
                    uuid: hw.uuid, product: hw.model, serial: hw.serial },
        console_user: (consoleUser() || {}).name || '',
        disks: addPurgeable(parseDf(out('/bin/df -kP'), parseReadOnly(out('/sbin/mount'))), sys.volumeCapacity ? (() => { try { return sys.volumeCapacity('/'); } catch (e) { return null; } })() : null), network: net.flat, net: net.net,
        services: [], failed_units: [],
        users: parseDsclUsers(out('/usr/bin/dscl . -readall /Users RecordName UniqueID UserShell'),
                              out('/usr/bin/dscl . -read /Groups/admin GroupMembership')),
        resources: { load: parseLoadavg(out('/usr/sbin/sysctl -n vm.loadavg')), cores: cores, mem_total_kb: memKb,
                     mem_available_kb: parseVmStat(out('/usr/bin/vm_stat')), swap_total_kb: swap.total, swap_free_kb: swap.free },
        packages: getApps(), updates: getUpdates(false), held_packages: [],
        macos: getMacFacts(hw),
        autoupdate: autoUpdateState(k => readPref(SU_PREFS, k)),
        agent_server_url: conf.server_url
    };
    if (state && state.collectSeclog) report.security_events = getSecurityEvents(state);
    return report;
}

// --------------------------------------------------------------------------
// SHA-512 und Ed25519-Prüfung (RFC 8032) in reinem JavaScript – für signierte Agent-Updates
// --------------------------------------------------------------------------

const SHA512_K = [
    '428a2f98d728ae22', '7137449123ef65cd', 'b5c0fbcfec4d3b2f', 'e9b5dba58189dbbc', '3956c25bf348b538', '59f111f1b605d019',
    '923f82a4af194f9b', 'ab1c5ed5da6d8118', 'd807aa98a3030242', '12835b0145706fbe', '243185be4ee4b28c', '550c7dc3d5ffb4e2',
    '72be5d74f27b896f', '80deb1fe3b1696b1', '9bdc06a725c71235', 'c19bf174cf692694', 'e49b69c19ef14ad2', 'efbe4786384f25e3',
    '0fc19dc68b8cd5b5', '240ca1cc77ac9c65', '2de92c6f592b0275', '4a7484aa6ea6e483', '5cb0a9dcbd41fbd4', '76f988da831153b5',
    '983e5152ee66dfab', 'a831c66d2db43210', 'b00327c898fb213f', 'bf597fc7beef0ee4', 'c6e00bf33da88fc2', 'd5a79147930aa725',
    '06ca6351e003826f', '142929670a0e6e70', '27b70a8546d22ffc', '2e1b21385c26c926', '4d2c6dfc5ac42aed', '53380d139d95b3df',
    '650a73548baf63de', '766a0abb3c77b2a8', '81c2c92e47edaee6', '92722c851482353b', 'a2bfe8a14cf10364', 'a81a664bbc423001',
    'c24b8b70d0f89791', 'c76c51a30654be30', 'd192e819d6ef5218', 'd69906245565a910', 'f40e35855771202a', '106aa07032bbd1b8',
    '19a4c116b8d2d0c8', '1e376c085141ab53', '2748774cdf8eeb99', '34b0bcb5e19b48a8', '391c0cb3c5c95a63', '4ed8aa4ae3418acb',
    '5b9cca4f7763e373', '682e6ff3d6b2b8a3', '748f82ee5defb2fc', '78a5636f43172f60', '84c87814a1f0ab72', '8cc702081a6439ec',
    '90befffa23631e28', 'a4506cebde82bde9', 'bef9a3f7b2c67915', 'c67178f2e372532b', 'ca273eceea26619c', 'd186b8c721c0c207',
    'eada7dd6cde0eb1e', 'f57d4f7fee6ed178', '06f067aa72176fba', '0a637dc5a2c898a6', '113f9804bef90dae', '1b710b35131c471b',
    '28db77f523047d84', '32caab7b40c72493', '3c9ebe0a15c9bebc', '431d67c49c100d4c', '4cc5d4becb3e42b6', '597f299cfc657e2a',
    '5fcb6fab3ad6faec', '6c44198c4a475817'].map(h => BigInt('0x' + h));
const SHA512_H = ['6a09e667f3bcc908', 'bb67ae8584caa73b', '3c6ef372fe94f82b', 'a54ff53a5f1d36f1', '510e527fade682d1',
    '9b05688c2b3e6c1f', '1f83d9abfb41bd6b', '5be0cd19137e2179'].map(h => BigInt('0x' + h));
const M64 = (1n << 64n) - 1n;

function sha512(bytes) {
    const rotr = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64;
    const len = bytes.length;
    const padLen = ((len + 17 + 127) >> 7) << 7;
    const msg = new Uint8Array(padLen);
    msg.set(bytes);
    msg[len] = 0x80;
    let bits = BigInt(len) * 8n;
    for (let i = 0; i < 16; i++) { msg[padLen - 1 - i] = Number(bits & 0xffn); bits >>= 8n; }
    const h = SHA512_H.slice();
    const w = new Array(80);
    for (let off = 0; off < padLen; off += 128) {
        for (let t = 0; t < 16; t++) {
            let v = 0n;
            for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(msg[off + t * 8 + j]);
            w[t] = v;
        }
        for (let t = 16; t < 80; t++) {
            const s0 = rotr(w[t - 15], 1) ^ rotr(w[t - 15], 8) ^ (w[t - 15] >> 7n);
            const s1 = rotr(w[t - 2], 19) ^ rotr(w[t - 2], 61) ^ (w[t - 2] >> 6n);
            w[t] = (w[t - 16] + s0 + w[t - 7] + s1) & M64;
        }
        let [a, b, c, d, e, f, g, hh] = h;
        for (let t = 0; t < 80; t++) {
            const S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
            const ch = (e & f) ^ (~e & M64 & g);
            const t1 = (hh + S1 + ch + SHA512_K[t] + w[t]) & M64;
            const S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) & M64;
            hh = g; g = f; f = e; e = (d + t1) & M64; d = c; c = b; b = a; a = (t1 + t2) & M64;
        }
        const add = [a, b, c, d, e, f, g, hh];
        for (let i = 0; i < 8; i++) h[i] = (h[i] + add[i]) & M64;
    }
    const outBytes = new Uint8Array(64);
    for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) outBytes[i * 8 + j] = Number((h[i] >> BigInt(56 - j * 8)) & 0xffn);
    return outBytes;
}

const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
function edMod(a) { const r = a % ED_P; return r < 0n ? r + ED_P : r; }
function edPow(b, e) { let r = 1n; b = edMod(b); while (e > 0n) { if (e & 1n) r = edMod(r * b); b = edMod(b * b); e >>= 1n; } return r; }
function edInv(x) { return edPow(x, ED_P - 2n); }
const ED_D = edMod(-121665n * edInv(121666n));
const ED_I = edPow(2n, (ED_P - 1n) / 4n);
function edAdd(p, q2) {
    const a = edMod((p[1] - p[0]) * (q2[1] - q2[0])), b = edMod((p[1] + p[0]) * (q2[1] + q2[0]));
    const c = edMod(2n * p[3] * q2[3] * ED_D), d = edMod(2n * p[2] * q2[2]);
    const e = b - a, f = d - c, g = d + c, h = b + a;
    return [edMod(e * f), edMod(g * h), edMod(f * g), edMod(e * h)];
}
function edScalarMul(s, p) {
    let q2 = [0n, 1n, 1n, 0n];
    while (s > 0n) { if (s & 1n) q2 = edAdd(q2, p); p = edAdd(p, p); s >>= 1n; }
    return q2;
}
function edInt(bytes) { let v = 0n; for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]); return v; }
function edRecoverX(y, sign) {
    if (y >= ED_P) return null;
    const yy = edMod(y * y);
    const x2 = edMod((yy - 1n) * edInv(edMod(ED_D * yy + 1n)));
    if (x2 === 0n) return sign ? null : 0n;
    let x = edPow(x2, (ED_P + 3n) / 8n);
    if (edMod(x * x - x2) !== 0n) x = edMod(x * ED_I);
    if (edMod(x * x - x2) !== 0n) return null;
    if (Number(x & 1n) !== sign) x = ED_P - x;
    return x;
}
function edDecompress(s) {
    if (s.length !== 32) return null;
    const b = Uint8Array.from(s); const sign = b[31] >> 7; b[31] &= 0x7f;
    const y = edInt(b), x = edRecoverX(y, sign);
    return x === null ? null : [x, y, 1n, edMod(x * y)];
}
const ED_GY = edMod(4n * edInv(5n));
const ED_G = (() => { const x = edRecoverX(ED_GY, 0); return [x, ED_GY, 1n, edMod(x * ED_GY)]; })();

function verifyEd25519(pub, msg, sig) {
    if (pub.length !== 32 || sig.length !== 64) return false;
    const A = edDecompress(pub), R = edDecompress(sig.slice(0, 32));
    if (!A || !R) return false;
    const s = edInt(sig.slice(32));
    if (s >= ED_L) return false;
    const all = new Uint8Array(64 + msg.length);
    all.set(sig.slice(0, 32)); all.set(pub, 32); all.set(msg, 64);
    const h = edInt(sha512(all)) % ED_L;
    const left = edScalarMul(s, ED_G), right = edAdd(R, edScalarMul(h, A));
    return edMod(left[0] * right[2] - right[0] * left[2]) === 0n && edMod(left[1] * right[2] - right[1] * left[2]) === 0n;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function b64decode(s) {
    s = String(s || '').replace(/[^A-Za-z0-9+/]/g, '');
    const outBytes = [];
    for (let i = 0; i < s.length; i += 4) {
        const n = (B64.indexOf(s[i]) << 18) | (B64.indexOf(s[i + 1]) << 12) | ((B64.indexOf(s[i + 2]) & 63) << 6) | (B64.indexOf(s[i + 3]) & 63);
        outBytes.push((n >> 16) & 255);
        if (i + 2 < s.length) outBytes.push((n >> 8) & 255);
        if (i + 3 < s.length) outBytes.push(n & 255);
    }
    return Uint8Array.from(outBytes);
}

function compareVersion(a, b) {
    // -1/0/1 wie der Server (version_tuple): Zahlen vergleichen, Nicht-Zahlen zählen als 0
    const pa = String(a).split(/[.\-+]/).map(x => /^\d+$/.test(x) ? parseInt(x, 10) : 0);
    const pb = String(b).split(/[.\-+]/).map(x => /^\d+$/.test(x) ? parseInt(x, 10) : 0);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
        const x = pa[i] || 0, y = pb[i] || 0;
        if (x !== y) return x < y ? -1 : 1;
    }
    return 0;
}

// --------------------------------------------------------------------------
// Jobs
// --------------------------------------------------------------------------

function consoleUser() {
    const u = out('/usr/bin/stat -f %Su /dev/console');
    if (!u || u === 'root' || u === 'loginwindow') return null;
    const uid = out('/usr/bin/id -u ' + q(u));
    return uid ? { name: u, uid: uid } : null;
}

function notifyUser(title, message) {
    const u = consoleUser();
    if (!u) return false;
    const script = 'display notification ' + JSON.stringify(message) + ' with title ' + JSON.stringify(title);
    return sh('/bin/launchctl asuser ' + q(u.uid) + ' /usr/bin/sudo -u ' + q(u.name) + ' /usr/bin/osascript -e ' + q(script)).code === 0;
}

// Mitteilungen: macOS kürzt lange Texte ab, und ein Klick auf eine Skript-Mitteilung öffnet nur den Skripteditor –
// deshalb mehrere kurze (z. B. je Programm eine) statt einer langen
function jobNotify(p) {
    const items = Array.isArray(p.items) && p.items.length
        ? p.items.slice(0, 10).map(i => ({ title: String(i.title || p.title || 'IT-Hinweis').slice(0, 80),
                                           message: String(i.message || '').slice(0, 200) }))
        : [{ title: String(p.title || 'IT-Hinweis').slice(0, 80), message: String(p.message || '').slice(0, 400) }];
    const shown = [];
    for (const [n, i] of items.entries()) {
        if (n) sys.sleep(1);                         // sonst fasst macOS sie zu einer zusammen
        if (!notifyUser(i.title, i.message)) break;
        shown.push(i.title);
    }
    if (!shown.length) return { ok: false, output: 'Niemand angemeldet – Mitteilung nicht angezeigt' };
    return { ok: true, output: shown.length === 1 ? 'Mitteilung angezeigt: ' + shown[0]
                                                   : shown.length + ' Mitteilungen angezeigt:\n' + shown.join('\n') };
}

// softwareupdate schreibt den Fortschritt als tausende Zeilen „Downloading: 12.34%“ – nur den letzten Stand behalten
function compactProgress(text) {
    return String(text || '').replace(/(?:(?:Downloading|Installing|Preparing|Verifying)[^:\r\n%]{0,40}:\s*[\d.,]+\s*%[ \t\r\n]*)+/g,
        (run) => {
            const all = run.match(/(Downloading|Installing|Preparing|Verifying)[^:\r\n%]{0,40}:\s*[\d.,]+\s*%/g);
            return all[all.length - 1] + '\n';
        });
}

function jobUpgrade(params) {
    const before = getUpdates(true);
    const wanted = params.security_only ? before.filter(u => u.security) : before;
    if (!wanted.length) {
        return { ok: true, output: (params.security_only ? 'Keine Sicherheitsupdates offen.' : 'Keine Updates offen.') +
                                   '\nNoch offen: ' + before.length };
    }
    // Apple-Chip: macOS-Updates nur herunterladen – installieren braucht die Bestätigung eines Benutzers (oder MDM);
    // unbeaufsichtigt fragt softwareupdate sonst nach dem Passwort und bricht ab
    const arch = out('/usr/bin/uname -m');
    const osUps = arch === 'arm64' ? wanted.filter(u => isOsUpdate(u.label, u.name)) : [];
    const rest = wanted.filter(u => osUps.indexOf(u) < 0);
    const parts = [];
    let ok = true;
    if (rest.length) {
        const what = params.security_only || osUps.length ? rest.map(u => q(u.label)).join(' ') : '--all';
        const r = sh('/usr/sbin/softwareupdate --install ' + what + ' --agree-to-license', { stderr: true, timeout: 7200 });
        const text = compactProgress(r.out).trim();
        parts.push(text || 'Keine Ausgabe');
        ok = r.code === 0;
        if (before.some(u => u.restart) && /restart|neustart/i.test(text)) {
            writePrivate(REBOOT_FLAG, JSON.stringify({ boot_time: parseSysctlSec(out('/usr/sbin/sysctl -n kern.boottime')),
                                                        reason: 'Softwareupdate' }));
        }
    }
    if (osUps.length) {
        const names = osUps.map(u => u.name).join(', ');
        const r = sh('/usr/sbin/softwareupdate --download ' + osUps.map(u => q(u.label)).join(' '), { stderr: true, timeout: 14400 });
        const text = compactProgress(r.out).trim();
        if (text) parts.push(text);
        if (r.code === 0) {
            parts.push('Heruntergeladen, Installation braucht die Bestätigung eines Benutzers am Mac (oder MDM): ' + names +
                       '\nAm Mac: Systemeinstellungen → Allgemein → Softwareupdate.');
        } else {
            parts.push('Herunterladen fehlgeschlagen: ' + names);
            ok = false;
        }
    }
    return { ok: ok, output: parts.join('\n') + '\nNoch offen: ' + getUpdates(true).length };
}

function jobReboot(job) {
    const delay = Math.max(0, Math.min(parseInt(job.params.delay_minutes || 0, 10), 1440));
    if (delay > 0) notifyUser('Neustart in ' + delay + ' Minute(n)', 'Bitte Arbeit speichern – der Mac wird von der IT neu gestartet.');
    const when = delay > 0 ? '+' + delay : 'now';
    sh('/usr/bin/nohup /sbin/shutdown -r ' + when + ' ' + q('syschecker: Neustart (Job ' + job.id + ')') + ' >/dev/null 2>&1 &');
    return { ok: true, output: 'Neustart ' + (delay > 0 ? 'in ' + delay + ' Minute(n)' : 'jetzt') };
}

function jobSelfUpdate(params) {
    const c = readConfig();
    if (!c.update_pubkey) throw new Error('Kein update_pubkey in agent.json – Agent einmal mit install.sh aktualisieren');
    const tmp = DIR + '/syschecker-agent.js.download';
    const r = sh(curlArgs(c) + ' -fo ' + q(tmp) + ' ' + q(c.server_url + '/macos/syschecker-agent.js'), { stderr: true });
    if (r.code !== 0) throw new Error('Download fehlgeschlagen: ' + r.out.trim());
    const sig = sh(curlArgs(c) + ' -f ' + q(c.server_url + '/macos/syschecker-agent.js.sig'));
    if (sig.code !== 0) throw new Error('Signatur nicht abrufbar');
    const code = b64decode(sys.readBase64(tmp));
    if (!verifyEd25519(b64decode(c.update_pubkey), code, b64decode(sig.out.trim()))) {
        sh('rm -f ' + q(tmp)); throw new Error('Signatur ungültig – Update abgelehnt');
    }
    const m = /^const AGENT_VERSION = '([^']+)'/m.exec(sys.read(tmp));
    if (!m) { sh('rm -f ' + q(tmp)); throw new Error('Agent-Datei ohne Versionsangabe – Update abgelehnt'); }
    // kein Downgrade (ein übernommener Server könnte sonst eine ältere signierte Version mit Lücke zurückspielen)
    if (compareVersion(m[1], AGENT_VERSION) < 0) { sh('rm -f ' + q(tmp)); throw new Error('Server bietet ' + m[1] + ' an, installiert ist ' + AGENT_VERSION + ' – kein Downgrade'); }
    if (m[1] === AGENT_VERSION && !params.force) { sh('rm -f ' + q(tmp)); return { ok: true, output: 'Agent ' + AGENT_VERSION + ' ist bereits aktuell.' }; }
    const chk = sh('/usr/bin/osacompile -l JavaScript -o /dev/null ' + q(tmp), { stderr: true });
    if (chk.code !== 0) { sh('rm -f ' + q(tmp)); throw new Error('Neue Agent-Datei fehlerhaft: ' + chk.out.trim().slice(0, 200)); }
    sh('cp -f ' + q(PROG) + ' ' + q(PROG + '.bak') + ' && chmod 644 ' + q(tmp) + ' && mv -f ' + q(tmp) + ' ' + q(PROG));
    return { ok: true, restart: true, output: 'Agent ' + AGENT_VERSION + ' -> ' + m[1] + ' aktualisiert (Signatur geprüft). Vorherige Version: ' + PROG + '.bak' };
}

function jobVerify(params) {
    const services = (params.services || []).filter(s => /^[A-Za-z0-9@._:-]{1,200}$/.test(s));
    const ports = (params.ports || []).map(p => parseInt(p, 10)).filter(p => p > 0 && p < 65536);
    const urls = (params.urls || []).filter(u => /^https?:\/\//.test(u));
    const deadline = sys.now() + Math.max(0, Math.min(parseInt(params.wait_seconds || 0, 10), 900)) * 1000;
    let lines, failed;
    for (;;) {
        lines = []; failed = 0;
        for (const s of services) {
            // launchd-Label (z. B. com.openssh.sshd) oder Prozessname
            const st = sh('/bin/launchctl print system/' + q(s) + ' 2>/dev/null | grep -m1 "state = "');
            const running = /state = running/.test(st.out) || sh('/usr/bin/pgrep -x ' + q(s)).code === 0;
            if (!running) failed++;
            lines.push((running ? 'OK     ' : 'FEHLER ') + 'Dienst ' + s + ': ' + (running ? 'läuft' : (st.out.trim() || 'nicht gefunden')));
        }
        for (const p of ports) {
            const ok = sh('/usr/bin/nc -z -G 3 127.0.0.1 ' + p).code === 0;
            if (!ok) failed++;
            lines.push((ok ? 'OK     ' : 'FEHLER ') + 'Port ' + p + ': ' + (ok ? 'offen' : 'nicht erreichbar'));
        }
        for (const u of urls) {
            const code = parseInt(out("/usr/bin/curl -sk -o /dev/null -L --max-time 10 -w '%{http_code}' " + q(u)) || '0', 10);
            const ok = code > 0 && code < 400;
            if (!ok) failed++;
            lines.push((ok ? 'OK     ' : 'FEHLER ') + u + ': HTTP ' + code);
        }
        if (failed === 0 || sys.now() >= deadline) break;
        sys.sleep(10);
    }
    const head = failed ? failed + ' von ' + lines.length + ' Prüfungen fehlgeschlagen.' : 'Alle ' + lines.length + ' Prüfungen bestanden.';
    return { ok: failed === 0, output: [head].concat(lines).join('\n') };
}

function jobAutoUpdate(enabled) {
    const v = enabled ? 'true' : 'false';
    const keys = ['AutomaticCheckEnabled', 'AutomaticDownload', 'CriticalUpdateInstall', 'ConfigDataInstall', 'AutomaticallyInstallMacOSUpdates'];
    const lines = [];
    for (const k of (enabled ? keys : ['AutomaticallyInstallMacOSUpdates'])) {
        const r = sh('/usr/bin/defaults write ' + q(SU_PREFS) + ' ' + k + ' -bool ' + v, { stderr: true });
        lines.push(k + ' = ' + v + (r.code ? ' (Fehler: ' + r.out.trim() + ')' : ''));
    }
    sh('/usr/bin/defaults write /Library/Preferences/com.apple.commerce AutoUpdate -bool ' + v);
    const managed = sh('/bin/test -f ' + q(SU_MANAGED + '.plist')).code === 0;
    return { ok: true, output: lines.join('\n') + '\nApp-Store-Apps: AutoUpdate = ' + v +
             (managed ? '\nHinweis: Ein MDM-Profil setzt Softwareupdate-Einstellungen – das Profil hat Vorrang.' : '') };
}

const DIAG = {
    errors: ["Fehler der letzten 24 h (Systemprotokoll, gekürzt)", "/usr/bin/log show --last 24h --style compact --predicate 'messageType == error' 2>/dev/null | tail -n 80"],
    updates: ['Softwareupdate', "/usr/sbin/softwareupdate -l 2>&1; echo; echo '== zuletzt installiert'; /usr/sbin/softwareupdate --history 2>&1 | head -n 25; echo; defaults read /Library/Preferences/com.apple.SoftwareUpdate 2>&1"],
    network: ['Netzwerk', '/sbin/ifconfig -a; echo; /usr/sbin/netstat -rn -f inet | head -n 30; echo; /usr/sbin/scutil --nwi'],
    dns: ['DNS', '/usr/sbin/scutil --dns | head -n 60'],
    firewall: ['Firewall', ALF + ' --getglobalstate; ' + ALF + ' --getblockall; ' + ALF + ' --getstealthmode; ' + ALF + ' --getallowsigned; ' + ALF + ' --listapps; echo; /sbin/pfctl -s info 2>&1 | head -n 5'],
    ntp: ['Zeit', '/bin/date; /usr/sbin/systemsetup -getnetworktimeserver 2>&1; /usr/sbin/systemsetup -getusingnetworktime 2>&1; /usr/bin/sntp -t 3 time.apple.com 2>&1 | tail -n 2'],
    agent: ['Agent', "/bin/launchctl print system/de.syschecker.agent 2>&1 | head -n 25; echo; tail -n 60 '/Library/Application Support/syschecker/agent.log'"],
    disk: ['Laufwerke', '/bin/df -h; echo; /usr/sbin/diskutil list; echo; /usr/bin/fdesetup status'],
};

function jobDiagnose(params) {
    const topic = String(params.topic || '');
    if (topic === 'unit') {
        const unit = String(params.unit || '');
        if (!/^[A-Za-z0-9@._:-]{1,200}$/.test(unit)) throw new Error('Ungültiger Dienstname (launchd-Label)');
        const r = sh('/bin/launchctl print system/' + q(unit) + ' 2>&1 | head -n 60; echo; /usr/bin/log show --last 2h --style compact --predicate ' +
                     q('process == "' + unit.split('.').pop() + '" OR subsystem == "' + unit + '"') + ' 2>/dev/null | tail -n 40', { stderr: true });
        return { ok: true, output: '== Dienst ' + unit + '\n' + r.out };
    }
    const d = DIAG[topic];
    if (!d) throw new Error('Thema ' + topic + ' gibt es für macOS nicht');
    const r = sh(d[1], { stderr: true, timeout: 300 });
    return { ok: true, output: '== ' + d[0] + '\n' + r.out.slice(-60000) };
}

const HARDEN = {
    firewall_on: ['Firewall einschalten', ALF + ' --setglobalstate on'],
    stealth_on: ['Tarnmodus einschalten', ALF + ' --setstealthmode on'],
    guest_off: ['Gastzugang ausschalten', '/usr/bin/defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false'],
    gatekeeper_on: ['Gatekeeper einschalten', '/usr/sbin/spctl --global-enable 2>&1 || /usr/sbin/spctl --master-enable'],
    autologin_off: ['Automatische Anmeldung ausschalten', '/usr/bin/defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser; rm -f /etc/kcpassword'],
};

function jobHarden(params) {
    const h = HARDEN[String(params.action || '')];
    if (!h) throw new Error('Unbekannte Härtung: ' + params.action);
    const r = sh(h[1], { stderr: true });
    return { ok: r.code === 0, output: h[0] + (r.code === 0 ? ' – erledigt.' : ' – fehlgeschlagen.') + (r.out.trim() ? '\n' + r.out.trim() : '') };
}

// Lange Ausgaben: das Ende ist wichtiger (Ergebnis, Fehler) – Anfang und Ende behalten
function clipOutput(text) {
    return text.length > 60000 ? text.slice(0, 4000) + '\n[… gekürzt …]\n' + text.slice(-56000) : text;
}

function runJobFile(file) {
    const job = readJson(file, null);
    let res;
    try {
        switch (String(job.type)) {
            case 'refresh': res = { ok: true, output: 'Inventar wird neu gemeldet' }; sh('rm -f ' + q(APPS_CACHE)); break;
            case 'upgrade': res = jobUpgrade(job.params || {}); break;
            case 'reboot': res = jobReboot(job); break;
            case 'agent_update': res = jobSelfUpdate(job.params || {}); break;
            case 'verify': res = jobVerify(job.params || {}); break;
            case 'autoupdate_set': res = jobAutoUpdate(!!(job.params || {}).enabled); break;
            case 'diagnose': res = jobDiagnose(job.params || {}); break;
            case 'mac_harden': res = jobHarden(job.params || {}); break;
            case 'mac_notify': res = jobNotify(job.params || {}); break;
            default: res = { ok: false, output: 'Job-Typ ' + job.type + ' gibt es für macOS nicht' };
        }
    } catch (e) { res = { ok: false, output: e.message }; }
    const result = { id: job.id, type: job.type, status: res.ok ? 'success' : 'failed', restart: !!res.restart,
                     exit_code: res.ok ? 0 : 1, output: clipOutput(String(res.output || '')) };
    writePrivate(file.replace(/\.json$/, '.result.json'), JSON.stringify(result));
}

function startJob(job) {
    sh('mkdir -p ' + q(JOB_DIR) + ' && chmod 700 ' + q(JOB_DIR));
    const file = JOB_DIR + '/job-' + job.id + '.json';
    const logFile = JOB_DIR + '/job-' + job.id + '.log';
    writePrivate(file, JSON.stringify(job));
    writePrivate(logFile, '');
    const args = ['-l', 'JavaScript', PROG, '--run-job', file];
    // Eigener Prozess je Job, damit lange Jobs (softwareupdate) das Abfragen nicht aufhalten. Nicht über nohup:
    // unter launchd (ohne Konsole) bricht nohup ab („can't detach from console“) – der Job lief dann nie.
    // Ausgabe in job-<id>.log statt /dev/null, damit ein Fehlstart sichtbar wird.
    let how = 'NSTask';
    try {
        if (!sys.spawn) throw new Error('kein spawn');
        sys.spawn('/usr/bin/osascript', args, logFile);
    } catch (e) {
        how = 'Shell';
        sh('( trap "" HUP; exec /usr/bin/osascript ' + args.map(q).join(' ') + ' ) </dev/null >>' + q(logFile) + ' 2>&1 &');
    }
    log('Job ' + job.id + ' (' + job.type + ') gestartet (' + how + ')');
}

// Job-Prozess beendet, aber kein Ergebnis (Absturz, Fehlstart): nicht ewig „läuft“ – als fehlgeschlagen melden,
// mit dem Ende seiner Ausgabe
const JOB_START_GRACE = 120;

function reapStaleJobs() {
    const names = out('ls ' + q(JOB_DIR) + ' 2>/dev/null').split('\n');
    for (const f of names.filter(n => /^job-\d+\.json$/.test(n))) {
        const path = JOB_DIR + '/' + f;
        const res = path.replace(/\.json$/, '.result.json');
        if (names.includes(f.replace(/\.json$/, '.result.json'))) continue;
        const age = nowSec() - parseInt(out('stat -f %m ' + q(path)) || '0', 10);
        // „[j]ob-…“: das Muster passt nicht auf die Befehlszeile der Shell, die pgrep startet
        if (age < JOB_START_GRACE || out('/usr/bin/pgrep -f ' + q('[' + f[0] + ']' + f.slice(1)))) continue;
        const job = readJson(path, null);
        if (!job) continue;
        const tail = out('tail -n 20 ' + q(path.replace(/\.json$/, '.log')));
        writePrivate(res, JSON.stringify({ id: job.id, type: job.type, status: 'failed', exit_code: 1, restart: false,
            output: 'Job-Prozess ohne Ergebnis beendet' + (tail ? ':\n' + tail : ' (keine Ausgabe)') }));
        log('Job ' + job.id + ': ohne Ergebnis beendet – als fehlgeschlagen gemeldet');
    }
}

function sendJobResults(state) {
    reapStaleJobs();
    const files = out('ls ' + q(JOB_DIR) + ' 2>/dev/null').split('\n').filter(f => /^job-\d+\.result\.json$/.test(f));
    for (const f of files) {
        const path = JOB_DIR + '/' + f;
        const r = readJson(path, null);
        if (!r) continue;
        try {
            api('POST', '/api/v1/agent/jobs/' + r.id, { status: r.status, exit_code: r.exit_code, output: r.output });
            log('Job ' + r.id + ': ' + r.status);
        } catch (e) {
            if (e.status !== 404) continue;            // später erneut; 404 = Job dort nicht mehr offen -> verwerfen
        }
        sh('rm -f ' + q(path) + ' ' + q(path.replace(/\.result\.json$/, '.json')) + ' ' +
           q(path.replace(/\.result\.json$/, '.log')));
        if (['upgrade', 'refresh', 'autoupdate_set', 'mac_harden'].includes(r.type)) state.nextReport = 0;
        if (r.restart) { log('Neustart nach Agent-Update'); state.exit = true; return; }   // launchd startet neu
    }
}

// --------------------------------------------------------------------------
// Hauptschleife
// --------------------------------------------------------------------------

function mainLoop(once) {
    conf = readConfig();
    const state = { nextReport: 0, exit: false };
    let heartbeat = 10, reportEvery = 300, lastLoop = sys.now(), planned = 0, failed = false;
    log('Agent ' + AGENT_VERSION + ' gestartet (Server ' + conf.server_url + ')');
    for (;;) {
        if (sys.now() - lastLoop > (planned + 120) * 1000) {
            // Ruhezustand vorbei (Notebook zugeklappt): sofort melden
            log('Aufgewacht nach ' + Math.round((sys.now() - lastLoop) / 1000) + ' s – melde sofort');
            state.nextReport = 0;
        }
        try { measureLoad(); } catch (e) { /* eine fehlende Messung ist kein Fehler */ }
        try {
            sendJobResults(state);
            if (state.exit) return;
            if (sys.now() >= state.nextReport) {
                const body = getReport(state);
                body.metrics = metricTake();
                if (metrics.cpu !== null && body.resources) body.resources.cpu_pct = Math.round(metrics.cpu * 10) / 10;
                const resp = api('POST', '/api/v1/agent/report', body) || {};
                metricAck(body.metrics);
                if (state.seclogPending) {                   // erst nach bestätigtem Bericht weiterlesen
                    writePrivate(SECLOG_STATE, JSON.stringify({ since: state.seclogPending }));
                    state.seclogPending = 0;
                }
                state.collectSeclog = !!resp.collect_seclog;
                if (resp.report_interval) reportEvery = parseInt(resp.report_interval, 10);
                if (resp.heartbeat_interval) heartbeat = parseInt(resp.heartbeat_interval, 10);
                state.nextReport = sys.now() + reportEvery * 1000;
                if (resp.server_url && resp.server_url !== conf.server_url) {
                    try {
                        api('GET', '/api/v1/agent/ping', null, resp.server_url);
                        const c = readJson(CONF_FILE, {});
                        c.server_url_previous = c.server_url; c.server_url = resp.server_url;
                        writePrivate(CONF_FILE, JSON.stringify(c, null, 2));
                        conf = readConfig();
                        log('Server-Adresse umgestellt: ' + resp.server_url);
                    } catch (e) { log('Neue Server-Adresse ' + resp.server_url + ' noch nicht erreichbar'); }
                }
            }
            const jobs = api('GET', '/api/v1/agent/jobs') || {};
            for (const j of jobs.jobs || []) if (j) startJob(j);
            if (jobs.heartbeat_interval) heartbeat = parseInt(jobs.heartbeat_interval, 10);
            if (failed) { state.nextReport = 0; failed = false; }        // Server wieder da (VPN)
        } catch (e) {
            log('Fehler: ' + e.message);
            heartbeat = Math.min(60, Math.max(heartbeat, 30));
            failed = true;
        }
        if (once) return;
        planned = Math.max(5, heartbeat); lastLoop = sys.now();
        sys.sleep(planned);
    }
}

function jxaSys() {
    ObjC.import('Foundation');
    const app = Application.currentApplication();
    app.includeStandardAdditions = true;
    return {
        sh(cmd, opts) {
            const redir = opts.stderr ? ' 2>&1' : ' 2>/dev/null';
            try {
                const res = app.doShellScript('{ ' + cmd + '\n}' + redir + "; printf '\\n%s' \"$?\"", { alteringLineEndings: false });
                const i = res.lastIndexOf('\n');
                return { code: parseInt(res.slice(i + 1), 10), out: res.slice(0, i) };
            } catch (e) { return { code: 1, out: String(e.message || e) }; }
        },
        read(path) {
            const s = $.NSString.stringWithContentsOfFileEncodingError(path, $.NSUTF8StringEncoding, null);
            return s.isNil() ? '' : s.js;
        },
        readBase64(path) {
            const d = $.NSData.dataWithContentsOfFile(path);
            return d.isNil() ? '' : d.base64EncodedStringWithOptions(0).js;
        },
        write(path, text) { $(text).writeToFileAtomicallyEncodingError(path, true, $.NSUTF8StringEncoding, null); },
        // freier Platz laut macOS: „für wichtige Daten verfügbar“ zählt löschbaren Speicher mit (wie der Finder)
        volumeCapacity(path) {
            const keys = $(['NSURLVolumeAvailableCapacityForImportantUsageKey', 'NSURLVolumeAvailableCapacityKey']);
            const vals = $.NSURL.fileURLWithPath(path).resourceValuesForKeysError(keys, null);
            if (!vals || vals.isNil()) return null;
            const num = (k) => { const v = vals.objectForKey(k); return v && !v.isNil() ? Number(v.js) : null; };
            return { important: num('NSURLVolumeAvailableCapacityForImportantUsageKey'),
                     available: num('NSURLVolumeAvailableCapacityKey') };
        },
        // Prozess direkt starten (ohne Shell); Ausgabe an logPath (muss existieren)
        spawn(path, args, logPath) {
            const task = $.NSTask.alloc.init;
            task.launchPath = path;
            task.arguments = args;
            const fh = $.NSFileHandle.fileHandleForWritingAtPath(logPath);
            if (fh.isNil()) throw new Error('Protokoll ' + logPath + ' nicht beschreibbar');
            fh.seekToEndOfFile;
            task.standardOutput = fh;
            task.standardError = fh;
            task.standardInput = $.NSFileHandle.fileHandleWithNullDevice;
            task.launch;
            return task.processIdentifier;
        },
        now() { return Date.now(); },
        sleep(s) { delay(s); },
    };
}

// JXA ruft run(argv) beim Start auf
function run(argv) {
    sys = jxaSys();
    if (argv[0] === '--run-job' && argv[1]) { conf = readConfig(); runJobFile(argv[1]); return; }
    mainLoop(argv[0] === '--once');
}

if (typeof module !== 'undefined') {                 // node (Tests)
    module.exports = { setSys: (s, c) => { sys = s; conf = c || conf; }, parseSysctlSec, parseLoadavg, parseVmStat,
        parseSwap, parseDf, parseReadOnly, parseIfconfig, linkKind, parseSsid, parseRoute, parseScutilDns, parsePs, parseLsof, parseFirewall,
        parseSoftwareUpdate, parseDsclUsers, parseApps, addAppSizes, parseHardware, autoUpdateState, sha512, verifyEd25519,
        parseSecurityLog, logTime,
        b64decode, compareVersion, getReport, runJobFile, startJob, sendJobResults, mainLoop, q, AGENT_VERSION,
        parseCpuSum, metricAdd, metricTake, metricAck, measureLoad, parseDhcpPacket, dnsSource, isRealApp,
        parseCodesign, parseLaunchPlist, parseBtm, parseTcc, parseBattery, parseTmDestinations, lastTmBackup,
        parseProfiles, chromeName, parseFirefoxAddons, parsePluginkit, launchdEnabled, parseBluetooth, parsePrinters,
        collectExtras, addPurgeable, isDevBuildPath, devSignature, markDevBuilds, parseBrewTree, parsePkgInfo, scanAppFolders, addBundleIds, parseServiceOrder,
        parseManualList, sourceOf };
}
