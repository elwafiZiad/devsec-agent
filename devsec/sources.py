"""Readers for public real logs: one raw line becomes events of the « replay » contract, or nothing.

Accounts are pseudonymized. Passwords, command text and query strings are never copied.
"""
import hashlib
import hmac
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from .schedules import account_id

SESSION_LINK = timedelta(minutes=10)
METHOD = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,32}")
ACCESS = re.compile(r'(?:"?\S+"? )?([0-9A-Fa-f.:]+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)')
SYSLOG = re.compile(r"(\w{3} +\d+ [\d:]{8}) \S+ ([\w.()/-]+?)(?:\[(\d+)\])?: (.*)")
ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+) port")
FAILED = re.compile(r"(?:message repeated (\d+) times: \[ )?Failed \S+ for (?:invalid user )?(.*?) from (\S+) port")
ACCOUNT_LINES = {"useradd": ("new user:", "account.create"), "userdel": ("delete user", "account.delete"),
                 "passwd": ("password changed for", "password.change"), "chpasswd": ("password changed for", "password.change")}

# CyberPanel answers its login form with a small JSON whose size tells the result.
PANEL_LOGIN = {"56": "success", "57": "success", "66": "failure", "96": "failure"}
PANEL_RIGHTS = {"/users/submitUserCreation": "account.create", "/users/submitUserDeletion": "account.delete",
                "/users/saveModifications": "account.update", "/dataBases/changePassword": "password.change",
                "/websites/saveSSHAccessChanges": "password.change", "/dataBases/remoteAccess": "permission.change",
                "/filemanager/changePermissions": "permission.change", "/websites/deleteSSHKey": "permission.change"}
PANEL_OPERATIONS = {"/websites/submitWebsiteCreation": "site.create", "/websites/submitDomainCreation": "site.create",
                    "/websites/submitWebsiteDeletion": "site.delete", "/dataBases/submitDBCreation": "database.create",
                    "/dataBases/submitDatabaseDeletion": "database.delete", "/managephp/savePHPConfigBasic": "configuration.update",
                    "/websites/saveConfigsToFile": "configuration.update", "/serverstatus/servicesAction": "configuration.update",
                    "/websites/changePHP": "configuration.update"}

# Reading a secret, data or code, copying a disk, or changing rights. Listing resources is exploration, not access.
SENSITIVE_API = re.compile(r"GetSecretValue|GetObject|GetParameters?|GetFunction(?:\d+v\d+)?|GetPasswordData|CreateSnapshot|CreateVolume"
                           r"|ModifySnapshotAttribute|CreateAccessKey|CreateUser|(?:Create|Update)LoginProfile|(?:Attach|Put)(?:User|Role|Group)Policy"
                           r"|AddUserToGroup|UpdateAssumeRolePolicy|CreatePolicyVersion|SetDefaultPolicyVersion")
REFUSED = re.compile(r"Denied|Unauthorized", re.I)


def event(kind, service, source, stamp, ip, reference, **fields):
    return {"schema_version": "1.0", "event_id": hashlib.sha256(reference.encode()).hexdigest()[:32],
            "event_time": stamp.astimezone(timezone.utc).isoformat(), "service": service, "environment": "replay",
            "source_ip": ip, "synthetic": False, "source": source, "event_type": kind, **fields}


def login(service, source, stamp, ip, reference, outcome, user, privileged, session=None):
    return event("auth." + outcome, service, source, stamp, ip, reference, user_id=user, session_id=session,
                 privileged=privileged, outcome=outcome)


def request_target(request):
    """Method and path without its query, as the contract wants them. Unreadable requests keep a neutral form."""
    method, _, target = request.partition(" ")
    target = re.sub(r"^https?://[^/]*", "", target.rsplit(" HTTP/", 1)[0])
    path = re.split(r"[?#]", target, maxsplit=1)[0]
    if not METHOD.fullmatch(method):
        return "-", "/"
    return method, quote(path, safe="/%:@!$&'()*+,;=~", errors="replace")[:2048] if path.startswith("/") else "/"


def web_line(line, service, reference):
    """Apache or LiteSpeed access line."""
    match = ACCESS.match(line)
    if not match:
        return None
    ip, stamp, request, status, _ = match.groups()
    method, path = request_target(request)
    return event("http.access", service, "acces-web", datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z"), ip, reference,
                 method=method, path=path, status_code=int(status))


def panel_line(line, service, reference):
    """CyberPanel access line: the request, then the login or administration operation it carries."""
    access = web_line(line, service, reference)
    if access is None:
        return []
    found, stamp, ip = [access], datetime.fromisoformat(access["event_time"]), access["source_ip"]
    if access["method"] != "POST" or access["status_code"] != 200:
        return found
    path, size = access["path"], ACCESS.match(line)[5]
    if path == "/verifyLogin" and size in PANEL_LOGIN:
        # The log does not name the account: the link is only as strong as the address.
        found.append(login(service, "panneau", stamp, ip, reference + ":connexion", PANEL_LOGIN[size], None, True))
    for kind, operations in (("audit.rights_change", PANEL_RIGHTS), ("audit.privileged_operation", PANEL_OPERATIONS)):
        if path in operations:
            found.append(event(kind, service, "panneau", stamp, ip, reference + ":operation", operation=operations[path], link="journal"))
    return found


def auth_log(lines, service, year, key, name):
    """Linux auth.log: SSH logins and account operations. The log has neither year nor time zone (UTC here)."""
    remote = {}
    for number, line in enumerate(lines, 1):
        if " CRON[" in line or " sudo:" in line or line.endswith("[preauth]\n"):
            continue
        match = SYSLOG.match(line.lstrip("\x00"))
        if not match:
            continue
        written, program, process, message = match.groups()
        reference = f"{name}:{number}"
        if program == "sshd":
            accepted, failed = ACCEPTED.match(message), FAILED.match(message)
            if "session closed for user" in message:
                remote.pop(process, None)
            if not accepted and not failed:
                continue
            stamp = datetime.strptime(f"{year} {written} +0000", "%Y %b %d %H:%M:%S %z")
            if accepted:
                user, ip = accepted.groups()
                if user == "root":
                    remote[process] = (stamp, ip)
                yield login(service, "sshd", stamp, ip, reference, "success", account_id(key, user), user == "root")
            else:
                times, user, ip = failed.groups()
                for repeat in range(int(times or 1)):
                    yield login(service, "sshd", stamp, ip, f"{reference}:{repeat}", "failure", account_id(key, user), user == "root")
        elif program in ACCOUNT_LINES and ACCOUNT_LINES[program][0] in message:
            stamp = datetime.strptime(f"{year} {written} +0000", "%Y %b %d %H:%M:%S %z")
            # These lines carry no address. The root session opened last, if recent and still open, is the best lead.
            recent = [entry for entry in remote.values() if stamp - entry[0] <= SESSION_LINK]
            ip = max(recent)[1] if recent else None
            yield event("audit.rights_change", service, "systeme", stamp, ip, reference,
                        operation=ACCOUNT_LINES[program][1], link="session" if ip else None)


def masked_address(key, text):
    """Some sources hide addresses (66.249.34457, c65ee78b): give each one a stable private address."""
    digest = hmac.new(bytes.fromhex(key["pseudonym_key"]), text.encode(), hashlib.sha256).digest()
    return str(ipaddress.IPv6Address(bytes([0xfd]) + digest[:15]))


def library_record(reference, record, key):
    if not record.get("resource", "").startswith("/") or not record.get("response", "").isdigit() or "method" not in record:
        return None
    method, path = request_target(f'{record["method"]} {record["resource"]}')
    return event("http.access", "bibliotheque", "acces-web", datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00")),
                 masked_address(key, record["ip"]), reference, method=method, path=path, status_code=int(record["response"]))


def cowrie_day(lines, key):
    """One day of Cowrie honeypots. The address is only on the connection line and lines are not in time order."""
    addresses, kept, sensors = {}, [], set()
    for line in lines:
        if b'"cowrie.session.connect"' not in line and b'"cowrie.login.' not in line and b'"cowrie.command.input"' not in line:
            continue
        record = json.loads(line)
        if record["eventid"] == "cowrie.session.connect":
            address = record.get("src_ip")
            addresses[record["session"]] = masked_address(key, address) if address else None
            continue
        sensors.add(record["sensor"])
        kept.append((record["ts"], record["eventid"], record["session"], record["sensor"], record["username"]))
    numbers = {name: f"pot-de-miel-{index:03d}" for index, name in enumerate(sorted(sensors), 1)}
    accounts = {}
    for index, (written, kind, session, sensor, user) in enumerate(sorted(kept, key=lambda item: item[:3])):
        if not addresses.get(session):
            continue
        stamp = datetime.fromisoformat(written.replace("Z", "+00:00"))
        stamp = stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)
        reference, account = f"cowrie:{session}:{index}", account_id(key, user or "")
        opened = "sid-" + hashlib.sha256(session.encode()).hexdigest()[:32]
        if kind == "cowrie.command.input":
            # Command lines do not repeat the account: it is the one that opened the session.
            if session in accounts:
                yield event("session.command", numbers[sensor], "cowrie", stamp, addresses[session], reference,
                            user_id=accounts[session], session_id=opened)
        else:
            success = kind == "cowrie.login.success"
            if success:
                accounts[session] = account
            yield login(numbers[sensor], "cowrie", stamp, addresses[session], reference, "success" if success else "failure",
                        account, user == "root", opened if success else None)


def cloudtrail_record(record, key):
    """AWS CloudTrail call. Calls made by AWS services carry a host name instead of an address: they are left out."""
    try:
        ip = str(ipaddress.ip_address(record.get("sourceIPAddress", "")))
    except ValueError:
        return None
    identity, error = record.get("userIdentity", {}), record.get("errorCode")
    who = identity.get("arn") or identity.get("userName") or identity.get("principalId") or ""
    name = record["eventName"]
    # The start-up script of a machine often holds passwords: reading that attribute is an access, not an inventory.
    startup = name == "DescribeInstanceAttribute" and (record.get("requestParameters") or {}).get("attribute") == "userData"
    return event("api.call", "compte-aws", "cloudtrail", datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00")), ip,
                 "cloudtrail:" + record["eventID"], user_id=account_id(key, who), api=f'{record["eventSource"].split(".")[0]}:{name}',
                 result="allowed" if not error else "denied" if REFUSED.search(error) else "error",
                 sensitive=startup or bool(SENSITIVE_API.fullmatch(name)))
