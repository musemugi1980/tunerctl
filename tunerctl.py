#!/usr/bin/env python3
"""tunerctl — generic CLI for DLNA/UPnP TV tuners on the LAN.

Discovers tuners on startup (SSDP, plus an optional subnet sweep for
networks where multicast is blocked), identifies each device from its
UPnP description, and enables only the operations that device actually
offers:

  * any DLNA MediaServer: status basics, channel list (ContentDirectory)
  * Pixela AirTuner service (urn:schemas-pixela.jp:service:X_AirTunerControl:1):
    tuner state, channel scan with area code, tuning + signal quality,
    transcode setting, EPG scan, last channel
  * Pixela scheduled-recording service: recording schedules / record state

So the same tool works for an SB-TV06-WRIP, other Pixela tuners that
expose the same service, and (read-only) any plain DLNA MediaServer.
Nothing is hard-coded to one IP or one model.

  python3 tunerctl.py discover [--subnet 192.168.0.0/24]
  python3 tunerctl.py status              # auto-discovers the tuner
  python3 tunerctl.py --target 192.168.0.57 status
  python3 tunerctl.py channels --wave tb
  python3 tunerctl.py scan --wave tb --area 27 --confirm [--watch]

Stdlib only — python3, no extra packages.
Exit codes: 0 ok, 1 tuner/UPnP error, 2 usage error / refused.
"""
import argparse
import html
import re
import http.client
import ipaddress
import json
import socket
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

DEFAULT_PORT = 49152
SSDP_ADDR = ("239.255.255.250", 1900)

# Service types. The Pixela ones are vendor extensions; the tool checks
# the device description for them instead of assuming they exist.
SVC_CTRL = "urn:schemas-pixela.jp:service:X_AirTunerControl:1"
SVC_SCHED = "urn:schemas-pixela.jp:service:X_ScheduledRecording:1"
SVC_CDS = "urn:schemas-upnp-org:service:ContentDirectory:1"
SVC_CM = "urn:schemas-upnp-org:service:ConnectionManager:1"

# Fallback control URLs (used only when a description omits them).
FALLBACK_URLS = {
    SVC_CTRL: "/upnp/control/X_AirTunerControl",
    SVC_SCHED: "/upnp/control/X_ScheduledRecording",
    SVC_CDS: "/upnp/control/ContentDirectory",
    SVC_CM: "/upnp/control/ConnectionManager",
}

# Pixela area table (from the Area Free TV Plus APK, resources.arsc
# array_channel_scan_area). eAreaCode = 10 + index. This is profile data
# for Pixela tuners, not a property of every device.
AREAS = [
    "北海道（札幌）", "北海道（函館）", "北海道（旭川）", "北海道（帯広）",
    "北海道（釧路）", "北海道（北見）", "北海道（室蘭）",
    "青森", "岩手", "宮城", "秋田", "山形", "福島",
    "茨城", "栃木", "群馬", "埼玉", "千葉", "東京", "神奈川",
    "山梨", "新潟", "長野", "富山", "石川", "福井", "静岡",
    "愛知", "岐阜", "三重", "滋賀", "京都", "大阪", "兵庫",
    "奈良", "和歌山", "鳥取", "島根", "岡山", "広島", "山口",
    "徳島", "香川", "愛媛", "高知", "福岡", "佐賀", "長崎",
    "熊本", "大分", "宮崎", "鹿児島", "沖縄",
]
AREA_CODE_BASE = 10


class TunerError(Exception):
    pass


class Device:
    """One UPnP device, identified from its description.xml."""

    def __init__(self, location, desc):
        self.location = location            # description URL
        self.base = location.rsplit("/", 1)[0]
        self.friendly_name = desc.get("friendlyName")
        self.manufacturer = desc.get("manufacturer")
        self.model_name = desc.get("modelName")
        self.model_number = desc.get("modelNumber")
        self.serial = desc.get("serialNumber")
        self.udn = desc.get("UDN")
        self.services = desc.get("services", {})  # type -> control URL

    @property
    def label(self):
        parts = [self.friendly_name or "UPnP device",
                 self.model_name or "", self.serial or ""]
        return " ".join(p for p in parts if p)

    @property
    def is_pixela_airtuner(self):
        return SVC_CTRL in self.services

    @property
    def is_pixela_recorder(self):
        return SVC_SCHED in self.services

    @property
    def has_cds(self):
        return SVC_CDS in self.services

    def control_url(self, service):
        url = self.services.get(service) or FALLBACK_URLS.get(service, "")
        if url.startswith("http"):
            return url
        return self.base + url if url.startswith("/") else self.base + "/" + url

    def to_dict(self):
        return {"location": self.location, "friendly_name": self.friendly_name,
                "manufacturer": self.manufacturer, "model_name": self.model_name,
                "model_number": self.model_number, "serial": self.serial,
                "udn": self.udn, "services": sorted(self.services),
                "pixela_airtuner": self.is_pixela_airtuner}


def parse_description(body):
    ns = {"d": "urn:schemas-upnp-org:device-1-0"}
    root = ET.fromstring(body)
    dev = root.find("d:device", ns)
    if dev is None:
        raise TunerError("description has no device element")
    out = {}
    for tag in ("friendlyName", "manufacturer", "modelName",
                "modelNumber", "serialNumber", "UDN"):
        e = dev.find(f"d:{tag}", ns)
        if e is not None and e.text:
            out[tag] = e.text.strip()
    services = {}
    sl = dev.find("d:serviceList", ns)
    if sl is not None:
        for s in sl.findall("d:service", ns):
            st = s.find("d:serviceType", ns)
            cu = s.find("d:controlURL", ns)
            if st is not None and cu is not None and st.text and cu.text:
                services[st.text.strip()] = cu.text.strip()
    out["services"] = services
    return out


def fetch_description(url, timeout=5):
    """GET a description URL, return a Device (raises TunerError)."""
    if "://" not in url:
        url = f"http://{url}"
    from urllib.parse import urlparse
    p = urlparse(url)
    host, port = p.hostname, p.port or 80
    path = p.path or "/description.xml"
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "tunerctl/0.1"})
        r = conn.getresponse()
        body = r.read().decode("utf-8", "ignore")
        if r.status != 200:
            raise TunerError(f"HTTP {r.status} for {url}")
    except TunerError:
        raise
    except Exception as e:
        raise TunerError(f"{type(e).__name__}: {e} ({url})")
    finally:
        conn.close()
    return Device(url, parse_description(body))


def ssdp_search(timeout=4):
    """M-SEARCH; return LOCATION urls (may be empty if multicast blocked)."""
    found = []
    for st in ("urn:schemas-upnp-org:device:MediaServer:1",
               "ssdp:all", "upnp:rootdevice"):
        msg = ("\r\n".join([
            "M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900",
            'MAN: "ns=01"', "MX: 3", f"ST: {st}", "", ""])).encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(msg, SSDP_ADDR)
            while True:
                try:
                    data, _ = s.recvfrom(65535)
                except socket.timeout:
                    break
                for line in data.decode("utf-8", "ignore").splitlines():
                    if line.lower().startswith("location:"):
                        loc = line.split(":", 1)[1].strip()
                        if loc not in found:
                            found.append(loc)
        except Exception:
            pass
        finally:
            s.close()
    return found


def sweep_subnet(cidr, port=DEFAULT_PORT, timeout=0.6, workers=32):
    """GET /description.xml on every host in the CIDR (multicast fallback).

    Returns [Device]. Only hosts answering with a parseable UPnP
    description are kept.
    """
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        raise TunerError(f"bad --subnet {cidr!r}: {e}")
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > 1024:
        raise TunerError(f"subnet too large ({len(hosts)} hosts, max 1024)")

    def probe(host):
        try:
            return fetch_description(
                f"http://{host}:{port}/description.xml", timeout=timeout)
        except Exception:
            return None

    found = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for dev in ex.map(probe, hosts):
            if dev is not None:
                found.append(dev)
    return found


def discover(timeout=4, subnet=None, port=DEFAULT_PORT):
    """Find devices: SSDP first, then (if asked) a subnet sweep."""
    devices, seen = [], set()
    for loc in ssdp_search(timeout):
        try:
            dev = fetch_description(loc, timeout=timeout)
        except Exception:
            continue
        if dev.location not in seen:
            seen.add(dev.location)
            devices.append(dev)
    if subnet:
        for dev in sweep_subnet(subnet, port=port):
            if dev.location not in seen:
                seen.add(dev.location)
                devices.append(dev)
    return devices


def resolve_device(args):
    """Pick the device to talk to: --target, or auto-discovery.

    --target may be an IP, IP:port, or a full description URL.
    Without it, SSDP discovery runs; exactly one device is used,
    zero/many is an error with a hint.
    """
    if getattr(args, "target", None):
        t = args.target
        if "://" in t:
            url = t if t.endswith(".xml") else t.rstrip("/") + "/description.xml"
        elif ":" in t:
            url = f"http://{t}/description.xml"
        else:
            url = f"http://{t}:{args.port}/description.xml"
        return fetch_description(url, timeout=args.timeout)
    devices = discover(timeout=args.timeout, subnet=getattr(args, "subnet", None),
                       port=args.port)
    if not devices:
        raise TunerError(
            "no UPnP device found. If multicast is blocked on this network, "
            "try --subnet 192.168.0.0/24 or --target <tuner-IP>")
    if len(devices) > 1:
        lines = ["multiple devices found; pick one with --target <IP>:"]
        for d in devices:
            lines.append(f"  {d.location}  {d.label}")
        raise TunerError("\n".join(lines))
    return devices[0]


class Client:
    def __init__(self, device, timeout=10):
        self.dev = device
        self.timeout = timeout

    def require(self, service, what):
        if service not in self.dev.services:
            raise TunerError(
                f"this device ({self.dev.label}) does not offer {what} "
                f"(missing service {service})")

    def soap(self, service, action, args):
        url = self.dev.control_url(service)
        from urllib.parse import urlparse
        p = urlparse(url)
        inner = "".join(f"<{k}>{v}</{k}>" for k, v in args.items())
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
            f'<s:Body><u:{action} xmlns:u="{service}">{inner}</u:{action}>'
            "</s:Body></s:Envelope>"
        ).encode("utf-8")
        conn = http.client.HTTPConnection(p.hostname, p.port or 80,
                                          timeout=self.timeout)
        try:
            conn.request("POST", p.path, body=body, headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPACTION": f'"{service}#{action}"',
                "User-Agent": "tunerctl/0.1",
            })
            r = conn.getresponse()
            raw = r.read().decode("utf-8", "ignore")
        except Exception as e:
            raise TunerError(f"{type(e).__name__}: {e}")
        finally:
            conn.close()
        vals, fault = parse_soap(raw)
        if r.status != 200:
            raise TunerError(f"HTTP {r.status}: {fault or vals}")
        return vals

    def versatile(self):
        return self.soap(SVC_CTRL, "X_GetStateVersatile", {})

    def browse(self, object_id, flag="BrowseDirectChildren", start=0, count=0):
        vals = self.soap(SVC_CDS, "Browse", {
            "ObjectID": str(object_id), "BrowseFlag": flag, "Filter": "*",
            "StartingIndex": str(start), "RequestedCount": str(count),
            "SortCriteria": ""})
        didl = html.unescape(vals.get("Result", ""))
        return {"meta": vals, "children": parse_didl(didl)}

    def wave_containers(self):
        """Discover tb/bs/cs channel containers under object 1."""
        out = {"tb": "10", "bs": "11", "cs": "12"}
        try:
            kids = self.browse("1")["children"]
        except TunerError:
            return out
        for k in kids:
            t = (k.get("title") or "")
            if "地上" in t:
                out["tb"] = k["id"]
            elif "BS" in t or "ＢＳ" in t:
                out["bs"] = k["id"]
            elif "CS" in t or "ＣＳ" in t:
                out["cs"] = k["id"]
        return out


def parse_soap(raw):
    vals, fault = {}, None
    try:
        root = ET.fromstring(raw)
        for el in root.iter():
            tag = el.tag.split("}")[-1]
            if tag == "faultstring" and el.text:
                fault = el.text.strip()
            if tag == "errorDescription" and el.text:
                fault = f"{fault or ''} {el.text.strip()}".strip()
            if el.text and el.text.strip() and len(list(el)) == 0:
                vals[tag] = el.text.strip()
    except Exception:
        pass
    return vals, fault


def _pick_res(res_list):
    """Prefer the X-atd1 res (the atDRM stream URL) over DTCP ones."""
    for attrs, text in res_list:
        if "X-atd1" in (attrs.get("protocolInfo") or ""):
            return attrs, text
    return res_list[0] if res_list else ({}, None)


def _parse_didl_regex(didl_xml):
    """Fallback for firmware whose DIDL is not well-formed XML
    (e.g. PIX-BR310W fw 1.0.1: raw double quotes inside the
    protocolInfo attribute value, CONTENTFORMAT="video/...")."""
    out = []
    for m in re.finditer(r"<(item|container)\s([^>]*)>(.*?)</\1>",
                         didl_xml, re.S):
        attrs, body = m.group(2), m.group(3)

        def attr(name):
            mm = re.search(name + r'="([^"]*)"', attrs)
            return mm.group(1) if mm else None

        def field(tag):
            mm = re.search(r"<(?:" + tag + r")>([^<]*)</", body)
            return mm.group(1).strip() if mm and mm.group(1).strip() else None

        res_list = []
        for rm in re.finditer(r"<res\s([^>]*)>([^<]*)</res>", body):
            ra = dict(re.findall(r'(\w+)="([^"]*)"', rm.group(1)))
            res_list.append((ra, rm.group(2).strip() or None))
        res_attrs, res_text = _pick_res(res_list)
        extra = {}
        ch = field(r"[\w]+:channelName")
        if ch:
            extra["channelName"] = ch
        out.append({
            "id": attr("id"), "parentID": attr("parentID"),
            "title": field(r"[\w]+:title"), "class": field(r"[\w]+:class"),
            "date": field(r"[\w]+:date"),
            "description": field(r"[\w]+:description"),
            "genre": field(r"[\w]+:genre"),
            "res": res_text, "res_attrs": res_attrs, "extra": extra,
        })
    return out


def parse_didl(didl_xml):
    if not didl_xml:
        return []
    try:
        root = ET.fromstring(didl_xml)
    except Exception:
        return _parse_didl_regex(didl_xml)
    ns = {"d": "urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/",
          "dc": "http://purl.org/dc/elements/1.1/",
          "upnp": "urn:schemas-upnp-org:metadata-1-0/upnp/"}
    out = []
    for tag in ("d:container", "d:item"):
        for el in root.findall(tag, ns):
            def txt(p):
                e = el.find(p, ns)
                return e.text.strip() if e is not None and e.text else None
            res_list = [(dict(r.attrib),
                         r.text.strip() if r.text else None)
                        for r in el.findall("d:res", ns)]
            res_attrs, res_text = _pick_res(res_list)
            res_el = el.find("d:res", ns)
            extra = {}
            for child in el:
                local = child.tag.split("}")[-1]
                if local in ("title", "class", "res") or child.text is None:
                    continue
                if child.text.strip():
                    extra[local] = child.text.strip()
            out.append({
                "id": el.get("id"),
                "parentID": el.get("parentID"),
                "title": txt("dc:title"),
                "class": txt("upnp:class"),
                "date": txt("dc:date"),
                "description": txt("dc:description"),
                "genre": txt("upnp:genre"),
                "res": res_text,
                "res_attrs": res_attrs,
                "extra": extra,
            })
    return out


def recordings_container(cli):
    oid = "20"
    try:
        for k in cli.browse("0")["children"]:
            if "録画" in (k.get("title") or ""):
                oid = k["id"]
                break
    except TunerError:
        pass
    return oid


def find_recording(cli, object_id):
    oid = recordings_container(cli)
    for it in cli.browse(oid, count=0)["children"]:
        if it["id"] == str(object_id):
            return it
    raise TunerError(f"recording {object_id} not found in container {oid}")


def cmd_recordings(cli, a):
    cli.require(SVC_CDS, "recordings browsing (ContentDirectory)")
    oid = recordings_container(cli)
    page = cli.browse(oid, start=a.start, count=a.count)
    total = page["meta"].get("TotalMatches")
    if a.json:
        print(json.dumps({"container": oid, "total": total,
                          "recordings": page["children"]},
                         ensure_ascii=False, indent=2))
        return 0
    print(f"== recordings (container {oid}, total {total}) ==")
    for it in page["children"]:
        print(f"  {it['id']}  {it['title']}")
        bits = []
        if it.get("date"):
            bits.append(f"date: {it['date']}")
        dur = it["res_attrs"].get("duration")
        if dur:
            bits.append(f"duration: {dur}")
        size = it["res_attrs"].get("size")
        if size and size.isdigit():
            bits.append(f"size: {int(size) / 1e6:.0f} MB")
        if it.get("genre"):
            bits.append(f"genre: {it['genre']}")
        ch = it["extra"].get("channelName")
        if ch:
            bits.append(f"channel: {ch}")
        if bits:
            print(f"      {'  '.join(bits)}")
        if it.get("description"):
            print(f"      {it['description'][:90]}")
        if it.get("res"):
            print(f"      {it['res']}")
    return 0


def freq_hz_for_channel(ch):
    """ISDB-T physical channel -> centre frequency in Hz (ARIB STD-B31)."""
    if 13 <= ch <= 62:
        return 473142857 + 6000000 * (ch - 13)
    if 1 <= ch <= 3:
        return 93142857 + 6000000 * (ch - 1)
    if 4 <= ch <= 12:
        return 173142857 + 6000000 * (ch - 4)
    raise ValueError(f"channel {ch} out of range (VHF 1-12, UHF 13-62)")


# -- commands ---------------------------------------------------------------

def cmd_discover(cli, a):
    devices = discover(timeout=a.timeout,
                       subnet=getattr(a, "subnet", None), port=a.port)
    if a.json:
        print(json.dumps([d.to_dict() for d in devices],
                         ensure_ascii=False, indent=2))
    else:
        if not devices:
            print("no devices found.")
            print("Hint: if SSDP multicast is blocked, try:")
            print("  python3 tunerctl.py discover --subnet 192.168.0.0/24")
            print("  python3 tunerctl.py --target <tuner-IP> status")
        for d in devices:
            print(f"{d.location}")
            print(f"  {d.label}")
            print(f"  services: {', '.join(sorted(d.services)) or '(none)'}")
    return 0


def cmd_status(cli, a):
    dev = cli.dev
    out = {"device": dev.label, "location": dev.location}
    errors = {}

    def attempt(action, fn):
        try:
            return fn()
        except TunerError as e:
            errors[action] = str(e)
            return None

    if dev.has_cds:
        v = attempt("GetSystemUpdateID", lambda: cli.soap(
            SVC_CDS, "GetSystemUpdateID", {}).get("Id"))
        if v is not None:
            out["system_update_id"] = v
    if dev.is_pixela_airtuner:
        v = attempt("X_GetSystemTime", lambda: cli.soap(
            SVC_CTRL, "X_GetSystemTime", {}).get("Date"))
        if v is not None:
            out["time"] = v
        v = attempt("X_GetStateVersatile", cli.versatile)
        if v:
            out.update(v)
        v = attempt("X_GetLoggingLevel", lambda: cli.soap(
            SVC_CTRL, "X_GetLoggingLevel", {}).get("level"))
        if v is not None:
            out["logging_level"] = v
        v = attempt("X_GetLastContent", lambda: cli.soap(
            SVC_CTRL, "X_GetLastContent", {}).get("ObjectID"))
        if v is not None:
            out["last_content"] = v
    if a.json:
        if errors:
            out["errors"] = errors
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"device: {out['device']}")
        print(f"location: {out['location']}")
        labels = {"time": "時刻", "FwVersion": "ファームウェア",
                  "RecordState": "録画状態", "StorageState": "ストレージ",
                  "LastObjectID": "最終オブジェクト", "TbObjectID": "地デジ最終ch",
                  "BsObjectID": "BS最終ch", "CsObjectID": "CS最終ch",
                  "logging_level": "ログレベル",
                  "system_update_id": "更新ID", "last_content": "最終コンテンツ"}
        for k, label in labels.items():
            if k in out:
                print(f"{label}: {out[k]}")
        for action, msg in errors.items():
            print(f"取得失敗: {action} ({msg})")
        if not dev.is_pixela_airtuner:
            print("(Pixela tuner service not offered: only basic status shown.)")
    return 0


def cmd_channels(cli, a):
    cli.require(SVC_CDS, "channel browsing (ContentDirectory)")
    containers = cli.wave_containers()
    waves = ["tb", "bs", "cs"] if a.wave == "all" else [a.wave]
    result = {}
    for w in waves:
        oid = containers[w]
        page = cli.browse(oid, start=a.start, count=a.count)
        total = page["meta"].get("TotalMatches")
        result[w] = {"container": oid, "total": total,
                     "channels": page["children"]}
        if not a.json:
            print(f"== {w} (container {oid}, total {total}) ==")
            for c in page["children"]:
                print(f"  {c['id']}  {c['title']}  {c['res'] or ''}")
    if a.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_area_list(cli, a):
    rows = [{"index": i, "area": name,
             "code": AREA_CODE_BASE + i} for i, name in enumerate(AREAS)]
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for r in rows:
            mark = "  <-- 千葉" if r["area"] == "千葉" else ""
            print(f"{r['code']:2}  {r['area']}{mark}")
    return 0


def cmd_scan(cli, a):
    cli.require(SVC_CTRL, "channel scan (X_AirTunerControl)")
    try:
        code = int(a.area)
    except ValueError:
        print(f"error: --area must be a number (10-62), got {a.area!r}",
              file=sys.stderr)
        return 2
    if 10 <= code <= 62 and not a.confirm:
        print(f"REFUSED: AreaCode {code} is valid — this starts a REAL scan",
              file=sys.stderr)
        print("and discards the current channel list. Re-run with --confirm.",
              file=sys.stderr)
        return 2
    print(f"device: {cli.dev.label}")
    print(f"starting scan: wave={a.wave} scan_type={a.scan_type} area={code} ...")
    vals = cli.soap(SVC_CTRL, "X_StartChannelScan", {
        "BroadcastWave": a.wave, "Range": "", "FrequencyList": "",
        "TransportStreamIDList": "", "ScanType": a.scan_type,
        "AreaCode": str(code)})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
        print("scan started. Run `tunerctl.py watch` to wait for it to finish.")
    if a.watch:
        return cmd_watch(cli, a)
    return 0


def cmd_watch(cli, a):
    cli.require(SVC_CDS, "watching the channel list (ContentDirectory)")
    containers = cli.wave_containers()
    oid = containers.get(getattr(a, "wave", "tb"), "10")
    wave = getattr(a, "wave", "tb")
    try:
        start_total = cli.browse(oid, count=0)["meta"].get("TotalMatches")
    except TunerError as e:
        print(f"error reading channel list: {e}", file=sys.stderr)
        return 1
    print(f"device: {cli.dev.label}")
    print(f"polling every {a.interval}s (wave={wave} start total={start_total}, "
          f"max {a.max_minutes} min) ...")
    stable = 0
    deadline = time.time() + a.max_minutes * 60
    while time.time() < deadline:
        try:
            v = cli.versatile() if cli.dev.is_pixela_airtuner else {}
            total = cli.browse(oid, count=0)["meta"].get("TotalMatches")
            upd = cli.soap(SVC_CDS, "GetSystemUpdateID", {}).get("Id")
            print(f"{datetime.now().strftime('%H:%M:%S')} update={upd} "
                  f"state={v.get('RecordState')} total={total} "
                  f"tb_obj={v.get('TbObjectID')}", flush=True)
            if total is not None and total != start_total:
                stable += 1
                if stable >= 2:
                    print(f"channel count changed {start_total} -> {total} "
                          "and stable. Scan looks done.")
                    return 0
            else:
                stable = 0
        except TunerError as e:
            print(f"poll error: {e}", flush=True)
        time.sleep(a.interval)
    print("max time reached without a stable change.")
    return 1


def cmd_signal(cli, a):
    cli.require(SVC_CTRL, "tuning / signal info (X_AirTunerControl)")
    if a.ch is not None:
        freq = freq_hz_for_channel(a.ch)
        label = f"ch{a.ch}"
    elif a.freq_mhz is not None:
        freq = int(round(a.freq_mhz * 1000000))
        label = f"{a.freq_mhz} MHz"
    else:
        print("error: give --ch N or --freq-mhz F", file=sys.stderr)
        return 2
    # X_SetTuning takes the centre frequency in MHz (measured on
    # the SB-TV06: 557 locks NHK総合 ch27 with Cn 26 / Sig 68;
    # sending Hz silently fails to tune and the info readback
    # then shows Cn 0 / Ber 99999).
    freq_mhz = int(round(freq / 1000000))
    print(f"device: {cli.dev.label}")
    print(f"tuning {a.wave} {label} ({freq_mhz} MHz) ...")
    cli.soap(SVC_CTRL, "X_SetTuning",
             {"BroadcastWave": a.wave, "Frequency": str(freq_mhz)})
    time.sleep(2)
    vals = cli.soap(SVC_CTRL, "X_GetOfdmTunerInfo", {})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        labels = {"Frequency": "周波数", "SignalStrength": "信号強度",
                  "Cn": "C/N(dB)", "Ber": "BER", "Agc": "AGC"}
        for k, label in labels.items():
            if k in vals:
                print(f"{label}: {vals[k]}")
    return 0


def cmd_transcode(cli, a):
    cli.require(SVC_CTRL, "transcode setting (X_AirTunerControl)")
    vals = cli.soap(SVC_CTRL, "X_GetTranscodeSetting", {"Mode": "0"})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_last_channel(cli, a):
    cli.require(SVC_CTRL, "last channel (X_AirTunerControl)")
    vals = cli.soap(SVC_CTRL, "X_GetLastChannel", {"BroadcastWave": a.wave})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_schedules(cli, a):
    cli.require(SVC_SCHED, "record schedules (X_ScheduledRecording)")
    vals = cli.soap(SVC_SCHED, "X_BrowseRecordSchedules", {
        "Filter": "*", "StartingIndex": str(a.start),
        "RequestedCount": str(a.count), "SortCriteria": ""})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_record_state(cli, a):
    cli.require(SVC_SCHED, "record state (X_ScheduledRecording)")
    vals = cli.soap(SVC_SCHED, "X_GetRecordState", {})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_create_schedule(cli, a):
    cli.require(SVC_SCHED, "create a record schedule (X_ScheduledRecording)")
    with open(a.file, encoding="utf-8") as f:
        elements = f.read().strip()
    # Elements is a string argument: the XML fragment travels
    # XML-escaped inside the SOAP body (Client.soap inserts
    # argument values verbatim, so escape here).
    vals = cli.soap(SVC_SCHED, "X_CreateRecordSchedule",
                    {"Elements": html.escape(elements)})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_delete_schedule(cli, a):
    cli.require(SVC_SCHED, "delete a record schedule (X_ScheduledRecording)")
    vals = cli.soap(SVC_SCHED, "X_DeleteRecordSchedule",
                    {"RecordScheduleID": a.id})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_enable_schedule(cli, a):
    cli.require(SVC_SCHED, "enable a record schedule (X_ScheduledRecording)")
    vals = cli.soap(SVC_SCHED, "X_EnableRecordSchedule",
                    {"RecordScheduleID": a.id})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_disable_schedule(cli, a):
    cli.require(SVC_SCHED, "disable a record schedule (X_ScheduledRecording)")
    vals = cli.soap(SVC_SCHED, "X_DisableRecordSchedule",
                    {"RecordScheduleID": a.id})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_conflicts(cli, a):
    cli.require(SVC_SCHED, "record schedule conflicts (X_ScheduledRecording)")
    vals = cli.soap(SVC_SCHED, "X_GetRecordScheduleConflicts",
                    {"RecordScheduleID": a.id})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def cmd_fetch_recording(cli, a):
    """Probe what an unpaired GET on a recording's res URL returns."""
    import urllib.request
    cli.require(SVC_CDS, "recordings browsing (ContentDirectory)")
    it = find_recording(cli, a.id)
    url = it.get("res")
    if not url:
        print("error: the item has no res URL", file=sys.stderr)
        return 1
    print(f"title: {it['title']}")
    print(f"GET {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "tunerctl"})
    try:
        with urllib.request.urlopen(req, timeout=a.timeout) as r:
            head = r.read(a.bytes)
            print(f"status: {r.status}")
            for k in ("Content-Type", "Content-Length", "Server"):
                if r.headers.get(k):
                    print(f"{k}: {r.headers.get(k)}")
    except urllib.error.HTTPError as e:
        head = e.read(a.bytes)
        print(f"status: {e.code} {e.reason}")
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    with open(a.out, "wb") as f:
        f.write(head)
    print(f"first {len(head)} bytes -> {a.out}")
    print(f"head hex: {head[:32].hex(' ')}")
    if head[:1] == b"\x47":
        print("starts with 0x47: looks like a plain TS sync byte")
    return 0


def cmd_delete_recording(cli, a):
    """CDS DestroyObject. Without --confirm this only probes the
    action with a nonexistent ID (deletes nothing): 'Invalid Action'
    means the firmware does not implement it; a 'no such object'
    error means it does."""
    cli.require(SVC_CDS, "recording deletion (ContentDirectory)")
    if not a.confirm:
        probe_id = "0xffffffff"
        try:
            cli.soap(SVC_CDS, "DestroyObject", {"ObjectID": probe_id})
            print("DestroyObject accepted a bogus ID (unexpected); "
                  "treating the action as implemented.")
        except TunerError as e:
            msg = str(e)
            if "Invalid Action" in msg:
                print("DestroyObject: NOT implemented by the firmware "
                      "(Invalid Action). Recordings cannot be deleted "
                      "this way.")
                return 0
            print(f"DestroyObject probe -> {msg}")
            print("The action is implemented (it rejected the bogus ID "
                  "as nonexistent). Re-run with --confirm and a real "
                  "--id from `recordings` to delete.")
        return 0
    it = find_recording(cli, a.id)
    print(f"deleting: {it['id']}  {it['title']}")
    cli.soap(SVC_CDS, "DestroyObject", {"ObjectID": str(a.id)})
    left = cli.browse(recordings_container(cli), count=0)["children"]
    gone = all(x["id"] != str(a.id) for x in left)
    print(f"deleted. still listed: {not gone} (recordings left: {len(left)})")
    return 0


def cmd_browse(cli, a):
    """Raw ContentDirectory Browse for debugging a new model."""
    cli.require(SVC_CDS, "browse (ContentDirectory)")
    vals = cli.soap(SVC_CDS, "Browse", {
        "ObjectID": str(a.id), "BrowseFlag": a.flag, "Filter": "*",
        "StartingIndex": str(a.start), "RequestedCount": str(a.count),
        "SortCriteria": ""})
    for k in ("NumberReturned", "TotalMatches", "UpdateID"):
        if k in vals:
            print(f"{k}: {vals[k]}")
    print("--- DIDL ---")
    print(html.unescape(vals.get("Result", "")))
    return 0


def cmd_epg_scan(cli, a):
    cli.require(SVC_CTRL, "EPG scan (X_AirTunerControl)")
    if not a.confirm:
        print("REFUSED: an EPG scan takes ~15 min (terrestrial) and "
              "occupies the tuner. Re-run with --confirm.", file=sys.stderr)
        return 2
    vals = cli.soap(SVC_CTRL, "X_StartEpgScan", {
        "BroadcastWave": a.wave, "Range": "", "TransportStreamIDs": ""})
    if a.json:
        print(json.dumps(vals, ensure_ascii=False, indent=2))
    else:
        for k, v in vals.items():
            print(f"{k}: {v}")
    return 0


def build_parser():
    # Global options are defined twice: on the main parser with real
    # defaults, and on each subparser with SUPPRESS defaults so they also
    # work after the subcommand (e.g. `tunerctl.py discover --subnet ...`)
    # without the subparser's defaults overwriting the main parser's values.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--target", default=argparse.SUPPRESS,
                        help="tuner IP, IP:port, or description URL "
                             "(default: auto-discover via SSDP)")
    common.add_argument("--subnet", default=argparse.SUPPRESS,
                        help="also sweep this subnet for tuners, e.g. 192.168.0.0/24")
    common.add_argument("--port", type=int, default=argparse.SUPPRESS)
    common.add_argument("--timeout", type=int, default=argparse.SUPPRESS,
                        help="seconds")
    common.add_argument("--json", action="store_true",
                        default=argparse.SUPPRESS,
                        help="machine-readable output")
    p = argparse.ArgumentParser(
        prog="tunerctl.py",
        description="Generic CLI for DLNA/UPnP TV tuners on the LAN. "
                    "Discovers the tuner on startup; no fixed IP or model.")
    p.add_argument("--target",
                   help="tuner IP, IP:port, or description URL "
                        "(default: auto-discover via SSDP)")
    p.add_argument("--subnet",
                   help="also sweep this subnet for tuners, e.g. 192.168.0.0/24")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--timeout", type=int, default=10, help="seconds")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("discover", parents=[common], help="find tuners on the LAN")
    s.set_defaults(fn=cmd_discover, needs_device=False)

    s = sub.add_parser("status", parents=[common],
                       help="time, firmware, record/storage state")
    s.set_defaults(fn=cmd_status, needs_device=True)

    s = sub.add_parser("channels", parents=[common], help="list channels")
    s.add_argument("--wave", default="tb", choices=["tb", "bs", "cs", "all"])
    s.add_argument("--start", type=int, default=0)
    s.add_argument("--count", type=int, default=20)
    s.set_defaults(fn=cmd_channels, needs_device=True)

    s = sub.add_parser("area-list", parents=[common],
                       help="Pixela 53 areas and their AreaCodes (no device needed)")
    s.set_defaults(fn=cmd_area_list, needs_device=False)

    s = sub.add_parser("scan", parents=[common],
                       help="start a channel scan (destroys old list)")
    s.add_argument("--wave", default="tb", choices=["tb", "bs", "cs"])
    s.add_argument("--area", required=True, help="AreaCode, e.g. 27 = 千葉")
    s.add_argument("--scan-type", default="initial", choices=["initial", "rescan"])
    s.add_argument("--confirm", action="store_true",
                   help="required for a valid-range AreaCode (10-62)")
    s.add_argument("--watch", action="store_true",
                   help="wait for the scan to finish afterwards")
    s.add_argument("--interval", type=int, default=30)
    s.add_argument("--max-minutes", type=int, default=15)
    s.set_defaults(fn=cmd_scan, needs_device=True)

    s = sub.add_parser("watch", parents=[common], help="poll until a scan finishes")
    s.add_argument("--wave", default="tb", choices=["tb", "bs", "cs"])
    s.add_argument("--interval", type=int, default=30)
    s.add_argument("--max-minutes", type=int, default=15)
    s.set_defaults(fn=cmd_watch, needs_device=True)

    s = sub.add_parser("signal", parents=[common],
                       help="tune and read signal quality")
    s.add_argument("--wave", default="tb", choices=["tb", "bs", "cs"])
    s.add_argument("--ch", type=int, help="physical channel (UHF 13-62, VHF 1-12)")
    s.add_argument("--freq-mhz", type=float, help="centre frequency in MHz")
    s.set_defaults(fn=cmd_signal, needs_device=True)

    s = sub.add_parser("transcode", parents=[common],
                       help="current transcode setting")
    s.set_defaults(fn=cmd_transcode, needs_device=True)

    s = sub.add_parser("last-channel", parents=[common],
                       help="last tuned channel per wave")
    s.add_argument("--wave", default="tb", choices=["tb", "bs", "cs"])
    s.set_defaults(fn=cmd_last_channel, needs_device=True)

    s = sub.add_parser("recordings", parents=[common],
                       help="list recorded programmes (metadata only)")
    s.add_argument("--start", type=int, default=0)
    s.add_argument("--count", type=int, default=20)
    s.set_defaults(fn=cmd_recordings, needs_device=True)

    s = sub.add_parser("schedules", parents=[common],
                       help="list recording schedules")
    s.add_argument("--start", type=int, default=0)
    s.add_argument("--count", type=int, default=20)
    s.set_defaults(fn=cmd_schedules, needs_device=True)

    s = sub.add_parser("record-state", parents=[common],
                       help="current recording state")
    s.set_defaults(fn=cmd_record_state, needs_device=True)

    s = sub.add_parser("create-schedule", parents=[common],
                       help="create a recording schedule from an "
                            "Elements XML file (write)")
    s.add_argument("--file", required=True,
                   help="file holding the Elements XML fragment")
    s.set_defaults(fn=cmd_create_schedule, needs_device=True)

    s = sub.add_parser("delete-schedule", parents=[common],
                       help="delete a recording schedule (write)")
    s.add_argument("--id", required=True, help="RecordScheduleID")
    s.set_defaults(fn=cmd_delete_schedule, needs_device=True)

    s = sub.add_parser("enable-schedule", parents=[common],
                       help="enable a recording schedule (write)")
    s.add_argument("--id", required=True, help="RecordScheduleID")
    s.set_defaults(fn=cmd_enable_schedule, needs_device=True)

    s = sub.add_parser("disable-schedule", parents=[common],
                       help="disable a recording schedule (write)")
    s.add_argument("--id", required=True, help="RecordScheduleID")
    s.set_defaults(fn=cmd_disable_schedule, needs_device=True)

    s = sub.add_parser("conflicts", parents=[common],
                       help="list conflicting schedules for a schedule")
    s.add_argument("--id", required=True, help="RecordScheduleID")
    s.set_defaults(fn=cmd_conflicts, needs_device=True)

    s = sub.add_parser("fetch-recording", parents=[common],
                       help="probe an unpaired GET on a recording (playback test)")
    s.add_argument("--id", required=True, help="recording object ID (see `recordings`)")
    s.add_argument("--bytes", type=int, default=4096)
    s.add_argument("--out", default="recording_head.bin")
    s.set_defaults(fn=cmd_fetch_recording, needs_device=True)

    s = sub.add_parser("delete-recording", parents=[common],
                       help="delete a recording via CDS DestroyObject "
                            "(no --confirm = capability probe only)")
    s.add_argument("--id", required=True, help="recording object ID (see `recordings`)")
    s.add_argument("--confirm", action="store_true",
                   help="actually delete; without it only the action is probed")
    s.set_defaults(fn=cmd_delete_recording, needs_device=True)

    s = sub.add_parser("browse", parents=[common],
                       help="raw ContentDirectory Browse (debugging)")
    s.add_argument("--id", default="0", help="object/container ID")
    s.add_argument("--flag", default="BrowseDirectChildren",
                   choices=["BrowseDirectChildren", "BrowseMetadata"])
    s.add_argument("--start", type=int, default=0)
    s.add_argument("--count", type=int, default=0)
    s.set_defaults(fn=cmd_browse, needs_device=True)

    s = sub.add_parser("epg-scan", parents=[common], help="start an EPG scan (slow)")
    s.add_argument("--wave", default="tb", choices=["tb", "bs", "cs"])
    s.add_argument("--confirm", action="store_true")
    s.set_defaults(fn=cmd_epg_scan, needs_device=True)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if getattr(args, "needs_device", True):
            device = resolve_device(args)
            cli = Client(device, timeout=args.timeout)
            if not args.json:
                pass  # per-command output names the device where it matters
        else:
            cli = Client.__new__(Client)  # device-less commands (discover/area-list)
            cli.dev = None
        return args.fn(cli, args)
    except TunerError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
