#!/usr/bin/env python3
"""epg_probe.py — can we get the program guide (EPG) from the tuner?

Two modes:

  1) Tree dump (read-only, default):
       python3 epg_probe.py [--target 192.168.0.57]
     Browses the ContentDirectory tree (0 -> 1/20 -> containers) and
     prints every container title/id/count, looking for an EPG /
     program-guide container. Also dumps one channel item's full DIDL
     to see whether program info rides along with the channel items.

  2) EPG scan (writes state, needs --confirm):
       python3 epg_probe.py --scan --wave tb --confirm [--minutes 20]
     Calls X_StartEpgScan, prints the returned ReportContainerID and
     ScanID, then polls Browse on the report container until items
     appear (terrestrial EPG takes ~15 min per the app's help).

Results are written to probe_epg_result.json next to this script.
Stdlib only.
"""
import argparse
import html
import http.client
import json
import os
import sys
import time
import xml.etree.ElementTree as ET

CTRL = "urn:schemas-pixela.jp:service:X_AirTunerControl:1"
CTRL_URL = "/upnp/control/X_AirTunerControl"
CDS = "urn:schemas-upnp-org:service:ContentDirectory:1"
CDS_URL = "/upnp/control/ContentDirectory"


class TunerError(Exception):
    pass


def soap(target, port, url, service, action, args, timeout=15):
    inner = "".join(f"<{k}>{v}</{k}>" for k, v in args.items())
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        f'<s:Body><u:{action} xmlns:u="{service}">{inner}</u:{action}>'
        "</s:Body></s:Envelope>"
    ).encode("utf-8")
    conn = http.client.HTTPConnection(target, port, timeout=timeout)
    try:
        conn.request("POST", url, body=body, headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPACTION": f'"{service}#{action}"',
            "User-Agent": "epg_probe/0.1",
        })
        r = conn.getresponse()
        raw = r.read().decode("utf-8", "ignore")
        status = r.status
    except Exception as e:
        raise TunerError(f"{type(e).__name__}: {e}")
    finally:
        conn.close()
    vals, fault = {}, None
    try:
        root = ET.fromstring(raw)
        for el in root.iter():
            tag = el.tag.split("}")[-1]
            if tag in ("faultstring", "errorDescription") and el.text:
                fault = (fault or "") + " " + el.text.strip()
            if el.text and el.text.strip() and len(list(el)) == 0:
                vals[tag] = el.text.strip()
    except Exception:
        pass
    if status != 200:
        raise TunerError(f"HTTP {status}: {(fault or '').strip() or vals}")
    return vals


def browse(target, port, oid, flag="BrowseDirectChildren", start=0, count=0):
    vals = soap(target, port, CDS_URL, CDS, "Browse", {
        "ObjectID": str(oid), "BrowseFlag": flag, "Filter": "*",
        "StartingIndex": str(start), "RequestedCount": str(count),
        "SortCriteria": ""})
    return vals, html.unescape(vals.get("Result", ""))


def parse_didl(didl):
    if not didl:
        return []
    try:
        root = ET.fromstring(didl)
    except Exception:
        return []
    ns = {"d": "urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/",
          "dc": "http://purl.org/dc/elements/1.1/",
          "upnp": "urn:schemas-upnp-org:metadata-1-0/upnp/"}
    out = []
    for kind in ("d:container", "d:item"):
        for el in root.findall(kind, ns):
            def txt(p):
                e = el.find(p, ns)
                return e.text.strip() if e is not None and e.text else None
            out.append({"id": el.get("id"), "kind": kind.split(":")[1],
                        "title": txt("dc:title"), "class": txt("upnp:class")})
    return out


def fetch_url(url, timeout=15):
    """GET an absolute URL from the tuner; return (status, headers, body)."""
    from urllib.parse import urlparse
    p = urlparse(url)
    conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=timeout)
    try:
        path = p.path + (("?" + p.query) if p.query else "")
        conn.request("GET", path, headers={"User-Agent": "epg_probe/0.1"})
        r = conn.getresponse()
        body = r.read()
        return r.status, dict(r.getheaders()), body
    except Exception as e:
        raise TunerError(f"{type(e).__name__}: {e}")
    finally:
        conn.close()


def tree_dump(target, port):
    result = {"mode": "tree"}
    for oid in ("0", "1", "20"):
        try:
            vals, didl = browse(target, port, oid)
            kids = parse_didl(didl)
            result[f"obj{oid}"] = {"total": vals.get("TotalMatches"),
                                   "children": kids}
            print(f"== object {oid} (total {vals.get('TotalMatches')}) ==")
            for k in kids:
                print(f"  {k['id']} [{k['kind']}] {k['title']}  {k['class']}")
        except TunerError as e:
            result[f"obj{oid}"] = {"error": str(e)}
            print(f"== object {oid}: {e}")
    # channel items carry the current program + an <at:epg> URL per service
    import re
    try:
        _, didl = browse(target, port, "10", count=0)
        result["channel_list_didl"] = didl[:20000]
        epg_urls = re.findall(r"<at:epg>([^<]+)</at:epg>", didl)
        titles = re.findall(r"<dc:title>([^<]+)</dc:title>", didl)
        chans = re.findall(r"<upnp:channelName>([^<]+)</upnp:channelName>", didl)
        result["epg_urls"] = epg_urls
        print(f"\n== terrestrial items: {len(titles)} ==")
        for c, t in zip(chans, titles):
            print(f"  {c}: {t}")
        print(f"\n== at:epg URLs found: {len(epg_urls)} ==")
        for u in epg_urls[:3]:
            print(f"  {u}")
        if epg_urls:
            print("\n== fetching the first at:epg URL ==")
            status, headers, body = fetch_url(epg_urls[0])
            here = os.path.dirname(os.path.abspath(__file__))
            bin_path = os.path.join(here, "probe_epg_body.bin")
            with open(bin_path, "wb") as f:
                f.write(body)
            meta = {"url": epg_urls[0], "status": status, "headers": headers,
                    "length": len(body), "magic_hex": body[:8].hex(),
                    "saved_to": bin_path}
            print(f"status {status}, {len(body)} bytes, "
                  f"Content-Type: {headers.get('Content-Type')}, "
                  f"Content-Encoding: {headers.get('Content-Encoding')}, "
                  f"magic: {body[:8].hex()}")
            # The EPG payload is binary — try the usual compressions.
            import gzip
            import zlib
            plain = None
            for name, fn in (("gzip", lambda b: gzip.decompress(b)),
                             ("zlib", lambda b: zlib.decompress(b)),
                             ("deflate", lambda b: zlib.decompress(b, -15))):
                try:
                    plain = fn(body)
                    meta["compression"] = name
                    print(f"decompressed as {name}: {len(plain)} bytes")
                    break
                except Exception:
                    continue
            if plain is None and body[:1] in (b"<", b"{"):
                plain = body
                meta["compression"] = "none (plain text)"
            if plain is not None:
                text = plain.decode("utf-8", "ignore")
                txt_path = os.path.join(here, "probe_epg_body.txt")
                with open(txt_path, "w", encoding="utf-8") as f:
                    f.write(text)
                meta["text_saved_to"] = txt_path
                meta["text_head"] = text[:6000]
                print(text[:1500])
            else:
                print("not gzip/zlib/plain text — raw bytes saved to "
                      f"{bin_path}; attach that file for analysis.")
            result["epg_fetch"] = meta
    except TunerError as e:
        print(f"channel/EPG check: {e}")
    return result


def epg_scan(target, port, wave, minutes):
    print(f"starting EPG scan: wave={wave} ...")
    vals = soap(target, port, CTRL_URL, CTRL, "X_StartEpgScan", {
        "BroadcastWave": wave, "Range": "", "TransportStreamIDs": ""})
    print(f"X_StartEpgScan -> {vals}")
    report_id = vals.get("ReportContainerID")
    result = {"mode": "scan", "start": vals, "report_container": report_id}
    if not report_id:
        print("no ReportContainerID returned; cannot poll results.")
        return result
    print(f"polling report container {report_id} every 60s "
          f"(max {minutes} min) ...")
    deadline = time.time() + minutes * 60
    polls = []
    while time.time() < deadline:
        try:
            bvals, didl = browse(target, port, report_id, count=5)
            total = bvals.get("TotalMatches")
            kids = parse_didl(didl)
            print(f"  total={total} sample={[k['title'] for k in kids]}",
                  flush=True)
            polls.append({"total": total,
                          "sample_titles": [k["title"] for k in kids]})
            if total and int(total) > 0:
                # fetch a fuller page and one full item DIDL
                _, full = browse(target, port, report_id, count=20)
                result["first_page_didl"] = full[:8000]
                result["polls"] = polls
                print("EPG items found. First-page DIDL saved to the result file.")
                return result
        except TunerError as e:
            print(f"  poll: {e}", flush=True)
        time.sleep(60)
    result["polls"] = polls
    print("no EPG items appeared within the time limit.")
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", default="192.168.0.57")
    ap.add_argument("--port", type=int, default=49152)
    ap.add_argument("--scan", action="store_true",
                    help="run X_StartEpgScan and poll the report container")
    ap.add_argument("--wave", default="tb", choices=["tb", "bs", "cs"])
    ap.add_argument("--minutes", type=int, default=20)
    ap.add_argument("--confirm", action="store_true",
                    help="required with --scan (occupies the tuner ~15 min)")
    a = ap.parse_args()

    if a.scan and not a.confirm:
        print("REFUSED: --scan occupies the tuner for ~15 min. "
              "Re-run with --confirm.", file=sys.stderr)
        return 2
    try:
        if a.scan:
            result = epg_scan(a.target, a.port, a.wave, a.minutes)
        else:
            result = tree_dump(a.target, a.port)
    except TunerError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "probe_epg_result.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
