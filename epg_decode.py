#!/usr/bin/env python3
"""epg_decode.py — decode the tuner's /epg/<wave>/0x<networkID> payload.

Format (reverse-engineered 2026-12-06 from a real SB-TV06-WRIP):

  * The payload is obfuscated by XOR chaining: byte i = plain[i] XOR
    byte (i-16) of the file; the first 16 bytes are the seed block.
    Not encryption, not compression.
  * All u32 timestamps are JST wall-clock seconds stored as a naive
    epoch (read them as UTC to get the JST wall time).
  * Layout after dechaining:
      [0:4]   magic: byte 0xAA x4
      [4:88]  TS index: 7 records x 12 B
              {u8 0, u8 service_count, u16be tsid, u32be base_time, u32 0}
      [88:92] separator: byte 0xBB x4
      [92:]   per-service index tables (12 B records:
              {u16 record_count, u16be tsid, u16be service_id,
               u16 0, u32be base_time}),
              then a detail section starting with marker 0xCC x4.
  * Detail records (variable length, 0xff-padded):
      {u32be start, u32be duration_sec, u16be service_id,
       u16be event_id, 10 B flags (02 02 00 ...), linkage pairs
       (service,event) x N, u8 video_component_type (0xb3 = 179),
       ... descriptor-like blocks with "jpn" language tags ...,
       title + description text, 0xff padding}
    The text starts 9 bytes after the last "jpn\\0" in the record
    (jpn\\0 itself, 3 zero bytes, and 2 unidentified bytes precede it).
    Some broadcasters (e.g. NTV) insert an extended header after the
    3 zero bytes instead: 40 03, then 01 00 00 00 00 00 00 00, then
    the 2 unidentified bytes — the text starts at +19 there.
    Title and description are separated by ESC $ ; (1b 24 3b) or
    the 4-byte ESC $ ) ; (1b 24 29 3b), usually followed by SO/SI
    bytes and a run of (0x7a, xx) / (0x7d, xx) attribute pairs that
    are not text. The same attribute pairs also appear at other
    segment boundaries (after SO/SI) and are skipped there too;
    an SO run holding only attribute pairs is dropped whole.
    Records without a separator carry a single text (title,
    sometimes with the description simply concatenated).
    Cross-checked against the live DIDL: event 0x6721 on 0x0400 =
    2026-12-06 10:05 JST, 25 min, NHK総合「明日をまもるナビ」—
    title and description decode byte-exact against the DIDL.
  * Text is an ARIB STD-B24 dialect, fully mapped:
      - GL byte pairs (0x21-0x7E) are JIS X 0208 (kanji etc.).
      - GR bytes (0xA1-0xFE) are single characters whose JIS X 0208
        row is selected by state: row 4 (hiragana) by default,
        ESC | (1b 7c) switches to row 5 (katakana), ESC } (1b 7d)
        switches back to row 4.
      - ESC ~ (1b 7e) opens a group (usually a parenthetical such as
        （第７週）or a subtitle) whose GR bytes are row 3, i.e.
        fullwidth ASCII: byte b -> ASCII (b - 0xA0 + 0x20) in
        fullwidth form. The group ends when its parentheses balance,
        or at the next control sequence.
      - SO (0x0e) starts a single-byte alphanumeric run (NHK, PR,
        (1), 2026, 30min ...), rendered fullwidth. The run ends at
        SI (0x0f), at a punctuation single (below), or when a kanji
        pair plainly resumes (the encoder often omits SI): a
        non-letter byte >= 0x40 followed by a byte <= 0x3F forming
        a valid pair, or a byte in 0x21-0x24 starting two valid
        pairs in a row (▽最新 after "ZIP!"). SO and SI also reset
        the GR row to the hiragana default.
      - Other ESC designations (ESC $ xx, ESC ( xx, ESC ) xx such
        as 1b 29 4a) carry no text and are skipped.
      - Five GR bytes are punctuation in every row: FA=。, FB=『,
        FC=』, FD=、, FE=・. (『/』 also occur as GL pairs
        21 58 / 21 59.)
      - 0x20 is a fullwidth space.
      - One group-end heuristic: inside a row-3 group, a 0xAD
        single that does not directly follow another group single
        (i.e. it comes right after a kanji pair) ends the group
        and reads as the hiragana い — the writer's alphanumeric
        span sometimes ends without a marker (e.g. a span that
        was just "１分ＰＲ", followed by ordinary text). A 0xAD
        inside a run of group singles stays the dash (６０－７０).
      - Another group-end rule: a katakana-row pair (first byte
        0x25) met inside a row-3 group outside parentheses ends
        the group — the writer resumed plain text without closing
        the span (e.g. "４０代の夢…ラーメン" followed by hiragana
        singles を/め/て). Hiragana-row pairs (0x24) inside a
        group are ordinary text and do not end it (Ｊ３ follows
        them in row 3).
    Known residue: the writer occasionally omits the row reset
    before a hiragana run that follows katakana (a couple of
    records in a thousand, e.g. particles read as デ/ノ). No
    deterministic rule separates those from genuine katakana —
    the row simply persists until ESC } / ESC | / SO / SI.
    The record trailer is identified: a 7-byte field holding the
    ARIB genre slots (see genre_at), FF-filled, then 01 02 01 00.
    The text decoder trims the genre bytes that trail the text.

Usage:
  python3 epg_decode.py probe_epg_body.bin [--out probe_epg_plain.bin]
                        [--service 0x0400] [--limit 30]
"""
import argparse
import datetime
import re
import struct
import sys

JST = datetime.timezone(datetime.timedelta(hours=9))

# GR bytes that are punctuation regardless of the current row.
SPECIAL = {0xFA: "。", 0xFB: "『", 0xFC: "』", 0xFD: "、", 0xFE: "・"}


def dechain(d):
    return bytes(d[i] ^ d[i - 16] for i in range(16, len(d)))


def fmt_time(v):
    # naive JST epoch: reading as UTC yields the JST wall time
    return datetime.datetime.fromtimestamp(
        v, datetime.timezone.utc).strftime("%m-%d %H:%M")


def _valid_pair(b1, b2):
    if not (0x21 <= b1 <= 0x7E and 0x21 <= b2 <= 0x7E):
        return False
    try:
        bytes([b1 + 0x80, b2 + 0x80]).decode("euc_jp")
        return True
    except Exception:
        return False


def decode_b24(b):
    """Decode the tuner's B24 dialect (see module docstring)."""
    out = []
    i = 0
    single = False   # inside a 0x0e alphanumeric run
    row = 4          # GR row: 4 hiragana, 5 katakana, 3 fullwidth ASCII
    in_g3 = False    # inside an ESC ~ group (row 3)
    g3_depth = 0     # parenthesis depth inside the group
    g3_prev = False  # previous token was a GR single of the group
    boundary = True  # at a segment boundary (start, after ESC/SO/SI):
                     # (0x7a, xx) / (0x7d, xx) pairs here are attributes
    run_len = 0      # characters emitted for the current SO run
    while i < len(b):
        c = b[i]
        if c == 0x1B:  # ESC sequences
            n1 = b[i + 1] if i + 1 < len(b) else 0
            boundary = True
            if n1 == 0x24:      # ESC $ xx — designation (the title/desc
                # separator forms are handled by split_title_desc);
                # ESC $ ) ; is 4 bytes, the rest are 3.
                if (i + 3 < len(b) and b[i + 2] == 0x29
                        and b[i + 3] == 0x3B):
                    i += 4
                else:
                    i += 3
                continue
            if n1 in (0x28, 0x29):  # ESC ( xx / ESC ) xx — designation
                i += 3
                continue
            if n1 == 0x7C:      # ESC | — katakana row
                row, in_g3 = 5, False
                i += 2
                continue
            if n1 == 0x7E:      # ESC ~ — row-3 group
                row, in_g3, g3_depth, g3_prev = 3, True, 0, False
                i += 2
                continue
            if n1 == 0x7D:      # ESC } — back to hiragana row
                row, in_g3 = 4, False
                i += 2
                continue
            i += 2
            continue
        if c == 0x0E:  # SO — alphanumeric run starts; also resets the
            single = True          # GR row to the hiragana default
            row, in_g3 = 4, False
            boundary = True
            run_len = 0
            i += 1
            continue
        if c == 0x0F:  # SI — run ends; same row reset
            single = False
            row, in_g3 = 4, False
            boundary = True
            i += 1
            continue
        if boundary and c in (0x7A, 0x7D):
            # Attribute pairs at a segment boundary (after a separator,
            # SO or SI): a run of (0x7a|0x7d, xx) pairs terminated by
            # SI / ESC / a GR byte / end of text is not text. A "run"
            # opened by SO that holds only such pairs is dropped whole.
            j = i
            while (j + 1 < len(b) and b[j] in (0x7A, 0x7D)
                    and 0x21 <= b[j + 1] <= 0x7E):
                j += 2
            if j > i and (j >= len(b) or b[j] in (0x0F, 0x1B)
                    or b[j] >= 0xA1 or b[j] == 0x20):
                if j < len(b) and b[j] == 0x0F:
                    j += 1
                    row = 4
                single = False
                i = j
                continue
            boundary = False
        if c == 0x20:
            out.append("　")
            g3_prev = False
            boundary = False
            i += 1
            continue
        if 0x21 <= c <= 0x7E:  # GL range
            if single:
                # The encoder often omits SI: a non-letter byte >= 0x40
                # followed by a byte <= 0x3F that forms a valid kanji
                # pair means the run is over. A byte in 0x21-0x24 that
                # starts two valid pairs in a row (e.g. ▽最新 after
                # "ZIP!") also ends the run.
                if (c >= 0x40 and not (0x41 <= c <= 0x5A)
                        and not (0x61 <= c <= 0x7A)
                        and i + 1 < len(b) and b[i + 1] <= 0x3F
                        and _valid_pair(c, b[i + 1])):
                    single = False
                elif (0x21 <= c <= 0x24 and run_len >= 1
                        and i + 3 < len(b)
                        and _valid_pair(c, b[i + 1])
                        and _valid_pair(b[i + 2], b[i + 3])):
                    single = False
                else:
                    out.append(chr(0xFF01 + c - 0x21))
                    boundary = False
                    run_len += 1
                    i += 1
                    continue
            if i + 1 < len(b) and 0x21 <= b[i + 1] <= 0x7E:
                try:
                    out.append(
                        bytes([c + 0x80, b[i + 1] + 0x80]).decode("euc_jp"))
                except Exception:
                    out.append("?")
                g3_prev = False
                boundary = False
                if in_g3 and g3_depth == 0 and c == 0x25:
                    # A katakana-row pair outside parentheses means
                    # the writer is back to plain text: the row-3
                    # group is over, following singles are hiragana
                    # again (e.g. "４０代の夢…ラーメン" + を/め/て).
                    # Hiragana-row pairs (0x24) do NOT end the group:
                    # they occur as ordinary text inside it, with
                    # row-3 singles (Ｊ３) still following.
                    in_g3, row = False, 4
                i += 2
                continue
            g3_prev = False
            i += 1  # lone GL byte: part of the record trailer
            continue
        if c >= 0xA1:  # GR single character
            boundary = False
            if c in SPECIAL:
                single = False  # punctuation ends an alphanumeric run
                out.append(SPECIAL[c])
                g3_prev = False
            elif row == 3:
                if in_g3 and c == 0xAD and not g3_prev:
                    # A lone 0xAD right after a pair: the alphanumeric
                    # span is over (it was just "１分ＰＲ") and this
                    # byte is the hiragana い, not the row-3 dash.
                    in_g3, row = False, 4
                    out.append(bytes([0xA4, c]).decode("euc_jp"))
                else:
                    out.append(chr(c - 0xA0 + 0x20 + 0xFEE0))
                    g3_prev = True
                    if in_g3:
                        if c == 0xA8:    # （
                            g3_depth += 1
                        elif c == 0xA9:  # ）
                            g3_depth -= 1
                            if g3_depth <= 0:
                                in_g3, row = False, 4
            else:
                try:
                    out.append(bytes([0xA0 + row, c]).decode("euc_jp"))
                except Exception:
                    out.append("?")
            i += 1
            continue
        i += 1  # other control bytes: skip
    s = "".join(out)
    # Trim the record trailer (a few non-text bytes at the end):
    # lone ASCII junk right after a Japanese character, or a stray
    # fullwidth letter/digit right after 。 or ？.
    s = re.sub(r"(?<=[^\x00-\x7f])[!\"'0-9]{1,3}$", "", s)
    s = re.sub(r"(?<=[。？！])[\uFF01-\uFF5E]{1,3}$", "", s)
    return s


def split_title_desc(text):
    """Split raw text bytes at the title/description separator.

    Two separator forms exist: ESC $ ; (1b 24 3b) and the 4-byte
    ESC $ ) ; (1b 24 29 3b). After the separator come SO/SI bytes and
    (0x7a, xx) / (0x7d, xx) attribute pairs — none of them are text.
    """
    hits = [(text.find(s), len(s))
            for s in (b"\x1b\x24\x29\x3b", b"\x1b\x24\x3b")]
    hits = [(k, n) for k, n in hits if k >= 0]
    if not hits:
        return text, b""
    k, n = min(hits)
    rest = text[k + n:]
    # Strip SI bytes and attribute pairs. An SO (0x0e) is left in
    # place: it opens the alphanumeric run the description starts
    # with, and decode_b24 needs it (it also drops the attribute
    # pairs that may follow it).
    while rest:
        if rest[0] == 0x0F:
            rest = rest[1:]
        elif (len(rest) >= 2 and rest[0] in (0x7A, 0x7D)
                and 0x21 <= rest[1] <= 0x7E):
            rest = rest[2:]
        else:
            break
    return text[:k], rest


def parse_ts_index(p):
    rows = []
    off = 4
    while off + 12 <= len(p):
        zero, count, tsid, base, tail = struct.unpack(">BBHII", p[off:off + 12])
        if zero != 0 or tail != 0:
            break
        rows.append((tsid, count, base))
        off += 12
        if p[off:off + 4] == b"\xbb" * 4:
            break
    return rows


def find_detail_records(p, service=None):
    recs = []
    start_at = p.find(b"\xcc" * 4)
    if start_at < 0:
        return recs
    for i in range(start_at, len(p) - 24):
        start, dur, svc, ev = struct.unpack(">IIHH", p[i:i + 12])
        if not (0x6B000000 <= start <= 0x6C000000 and 0 < dur <= 43200
                and 0x0400 <= svc <= 0x04FF
                and p[i + 12] == 0x02 and p[i + 13] == 0x02):
            continue
        if service is not None and svc != service:
            continue
        end = p.find(b"\xff\xff\xff", i)
        if end < 0:
            continue
        blob = p[i:end]
        j = blob.rfind(b"jpn\x00")
        if j < 0:
            continue
        # Text starts after jpn\0 + 3 zero bytes + 2 unidentified bytes.
        # Some broadcasters' records carry an extended header there:
        # 40 03, then 01 00 00 00 00 00 00 00, then the 2 bytes — the
        # text starts 10 bytes later for those.
        t = j + 9
        if (blob[j + 7:j + 9] == b"\x40\x03"
                and blob[j + 9:j + 17] == b"\x01\x00\x00\x00\x00\x00\x00\x00"):
            t = j + 19
        # The text ends where the genre trailer field starts (its
        # non-FF bytes would otherwise decode as stray characters).
        g = genre_at(p, i)
        text_end = len(blob)
        if g is not None:
            pad = 0
            while end + pad < len(p) and p[end + pad] == 0xFF:
                pad += 1
            fs = (end - i) + pad - 7
            if t <= fs < text_end:
                text_end = fs
        recs.append((start, dur, svc, ev, blob[t:text_end], g))
    recs.sort(key=lambda r: (r[2], r[0]))
    return recs


# ARIB content nibbles, level 1 (the names match the DIDL upnp:genre).
GENRE_L1 = {0x0: "ニュース／報道", 0x1: "スポーツ", 0x2: "情報／ワイドショー",
            0x3: "ドラマ", 0x4: "音楽", 0x5: "バラエティ", 0x6: "映画",
            0x7: "アニメ／特撮", 0x8: "ドキュメンタリー／教養",
            0x9: "劇場／公演", 0xA: "趣味／教育", 0xB: "福祉",
            0xE: "拡張", 0xF: "その他"}


def genre_at(p, i):
    """Genre slots (g1, g2, g3) of the record at offset i, or None.

    The record trailer is a 7-byte field right before the closing
    01 02 01 00: the ARIB genre slots as a little-endian u24
    (g3, g2, g1), FF-filled to 7 bytes. Each slot is
    (level-1 << 4) | level-2; 0xFF is an empty slot. The last
    slot (g3) is the primary genre — the one the DIDL exposes as
    upnp:genre, with at:genreCode = count<<24 | g1<<16 | g2<<8 | g3.
    """
    run = p.find(b"\xff\xff\xff", i)
    if run < 0:
        return None
    pad = 0
    while run + pad < len(p) and p[run + pad] == 0xFF:
        pad += 1
    if pad < 3 or p[run + pad:run + pad + 4] != b"\x01\x02\x01\x00":
        return None
    field = p[run + pad - 7:run + pad]
    if len(field) < 7:
        return None
    return (field[2], field[1], field[0])


def genre_name(genre):
    """Primary genre name (DIDL style) for a genre_at() result."""
    if not genre or genre[2] == 0xFF:
        return "未定義"
    return GENRE_L1.get(genre[2] >> 4, "未定義")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file")
    ap.add_argument("--out", help="write the dechained payload here")
    ap.add_argument("--service", help="only this service id, e.g. 0x0400")
    ap.add_argument("--limit", type=int, default=30)
    a = ap.parse_args()

    d = open(a.file, "rb").read()
    p = dechain(d)
    if a.out:
        open(a.out, "wb").write(p)
        print(f"wrote {a.out} ({len(p)} bytes)")
    print(f"magic: {p[:4].hex()} (expect aaaaaaaa)")
    print("== TS index ==")
    for tsid, count, base in parse_ts_index(p):
        print(f"  tsid 0x{tsid:04x}: services={count} base={fmt_time(base)}")
    svc = int(a.service, 0) if a.service else None
    recs = find_detail_records(p, svc)
    print(f"== detail records: {len(recs)} "
          f"(service {'0x%04x' % svc if svc else 'all'}) ==")
    for start, dur, svc_id, ev, text, genre in recs[:a.limit]:
        title_b, desc_b = split_title_desc(text)
        print(f"  {fmt_time(start)} +{dur // 60:3}min "
              f"svc=0x{svc_id:04x} ev=0x{ev:04x} [{genre_name(genre)}]  "
              f"{decode_b24(title_b)}")
        if desc_b:
            print(f"      {decode_b24(desc_b)[:90]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
