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
    The text starts 9 bytes after the last language tag in the
    record ("jpn\\0", or a later "eng\\0" / "kor\\0" block on
    bilingual records; the tag itself, 3 zero bytes, and 2
    unidentified bytes precede it).
    Some broadcasters (e.g. NTV) insert an extended header after the
    3 zero bytes instead: 40 03, then 01 00 00 00 00 00 00 00, then
    the 2 bytes before the text — the text starts at +19 there.
    The 2 bytes right before the text are the title and
    description lengths in bytes: text = title[title_len] +
    description[desc_len], with title_len + desc_len always
    equal to the text length (verified on every full record of
    two captures, NHK and a commercial station). ESC $ ; (1b 24
    3b) inside the description separates its items; the
    description side of each item boundary may carry SO/SI bytes
    and (0x7a, xx) / (0x7d, xx) attribute pairs that are not
    text. The same attribute pairs also appear at other segment
    boundaries (after SO/SI) and are skipped there too; an SO
    run holding only attribute pairs is dropped whole. (An
    earlier model split at the first ESC $ ; instead: that
    coincides with the length split on most NHK records but
    merges the description's first item into the title on
    commercial-station records.)
    Cross-checked against the live DIDL: event 0x6721 on 0x0400 =
    2026-12-06 10:05 JST, 25 min, NHK総合「明日をまもるナビ」—
    title and description decode byte-exact against the DIDL.
    Later days are stored as index-only records (the 22-byte
    header alone: no "jpn" block, no text); they are skipped,
    and the text search is bounded by the next record's head so
    an index-only record cannot borrow a following record's
    text. (An earlier version searched unbounded and attached
    later titles to them — about 2,450 phantom records across
    the five SB-TV06 captures; pointed out by the user
    2026-12-10 from a cross-check against denpa.)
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
        pairs in a row after at least two singles (▽最新 after
        "ZIP!"; with a single-single run the 0x21 is itself the
        ！ single, as in "！！Ｈ／／ＰＥ" — TBS クーザ ev 5fa1). SO/SI are GL-side
        shifts: the GR row persists across them (ニュース７'s ス,
        ラーメン after a [字] mark — both verified against the
        official app).
      - ESC $ ) ; (1b 24 29 3b) designates G1 to the ARIB
        additional character set for the rest of the text: an SO
        run under that designation carries two-byte additional
        characters (the [字] mark, ‼, ㊙, …; see epg_gaiji.py)
        instead of fullwidth ASCII. Without the designation the
        same (0x7a, xx) / (0x7d, xx) byte pairs at segment
        boundaries are attributes, not text (above).
      - MSZ (0x89) / NSZ (0x8a) are size controls only: the
        commercial encoder wraps alphanumeric spans in them
        (ESC ~ 89 ..singles.. 8A) but the GR invocation persists
        past NSZ — a single after the span is still alphanumeric
        (祭！ after a ２６ span, ev 0x2d7e).
      - The writer also emits ！ as the bare GR byte 0xA1
        without switching the GR set; right after a kanji pair
        it reads as ！, never as the small kana ぁ/ァ
        (スタート！, 迫る！, …).
      - Other ESC designations (ESC $ xx, ESC ( xx, ESC ) xx such
        as 1b 29 4a) carry no text and are skipped.
      - The kana sets end with punctuation singles: FA=。,
        FB=「, FC=」, FD=、, FE=・ (from the shared B24 tables;
        an earlier reading of FB/FC as 『/』 was not confirmed
        against the DIDL).
      - 0x20 is a fullwidth space.
      - One group-end heuristic: inside a row-3 group, a 0xAD
        single that does not directly follow another group single
        (i.e. it comes right after a kanji pair) ends the group
        and reads as the hiragana い — the writer's alphanumeric
        span sometimes ends without a marker (e.g. a span that
        was just "１分ＰＲ", followed by ordinary text). A 0xAD
        inside a run of group singles stays the dash (６０－７０).
      - Two-byte (GL) characters never change the GR
        invocation: alphanumeric GR singles stay live across
        kanji pairs of any row (ＺＥＲＯ…ノーベル賞２０２６,
        ＡＬＳＯＫ after katakana pairs, ＦＣ東京). A former
        rule that reset GR on katakana-row (0x25) pairs was
        removed when the Eテレ capture showed it garbling
        those spans; no record in the seven captured station
        files needs it.
    Known residue: the writer occasionally omits the row reset
    before a hiragana run that follows katakana (a couple of
    records in a thousand, e.g. particles read as デ/ノ). No
    deterministic rule separates those from genuine katakana —
    the row simply persists until ESC } / ESC | / a group end.
    The record trailer is identified: a 7-byte field holding the
    ARIB genre slots (see genre_at), FF-filled, then 01 02 01 00.
    On the fallback path only (lengths that do not fit), the
    text decoder trims the genre bytes that trail the text;
    length-exact texts are never trimmed (the trim would eat
    real trailing characters — a doubled ！/？, an ＳＩＸ after ！).
    Six JIS X 0208 cells (0x2141 wave dash, 0x2142, 0x215D,
    0x2171, 0x2172, 0x224C) follow the WHATWG euc-jp index
    rather than Python's euc_jp codec, so titles match
    Mirakurun/EDCB sources character-for-character.

Usage:
  python3 epg_decode.py probe_epg_body.bin [--out probe_epg_plain.bin]
                        [--service 0x0400] [--limit 30]
"""
import argparse
import datetime
import re
import struct
import sys

try:
    from epg_gaiji import GAIJI
except ImportError:  # pragma: no cover - standalone use
    GAIJI = {}

JST = datetime.timezone(datetime.timedelta(hours=9))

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
        pass
    try:
        bytes([b1 + 0x80, b2 + 0x80]).decode("euc_jis_2004")
        return True
    except Exception:
        return False


# --- ARIB STD-B24 character tables -------------------------------
# Graphic-set tables and the ARIB additional-character (gaiji)
# tables the torne mobile HB decoder uses. The 1-byte sets are
# indexed by (code - 0x21). The gaiji map itself is imported
# from epg_gaiji (same source).
_HIRAGANA = 'ぁあぃいぅうぇえぉおかがきぎくぐけげこごさざしじすずせぜそぞただちぢっつづてでとどなにぬねのはばぱひびぴふぶぷへべぺほぼぽまみむめもゃやゅゆょよらりるれろゎわゐゑをん\u3000\u3000\u3000ゝゞー。「」、・'
_KATAKANA = 'ァアィイゥウェエォオカガキギクグケゲコゴサザシジスズセゼソゾタダチヂッツヅテデトドナニヌネノハバパヒビピフブプヘベペホボポマミムメモャヤュユョヨラリルレロヮワヰヱヲンヴヵヶヽヾー。「」、・'
_ANK = '｡｢｣､･ｦｧｨｩｪｫｬｭｮｯｰｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜﾝﾞﾟ�������������������������������'
_PLANE1_HIGH = '擄擊擐擷擻攢攩敏敧斝既昀昉昕昞昺昢昤昫昰昱昳曻晈晌𣇄晙晚晡晥晳晷晸暍暑暠暲暻曆曈㬢曛曨曺朓朗朳杦杇杈杻极枓枘枛枻柹柀柗柼栁桒栝栬栱桛桲桵梅梣梥梲棈棐棨棭棰棱棼椊楉𣗄椵楂楗楣楤楨榀﨔榥榭槏㮶㯃槢槩槪槵槶樏樕𣜿樻樾橅橐橖橛橫橳𣝣檉檔檝檞檥櫤櫧㰏欄欛欞欬欵歆歖歠步歧歷殂殩殭殺每毖毗毿氅氐氳汙汜沪汴汶沅沆沘沜泻泆泔泠泫泮𣳾洄洎洮洱洹洿浘浥海涂涇涉涔涪涬涿淄淖淚淛淝淼渚渴湄湜湞溫溱滁滇滎漐漚漢漪漯漳潑潙潞潡潢潾澈澌澍澔澠澧澶澼濇濊濹濰濵瀅瀆瀨灊灝灞灎灤灵炅炤炫炷烔烘烤焏焫焞焠焮焰煆煇煑煮煒煜煠煨凞熅熇熒燁熺燄燾爀爕牕牖㸿犍犛犾狀狻𤟱猧猨猪獐獦獼玕玟玠玢玦玫珉珏珖珙珣珩琇琊琚琛琢琦琨琪琫琬琮琯琰瑄瑆瑇瑋瑗瑢瑫瑭璆璇璉璘璜璟璣璐璦璨璩璵璿瓈瓉瓚瓿甁甗甯畯畹疒㽲痎痤瘀瘂瘈瘕瘖瘙瘞瘭瘵癃癋癤癥癭癯癱皁皛皝皞皦皪皶盅盌盎盔盦盱盼眊眙眴眶睆睍睎睜睟睢睺瞀瞔瞪矠砭𥒎硃硎硏硑硨确碑碰𥔎碭磤磲礀磷礜礮礱礴社祉祅祆祈祐祖祜祝神祥祹禍禎福禘禱禸秈秊𥝱秔秞秫秭稃穀稹穝穭突窅窠𥧄窳窻竎竫竽笒笭笻筇筎筠筭筯筲箞節篗篙簁簱簞簠簳簶䉤𥶡籙籭籹粏粔粠粼糕糙糝紇紈紓紝紣紱絁絈絓絜絺綃綋綠綦緂緌緖緣練縨縈縑縕繁繇繒繡纊纍罇署羑羗羿翎翛翟翬翮翺者耔耦耵耷耼胊胗胠胳脘腊腠腧腨腭膻臊臏臗臭䑓䑛艠艴𦫿芎芡芣芤芩芮芷芾芿苆苕苽苾茀茁荢茢茭茺荃荇荑荕荽莆莒莘莧莩莿菀菇菏菑菡菪萁萆萊著葈葟葰葳蒅蒞蒯蒴蒺蓀蓂𦹀蔲蔞蔣蔯蕙蕤﨟薭蕺薌薏薢薰藋藎藭蘒藿蘄蘅蘐𧃴蘘蘩蘸虗虛虜虢䖝虬虵蚘蚸蛺蛼蛽蜋蝱螇螈螬螭螵䗪蟖蟬蠆蠊蠐蠔蠟袘袪裊裎𧚄裵褜褐褘褙褚褧褰褲褹襀覔視觔觥觶訒訕訢訷詇詎詝詡詵詹誧諐諟諴諶諸謁謹譆譔譙譩讝豉豨賓賡賴賸賾贈贒贛趯跎跑跗踠踣踽蹰蹻𨉷軀䡄軺輞輭輶轔𨏍辦辵迤迨迮逈逭逸邈邕邗邙邛邢邳邾郄郅郇郗郝郞郯郴都鄔鄕鄖鄢鄣鄧鄯鄱鄴鄽酈酛醃醞醬醱醼釗釻釤釥釭釱鈇鈐鈸鈹鈺鈼鉀鉃鉏鉸銈鋂鋋鋌鋓鋠鋿錄錟錡錥鍈鍉鍊鍤鍥鍪鍰鎛鎣鎺鏆鏞鏟鐄鏽鐳鑊鑣鑫鑱鑲閎閟閦閩閬閶閽闋闐闓䦰闚闞陘隄隆隝隤隥雒雞難雩雯霳霻靍靎靏靚靮靳鞕鞮鞺韁韉韞韛韴響頊頞頫頰頻顒顓顖顗顙顚類顥顬颺飈飧饘馞騂騃騤騭騮騸驊驎驒骶髁髃髎髖髹鬂鬈鬠䰗鬭魞魹魦魲魵鮄鮊鮏鮞鮧鯁鯎鯥鯸鯽鰀鰣鱁鱏鱐鱓鱣鱥鱷鴝鴞鵃鵇鵒鵣鵰鵼鶊鶖鷀鶬鶼鷗𪆐鷧鸇鸕鹼麞麤麬麯麴麵黃黑鼐鼹齗龐龔龗龢姸屛幷瘦繫'
# Programme-mark code points -> bracketed label (the marks have
# no glyph in system fonts; Japanese EPG software writes [字].)
_MARK_LABELS = {57592: '[HV]', 57593: '[SD]', 57594: '[P]', 57595: '[W]', 57596: '[MV]', 57597: '[手]', 57598: '[字]', 57599: '[双]', 57728: '[デ]', 57729: '[S]', 57730: '[二]', 57731: '[多]', 57732: '[解]', 57733: '[SS]', 57734: '[B]', 57735: '[N]', 57738: '[天]', 57739: '[交]', 57740: '[映]', 57741: '[無]', 57742: '[料]', 57744: '[前]', 57745: '[後]', 57746: '[再]', 57747: '[新]', 57748: '[初]', 57749: '[終]', 57750: '[生]', 57751: '[販]', 57752: '[声]', 57753: '[吹]', 57754: '[PPV]', 57756: '[ほか]', 127306: '[HV]', 127308: '[SD]', 127295: '[P]', 127302: '[W]', 127307: '[MV]', 127504: '[手]', 127505: '[字]', 127506: '[双]', 127507: '[デ]', 127298: '[S]', 127508: '[二]', 127509: '[多]', 127510: '[解]', 127309: '[SS]', 127281: '[B]', 127293: '[N]', 127511: '[天]', 127512: '[交]', 127513: '[映]', 127514: '[無]', 127515: '[料]', 127516: '[前]', 127517: '[後]', 127518: '[再]', 127519: '[新]', 127520: '[初]', 127521: '[終]', 127522: '[生]', 127523: '[販]', 127524: '[声]', 127525: '[吹]', 127310: '[PPV]', 127488: '[ほか]'}


def _gaiji_text(code):
    """ARIB additional character for a pair code, marks labelled."""
    s = GAIJI.get(code)
    if s is None:
        return None
    return "".join(_MARK_LABELS.get(ord(ch), ch) for ch in s)


_TWO_BYTE_KINDS = ("kanji", "plane1", "plane2", "blank2")

# JIS X 0208 cells where Python's euc_jp codec disagrees with
# the WHATWG euc-jp index that browsers, Mirakurun and EDCB use
# (wave dash, parallel, minus, cent, pound, not). Titles must
# match those sources character-for-character when compared or
# searched, so the kanji path returns the WHATWG characters.
_EUCJP_OVERRIDES = {0x2141: "\uFF5E", 0x2142: "\u2225",
                    0x215D: "\uFF0D", 0x2171: "\uFFE0",
                    0x2172: "\uFFE1", 0x224C: "\uFFE2"}


def _two_byte(code, kind):
    b1, b2 = code >> 8, code & 0xFF
    ku = b1 - 0x20
    if ku >= 85:  # ARIB additional characters live in rows 85+
        if kind == "plane1":
            i = (ku - 85) * 94 + (b2 - 0x21)
            return _PLANE1_HIGH[i] if 0 <= i < len(_PLANE1_HIGH) else "?"
        s = _gaiji_text(code)
        return s if s else "?"
    if kind == "plane1":
        # JIS X 0213 plane 1: rows 1-84 are the X 0208
        # repertoire as remapped by X 0213 (EUC-JIS-2004).
        # Python's codec still maps the override cells to the
        # old code points, so they go through the same table.
        if code in _EUCJP_OVERRIDES:
            return _EUCJP_OVERRIDES[code]
        try:
            return bytes([b1 + 0x80, b2 + 0x80]).decode("euc_jis_2004")
        except Exception:
            return "?"
    if kind == "plane2":
        # JIS X 0213 plane 2 (EUC-JIS-2004 with the SS3
        # prefix byte).
        try:
            return bytes([0x8F, b1 + 0x80, b2 + 0x80]).decode("euc_jis_2004")
        except Exception:
            return "?"
    if kind != "kanji":
        return "?"
    if code in _EUCJP_OVERRIDES:
        return _EUCJP_OVERRIDES[code]
    try:
        return bytes([b1 + 0x80, b2 + 0x80]).decode("euc_jp")
    except Exception:
        return "?"


def _one_byte(code, kind):
    if kind == "alnum":
        return chr(code + 0xFEE0)
    if kind == "hiragana":
        if 0x74 <= code <= 0x76:  # reserved cells
            return ""
        i = code - 0x21
        return _HIRAGANA[i] if 0 <= i < len(_HIRAGANA) else ""
    if kind == "katakana":
        i = code - 0x21
        return _KATAKANA[i] if 0 <= i < len(_KATAKANA) else ""
    if kind == "ank":
        i = code - 0x21
        if 0 <= i < len(_ANK) and _ANK[i] != "\ufffd":
            return _ANK[i]
        return ""
    return ""  # mosaic / DRCS: no text


_CHARSETS = {0x42: "kanji", 0x39: "plane1", 0x3A: "plane2",
             0x3B: "kanji", 0x4A: "alnum", 0x30: "hiragana",
             0x31: "katakana", 0x49: "ank", 0x36: "alnum",
             0x37: "hiragana", 0x38: "katakana", 0x32: "blank",
             0x33: "blank", 0x34: "blank", 0x35: "blank"}
_LOCKING = {0x6E: (2, None), 0x6F: (3, None), 0x7E: (None, 1),
            0x7D: (None, 2), 0x7C: (None, 3)}
_C0_PARAMS = {0x16: 1, 0x1C: 2}
_C1_PARAMS = {0x8B: 1, 0x90: 1, 0x91: 1, 0x92: 1, 0x93: 1,
              0x94: 1, 0x97: 1, 0x98: 1, 0x9D: 2}


def decode_b24(b, trim_trailer=True):
    """Decode ARIB STD-B24 text (see module docstring).

    A faithful B24 state machine (four graphic sets, locking and
    single shifts, set designations), plus adaptations for this
    device's writer, which drops some shift bytes (documented in
    the module docstring).

    trim_trailer applies the record-trailer trim at the end; it
    is only legitimate for texts whose lengths did not fit their
    record (the fallback path in find_detail_records), where
    genre bytes can trail the text. On length-exact texts the
    trim eats real characters (a doubled ！ or ？, a fullwidth
    suffix after ！), so callers pass trim_trailer=False there.
    """
    g = ["kanji", "alnum", "hiragana", "katakana"]
    gl, gr = 0, 2
    single = None
    out = []
    i, n = 0, len(b)
    run_len = 0      # GL alphanumeric chars in a row (run-end rule)
    prev_gr = False  # previous token was a GR single (lone-AD rule)
    prev_pair = False  # previous token was a kanji pair (A1 rule)
    while i < n:
        c = b[i]
        if c <= 0x20 or c == 0x7F or c == 0xA0 or c == 0xFF:
            i += 1
            if c == 0x0D:
                out.append("\n")
                if i < n and b[i] == 0x0A:
                    i += 1
                run_len, prev_gr, prev_pair = 0, False, False
            elif c == 0x0A:
                out.append("\n")
                run_len, prev_gr, prev_pair = 0, False, False
            elif c in (0x20, 0xA0):
                out.append("\u3000")
                run_len, prev_gr, prev_pair = 0, False, False
            elif c == 0x0E:      # LS1: GL := G1
                gl, run_len = 1, 0
            elif c == 0x0F:      # LS0: GL := G0
                gl, run_len = 0, 0
            elif c == 0x19:      # SS2
                single = 2
            elif c == 0x1D:      # SS3
                single = 3
            elif c == 0x1B:      # ESC
                if i >= n:
                    break
                e = b[i]
                if e in _LOCKING:
                    nlg, ngr = _LOCKING[e]
                    if nlg is not None:
                        gl = nlg
                    if ngr is not None:
                        gr = ngr
                    if e == 0x7E:
                        prev_gr = False
                    i += 1
                elif e == 0x24:  # ESC $ ...
                    if i + 1 < n and 0x28 <= b[i + 1] <= 0x2B:
                        tgt = b[i + 1] - 0x28
                        if i + 2 < n and b[i + 2] == 0x20:
                            g[tgt] = "blank2"  # two-byte DRCS
                        elif i + 2 < n and b[i + 2] in _CHARSETS:
                            g[tgt] = _CHARSETS[b[i + 2]]
                        i += 3
                    else:
                        if i + 1 < n and b[i + 1] in _CHARSETS:
                            g[0] = _CHARSETS[b[i + 1]]
                        i += 2
                elif 0x28 <= e <= 0x2B:  # ESC ( / ) / * / +
                    tgt = e - 0x28
                    if i + 1 < n and b[i + 1] == 0x20:
                        g[tgt] = "blank"  # one-byte DRCS
                    elif i + 1 < n and b[i + 1] in _CHARSETS:
                        g[tgt] = _CHARSETS[b[i + 1]]
                    i += 2
                else:
                    i += 1  # unknown escape: skip one byte
                run_len = 0
            else:
                i += _C0_PARAMS.get(c, 0)
            continue
        if 0x80 <= c <= 0x9F:  # C1 controls
            i += 1
            if c == 0x9B:      # CSI: skip to the final byte
                while i < n and b[i] < 0x40:
                    i += 1
                i += 1
                continue
            if c == 0x95:      # MACRO: skip to 0x4F
                while i < n and b[i] != 0x4F:
                    i += 1
                i += 1
                continue
            # MSZ (0x89) / NSZ (0x8a) are size controls only:
            # they wrap alphanumeric spans (89 ..singles.. 8a)
            # but do not change the GR invocation — singles
            # after the span are still alphanumeric until a
            # locking shift (e.g. 祭！ after a ２６ span).
            params = _C1_PARAMS.get(c, 0)
            if c in (0x90, 0x92) and i < n and b[i] == 0x20:
                params = 2
            i += params
            continue
        # graphic characters
        area = single if single is not None else (gr if c >= 0xA1 else gl)
        via_single = single is not None
        single = None
        kind = g[area]
        first = c & 0x7F
        if kind in _TWO_BYTE_KINDS:
            second = (b[i + 1] & 0x7F) if i + 1 < n else 0
            i += 2
            run_len, prev_gr = 0, False
            prev_pair = second >= 0x21
            if second < 0x21 or kind == "blank2":
                continue
            out.append(_two_byte((first << 8) | second, kind))
            # A two-byte (GL) character never touches the GR
            # invocation: writers keep alphanumeric GR singles
            # live across kanji pairs (e.g. ＺＥＲＯ…ノーベル賞
            # ２０２６). An earlier dialect rule reset GR on
            # katakana-row pairs, which garbled exactly those
            # spans (ＡＬＳＯＫ, ＦＣ東京, ２０２６年…).
            continue
        if kind == "blank":
            i += 1
            run_len, prev_gr, prev_pair = 0, False, False
            continue
        if (c == 0xA1 and prev_pair
                and kind in ("hiragana", "katakana")):
            # The writer emits ！ as the GR byte 0xA1 without
            # switching the GR set; right after a kanji pair the
            # kana reading (ぁ/ァ) is never intended.
            out.append("\uFF01")
            prev_gr, prev_pair, run_len = True, False, 0
            i += 1
            continue
        if (c <= 0x7E and area == gl and not via_single
                and kind == "alnum"):
            # Dropped-LS0 compensation: the writer often omits the
            # shift back to the kanji set, so an alphanumeric GL
            # run also ends where a kanji pair plainly resumes.
            if (c >= 0x40 and not (0x41 <= c <= 0x5A)
                    and not (0x61 <= c <= 0x7A)
                    and i + 1 < n and b[i + 1] <= 0x3F
                    and _valid_pair(c, b[i + 1])):
                gl, run_len = 0, 0
                continue
            if (0x21 <= c <= 0x24 and run_len >= 2 and i + 3 < n
                    and _valid_pair(c, b[i + 1])
                    and _valid_pair(b[i + 2], b[i + 3])):
                gl, run_len = 0, 0
                continue
            out.append(_one_byte(first, kind))
            run_len += 1
            prev_gr = False
            prev_pair = False
            i += 1
            continue
        if (c == 0xAD and kind == "alnum" and not prev_gr
                and (area == gr or via_single)):
            # Lone AD right after a pair: the alphanumeric span was
            # just a label (e.g. "１分ＰＲ") and this byte is the
            # hiragana い, not the alphanumeric dash.
            out.append("\u3044")
            gr = 2
            prev_gr = False
            prev_pair = False
            i += 1
            continue
        out.append(_one_byte(first, kind))
        prev_gr = c >= 0xA1
        prev_pair = False
        run_len = 0
        i += 1
    s = "".join(out)
    if trim_trailer:
        # Trim the record trailer (a few non-text bytes at the
        # end): lone ASCII junk right after a Japanese character,
        # or a stray fullwidth letter/digit right after 。 or ？.
        s = re.sub(r"(?<=[^\x00-\x7f])[\!\"\'0-9]{1,3}$", "", s)
        s = re.sub(r"(?<=[\u3002\uFF1F\uFF01])[\uFF01-\uFF5E]{1,3}$", "", s)
    return s


def _strip_item_head(part):
    """Strip a description item's non-text head, if it has one.

    Item heads look like: SI/SO bytes, one attribute pair (first
    byte 0x75-0x7E — the same pair, (75 40), heads most items),
    an optional set designation, and SI/SO bytes again. A head
    without the attribute pair is left untouched.
    """
    i = 0
    while i < len(part) and part[i] in (0x0E, 0x0F):
        i += 1
    if not (i + 1 < len(part) and 0x75 <= part[i] <= 0x7E
            and 0x21 <= part[i + 1] <= 0x7E):
        return part
    i += 2
    while (i + 2 < len(part) and part[i] == 0x1B
            and part[i + 1] == 0x24):
        i += 4 if 0x28 <= part[i + 2] <= 0x2B else 3
    while i < len(part) and part[i] in (0x0E, 0x0F):
        i += 1
    return part[i:]


def split_title_desc(text, title_len=None):
    """Split raw text bytes into (title, description).

    With the record's title length (the first of the 2 bytes
    before the text) the split is exact. Without it, fall back
    to the first ESC $ ; separator — that coincides with the
    length split on most NHK records.

    ESC $ ; inside the description separates its items; each
    item's non-text head is stripped (see _strip_item_head).
    """
    if title_len is not None:
        title, desc = text[:title_len], text[title_len:]
    else:
        k = text.find(b"\x1b\x24\x3b")
        if k < 0:
            return text, b""
        title, desc = text[:k], text[k + 3:]
    parts = desc.split(b"\x1b\x24\x3b")
    desc = b"".join(_strip_item_head(part) for part in parts)
    return title, desc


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
    """Full detail records as (start, dur, svc, ev, title_bytes,
    desc_bytes, genre, exact) tuples, sorted by (service, start).

    exact is True when the record's title/description lengths
    fit the record (the split is byte-exact); False marks the
    fallback path, where trailing genre bytes may pollute the
    text and the trailer trim applies."""
    recs = []
    start_at = p.find(b"\xcc" * 4)
    if start_at < 0:
        return recs
    heads = []
    for i in range(start_at, len(p) - 24):
        start, dur, svc, ev = struct.unpack(">IIHH", p[i:i + 12])
        if not (0x6B000000 <= start <= 0x6C000000 and 0 < dur <= 43200
                and 0x0400 <= svc <= 0x04FF
                and p[i + 12] == 0x02 and p[i + 13] == 0x02):
            continue
        if service is not None and svc != service:
            continue
        heads.append(i)
    for n, i in enumerate(heads):
        start, dur, svc, ev = struct.unpack(">IIHH", p[i:i + 12])
        bound = heads[n + 1] if n + 1 < len(heads) else len(p)
        end = p.find(b"\xff\xff\xff", i)
        if end < 0:
            continue
        # Bound the record at the next record's head. The tuner
        # also stores index-only records (the header alone, no
        # text) for later days; an unbounded scan would let such
        # a record borrow a following full record's text.
        blob = p[i:min(end, bound)]
        # The text follows the LAST language block in the record.
        # Bilingual records carry a second block ('eng' or 'kor')
        # after the 'jpn' one; anchoring on 'jpn' alone reads the
        # length bytes out of that second block's header and the
        # record decodes to a single stray kanji (measured on
        # TOKYO MX and on TV Tokyo's Korean-drama records,
        # 2026-12-29).
        j = -1
        for tag in (b"jpn\x00", b"eng\x00", b"kor\x00"):
            j = max(j, blob.rfind(tag))
        if j < 0:
            continue  # index-only record: no text of its own
        # Text starts after the language tag + 3 zero bytes + the 2 length
        # bytes (title_len, desc_len). Some broadcasters' records
        # carry an extended header there: 40 03, then an 8-byte
        # per-record field, then the 2 length bytes — the text
        # starts 10 bytes later for those. The field's content
        # is not a fixed pattern (01 00 .., all zeros, a second
        # 'jpn', event-id-like values); the 40 03 marker alone
        # decides. (A plain record whose lengths happened to be
        # (0x40, 0x03) would be misread, but no such record
        # exists in the six captured station files, and every
        # 40 03 record decodes coherently as extended.)
        t = j + 9
        if blob[j + 7:j + 9] == b"\x40\x03":
            t = j + 19
        title_len, desc_len = blob[t - 2], blob[t - 1]
        g = genre_at(p, i, bound)
        if t + title_len + desc_len <= len(blob):
            exact = True
            text = blob[t:t + title_len + desc_len]
            title_b, desc_b = split_title_desc(text, title_len)
        else:
            exact = False
            # Lengths do not fit (unmeasured shape): fall back to
            # the text up to the genre trailer / padding and the
            # separator split.
            text_end = len(blob)
            if g is not None:
                pad = 0
                while end + pad < len(p) and p[end + pad] == 0xFF:
                    pad += 1
                fs = (end - i) + pad - 7
                if t <= fs < text_end:
                    text_end = fs
            title_b, desc_b = split_title_desc(blob[t:text_end])
        recs.append((start, dur, svc, ev, title_b, desc_b, g, exact))
    recs.sort(key=lambda r: (r[2], r[0]))
    return recs


# ARIB content nibbles, level 1 (the names match the DIDL upnp:genre).
GENRE_L1 = {0x0: "ニュース／報道", 0x1: "スポーツ", 0x2: "情報／ワイドショー",
            0x3: "ドラマ", 0x4: "音楽", 0x5: "バラエティ", 0x6: "映画",
            0x7: "アニメ／特撮", 0x8: "ドキュメンタリー／教養",
            0x9: "劇場／公演", 0xA: "趣味／教育", 0xB: "福祉",
            0xE: "拡張", 0xF: "その他"}


def genre_at(p, i, end=None):
    """Genre slots (g1, g2, g3) of the record at offset i, or None.

    The record trailer is a 7-byte field right before the closing
    01 02 01 00: the ARIB genre slots as a little-endian u24
    (g3, g2, g1), FF-filled to 7 bytes. Each slot is
    (level-1 << 4) | level-2; 0xFF is an empty slot. The last
    slot (g3) is the primary genre — the one the DIDL exposes as
    upnp:genre, with at:genreCode = count<<24 | g1<<16 | g2<<8 | g3.

    The search is bounded by end (the next record's offset):
    a record whose own padding holds no >=3-byte FF run (its
    trailer has stray non-FF bytes in the padding) has no
    readable genre — without the bound, the search would land
    on the NEXT record's trailer and misattribute its genre.
    """
    run = p.find(b"\xff\xff\xff", i, end)
    if run < 0:
        return None
    pad = 0
    while run + pad < len(p) and p[run + pad] == 0xFF:
        pad += 1
    if end is not None and run + pad + 4 > end:
        return None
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
    for start, dur, svc_id, ev, title_b, desc_b, genre, exact \
            in recs[:a.limit]:
        print(f"  {fmt_time(start)} +{dur // 60:3}min "
              f"svc=0x{svc_id:04x} ev=0x{ev:04x} [{genre_name(genre)}]  "
              f"{decode_b24(title_b, trim_trailer=not exact)}")
        if desc_b:
            print(f"      "
                  f"{decode_b24(desc_b, trim_trailer=not exact)[:90]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
