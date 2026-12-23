"""
pcap_parser.py - חילוץ נתונים מקובץ PCAP / PCAPNG בעזרת tshark.

tshark הוא Wireshark בלי ממשק גרפי (מגיע מותקן יחד עם Wireshark).
אנחנו מריצים אותו מתוך Python, מבקשים ממנו להוציא שדות ספציפיים מכל חבילה
(אותם שדות שרואים בחלון הפירוט של Wireshark), ומכניסים אותם לטבלאות pandas.

הקובץ הזה לא תלוי בממשק ולא ב-AI, כך שאפשר לבדוק אותו לבד:
    python pcap_parser.py capture.pcapng
"""

import io
import os
import shutil
import subprocess
import sys

import pandas as pd


# ---------------------------------------------------------------------------
# מציאת tshark במחשב
# ---------------------------------------------------------------------------

def find_tshark():
    """מחזיר את הנתיב ל-tshark, או זורק שגיאה ברורה אם לא נמצא."""
    # 1. אם המשתמש הגדיר משתנה סביבה TSHARK_PATH - משתמשים בו
    env_path = os.environ.get("TSHARK_PATH")
    if env_path and os.path.exists(env_path):
        return env_path

    # 2. אם tshark נמצא ב-PATH של המערכת
    found = shutil.which("tshark")
    if found:
        return found

    # 3. מיקומי ברירת מחדל של Wireshark ב-Windows וב-Mac
    for candidate in [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/Applications/Wireshark.app/Contents/MacOS/tshark",
    ]:
        if os.path.exists(candidate):
            return candidate

    raise FileNotFoundError(
        "לא נמצא tshark. ודאו ש-Wireshark מותקן, או הגדירו משתנה סביבה TSHARK_PATH "
        "עם הנתיב המלא ל-tshark.exe"
    )


def run_tshark_fields(pcap_path, fields, display_filter=None):
    """
    מריץ tshark ומחזיר DataFrame שבו כל שורה היא חבילה וכל עמודה היא שדה.

    pcap_path      - הנתיב לקובץ ההקלטה
    fields         - רשימת שמות שדות של Wireshark (למשל 'ip.src', 'http.host')
    display_filter - פילטר תצוגה, בדיוק כמו בשורת הפילטר של Wireshark (למשל 'http')
    """
    cmd = [find_tshark(), "-r", pcap_path, "-n"]  # -n: בלי תרגום כתובות לשמות (מהיר יותר)
    if display_filter:
        cmd += ["-Y", display_filter]
    cmd += [
        "-T", "fields",            # פלט כטבלה של שדות
        "-E", "header=y",          # שורה ראשונה = שמות העמודות
        "-E", "separator=/t",      # מפריד TAB בין עמודות
        "-E", "occurrence=a",      # אם שדה מופיע כמה פעמים - להחזיר את כל המופעים
        "-E", "aggregator=|",      # ... מופרדים ב-|
        "-E", "quote=n",
    ]
    for f in fields:
        cmd += ["-e", f]

    result = subprocess.run(cmd, capture_output=True)
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"tshark נכשל: {err}")

    text = result.stdout.decode("utf-8", errors="replace")
    if not text.strip():
        return pd.DataFrame(columns=fields)

    # dtype=str: קוראים הכל כטקסט, וממירים למספרים רק את מה שצריך
    df = pd.read_csv(io.StringIO(text), sep="\t", dtype=str,
                     keep_default_na=False, quoting=3, on_bad_lines="skip")
    return df


def first_value(value):
    """שדה שמופיע כמה פעמים מגיע כ-'a|b|c'. לרוב השדות מספיק לנו הערך הראשון."""
    if value is None:
        return ""
    return str(value).split("|")[0]


def to_number(series):
    """ממיר עמודת טקסט למספרים (ערך ריק או לא תקין הופך ל-NaN)."""
    return pd.to_numeric(series.map(first_value), errors="coerce")


# ---------------------------------------------------------------------------
# 1. כל החבילות - בשביל הסקירה הכללית (סעיפים 24-26)
# ---------------------------------------------------------------------------

PACKET_FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len", "frame.protocols",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.stream", "tcp.analysis.retransmission",
]

# שכבות שאינן "פרוטוקול אפליקציה" - כשמחפשים את הפרוטוקול העליון מדלגים עליהן
NON_APP_LAYERS = {"eth", "ethertype", "sll", "null", "loop", "data", "media",
                  "urlencoded-form", "json", "xml", "png", "image-jfif",
                  "data-text-lines", "image-gif", "media-type"}


def top_protocol(protocols_chain):
    """
    frame.protocols נראה כך: 'eth:ethertype:ip:tcp:http'.
    מחזירים את השכבה הגבוהה ביותר שהיא פרוטוקול משמעותי (כאן: HTTP).
    """
    layers = [p for p in protocols_chain.split(":") if p and p not in NON_APP_LAYERS]
    return layers[-1].upper() if layers else "OTHER"


def load_packets(pcap_path):
    df = run_tshark_fields(pcap_path, PACKET_FIELDS)
    packets = pd.DataFrame()
    packets["frame"] = to_number(df["frame.number"]).astype("Int64")
    packets["time_epoch"] = to_number(df["frame.time_epoch"])
    packets["length"] = to_number(df["frame.len"]).fillna(0).astype(int)
    packets["protocol"] = df["frame.protocols"].map(top_protocol)
    # כתובות: IPv4 אם קיים, אחרת IPv6
    packets["src"] = df["ip.src"].map(first_value).where(df["ip.src"] != "", df["ipv6.src"].map(first_value))
    packets["dst"] = df["ip.dst"].map(first_value).where(df["ip.dst"] != "", df["ipv6.dst"].map(first_value))
    # פורטים: TCP אם קיים, אחרת UDP
    packets["src_port"] = to_number(df["tcp.srcport"]).fillna(to_number(df["udp.srcport"])).astype("Int64")
    packets["dst_port"] = to_number(df["tcp.dstport"]).fillna(to_number(df["udp.dstport"])).astype("Int64")
    packets["tcp_stream"] = to_number(df["tcp.stream"]).astype("Int64")
    packets["is_retransmission"] = df["tcp.analysis.retransmission"] != ""
    # זמן יחסי מתחילת ההקלטה (כמו עמודת Time ב-Wireshark)
    if len(packets):
        packets["time_rel"] = packets["time_epoch"] - packets["time_epoch"].min()
    else:
        packets["time_rel"] = pd.Series(dtype=float)
    return packets


def capture_summary(packets):
    """סעיף 24: מספר חבילות, זמן התחלה, זמן סיום ומשך."""
    if packets.empty:
        return {"packet_count": 0}
    start = packets["time_epoch"].min()
    end = packets["time_epoch"].max()
    return {
        "packet_count": int(len(packets)),
        "start_time": pd.to_datetime(start, unit="s", utc=True),
        "end_time": pd.to_datetime(end, unit="s", utc=True),
        "duration_sec": float(end - start),
        "total_bytes": int(packets["length"].sum()),
    }


def top_endpoints(packets, n=10):
    """סעיף 25: הכתובות שמופיעות הכי הרבה (כמקור או כיעד), כולל כמות בתים."""
    both = pd.concat([
        packets[["src", "length"]].rename(columns={"src": "address"}),
        packets[["dst", "length"]].rename(columns={"dst": "address"}),
    ])
    both = both[both["address"].fillna("") != ""]
    stats = both.groupby("address").agg(packets=("length", "size"), bytes=("length", "sum"))
    return stats.sort_values("packets", ascending=False).head(n).reset_index()


def top_conversations(packets, n=10):
    """זוגות כתובות שדיברו ביניהם (בלי חשיבות לכיוון)."""
    p = packets[(packets["src"].fillna("") != "") & (packets["dst"].fillna("") != "")].copy()
    p["pair"] = p.apply(lambda r: " ↔ ".join(sorted([r["src"], r["dst"]])), axis=1)
    stats = p.groupby("pair").agg(packets=("length", "size"), bytes=("length", "sum"))
    return stats.sort_values("packets", ascending=False).head(n).reset_index()


def protocol_distribution(packets):
    """סעיף 25-26: כמה חבילות מכל פרוטוקול."""
    dist = packets.groupby("protocol").agg(packets=("length", "size"), bytes=("length", "sum"))
    return dist.sort_values("packets", ascending=False).reset_index()


def traffic_over_time(packets, bucket_sec=1.0):
    """סעיף 26: נפח תעבורה לכל פרק זמן (ברירת מחדל: שנייה)."""
    p = packets.copy()
    p["bucket"] = (p["time_rel"] // bucket_sec) * bucket_sec
    return p.groupby("bucket").agg(packets=("length", "size"), bytes=("length", "sum")).reset_index()


# ---------------------------------------------------------------------------
# 2. טרנזקציות HTTP - בקשה + תגובה (סעיפים 27-29)
# ---------------------------------------------------------------------------

HTTP_FIELDS = [
    "frame.number", "frame.time_epoch",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream",
    "http.request.method", "http.request.uri", "http.request.version", "http.host",
    "http.user_agent", "http.content_type", "http.content_length_header",
    "http.response.code", "http.response.phrase", "http.response.version", "http.server",
    "http.time",          # Wireshark מחשב: זמן מהבקשה עד התגובה (בשניות)
    "http.request_in",    # בתגובה: מספר ה-frame של הבקשה המתאימה
    "tcp.segment.count",  # מכמה מקטעי TCP הורכבה ההודעה (שאלה 11)
    "urlencoded-form.key", "urlencoded-form.value",  # פרמטרים של טופס (שאלה 13)
]


def _clean_http_rows(df):
    """ממיר את הפלט הגולמי של tshark לטבלה נוחה עם שמות עמודות ברורים."""
    rows = pd.DataFrame()
    rows["frame"] = to_number(df["frame.number"]).astype("Int64")
    rows["time_epoch"] = to_number(df["frame.time_epoch"])
    rows["src"] = df["ip.src"].map(first_value).where(df["ip.src"] != "", df["ipv6.src"].map(first_value))
    rows["dst"] = df["ip.dst"].map(first_value).where(df["ip.dst"] != "", df["ipv6.dst"].map(first_value))
    rows["src_port"] = to_number(df["tcp.srcport"]).astype("Int64")
    rows["dst_port"] = to_number(df["tcp.dstport"]).astype("Int64")
    rows["tcp_stream"] = to_number(df["tcp.stream"]).astype("Int64")
    rows["is_request"] = df["http.request.method"].map(first_value) != ""
    rows["is_response"] = df["http.response.code"].map(first_value) != ""
    for col, field in [
        ("method", "http.request.method"), ("uri", "http.request.uri"),
        ("version", "http.request.version"), ("host", "http.host"),
        ("user_agent", "http.user_agent"), ("content_type", "http.content_type"),
        ("phrase", "http.response.phrase"), ("resp_version", "http.response.version"),
        ("server", "http.server"),
    ]:
        rows[col] = df[field].map(first_value)
    rows["status_code"] = to_number(df["http.response.code"]).astype("Int64")
    rows["content_length"] = to_number(df["http.content_length_header"]).astype("Int64")
    rows["http_time_sec"] = to_number(df["http.time"])
    rows["request_in"] = to_number(df["http.request_in"]).astype("Int64")
    rows["tcp_segments"] = to_number(df["tcp.segment.count"]).astype("Int64")
    # פרמטרים של טופס: שתי רשימות (מפתחות וערכים) -> מחרוזת "key=value&..."
    rows["form_params"] = [
        "&".join(f"{k}={v}" for k, v in zip(keys.split("|"), vals.split("|"))) if keys else ""
        for keys, vals in zip(df["urlencoded-form.key"], df["urlencoded-form.value"])
    ]
    return rows


def load_http_transactions(pcap_path, packets=None):
    """
    מחזיר טבלה שבה כל שורה = טרנזקציה אחת (בקשה + התגובה שלה).

    איך מתאימים בקשה לתגובה?
    Wireshark כבר מתאים בעצמו: בכל תגובה יש שדה http.request_in עם מספר ה-frame
    של הבקשה (זה ה-[Request in frame: 192] שרואים בחלון הפירוט). פשוט משתמשים בו.
    בקשה שאין לה תגובה כזו תוצג כ"אין תגובה".
    """
    raw = run_tshark_fields(pcap_path, HTTP_FIELDS, display_filter="http")
    if raw.empty:
        return pd.DataFrame()
    rows = _clean_http_rows(raw)

    requests_df = rows[rows["is_request"]]
    responses_df = rows[rows["is_response"] & rows["request_in"].notna()]

    # מילון: frame של בקשה -> שורת התגובה שלה
    response_for_request = {int(resp["request_in"]): resp for _, resp in responses_df.iterrows()}

    # בניית טבלת הטרנזקציות
    t0 = packets["time_epoch"].min() if packets is not None and not packets.empty else rows["time_epoch"].min()
    transactions = []
    for _, req in requests_df.sort_values("frame").iterrows():
        resp = response_for_request.get(int(req["frame"]))
        has_resp = resp is not None
        if has_resp:
            # זמן תגובה: עדיף הערך ש-Wireshark חישב; אחרת - הפרש הזמנים בין ה-frames
            rt_sec = resp["http_time_sec"] if pd.notna(resp["http_time_sec"]) else resp["time_epoch"] - req["time_epoch"]
        transactions.append({
            "request_frame": int(req["frame"]),
            "response_frame": int(resp["frame"]) if has_resp else None,
            "request_time_rel_sec": round(float(req["time_epoch"] - t0), 6),
            "response_time_rel_sec": round(float(resp["time_epoch"] - t0), 6) if has_resp else None,
            "method": req["method"],
            "host": req["host"],
            "uri": req["uri"],
            "http_version": req["version"],
            "client_ip": req["src"],
            "client_port": req["src_port"],
            "server_ip": req["dst"],
            "server_port": req["dst_port"],
            "tcp_stream": req["tcp_stream"],
            "status_code": resp["status_code"] if has_resp else None,
            "status_phrase": resp["phrase"] if has_resp else "",
            "response_time_ms": round(float(rt_sec) * 1000, 3) if has_resp else None,
            "resp_content_type": resp["content_type"] if has_resp else "",
            "resp_content_length": resp["content_length"] if has_resp else None,
            "server_header": resp["server"] if has_resp else "",
            "resp_tcp_segments": resp["tcp_segments"] if has_resp else None,
            "user_agent": req["user_agent"],
            "req_content_type": req["content_type"],
            "form_params": req["form_params"],
        })

    tx = pd.DataFrame(transactions)
    tx.insert(0, "id", range(1, len(tx) + 1))
    for col in ["status_code", "response_frame", "client_port", "server_port", "tcp_stream",
                "resp_content_length", "resp_tcp_segments"]:
        tx[col] = tx[col].astype("Int64")
    return tx


# ---------------------------------------------------------------------------
# 3. Follow HTTP Stream - הטקסט המלא של חיבור (כמו בשאלה 16)
# ---------------------------------------------------------------------------

def follow_tcp_stream(pcap_path, stream_id, max_chars=6000):
    """מחזיר את התוכן של TCP stream כטקסט, כמו חלון Follow ב-Wireshark."""
    cmd = [find_tshark(), "-r", pcap_path, "-q", "-z", f"follow,tcp,ascii,{int(stream_id)}"]
    result = subprocess.run(cmd, capture_output=True)
    text = result.stdout.decode("utf-8", errors="replace")
    # tshark מוסיף שורות כותרת ומספרי בתים; משאירים רק את התוכן
    lines = []
    for line in text.splitlines():
        if line.startswith("====") or line.startswith("Follow:") or line.startswith("Filter:") \
                or line.startswith("Node 0:") or line.startswith("Node 1:"):
            continue
        if line.strip().isdigit() or (line.startswith("\t") and line.strip().isdigit()):
            continue  # שורות שהן רק מספר הבתים של כל קטע
        lines.append(line)
    out = "\n".join(lines).strip()
    return out[:max_chars] + ("\n... (קוצר)" if len(out) > max_chars else "")


def stream_summary(packets, stream_id):
    """מידע על חיבור TCP אחד: כמה חבילות, בתים, משך ושידורים חוזרים."""
    s = packets[packets["tcp_stream"] == stream_id]
    if s.empty:
        return {}
    return {
        "tcp_stream": int(stream_id),
        "packets": int(len(s)),
        "bytes": int(s["length"].sum()),
        "first_frame": int(s["frame"].min()),
        "last_frame": int(s["frame"].max()),
        "start_time_rel_sec": round(float(s["time_rel"].min()), 6),
        "duration_sec": round(float(s["time_rel"].max() - s["time_rel"].min()), 6),
        "retransmissions": int(s["is_retransmission"].sum()),
    }


# ---------------------------------------------------------------------------
# הרצה עצמאית לבדיקה מהירה
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("שימוש: python pcap_parser.py <capture.pcapng>")
        sys.exit(1)
    path = sys.argv[1]
    pk = load_packets(path)
    print(capture_summary(pk))
    print(protocol_distribution(pk))
    tx = load_http_transactions(path, pk)
    pd.set_option("display.width", 200)
    print(tx[["id", "request_frame", "response_frame", "method", "host", "uri",
              "status_code", "response_time_ms"]])
