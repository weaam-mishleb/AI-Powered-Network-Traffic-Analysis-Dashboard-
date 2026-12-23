"""
ai_helper.py - שאלות בשפה חופשית על ההקלטה (סעיפים 30-34).

עיקרון חשוב (דרישה של המטלה): לא שולחים למודל את קובץ ה-PCAP.
שולחים לו רק נתונים שכבר חילצנו בעצמנו ב-pcap_parser.py:
  - סיכום ההקלטה
  - "עובדות מחושבות" (הכי איטית, ספירת קודי סטטוס וכו') - חישוב בקוד, לא במודל
  - טבלת טרנזקציות ה-HTTP
  - (אופציונלי) פרטי ה-Stream שהמשתמש בחר

המודל מחזיר JSON עם תשובה + evidence (frames ו-timestamps),
ואנחנו בודקים בקוד שה-frames שהוא ציטט באמת קיימים בהקלטה.

פרטיות: לפני השליחה כל ההקשר עובר סינון (redact_context). ערכים שהמשתמש
הקליד בטפסים, מספרי טלפון, כתובות מייל וכתובת ה-IP הציבורית שחוזרת בשדה
"origin" מוחלפים ב-[הוסר]. שמות הפרמטרים נשארים, כך שהמודל עדיין יודע אילו
שדות נשלחו, אבל לא את הערכים שלהם.
"""

import json
import re
from urllib.parse import quote, quote_plus, unquote_plus

import pandas as pd
import requests

# מודל Gemini שבו משתמשים (אפשר לשנות דרך AI_MODEL בקובץ ההגדרות אם המודל הוצא משימוש)
DEFAULT_MODEL = "gemini-3.1-flash-lite"

MAX_TX_ROWS = 150  # כדי לא לשלוח למודל טבלה ענקית


# ---------------------------------------------------------------------------
# 0. סינון פרטים אישיים לפני שליחה למודל
# ---------------------------------------------------------------------------

REDACTED = "[הוסר]"
# טלפון ישראלי: 05X-XXXXXXX, 0X-XXXXXXX או +972...
PHONE_RE = re.compile(r"(?<!\d)(?:\+?972[-\s]?|0)(?:5\d|[234789])[-\s]?\d{3}[-\s]?\d{4}(?!\d)")
EMAIL_RE = re.compile(r"[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+")
# httpbin מחזיר בשדה origin את כתובת ה-IP הציבורית של המשתמש
ORIGIN_RE = re.compile(r'("origin"\s*:\s*")[^"]*(")')


def form_values(tx):
    """כל הערכים שהמשתמש הקליד בטפסים בהקלטה (למשל שם וטלפון בטופס של httpbin)."""
    values = set()
    if tx.empty or "form_params" not in tx:
        return values
    for params in tx["form_params"].fillna(""):
        for pair in str(params).split("&"):
            if "=" in pair:
                value = unquote_plus(pair.split("=", 1)[1]).strip()
                if len(value) >= 2:  # לא מסננים ערכים של תו אחד כדי לא לפגוע בטקסט רגיל
                    values.add(value)
    return values


def redact_form_params(params):
    """'custname=israel&custtel=050...' -> 'custname=[הוסר]&custtel=[הוסר]' (שמות השדות נשארים)."""
    if not params:
        return params
    out = []
    for pair in str(params).split("&"):
        key, _, value = pair.partition("=")
        out.append(f"{key}={REDACTED if value else ''}")
    return "&".join(out)


def redact_text(text, values):
    """מסיר מטקסט חופשי (למשל Follow Stream) את ערכי הטופס, טלפונים, מיילים ואת ה-IP שב-origin."""
    if not isinstance(text, str) or not text:
        return text
    # כל ערך עשוי להופיע גם בצורה מקודדת (URL encoding) בגוף בקשת ה-POST
    variants = set()
    for v in values:
        variants.update({v, quote_plus(v), quote(v)})
    for v in sorted(variants, key=len, reverse=True):  # קודם הארוכים, כדי לא להשאיר שאריות
        text = re.sub(rf"(?<!\w){re.escape(v)}(?!\w)", REDACTED, text)
    text = PHONE_RE.sub(REDACTED, text)
    text = EMAIL_RE.sub(REDACTED, text)
    text = ORIGIN_RE.sub(rf"\g<1>{REDACTED}\g<2>", text)
    return text


def redact_context(obj, values):
    """עובר על כל המבנה (מילונים, רשימות, מחרוזות) ומסנן כל מחרוזת."""
    if isinstance(obj, dict):
        return {k: redact_context(v, values) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_context(v, values) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj, values)
    return obj


# ---------------------------------------------------------------------------
# 1. עובדות מחושבות - הקוד מחשב, המודל רק מנסח
# ---------------------------------------------------------------------------

def compute_facts(tx):
    """
    מחשב מראש תשובות לשאלות הנפוצות. כך המודל לא צריך לספור או למיין בעצמו
    (מודלים טועים לא מעט בספירה ובהשוואת מספרים - ראו סעיף 34 בהגשה).
    """
    if tx.empty:
        return {"note": "לא נמצאו טרנזקציות HTTP בהקלטה"}

    answered = tx[tx["response_frame"].notna()]
    facts = {"total_http_requests": int(len(tx)),
             "answered_requests": int(len(answered)),
             "unanswered_requests_frames": [int(f) for f in tx[tx["response_frame"].isna()]["request_frame"]]}

    if not answered.empty:
        slow = answered.loc[answered["response_time_ms"].idxmax()]
        fast = answered.loc[answered["response_time_ms"].idxmin()]
        facts["slowest_transaction"] = _short_tx(slow)
        facts["fastest_transaction"] = _short_tx(fast)
        facts["avg_response_time_ms"] = round(float(answered["response_time_ms"].mean()), 3)

    # ספירת קודי סטטוס + באילו frames הם הופיעו
    facts["status_codes"] = {
        str(int(code)): {"count": int(len(g)), "response_frames": [int(f) for f in g["response_frame"]]}
        for code, g in answered.groupby("status_code")
    }
    # כמה בקשות לכל Host
    facts["requests_per_host"] = {
        (host or "(ללא Host)"): {"count": int(len(g)), "request_frames": [int(f) for f in g["request_frame"]]}
        for host, g in tx.groupby("host")
    }
    facts["requests_per_method"] = {m: int(c) for m, c in tx["method"].value_counts().items()}
    errors = answered[answered["status_code"] >= 400]
    facts["http_errors"] = [_short_tx(r) for _, r in errors.iterrows()]
    return facts


def _short_tx(row):
    """תיאור קצר של טרנזקציה, עם מספרי frames וזמנים (ה-evidence)."""
    return {
        "id": int(row["id"]),
        "method": row["method"], "host": row["host"], "uri": row["uri"],
        "status_code": None if pd.isna(row["status_code"]) else int(row["status_code"]),
        "response_time_ms": None if pd.isna(row["response_time_ms"]) else float(row["response_time_ms"]),
        "request_frame": int(row["request_frame"]),
        "response_frame": None if pd.isna(row["response_frame"]) else int(row["response_frame"]),
        "request_time_rel_sec": float(row["request_time_rel_sec"]),
    }


# ---------------------------------------------------------------------------
# 2. בניית ההקשר שנשלח למודל
# ---------------------------------------------------------------------------

def build_context(summary, protocols, endpoints, tx, selected_stream=None):
    """מרכיב JSON אחד עם כל המידע שהמודל צריך."""
    tx_cols = ["id", "request_frame", "response_frame", "request_time_rel_sec", "response_time_rel_sec",
               "method", "host", "uri", "http_version", "client_ip", "client_port", "server_ip",
               "server_port", "tcp_stream", "status_code", "status_phrase", "response_time_ms",
               "resp_content_type", "resp_content_length", "server_header", "resp_tcp_segments",
               "user_agent", "form_params"]
    tx_small = tx[tx_cols].head(MAX_TX_ROWS) if not tx.empty else tx

    context = {
        "capture_summary": {
            "packet_count": summary.get("packet_count"),
            "start_time_utc": str(summary.get("start_time")),
            "end_time_utc": str(summary.get("end_time")),
            "duration_sec": summary.get("duration_sec"),
        },
        "protocols": protocols.head(10).to_dict(orient="records"),
        "top_endpoints": endpoints.head(8).to_dict(orient="records"),
        "precomputed_facts": compute_facts(tx),
        "http_transactions": df_to_records(tx_small),
        "http_transactions_truncated": bool(len(tx) > MAX_TX_ROWS),
    }
    if selected_stream:
        context["selected_stream"] = selected_stream

    # פרטיות: מסננים את כל ההקשר לפני שהוא יוצא מהמחשב
    values = form_values(tx)
    for row in context["http_transactions"]:
        row["form_params"] = redact_form_params(row.get("form_params"))
    for row in (selected_stream or {}).get("transactions_in_stream", []):
        if "form_params" in row:
            row["form_params"] = redact_form_params(row["form_params"])
    context = redact_context(context, values)
    return json.dumps(context, ensure_ascii=False, default=str)


def df_to_records(df):
    """המרה לרשימת מילונים, כשערכים חסרים הופכים ל-None (ולא NaN שלא חוקי ב-JSON)."""
    return json.loads(df.to_json(orient="records", force_ascii=False))


SYSTEM_PROMPT = """You are a network-traffic analyst assistant inside a Wireshark-like dashboard.
You receive ONLY structured data that was already extracted from a PCAP file (you never see the raw file).

Rules:
1. Answer ONLY from the provided data. If the data does not contain the answer, say so clearly and set confidence to "low".
2. Prefer the values in "precomputed_facts" over computing things yourself (counting, min/max, averages).
3. Units: response_time_ms is in MILLISECONDS. *_time_rel_sec fields are SECONDS from the start of the capture.
4. "frame" numbers are Wireshark packet numbers (the No. column). "tcp_stream" is a connection index - do not confuse the two.
5. Every factual claim must be backed by evidence: the frame numbers and/or relative timestamps it came from.
6. Answer in the same language as the question (Hebrew question -> Hebrew answer). Be concise.
7. Personal values (form values, phone numbers, emails, the user's public IP) were replaced with "[הוסר]" before you got the data. Do not try to guess them; you may say which form fields were sent, but not their values.

Return ONLY valid JSON with this exact structure:
{
  "answer": "the answer text",
  "evidence": [{"frame": <int>, "time_rel_sec": <number or null>, "detail": "what this frame shows"}],
  "confidence": "high" | "medium" | "low",
  "uncertainty_note": "empty string, or why you are not sure"
}"""


# ---------------------------------------------------------------------------
# 3. שליחה ל-Gemini
# ---------------------------------------------------------------------------

def ask_ai(api_key, model, question, context_json, timeout=60):
    """שולח את השאלה + ההקשר ל-Gemini ומחזיר dict עם answer / evidence / confidence."""
    user_message = f"DATA (extracted from the capture):\n{context_json}\n\nQUESTION:\n{question}"
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {
        "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": user_message}]}],
        # temperature 0 = תשובות עקביות; responseMimeType = Gemini מחזיר JSON נקי
        "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
    }
    r = requests.post(url, json=body, headers={"x-goog-api-key": api_key}, timeout=timeout)
    if r.status_code != 200:  # מפתח לא נכון, מודל לא קיים, מכסה נגמרה...
        raise RuntimeError(f"שגיאה מה-API ({r.status_code}): {r.text[:500]}")
    return parse_ai_json(r.json()["candidates"][0]["content"]["parts"][0]["text"])


def parse_ai_json(text):
    """מפענח את ה-JSON שהמודל החזיר, ומשלים שדות חסרים."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {"answer": text, "evidence": [], "confidence": "low",
                "uncertainty_note": "המודל לא החזיר JSON תקין"}
    data.setdefault("answer", "")
    data.setdefault("evidence", [])
    data.setdefault("confidence", "low")
    data.setdefault("uncertainty_note", "")
    return data


# ---------------------------------------------------------------------------
# 4. בדיקת ה-evidence - האם המודל המציא frames?
# ---------------------------------------------------------------------------

def verify_evidence(result, packets, tolerance_sec=0.01):
    """
    בודק כל frame שהמודל ציטט:
      - האם הוא בכלל קיים בהקלטה
      - האם ה-timestamp שהמודל כתב תואם לזמן האמיתי של ה-frame
    מחזיר רשימת אזהרות (רשימה ריקה = הכל תקין).
    """
    warnings = []
    evidence = result.get("evidence") or []
    if not evidence:
        warnings.append("המודל לא צירף evidence - אין דרך לאמת את התשובה.")
        return warnings

    frame_times = dict(zip(packets["frame"].astype(int), packets["time_rel"]))
    for item in evidence:
        frame = item.get("frame")
        try:
            frame = int(frame)
        except (TypeError, ValueError):
            warnings.append(f"evidence בלי מספר frame תקין: {item}")
            continue
        if frame not in frame_times:
            warnings.append(f"Frame {frame} לא קיים בהקלטה - כנראה שהמודל המציא אותו.")
            continue
        claimed = item.get("time_rel_sec")
        if claimed is not None:
            try:
                if abs(float(claimed) - float(frame_times[frame])) > tolerance_sec:
                    warnings.append(f"Frame {frame}: המודל כתב זמן {claimed}s, "
                                    f"אבל הזמן האמיתי הוא {frame_times[frame]:.6f}s.")
            except (TypeError, ValueError):
                pass
    if str(result.get("confidence", "")).lower() == "low":
        warnings.append("המודל עצמו סימן ביטחון נמוך בתשובה.")
    return warnings
