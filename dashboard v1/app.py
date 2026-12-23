"""
app.py - Dashboard לניתוח הקלטות PCAP / PCAPNG.

הרצה:
    streamlit run app.py

מבנה המסך (טאבים):
  1. סקירה כללית      - סעיפים 23-26
  2. טרנזקציות HTTP   - סעיפים 27-29 + גרף זמני תגובה וזיהוי שגיאות (יצירתיות)
  3. שאלות ל-AI        - סעיפים 30-34 + אימות evidence (יצירתיות)
"""

import hashlib
import json
import os
import tempfile

import pandas as pd
import plotly.express as px
import streamlit as st

import ai_helper
import pcap_parser

st.set_page_config(page_title="PCAP Dashboard", page_icon="📡", layout="wide")

# יישור לימין לטקסט בעברית (טבלאות וגרפים נשארים משמאל לימין)
st.markdown("""
<style>
[data-testid="stMarkdownContainer"], [data-testid="stCaptionContainer"],
.stAlert, h1, h2, h3, label { direction: rtl; text-align: right; }
code, pre { direction: ltr; text-align: left; }
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# טעינה וניתוח (עם cache - כדי שלא ננתח את אותו קובץ שוב בכל לחיצה)
# ---------------------------------------------------------------------------

@st.cache_data(show_spinner="מנתח את ההקלטה עם tshark...")
def analyze(file_bytes, file_name):
    # שומרים את הקובץ שהועלה לקובץ זמני, כי tshark עובד על קבצים בדיסק
    digest = hashlib.md5(file_bytes).hexdigest()[:12]
    suffix = os.path.splitext(file_name)[1] or ".pcapng"
    path = os.path.join(tempfile.gettempdir(), f"dashboard_{digest}{suffix}")
    with open(path, "wb") as f:
        f.write(file_bytes)

    packets = pcap_parser.load_packets(path)
    tx = pcap_parser.load_http_transactions(path, packets)
    return path, packets, tx


# ---------------------------------------------------------------------------
# מפתח ה-AI: נשמר בקובץ מקומי ולא בקוד (אסור להגיש מפתחות API)
# ---------------------------------------------------------------------------

SECRETS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".streamlit", "secrets.toml")


def read_secrets_file():
    """קורא שורות בפורמט KEY = "value" מקובץ ה-secrets (אם קיים)."""
    values = {}
    if os.path.exists(SECRETS_PATH):
        with open(SECRETS_PATH, encoding="utf-8") as f:
            for line in f:
                if "=" in line and not line.strip().startswith("#"):
                    name, value = line.split("=", 1)
                    values[name.strip()] = value.strip().strip('"').strip("'")
    return values


def load_ai_settings():
    """מחזיר (מפתח, מודל). מחפש קודם במשתנה סביבה ואחר כך בקובץ ה-secrets."""
    saved = read_secrets_file()
    key = os.environ.get("GEMINI_API_KEY") or saved.get("GEMINI_API_KEY")
    model = os.environ.get("AI_MODEL") or saved.get("AI_MODEL") or ai_helper.DEFAULT_MODEL
    return key, model


def save_api_key(key):
    """שומר את מפתח ה-Gemini בקובץ ה-secrets."""
    os.makedirs(os.path.dirname(SECRETS_PATH), exist_ok=True)
    with open(SECRETS_PATH, "w", encoding="utf-8") as f:
        f.write("# מפתח API מקומי - לא להגיש ולא לשתף!\n")
        f.write(f'GEMINI_API_KEY = "{key}"\n')


# הכותרת באנגלית - לכן מיושרת לשמאל (משמאל לימין)
st.markdown('<h1 style="direction: ltr; text-align: left;">📡 PCAP Dashboard</h1>', unsafe_allow_html=True)
st.caption("העלאת קובץ הקלטה מ-Wireshark וחילוץ נתונים יחד עם אפשרות לשאול שאלות")

# סעיף 23: בחירת קובץ
uploaded = st.file_uploader("בחרו קובץ PCAP או PCAPNG", type=["pcap", "pcapng"])
if uploaded is None:
    st.info("⬆️ העלו קובץ הקלטה כדי להתחיל.")
    st.stop()

try:
    pcap_path, packets, tx = analyze(uploaded.getvalue(), uploaded.name)
except FileNotFoundError as e:
    st.error(str(e))
    st.stop()
except RuntimeError as e:
    st.error(f"לא הצלחנו לקרוא את הקובץ: {e}")
    st.stop()

if packets.empty:
    st.warning("הקובץ לא מכיל חבילות.")
    st.stop()

summary = pcap_parser.capture_summary(packets)
protocols = pcap_parser.protocol_distribution(packets)
endpoints = pcap_parser.top_endpoints(packets)

tab_overview, tab_http, tab_ai = st.tabs(
    ["📊 סקירה כללית", "🌐 טרנזקציות HTTP", "🤖 שאלות ל-AI"])


# ---------------------------------------------------------------------------
# טאב 1: סקירה כללית (סעיפים 24-26)
# ---------------------------------------------------------------------------

with tab_overview:
    # סעיף 24
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("מספר חבילות", f"{summary['packet_count']:,}")
    c2.metric("משך ההקלטה", f"{summary['duration_sec']:.3f} שניות")
    c3.metric("נפח כולל", f"{summary['total_bytes']:,} בתים")
    c4.metric("טרנזקציות HTTP", len(tx))
    st.write(f"**זמן התחלה:** `{summary['start_time']:%Y-%m-%d %H:%M:%S.%f} UTC`  \n"
             f"**זמן סיום:** `{summary['end_time']:%Y-%m-%d %H:%M:%S.%f} UTC`")

    # סעיף 25
    left, right = st.columns(2)
    with left:
        st.subheader("כתובות הקצה העיקריות")
        st.dataframe(endpoints, hide_index=True, width="stretch")
        st.subheader("שיחות עיקריות (זוגות כתובות)")
        st.dataframe(pcap_parser.top_conversations(packets), hide_index=True, width="stretch")
    with right:
        st.subheader("התפלגות פרוטוקולים")
        # סעיף 26 - תצוגה חזותית #1
        fig = px.pie(protocols, names="protocol", values="packets", hole=0.4)
        fig.update_layout(margin=dict(t=10, b=10))
        st.plotly_chart(fig, width="stretch")
        st.dataframe(protocols, hide_index=True, width="stretch")

    # סעיף 26 - תצוגה חזותית #2
    st.subheader("נפח תעבורה לאורך זמן")
    bucket = 1.0 if summary["duration_sec"] > 5 else 0.1
    tot = pcap_parser.traffic_over_time(packets, bucket)
    fig = px.bar(tot, x="bucket", y="bytes",
                 labels={"bucket": f"זמן מתחילת ההקלטה (שניות, חלונות של {bucket}s)", "bytes": "בתים"})
    st.plotly_chart(fig, width="stretch")


# ---------------------------------------------------------------------------
# טאב 2: טרנזקציות HTTP (סעיפים 27-29)
# ---------------------------------------------------------------------------

def status_label(code):
    if pd.isna(code):
        return "⚠️ אין תגובה"
    code = int(code)
    if code >= 500:
        return f"🔴 {code}"
    if code >= 400:
        return f"🟠 {code}"
    if code >= 300:
        return f"🔵 {code}"
    return f"🟢 {code}"


with tab_http:
    if tx.empty:
        st.warning("לא נמצאו בקשות HTTP בהקלטה. ייתכן שכל התעבורה מוצפנת (HTTPS).")
    else:
        # ---- יצירתיות: סיכום שגיאות ובקשות בלי תגובה ----
        errors = tx[tx["status_code"].fillna(0) >= 400]
        unanswered = tx[tx["response_frame"].isna()]
        slow_threshold = tx["response_time_ms"].quantile(0.9) if tx["response_time_ms"].notna().sum() >= 5 else None
        if len(errors):
            st.warning(f"נמצאו {len(errors)} תגובות שגיאה (4xx/5xx): " +
                       ", ".join(f"frame {int(r.response_frame)} → {int(r.status_code)} {r.uri}" for r in errors.itertuples()))
        if len(unanswered):
            st.warning(f"{len(unanswered)} בקשות לא קיבלו תגובה בהקלטה: frames " +
                       ", ".join(str(int(f)) for f in unanswered["request_frame"]))

        # ---- סינון אינטראקטיבי ----
        f1, f2, f3 = st.columns(3)
        hosts = f1.multiselect("סינון לפי Host", sorted(tx["host"].unique()))
        methods = f2.multiselect("סינון לפי Method", sorted(tx["method"].unique()))
        only_problems = f3.checkbox("הצג רק שגיאות / בלי תגובה")
        view = tx.copy()
        if hosts:
            view = view[view["host"].isin(hosts)]
        if methods:
            view = view[view["method"].isin(methods)]
        if only_problems:
            view = view[(view["status_code"].fillna(0) >= 400) | view["response_frame"].isna()]

        # סעיף 28: הטבלה עם כל השדות הנדרשים
        table = view.assign(status=view["status_code"].map(status_label))[[
            "id", "request_frame", "response_frame", "method", "host", "uri", "client_ip", "client_port",
            "server_ip", "server_port", "status", "response_time_ms", "request_time_rel_sec"]]
        st.dataframe(table, hide_index=True, width="stretch", column_config={
            "request_frame": "Frame בקשה", "response_frame": "Frame תגובה",
            "response_time_ms": st.column_config.NumberColumn("זמן תגובה (ms)", format="%.3f"),
            "request_time_rel_sec": st.column_config.NumberColumn("זמן בקשה (s)", format="%.6f"),
        })

        # ---- יצירתיות: גרף זמני תגובה ----
        answered = view[view["response_time_ms"].notna()]
        if not answered.empty:
            st.subheader("זמני תגובה לכל בקשה")
            chart_df = answered.assign(
                label=answered.apply(lambda r: f"#{r['id']} {r['method']} {r['uri'][:30]}", axis=1),
                status=answered["status_code"].astype(str))
            fig = px.bar(chart_df, x="label", y="response_time_ms", color="status",
                         hover_data=["request_frame", "response_frame", "host"],
                         labels={"label": "טרנזקציה", "response_time_ms": "זמן תגובה (ms)", "status": "Status"})
            if slow_threshold is not None:
                fig.add_hline(y=slow_threshold, line_dash="dash",
                              annotation_text="אחוזון 90 (איטי יחסית)")
            st.plotly_chart(fig, width="stretch")

        # סעיף 29: בחירת טרנזקציה והצגת הפרטים שלה
        st.subheader("פרטי טרנזקציה")
        options = {
            f"#{r.id} | {r.method} {r.host}{r.uri} → {status_label(r.status_code)} "
            f"(frames {r.request_frame}→{'' if pd.isna(r.response_frame) else int(r.response_frame)})": r.id
            for r in view.itertuples()
        }
        if options:
            chosen_label = st.selectbox("בחרו טרנזקציה", list(options.keys()))
            chosen = tx[tx["id"] == options[chosen_label]].iloc[0]
            st.session_state["selected_tx_id"] = int(chosen["id"])

            d1, d2 = st.columns(2)
            with d1:
                st.markdown("**📤 בקשה**")
                st.json({
                    "Frame": int(chosen["request_frame"]),
                    "Time (s, relative)": chosen["request_time_rel_sec"],
                    "Method": chosen["method"], "HTTP version": chosen["http_version"],
                    "Host": chosen["host"], "URI": chosen["uri"],
                    "Source": f"{chosen['client_ip']}:{chosen['client_port']}",
                    "Destination": f"{chosen['server_ip']}:{chosen['server_port']}",
                    "User-Agent": chosen["user_agent"],
                    "Content-Type": chosen["req_content_type"] or None,
                    "Form parameters": chosen["form_params"] or None,
                    "TCP stream": int(chosen["tcp_stream"]),
                })
            with d2:
                st.markdown("**📥 תגובה**")
                if pd.isna(chosen["response_frame"]):
                    st.warning("לא נמצאה תגובה לבקשה הזו בהקלטה.")
                else:
                    st.json({
                        "Frame": int(chosen["response_frame"]),
                        "Time (s, relative)": chosen["response_time_rel_sec"],
                        "Status": f"{int(chosen['status_code'])} {chosen['status_phrase']}",
                        "Response time (ms)": chosen["response_time_ms"],
                        "Server header": chosen["server_header"] or "(לא קיים)",
                        "Content-Type": chosen["resp_content_type"],
                        "Content-Length": None if pd.isna(chosen["resp_content_length"]) else int(chosen["resp_content_length"]),
                        "TCP segments": None if pd.isna(chosen["resp_tcp_segments"]) else int(chosen["resp_tcp_segments"]),
                        "Matched by": "Wireshark (http.request_in)",
                    })

            stream_id = int(chosen["tcp_stream"])
            st.markdown(f"**TCP Stream {stream_id}**")
            st.json(pcap_parser.stream_summary(packets, stream_id))
            with st.expander("Follow TCP Stream (כמו ב-Wireshark)"):
                st.code(pcap_parser.follow_tcp_stream(pcap_path, stream_id), language="http")


# ---------------------------------------------------------------------------
# טאב 3: שאלות ל-AI (סעיפים 30-34)
# ---------------------------------------------------------------------------

with tab_ai:
    st.caption("ה-AI לא מקבל את קובץ ה-PCAP. הוא מקבל רק את הנתונים שחולצו (סיכום, טבלת טרנזקציות ועובדות מחושבות).")

    # המפתח נטען אוטומטית מקובץ הגדרות מקומי (.streamlit/secrets.toml) או ממשתנה סביבה.
    # הוא לא כתוב בקוד ולא מוצג במסך. רק אם אין מפתח שמור - מבקשים אותו פעם אחת ושומרים.
    api_key, model = load_ai_settings()
    if not api_key:
        st.warning("לא נמצא מפתח API. הדביקו אותו פעם אחת. הוא יישמר במחשב שלכם ולא יופיע שוב במסך.")
        new_key = st.text_input("API key", type="password")
        if st.button("שמור מפתח") and new_key.strip():
            save_api_key(new_key.strip())
            st.rerun()

    # מידע על ה-Stream שנבחר בטאב הקודם - בשביל שאלות כמו "מה קרה ב-Stream שנבחר?"
    selected_stream = None
    sel_id = st.session_state.get("selected_tx_id")
    if sel_id is not None and not tx.empty:
        sel = tx[tx["id"] == sel_id].iloc[0]
        sid = int(sel["tcp_stream"])
        selected_stream = {
            "selected_transaction_id": int(sel_id),
            **pcap_parser.stream_summary(packets, sid),
            "transactions_in_stream": ai_helper.df_to_records(
                tx[tx["tcp_stream"] == sid][["id", "request_frame", "response_frame", "method", "uri",
                                             "status_code", "response_time_ms", "form_params"]]),
            "follow_stream_text": pcap_parser.follow_tcp_stream(pcap_path, sid, max_chars=3000),
        }
        st.info(f"Stream שנבחר: TCP stream {sid} (טרנזקציה #{sel_id}). אפשר לשאול עליו.")

    question = st.text_area("השאלה שלכם (שפה חופשית)", key="question", height=80)  # סעיף 30
    show_context = st.checkbox("הצג את המידע שנשלח למודל")

    context_json = ai_helper.build_context(summary, protocols, endpoints, tx, selected_stream)
    if show_context:
        st.code(json.dumps(json.loads(context_json), ensure_ascii=False, indent=2)[:15000], language="json")

    if st.button("שאל את ה-AI", type="primary", disabled=not question.strip()):
        if not api_key:
            st.error("צריך לשמור מפתח API (למעלה).")
        else:
            with st.spinner("שואל את המודל..."):
                try:
                    result = ai_helper.ask_ai(api_key, model, question, context_json)
                    warnings = ai_helper.verify_evidence(result, packets)
                    st.session_state.setdefault("history", []).insert(0, {
                        "question": question, "model": model, "result": result,
                        "warnings": warnings,
                    })
                except Exception as e:  # מציגים את השגיאה במסך ולא מפילים את האפליקציה
                    st.error(str(e))

    # הצגת התשובות (החדשה ביותר למעלה) - סעיף 32
    for i, item in enumerate(st.session_state.get("history", [])):
        res = item["result"]
        badge = {"high": "🟢 ביטחון גבוה", "medium": "🟡 ביטחון בינוני", "low": "🔴 ביטחון נמוך"}.get(
            str(res.get("confidence")).lower(), "❔")
        with st.container(border=True):
            st.markdown(f"**❓ {item['question']}**  \n<small>{badge}</small>", unsafe_allow_html=True)
            st.markdown(res.get("answer", ""))
            if res.get("uncertainty_note"):
                st.caption(f"הערת אי-ודאות: {res['uncertainty_note']}")
            ev = pd.DataFrame(res.get("evidence") or [])
            if not ev.empty:
                st.markdown("**Evidence:**")
                st.dataframe(ev, hide_index=True, width="stretch")
            # יצירתיות: אימות אוטומטי של ה-evidence מול ההקלטה
            if item["warnings"]:
                for w in item["warnings"]:
                    st.warning(w)
            else:
                st.success("✔ כל ה-frames שצוטטו קיימים בהקלטה והזמנים תואמים.")

    if st.session_state.get("history"):
        st.download_button("הורד את כל השאלות והתשובות (JSON) - לתיעוד בהגשה",
                           json.dumps(st.session_state["history"], ensure_ascii=False, indent=2, default=str),
                           file_name="ai_questions_log.json", mime="application/json")
