# AI-Powered Network Traffic Analysis Dashboard

A Streamlit dashboard for Wireshark captures (`.pcap` / `.pcapng`). Upload a capture to see an overview of the traffic, every HTTP request matched to its response, and the full text of any TCP stream. You can also ask questions about the capture in plain language: an LLM (Google Gemini) answers, cites the exact frames behind each claim, and the app then checks those citations against the capture.

The parsing runs on `tshark`, the command-line version of Wireshark. The app never sends the capture file itself to the AI. It sends only data that the code already extracted, after removing personal details.

---

## Features

### 1. Overview
- Packet count, start and end time, duration and total bytes.
- Top endpoints and top conversations (address pairs), by packets and bytes.
- Protocol distribution as a donut chart and a table, labelled by each packet's highest application-level protocol.
- Traffic volume over time.

### 2. HTTP transactions
- One row per request, matched to its response with Wireshark's own `http.request_in` field.
- **Columns:**
  - frame numbers
  - method, host, URI
  - client and server address and port
  - status
  - response time in ms
- **Filters:** by host, by method, or only errors and unanswered requests.
- **Problems flagged at the top:** 4xx/5xx responses and requests that got no answer, each with its frame numbers.
- **Response-time chart:** one bar per transaction, colour-coded by status, with a 90th-percentile line that makes slow requests stand out.
- **Transaction details:**
  - full request and response fields
  - a summary of the TCP stream (packets, bytes, duration, retransmissions)
  - **Follow TCP Stream**, the same view as in Wireshark

### 3. Ask the AI
- **Questions:** ask anything about the capture in Hebrew or English, for example "which request was the slowest?" or "what happened in the selected stream?".
- **Answer format:** each answer comes back as structured JSON with:
  - the answer itself
  - **evidence:** frame numbers and timestamps
  - a confidence level
  - a note on what the model is unsure about
- **Automatic evidence check:** the app confirms that every cited frame exists in the capture and that its timestamp matches to within 10 ms. If the model made up a frame or got a time wrong, a warning appears.
- **Transparency:** a checkbox shows exactly what data was sent to the model.
- **Log:** the full question-and-answer history can be downloaded as JSON.

---

## How it works

```mermaid
flowchart LR
    A[".pcap / .pcapng upload"] --> B["tshark<br/>(field extraction)"]
    B --> C["pandas tables<br/>packets · HTTP transactions · streams"]
    C --> D["Streamlit UI<br/>overview · HTTP · AI tabs"]
    C --> E["Context builder<br/>summary + precomputed facts + transactions"]
    E --> F["Redaction<br/>form values · phones · emails · public IP"]
    F --> G["Gemini API<br/>temperature 0 · JSON response"]
    G --> H["Evidence check<br/>frames exist? timestamps match?"]
    H --> D
```

### Design decisions

- **tshark instead of a Python packet library.** The parser runs `tshark -T fields` and asks for the exact fields shown in Wireshark's detail pane, so the dashboard uses Wireshark's own protocol dissectors. Wireshark also does the request/response matching (`http.request_in`) and the response timing (`http.time`). The dashboard reuses those results instead of re-implementing them.
- **The code computes and the model only phrases.** LLMs often get counting and min/max comparisons wrong. So the slowest and fastest transactions, the average response time, the status-code counts, the requests per host and method, and the HTTP errors are all computed in Python and sent as `precomputed_facts`. The system prompt tells the model to prefer them.
- **Grounded, checkable answers.** The prompt sets the units (ms vs. seconds), separates frame numbers from TCP stream indices, and requires evidence for every claim. The request asks for a JSON response at temperature 0, which keeps answers consistent. If the model returns invalid JSON, the reply is still shown, marked as low confidence.
- **Privacy by default.** Before anything leaves the machine, `redact_context()` walks the whole context and replaces these values with `[הוסר]` ("removed"):
  - Values typed into forms, including their URL-encoded forms in POST bodies and in the Follow Stream text. The field names stay, so the model still knows which fields were sent.
  - Israeli phone numbers.
  - Email addresses.
  - The public IP address that httpbin echoes back in its `"origin"` field.
- **Caching.** The analysis is cached per uploaded file with `st.cache_data`, so changing a filter or switching tabs does not re-run tshark.
- **No secrets in code.** The Gemini API key is read from the `GEMINI_API_KEY` environment variable, or from a local `.streamlit/secrets.toml` file. That file is created the first time you save a key and is ignored by Git.

---

## Getting started

### Prerequisites
- Python 3.10 or newer
- [Wireshark](https://www.wireshark.org/download.html), which provides `tshark`. The app looks for `tshark` in this order:
  1. the `TSHARK_PATH` environment variable
  2. the system `PATH`
  3. the default install locations on macOS and Windows
- A Gemini API key, free from [Google AI Studio](https://aistudio.google.com)

### Install
The project folder name contains a space, so keep the quotes.

**macOS / Linux**
```bash
cd "dashboard v1"
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

**Windows**
```bat
cd "dashboard v1"
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### Run
```bash
python3 -m streamlit run app.py
```
The dashboard opens at http://localhost:8501. On first use, paste your API key in the **AI** tab and save it. It is loaded automatically from then on and is never shown on screen.

To use a different Gemini model, set `AI_MODEL` as an environment variable or in `.streamlit/secrets.toml`.

### Test the parser without the UI
```bash
python3 pcap_parser.py capture.pcapng
```
This prints the capture summary, the protocol distribution and the HTTP transaction table.

---

## Project structure

```
dashboard v1/
├── app.py            # Streamlit UI: file upload, the three tabs, API-key handling
├── pcap_parser.py    # tshark wrapper: packets, summary, endpoints, protocols,
│                     # HTTP request/response matching, Follow TCP Stream
├── ai_helper.py      # precomputed facts, context building, redaction,
│                     # Gemini request, JSON parsing, evidence verification
├── requirements.txt  # streamlit, pandas, plotly, requests
└── README.md         # detailed setup guide (Hebrew)
```

| Module | Main functions |
|---|---|
| `pcap_parser.py` | `find_tshark`, `run_tshark_fields`, `load_packets`, `capture_summary`, `top_endpoints`, `top_conversations`, `protocol_distribution`, `traffic_over_time`, `load_http_transactions`, `follow_tcp_stream`, `stream_summary` |
| `ai_helper.py` | `compute_facts`, `build_context`, `redact_context`, `ask_ai`, `parse_ai_json`, `verify_evidence` |

---

## Limitations

- **HTTP only.** HTTPS payloads are encrypted, so the transaction view and Follow Stream show only plain HTTP. For a capture that is almost all TLS, the HTTP tab will be empty, while the overview still covers all the traffic.
- **Context size.** At most 150 HTTP transactions go to the model. Follow Stream text is cut at 6,000 characters on screen and 3,000 in the AI context.
- **Redaction is pattern-based.** It catches form values, Israeli phone formats, emails and the httpbin `origin` IP. It is a safeguard, not a guarantee, so check what is sent before using captures that contain sensitive data.
- **Local key storage.** The API key is stored in plain text in `.streamlit/secrets.toml` on your machine. Delete that folder before sharing or zipping the project.

---

## Tech stack

Python · Streamlit · pandas · Plotly · tshark / Wireshark · Google Gemini API

## Author

**Weaam Mishleb** · [GitHub](https://github.com/weaam-mishleb) · [LinkedIn](https://linkedin.com/in/weaam-mishleb)
