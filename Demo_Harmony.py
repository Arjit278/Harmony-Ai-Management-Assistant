# ⚡ Flashmind Analyzer — Full RAG + Single Engine
# Author: Arjit | Flashmind Systems © 2025
#
# Design commitments:
# - One configured engine and one model response per analysis.
# - One complete report (including its executive summary); no multi-model synthesis.
# - Local TF-IDF retrieval over uploaded CSV/XLSX data and the supplied problem context.
# - User/Doer comments, a single relevance slider, and problem-solving methodology selection.
# - Existing lock/admin workflow retained from the supplied Flashmind script.

import streamlit as st
import requests
import json
import hashlib
import hmac
import uuid
from datetime import datetime, timedelta
import os
import re
import math
import time
from collections import Counter

import pandas as pd
import matplotlib.pyplot as plt
plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["font.size"] = 10
plt.rcParams["axes.titlesize"] = 12
plt.rcParams["axes.labelsize"] = 10


# ------------------------
# CONFIG
# ------------------------
OPENROUTER_KEY = st.secrets.get("OPENROUTER_KEY", "")
LOCK_API_KEY = st.secrets.get("LOCK_API_KEY", "")
LOCK_FILE_URL = "https://api.github.com/gists/7cd8a2b265c34b1592e88d1d5b863a8a"
LOCK_DURATION_DAYS = 30
ADMIN_PASSWORD = st.secrets.get("ADMIN_PASSWORD", "")
USER_PASSWORD = st.secrets.get("USER_PASSWORD", "")

# Model catalogue is kept directly in this script — no model list in secrets.
# Backend model selection and fallback are automatic; no model picker is shown.
MODEL_OPTIONS = [
    "openai/gpt-oss-20b",
    "google/gemini-3.1-flash-lite",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "baidu/ernie-5.5-flash-preview:free",
    "nvidia/nemotron-3.5-super-vl:free",
    "perplexity/pplx-decider-v1.3:free",
]
DEFAULT_MODEL = MODEL_OPTIONS[0]
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

session = requests.Session()


# ------------------------
# DEVICE ID
# ------------------------
def get_device_id():
    ua = os.environ.get("HTTP_USER_AGENT", "")
    if not ua:
        ua = str(uuid.uuid4())
    return "bia_" + hashlib.sha256(ua.encode()).hexdigest()[:12]


system_id = get_device_id()


# ------------------------
# LOCK SYSTEM — RETAINED
# ------------------------
@st.cache_data(ttl=300)
def load_lock_data():
    try:
        res = requests.get(LOCK_FILE_URL, timeout=10)
        res.raise_for_status()
        content = res.json()["files"]["lock.json"]["content"]
        return json.loads(content)
    except Exception:
        return {}


def save_lock_data(data):
    if not LOCK_API_KEY:
        raise RuntimeError("LOCK_API_KEY is not configured in Streamlit secrets.")
    payload = {"files": {"lock.json": {"content": json.dumps(data, indent=2)}}}
    headers = {"Authorization": f"token {LOCK_API_KEY}"}
    response = requests.patch(
        LOCK_FILE_URL, headers=headers, json=payload, timeout=15
    )
    response.raise_for_status()
    load_lock_data.clear()


def is_locked(device_id, data):
    if device_id not in data:
        return False
    try:
        ts = datetime.fromisoformat(data[device_id]["timestamp"])
        return datetime.utcnow() - ts < timedelta(days=LOCK_DURATION_DAYS)
    except Exception:
        return False


def register_lock(device_id, data):
    data[device_id] = {"timestamp": datetime.utcnow().isoformat()}
    save_lock_data(data)


def unlock(device_id, data):
    if device_id in data:
        del data[device_id]
        save_lock_data(data)


# ------------------------
# DOCUMENT EXTRACTION
# ------------------------
def extract_uploaded_data(uploaded_file):
    """Extract all rows/sheets from CSV or Excel into searchable text."""
    if uploaded_file is None:
        return ""

    filename = uploaded_file.name.lower()
    try:
        if filename.endswith(".csv"):
            df = pd.read_csv(uploaded_file, dtype=str).fillna("")
            return "SOURCE FILE: " + uploaded_file.name + "\n" + df.to_string(index=False)

        if filename.endswith(".xlsx"):
            workbook = pd.ExcelFile(uploaded_file)
            sections = []
            for sheet_name in workbook.sheet_names:
                df = pd.read_excel(
                    uploaded_file, sheet_name=sheet_name, dtype=str
                ).fillna("")
                sections.append(
                    f"SOURCE FILE: {uploaded_file.name}\n"
                    f"SHEET: {sheet_name}\n{df.to_string(index=False)}"
                )
            return "\n\n".join(sections)

        raise ValueError("Unsupported file type. Upload CSV or XLSX.")
    except Exception as exc:
        raise ValueError(f"Could not read {uploaded_file.name}: {exc}") from exc


# ------------------------
# FULL LIGHTWEIGHT RAG PIPELINE
# ------------------------
def split_into_chunks(text, chunk_size=1100, overlap=180):
    """
    Split source text into overlapping passages.
    Keeps row/table context together as far as practical.
    """
    text = re.sub(r"\r\n?", "\n", str(text or "")).strip()
    if not text:
        return []

    # Prefer paragraph/row boundaries, then pack them into bounded chunks.
    units = [u.strip() for u in re.split(r"\n{2,}|\n", text) if u.strip()]
    chunks, current = [], ""

    for unit in units:
        if len(unit) > chunk_size:
            if current:
                chunks.append(current)
                current = ""
            start = 0
            while start < len(unit):
                end = min(start + chunk_size, len(unit))
                piece = unit[start:end].strip()
                if piece:
                    chunks.append(piece)
                if end >= len(unit):
                    break
                start = max(end - overlap, start + 1)
            continue

        candidate = f"{current}\n{unit}".strip() if current else unit
        if len(candidate) <= chunk_size:
            current = candidate
        else:
            if current:
                chunks.append(current)
            carry = current[-overlap:] if current and overlap else ""
            current = f"{carry}\n{unit}".strip()

    if current:
        chunks.append(current)

    return chunks


def tokenize(text):
    return re.findall(r"[a-zA-Z0-9][a-zA-Z0-9_.%/-]*", str(text).lower())


def build_tfidf_index(source_text):
    """
    Build an in-memory TF-IDF vector index using the Python standard library.
    This avoids a heavyweight local embedding model or vector-database dependency.
    """
    chunks = split_into_chunks(source_text)
    if not chunks:
        return []

    tokenized = [tokenize(chunk) for chunk in chunks]
    document_frequency = Counter()
    for tokens in tokenized:
        document_frequency.update(set(tokens))

    total_docs = len(chunks)
    indexed_chunks = []

    for chunk, tokens in zip(chunks, tokenized):
        counts = Counter(tokens)
        vector = {}
        for term, count in counts.items():
            idf = math.log(1 + (total_docs / (1 + document_frequency[term])))
            vector[term] = (1 + math.log(count)) * idf

        norm = math.sqrt(sum(weight * weight for weight in vector.values())) or 1.0
        vector = {term: weight / norm for term, weight in vector.items()}
        indexed_chunks.append({
            "text": chunk,
            "vector": vector,
            "terms": set(tokens)
        })

    return indexed_chunks


def retrieve_relevant_chunks(query, index, top_k=6):
    """Retrieve the most relevant passages by cosine similarity."""
    if not index:
        return []

    query_terms = tokenize(query)
    if not query_terms:
        return []

    query_counts = Counter(query_terms)
    doc_frequency = Counter()
    for item in index:
        doc_frequency.update(item["terms"])

    total_docs = len(index)
    query_vector = {}
    for term, count in query_counts.items():
        idf = math.log(1 + (total_docs / (1 + doc_frequency.get(term, 0))))
        query_vector[term] = (1 + math.log(count)) * idf

    query_norm = math.sqrt(
        sum(weight * weight for weight in query_vector.values())
    ) or 1.0
    query_vector = {
        term: weight / query_norm for term, weight in query_vector.items()
    }

    ranked = []
    for item in index:
        score = sum(
            weight * item["vector"].get(term, 0.0)
            for term, weight in query_vector.items()
        )
        if score > 0:
            ranked.append((score, item["text"]))

    ranked.sort(key=lambda pair: pair[0], reverse=True)
    return [
        {"score": round(score, 4), "text": text}
        for score, text in ranked[:top_k]
    ]


def run_rag_retrieval(topic, user_comment, doer_comment, methodology, file_context):
    """
    RAG stages:
      1. Ingest the uploaded data and user-provided context.
      2. Chunk the source into overlapping passages.
      3. Build an in-memory TF-IDF vector index.
      4. Retrieve top-k passages using cosine similarity.
      5. Return source-grounded context for the single generation call.
    """
    source_parts = []

    if file_context.strip():
        source_parts.append("UPLOADED SOURCE DATA\n" + file_context)

    if topic.strip():
        source_parts.append("USER PROBLEM / TOPIC\n" + topic)

    if user_comment.strip():
        source_parts.append("USER COMMENTS\n" + user_comment)

    if doer_comment.strip():
        source_parts.append("DOER / STAKEHOLDER COMMENTS\n" + doer_comment)

    source_text = "\n\n".join(source_parts)
    index = build_tfidf_index(source_text)

    retrieval_query = "\n".join([
        topic,
        user_comment,
        doer_comment,
        methodology,
        "root cause evidence constraints impact corrective action business risk"
    ])

    retrieved = retrieve_relevant_chunks(retrieval_query, index, top_k=7)

    if retrieved:
        context = "\n\n".join(
            f"[Retrieved passage {i} | relevance score {item['score']}]\n"
            f"{item['text']}"
            for i, item in enumerate(retrieved, start=1)
        )
    else:
        context = (
            "No separate source passages matched the retrieval query. "
            "Use the supplied problem statement and comments only; clearly "
            "identify any information that is missing."
        )

    return {
        "context": context,
        "chunk_count": len(index),
        "retrieved_count": len(retrieved),
        "retrieved": retrieved
    }


# ------------------------
# PROMPT BUILDER — SINGLE COMPLETE REPORT
# ------------------------
def build_prompt(
    topic, context, user_comment, doer_comment, user_priority,
    methodology, rag_context, source_filename=""
):
    doer_priority = 100 - user_priority
    return f"""
You are Arjit's Theory, an evidence-led problem-solving and decision
intelligence engine. Produce ONE integrated report within the 3,500-token
response budget. Be concise, specific and complete. Keep all 12 numbered
sections. Use compact tables and avoid repetition.

SUBJECT: {topic}
METHOD: {methodology}
REQUESTER VIEW: {user_comment or "Not provided"}
DOER VIEW: {doer_comment or "Not provided"}
PERSPECTIVE WEIGHTS: Requester {user_priority}% | Doer {doer_priority}%
UPLOADED FILE: {source_filename or "None"}
USER CONTEXT: {context or "None supplied"}

RETRIEVED SOURCE EVIDENCE:
{rag_context}

REPORT — RETAIN ALL 12 SECTIONS

1. EXECUTIVE DECISION BRIEF
Problem, business significance, key evidence, principal causes, recommended
direction and expected impact. Distinguish facts from inference.

2. PROBLEM REGISTER — 100% VIEW
Rank material problems in a compact table: problem, evidence, severity,
priority, estimated share (%), confidence and validation needed. Shares must
total exactly 100% when allocated. Mark unsupported allocations provisional,
never measured facts.

3. SELECTED METHODOLOGY
Apply ONLY {methodology}. Show causal logic, evidence and gaps. For 5 Whys,
show the linked why-chain; for Fishbone, group causes under relevant categories and others.

4. ROOT CAUSE AND CONTRIBUTION
Table: cause, evidence, contribution (%), confidence, consequence and corrective
lever. Avoid double counting. State whether shares are measured or estimated.

5. RECOMMENDATIONS AND OPTIONS
Rank practical actions by impact, feasibility, cost, time-to-value, risk and
dependencies. State the preferred option, alternatives and trade-offs. Quantify
only where evidence permits; otherwise give a formula or data requirement.

6. RESPONSE TO EACH PRIORITY PROBLEM
Address every problem in section 2: cause, propagation, affected area,
containment, corrective action, prevention, owner, timing, acceptance KPI and
residual risk. Keep each response proportionate to its importance.

7. IMPACT ASSESSMENT
Cover relevant financial, customer, operational, quality, productivity,
delivery, people, technology, regulatory/safety and strategic effects. Give
baseline, target, formula, horizon and confidence where available. Do not invent
values.

8. FIVE REAL-WORLD CASE STUDIES
Give exactly five identifiable organisations/programmes relevant to the issue.
For each: problem, intervention, known outcome, lesson and relevance. Do not
invent figures, dates or citations; label unverified quantitative impact.

9. IMPLEMENTATION ROADMAP
Immediate (0–30), near-term (31–60), medium-term (61–90) and longer-term:
action, owner, deliverable, dependency, KPI and decision gate.

10. KPI AND CONTROL SYSTEM
Define leading/lagging KPIs with formula, source, cadence, owner, target-setting
method and escalation trigger. Include a feedback loop.

11. RISKS, ASSUMPTIONS AND EVIDENCE GAPS
List material risks, assumptions, confidence, mitigation and missing evidence
needed to validate estimates.

12. FINAL DECISION REGISTER
Decisions needed now, recommended choice, rationale, accountable role and
urgency. End with the single highest-priority next action.

CHART DATA — MACHINE-READABLE
At the end, provide these two optional datasets using exactly the markers below.
Use one cause per line as "Cause name: 25%". Include only percentages already
shown in sections 2 and 4. Each dataset must total 100%; if defensible shares
are unavailable, write "UNAVAILABLE" between its markers. Never fabricate.

[PROBLEM_ALLOCATION]
Cause name: 25%
[/PROBLEM_ALLOCATION]
[ROOT_CAUSE_CONTRIBUTION]
Cause name: 25%
[/ROOT_CAUSE_CONTRIBUTION]

QUALITY RULES
- Keep all 12 sections, concise but sufficiently detailed for decisions.
- Every priority problem must have a corresponding response and KPI.
- Separate source evidence, case-study knowledge, inference and assumptions.
- Cite uploaded evidence as [Retrieved passage 1], etc.
- Never fabricate data, citations, benchmarks, savings or outcomes.
- No model names, routing details or technical orchestration in the report.
"""


# ------------------------
# SINGLE ENGINE / SINGLE RESPONSE
# ------------------------
def flashmind_engine(prompt):
    """
    Try configured backend models sequentially.
    Each attempt uses the same complete prompt. The first valid response is
    returned; later models are used only if an earlier request fails.
    """
    if not OPENROUTER_KEY:
        raise RuntimeError(
            "OPENROUTER_KEY is missing. Add it to Streamlit secrets."
        )

    headers = {
        "Authorization": f"Bearer {OPENROUTER_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://harmony-business-ai.xyz",
        "X-Title": "Flashmind Analyzer"
    }

    # First configured model is primary; remaining models are automatic fallbacks.
    model_sequence = list(MODEL_OPTIONS)
    failures = []

    for model_name in model_sequence:
        payload = {
            "model": model_name,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a rigorous, evidence-led analyst. Produce one "
                        "complete, concise 12 mandatory points report. Return one final response."
                    )
                },
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 3500,
            "temperature": 0.25
        }

        try:
            response = session.post(
                OPENROUTER_URL,
                headers=headers,
                json=payload,
                timeout=180
            )
            response.raise_for_status()

            data = response.json()
            choices = data.get("choices", [])
            if not choices:
                raise RuntimeError(
                    f"No choices returned: {data.get('error', data)}"
                )

            content = choices[0].get("message", {}).get("content", "")
            if isinstance(content, list):
                content = "\\n".join(
                    part.get("text", "")
                    for part in content
                    if isinstance(part, dict)
                )

            content = str(content).strip()
            if not content:
                raise RuntimeError("The model returned an empty response.")

            return content, model_name, failures

        except Exception as exc:
            failures.append(f"{model_name}: {str(exc)[:500]}")

    raise RuntimeError(
        "All configured models failed. " + " | ".join(failures)
    )


# ------------------------
# CHART EXTRACTION
# ------------------------
def extract_chart_dataset(report_text, dataset_name):
    """Read only the explicit chart dataset supplied at the end of the report."""
    pattern = rf"\[{re.escape(dataset_name)}\](.*?)\[/{re.escape(dataset_name)}\]"
    match = re.search(pattern, str(report_text), flags=re.IGNORECASE | re.DOTALL)
    if not match:
        return []
    body = match.group(1).strip()
    if not body or "UNAVAILABLE" in body.upper():
        return []

    rows = []
    for line in body.splitlines():
        line = line.strip().lstrip("-*• ").strip()
        item = re.match(r"(.+?)\s*:\s*(\d+(?:\.\d+)?)\s*%", line)
        if item:
            label, value = item.group(1).strip(), float(item.group(2))
            if label and 0 <= value <= 100:
                rows.append((label, value))

    if len(rows) < 2 or not math.isclose(sum(v for _, v in rows), 100.0, abs_tol=0.6):
        return []
    return rows


def render_one_chart(title, rows, chart_mode):
    if not rows:
        st.caption(f"{title}: no complete, validated 100% allocation was supplied.")
        return

    labels = [name for name, _ in rows]
    values = [value for _, value in rows]
    if chart_mode in ("Bar graph", "Both"):
        fig, ax = plt.subplots(figsize=(9, max(3.5, len(rows) * 0.48)), constrained_layout=True)
        ax.barh(labels[::-1], values[::-1])
        ax.set_xlabel("Contribution (%)")
        ax.set_xlim(0, max(100, max(values) * 1.08))
        ax.set_title(title + " — Bar graph")
        ax.grid(axis="x", alpha=0.25)
        st.pyplot(fig, use_container_width=True)
        plt.close(fig)

    if chart_mode in ("Pie chart", "Both"):
        fig, ax = plt.subplots(figsize=(8, 5), constrained_layout=True)
        ax.pie(values, labels=labels, autopct="%1.1f%%", startangle=90,
               textprops={"fontsize": 9})
        ax.set_title(title + " — Pie chart")
        ax.axis("equal")
        st.pyplot(fig, use_container_width=True)
        plt.close(fig)


def render_charts(report_text, chart_mode="Both"):
    st.markdown("### 📊 Analysis charts")
    st.caption(
        "Charts use only percentages explicitly provided in the report. "
        "Provisional allocations remain estimates, not measured facts."
    )
    problem_rows = extract_chart_dataset(report_text, "PROBLEM_ALLOCATION")
    cause_rows = extract_chart_dataset(report_text, "ROOT_CAUSE_CONTRIBUTION")

    if not problem_rows and not cause_rows:
        st.info("Charts appear when the report contains complete, validated percentage allocations.")
        return
    if problem_rows:
        st.markdown("**Problem allocation — Section 2**")
        render_one_chart("Problem allocation", problem_rows, chart_mode)
    if cause_rows:
        st.markdown("**Root-cause contribution — Section 4**")
        render_one_chart("Root-cause contribution", cause_rows, chart_mode)


# ------------------------
# UI CONFIG
# ------------------------
st.set_page_config(
    page_title="Flashmind Analyzer",
    page_icon="⚡",
    layout="wide"
)

# ------------------------
# USER LOGIN — SECRET-BASED ACCESS GATE
# ------------------------
if "user_authenticated" not in st.session_state:
    st.session_state["user_authenticated"] = False

if not USER_PASSWORD:
    st.error("Login is not configured. Add USER_PASSWORD to Streamlit secrets.")
    st.stop()

if not st.session_state["user_authenticated"]:
    st.markdown(
        "<div style='text-align:center;font-size:28px;font-weight:700;'>"
        "⚡ Flashmind Analyzer</div>"
        "<div style='text-align:center;color:#64748b;margin-bottom:24px;'>"
        "Arjit's Theory · Secure Login</div>",
        unsafe_allow_html=True
    )
    with st.form("flashmind_user_login", clear_on_submit=True):
        entered_password = st.text_input("User Password", type="password")
        login_submitted = st.form_submit_button(
            "Login", type="primary", use_container_width=True
        )

    if login_submitted:
        if hmac.compare_digest(entered_password, USER_PASSWORD):
            st.session_state["user_authenticated"] = True
            st.rerun()
        else:
            st.error("Incorrect password. Please try again.")
    st.stop()

with st.sidebar:
    if st.button("Log out", use_container_width=True):
        st.session_state["user_authenticated"] = False
        st.rerun()

st.markdown("""
<style>
.main-title {
    text-align: center;
    font-size: 30px;
    font-weight: 700;
    margin-bottom: 8px;
}
.sub-title {
    text-align: center;
    color: #64748b;
    margin-bottom: 24px;
}
.stTextInput input, .stTextArea textarea {
    border-radius: 10px !important;
}
div[data-testid="stSlider"] {
    padding-top: 0.35rem;
}
.stMarkdown, .stMarkdown p, .stMarkdown li {
    font-family: "Segoe UI", Arial, sans-serif !important;
    font-size: 15px !important;
    line-height: 1.58 !important;
}
.stMarkdown h1, .stMarkdown h2, .stMarkdown h3 {
    font-family: "Segoe UI", Arial, sans-serif !important;
    line-height: 1.3 !important;
    margin-top: 1.1rem !important;
    margin-bottom: 0.55rem !important;
}
.stMarkdown table {
    width: 100% !important;
    border-collapse: collapse !important;
    font-size: 13px !important;
}
.stMarkdown th {
    font-weight: 700 !important;
    text-align: left !important;
}
.stMarkdown th, .stMarkdown td {
    padding: 8px 10px !important;
    border: 1px solid rgba(128,128,128,.28) !important;
    vertical-align: top !important;
}
</style>
""", unsafe_allow_html=True)

st.markdown(
    "<div class='main-title'>⚡ Flashmind Analyzer</div>"
    "<div class='sub-title'>Arjit's Theory · Problem Solving with RAG-Optimized Processing</div>",
    unsafe_allow_html=True
)


# ------------------------
# ADMIN PANEL — RETAINED
# ------------------------
lock_data = load_lock_data()

with st.sidebar:
    st.markdown("### 🔐 Admin Panel")
    pwd = st.text_input("Admin Password", type="password")

    if ADMIN_PASSWORD and pwd == ADMIN_PASSWORD:
        st.success("Admin Access")

        if lock_data:
            for sid, val in lock_data.items():
                st.write(f"{sid} | {val.get('timestamp', 'Unknown')}")
        else:
            st.caption("No registered locks found.")

        target = st.text_input("System ID to unlock")
        if st.button("Unlock User"):
            try:
                unlock(target.strip(), lock_data)
                st.success("Unlock request completed.")
            except Exception as exc:
                st.error(f"Unlock failed: {exc}")

        if st.button("Clear All Locks"):
            try:
                save_lock_data({})
                lock_data = {}
                st.success("All locks cleared.")
            except Exception as exc:
                st.error(f"Could not clear locks: {exc}")
    elif pwd and ADMIN_PASSWORD:
        st.error("Invalid admin password.")


# ------------------------
# MAIN INPUT UI
# ------------------------
topic = st.text_input(
    "Analysis Topic / Problem Statement",
    placeholder="Describe the business, operational, manufacturing or strategic problem..."
)

uploaded_file = st.file_uploader(
    "Attach CSV or Excel data for RAG retrieval (optional)",
    type=["csv", "xlsx"],
    help="All CSV rows or all Excel sheets are extracted, chunked and searched for relevant evidence."
)

file_context = ""
source_filename = ""

if uploaded_file is not None:
    source_filename = uploaded_file.name
    try:
        file_context = extract_uploaded_data(uploaded_file)
        st.success(
            f"Source loaded: {uploaded_file.name} "
            f"({len(file_context):,} characters extracted)."
        )
    except Exception as exc:
        st.error(str(exc))


st.markdown("### 👥 User and Doer Perspectives")
user_col, doer_col = st.columns(2)

with user_col:
    user_comment = st.text_area(
        "User / Requester Comments",
        placeholder="Objectives, expectations, business priorities, desired outcomes, constraints...",
        height=125,
        key="user_comments"
    )

with doer_col:
    doer_comment = st.text_area(
        "Doer / Implementer Comments",
        placeholder="Ground realities, execution challenges, resource limits, process constraints...",
        height=125,
        key="doer_comments"
    )

st.markdown("### ⚖️ Perspective Relevance")
user_priority = st.slider(
    "User Priority (%)  ↔  Doer Priority (%)",
    min_value=0,
    max_value=100,
    value=50,
    step=5,
    help="The doer share is calculated automatically as 100% minus the user share."
)
doer_priority = 100 - user_priority

priority_col1, priority_col2 = st.columns(2)
with priority_col1:
    st.metric("User / Requester Weight", f"{user_priority}%")
with priority_col2:
    st.metric("Doer / Implementer Weight", f"{doer_priority}%")


# ------------------------
# PROBLEM-SOLVING METHOD
# ------------------------
with st.sidebar:
    st.markdown("### 🧩 Problem-Solving Method")
    methodology = st.selectbox(
        "Select methodology",
        ["5 Whys", "Fishbone (Ishikawa)", "SWOT", "DMAIC", "BCG Matrix", "Porter's Five Forces", "Iceberg Model", "Pareto (80/20)", "User-defined",],
        index=0,
        help="Choose one method for this analysis."
    )
    st.markdown("### 📊 Chart display")
    chart_mode = st.selectbox(
        "Chart format",
        ["Bar graph", "Pie chart", "Both"],
        index=2,
        help="Charts appear only when a complete 100% allocation is supplied."
    )


# ------------------------
# ENGINE IDENTITY — BACKEND MODEL ROUTING IS HIDDEN
# ------------------------
with st.sidebar:
    st.markdown("### 🧠 Analysis Engine")
    st.info("Arjit's Theory")
    st.caption("Problem-solving with RAG-optimized processing")


# ------------------------
# RUN ANALYSIS
# ------------------------
if st.button("⚡ Generate Analysis", type="primary", use_container_width=True):
    if not topic.strip():
        st.warning("Please enter an analysis topic or problem statement.")
        st.stop()

    if not OPENROUTER_KEY:
        st.error("OPENROUTER_KEY is not configured in Streamlit secrets.")
        st.stop()

    try:
        rag_result = run_rag_retrieval(
            topic=topic,
            user_comment=user_comment,
            doer_comment=doer_comment,
            methodology=methodology,
            file_context=file_context
        )
    except Exception:
        st.error("The analysis could not be prepared. Please check the uploaded data and try again.")
        st.stop()

    prompt = build_prompt(
        topic=topic,
        context=file_context,
        user_comment=user_comment,
        doer_comment=doer_comment,
        user_priority=user_priority,
        methodology=methodology,
        rag_context=rag_result["context"],
        source_filename=source_filename
    )

    started_at = time.time()

    with st.spinner("Generating Arjit's Theory RAG-Optimized Analysis..."):
        try:
            result, _backend_model, _fallback_errors = flashmind_engine(prompt)
        except Exception:
            st.error(
                "Analysis could not be completed. Please check the OpenRouter API "
                "key and confirm that at least one configured model is available."
            )
            st.stop()

    duration = round(time.time() - started_at, 2)

    st.session_state["flashmind_result"] = result
    st.session_state["flashmind_topic"] = topic
    st.session_state["flashmind_engine_name"] = "Arjit's Theory"
    st.session_state["flashmind_chart_mode"] = chart_mode

    st.markdown("---")
    st.subheader("🧠 Arjit's Theory — Problem Solving with RAG-Optimized Processing")
    st.markdown(result)
    render_charts(result, chart_mode)

    # Do not expose fallback attempts or backend routing diagnostics in the UI.
    st.caption(f"Analysis completed in {duration} seconds")


    st.download_button(
        "⬇️ Download Complete Analysis",
        data=result.encode("utf-8"),
        file_name="flashmind_analysis_report.md",
        mime="text/markdown",
        use_container_width=True
    )


# ------------------------
# SHOW LAST RESULT AFTER STREAMLIT RERUNS
# ------------------------
elif st.session_state.get("flashmind_result"):
    st.markdown("---")
    st.subheader("🧠 Arjit's Theory — Problem Solving with RAG-Optimized Processing")
    st.markdown(st.session_state["flashmind_result"])
    render_charts(
        st.session_state["flashmind_result"],
        st.session_state.get("flashmind_chart_mode", "Both")
    )
    st.download_button(
        "⬇️ Download Complete Analysis",
        data=st.session_state["flashmind_result"].encode("utf-8"),
        file_name="flashmind_analysis_report.md",
        mime="text/markdown",
        use_container_width=True,
        key="download_latest_report"
    )


# ------------------------
# COMPLIANCE & GOVERNANCE
# ------------------------
with st.expander("📊 Technology, Data Handling & Governance"):
    st.markdown("""
- **Access control:** A user password is read from Streamlit secrets; login is required before the application is shown. Logout ends the current session.\n- **Backend model resilience:** Multiple configured models are attempted sequentially in the backend. Model selection and fallback diagnostics are not exposed to users; only Arjit's Theory is displayed.
- **RAG retrieval:** Uploaded data is processed in application memory, split
  into overlapping passages, indexed with TF-IDF vectors and ranked using
  cosine similarity before being added to the model prompt.
- **Source grounding:** Retrieved passages are labelled so the report can
  refer back to the supplied material.
- **No separate summarizer:** There is no second model call to rewrite or
  consolidate the first response.
- **Data transmission:** The retrieved context and prompt are sent to the
  configured OpenRouter model endpoint. Do not upload confidential or
  regulated information unless your organization's data-processing
  requirements permit that transfer.
- **Verification:** AI-generated analysis may contain errors. Validate
  critical calculations, external benchmarks and operational decisions.
""")

st.markdown("""
<hr>
<div style="text-align:center;font-size:13px;color:gray;">
    © 2025 Flashmind Systems. All Rights Reserved.<br>
    Flashmind Analyzer can make mistakes. Validate critical outputs.
</div>
""", unsafe_allow_html=True)
