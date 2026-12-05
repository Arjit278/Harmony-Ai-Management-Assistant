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

# Model catalogue is kept directly in this script — no model list in secrets.
# The user selects ONE model in the sidebar for each analysis.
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
    topic,
    context,
    user_comment,
    doer_comment,
    user_priority,
    methodology,
    rag_context,
    source_filename=""
):
    doer_priority = 100 - user_priority

    return f"""
You are Arjit's Theory: a rigorous, multidisciplinary problem-solving and
business decision intelligence method. Produce ONE integrated, detailed,
decision-ready report. Never mention model routing or technical orchestration.

SUBJECT
{topic}

SELECTED METHOD
{methodology}

REQUESTER VIEW
{user_comment or "Not provided"}

IMPLEMENTER / DOER VIEW
{doer_comment or "Not provided"}

PERSPECTIVE WEIGHTS
Requester {user_priority}% | Doer {doer_priority}%

UPLOADED SOURCE
{source_filename or "No file uploaded"}

USER CONTEXT
{context or "No additional context supplied."}

RAG-RETRIEVED EVIDENCE
Treat these passages as primary evidence. Reference them as [Retrieved passage 1],
[Retrieved passage 2], etc. Never invent source content.
{rag_context}

MANDATORY REPORT STRUCTURE

1. EXECUTIVE DECISION BRIEF
State the problem, business significance, key findings, most material root causes,
recommended direction and expected impact. Separate evidence from inference.

2. PROBLEM REGISTER — COMPLETE 100% VIEW
Create a ranked table of the material problem areas. Include: problem, mechanism,
evidence, severity, likelihood, priority score, estimated share of total problem
burden (%), confidence and what would validate it. Where evidence is incomplete,
label allocations as provisional hypotheses, not measured facts. If a percentage
distribution is used, make the shares add to exactly 100% and explain the allocation
basis. Do not claim statistical certainty without data.

3. SELECTED METHODOLOGY
Apply {methodology} rigorously and specifically as per selected one display that only strictly:
 
Show the analysis, evidence, causal links and gaps. Do not apply both unless selected.

4. ROOT CAUSE AND CONTRIBUTION
Provide a table with cause, direct/indirect evidence, contribution share, confidence,
business consequence and corrective lever. Avoid double counting. Explain whether
shares are measured, model-estimated or provisional. Graphs and Pie-charts with proper display of name & % of problems. 


5. RECOMMENDATIONS AND OPTIONS
Rank recommendations by impact, feasibility, cost, time-to-value, risk and dependency.
Include a recommended option, credible alternatives, rejected trade-offs and
conditions that would change the decision. Quantify expected benefits only when
supported; otherwise give formulas and data needed. 

6. DETAILED RESPONSE TO EACH PRIORITY PROBLEM
For every item in the Problem Register, explain: why it occurs, how it propagates,
who/what is affected, immediate containment, corrective solution, systemic prevention,
owner, timeline, resources, measurable acceptance criteria and residual risk.
Do not leave a listed problem without a corresponding response.

7. IMPACT ASSESSMENT
Assess financial, customer, operational, quality, productivity, delivery, people,
technology, regulatory/safety and strategic impact where relevant. Include baseline,
target, calculation/formula, time horizon, confidence and assumptions. Do not fabricate
currency amounts, percentages or performance improvements.

8.5 REAL-WORLD EXAMPLES AND CASE STUDIES
Provide exactly 5-10 concise but substantive real-world examples relevant to the
subject or its closest transferable domains. Use identifiable organisations,
programmes or documented events where confidently known. For each include:
organisation/case, problem, intervention, reported or defensibly described outcome,
transferable lesson and relevance to this analysis. Distinguish documented outcomes
from qualitative lessons. Never invent exact impact figures, dates or citations.
If a case's numerical impact cannot be verified from available knowledge, say
"quantitative impact not established here" rather than fabricate it. Include a
mix of directly relevant and cross-industry analogues and explain transfer limits.

9. IMPLEMENTATION ROADMAP
Immediate (0–30 days), near-term (31–60), medium-term (61–90) and longer-term actions.
Show owner, deliverable, dependencies, resources, KPI and decision gate. Graphs and Pie-charts

10. KPI AND CONTROL SYSTEM
Define leading/lagging indicators, formulas, data source, cadence, owner, target-setting
method and escalation trigger. Include feedback loops to verify sustained improvement.

11. RISK, ASSUMPTIONS AND EVIDENCE GAPS
List delivery risks, unintended consequences, confidence, mitigation and the missing
data required to turn provisional estimates into measured results.

12. FINAL DECISION REGISTER
List decisions required now, recommended choice, rationale, accountable role and
urgency. End with the single highest-priority next action.

QUALITY RULES
- Detailed, structured, executive-ready; use clear headings, compact readable tables
  and numbered recommendations.
- Quantify the problem register to a 100% allocation where defensible; label
  provisional allocations explicitly and never disguise estimates as facts.
- Address every problem with a corresponding recommendation and impact assessment.
- Exactly 5 case examples; factual integrity is more important than invented precision.
- No fabricated citations, data, benchmark, dates, savings or outcomes.
- complete report with above 12 points in concise or detailed formatr. but complete 12 points displayed.
- Explicitly distinguish source evidence, known real-world examples, inference and
  assumptions. Cite uploaded evidence with passage labels.
- No model names or backend details. One complete final report only.
"""




# ------------------------
# SINGLE ENGINE / SINGLE RESPONSE
# ------------------------
def flashmind_engine(prompt):
    """
    Try the selected model first, then the remaining in-code models in order.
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

    # Selected model is primary; all other in-code models are automatic fallbacks.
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
def extract_chart_data(text):
    """Extract contribution percentages only from the root-cause table."""
    rows = []
    in_table = False
    for line in str(text).splitlines():
        low = line.lower()
        if "root-cause and contribution analysis" in low or "root cause and contribution analysis" in low:
            in_table = True
            continue
        if not in_table:
            continue
        if "|" not in line:
            if rows and line.strip():
                break
            continue

        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        joined = " ".join(cells).lower()
        if "cause" in joined and ("contribution" in joined or "estimated" in joined):
            continue
        if all(re.fullmatch(r":?-{2,}:?", cell or "-") for cell in cells):
            continue
        if len(cells) >= 3 and cells[0]:
            match = re.search(r"(\d+(?:\.\d+)?)\s*%", " ".join(cells[1:]))
            if match:
                value = float(match.group(1))
                if 0 <= value <= 100:
                    rows.append((cells[0], value))
        elif rows:
            break

    deduped = {}
    for label, value in rows:
        deduped[label] = value
    return list(deduped.items())[:8]


def render_charts(text):
    chart_data = extract_chart_data(text)
    if not chart_data:
        return

    df = pd.DataFrame(chart_data, columns=["Cause", "Estimated contribution (%)"])
    st.markdown("### 📊 Root-Cause Contribution")
    st.caption("Visualisation of percentages explicitly stated in the report; estimates are not measured facts.")

    st.bar_chart(
        df.set_index("Cause"),
        use_container_width=True
    )

    if len(chart_data) >= 2:
        fig, ax = plt.subplots(figsize=(8, 5), constrained_layout=True)
        ax.pie(
            df["Estimated contribution (%)"],
            labels=df["Cause"],
            autopct="%1.1f%%",
            startangle=90,
            textprops={"fontsize": 9}
        )
        ax.set_title("Estimated contribution by cause", fontsize=12, pad=14)
        ax.axis("equal")
        st.pyplot(fig, use_container_width=True)
        plt.close(fig)


# ------------------------
# UI CONFIG
# ------------------------
st.set_page_config(
    page_title="Flashmind Analyzer",
    page_icon="⚡",
    layout="wide"
)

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
st.markdown("### 🧩 Problem-Solving Methodology")
methodology_options = [
    "5 Whys",
    "Fishbone (Ishikawa)",
    "SWOT",
    "DMAIC",
    "BCG Matrix",
    "Porter's Five Forces",
    "Iceberg Model",
    "Pareto (80/20)",
    "User-defined"
]

with st.sidebar:
    st.markdown("### 🧩 Problem-Solving Method")
    methodology = st.selectbox(
        "Select methodology",
        ["5 Whys", "Fishbone (Ishikawa)", "SWOT", "DMAIC", "BCG Matrix", "Porter's Five Forces", "Iceberg Model", "Pareto (80/20)", "User-defined"],
        index=0,
        help="Choose the problem-solving framework for this analysis."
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

    st.markdown("---")
    st.subheader("🧠 Arjit's Theory — Problem Solving with RAG-Optimized Processing")
    st.markdown(result)
    render_charts(result)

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

    render_charts(st.session_state["flashmind_result"])
        chart_data = extract_chart_data(result)
    
    if chart_data:
    
        df = pd.DataFrame(chart_data, columns=["Cause", "Percent"])
    
        st.subheader("📊 Bar Chart")
        st.bar_chart(df.set_index("Cause"))
    
        st.subheader("🥧 Pie Chart")
    
        fig, ax = plt.subplots(figsize=(7,7))
    
        df.set_index("Cause").plot.pie(
            y="Percent",
            autopct='%1.1f%%',
            ax=ax
        )
    
        ax.set_ylabel("")
    
        st.pyplot(fig)
     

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
- **Backend model resilience:** Multiple configured models are attempted sequentially in the backend. Model selection and fallback diagnostics are not exposed to users; only Arjit's Theory is displayed.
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
