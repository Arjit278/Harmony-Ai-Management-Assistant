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
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "baidu/ernie-5.5-flash-preview:free",
    "nvidia/nemotron-3.5-super-vl:free",
    "perplexity/pplx-decider-v1.3:free",
    "openai/gpt-oss-20b",
    "google/gemini-3.1-flash-lite",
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
You are Flashmind Analyzer, a senior cross-functional business, engineering,
operations and strategy analyst. Produce ONE detailed, integrated report.
Do not produce multiple model analyses, alternative summaries, or a second
synthesis. The response itself must be the single final report.

ANALYSIS SUBJECT
{topic}

SELECTED PROBLEM-SOLVING METHODOLOGY
{methodology}

USER / REQUESTER INPUT
{user_comment or "Not provided"}

DOER / IMPLEMENTER / STAKEHOLDER INPUT
{doer_comment or "Not provided"}

PERSPECTIVE WEIGHTING
User priority: {user_priority}%
Doer priority: {doer_priority}%

UPLOADED SOURCE
{source_filename or "No file uploaded"}

PRIMARY USER CONTEXT
{context or "No additional context supplied."}

RETRIEVED RAG EVIDENCE
The following passages were retrieved from the supplied source material.
Use them as the primary evidence base. Cite them in the report as
[Retrieved passage 1], [Retrieved passage 2], etc. Do not invent quotations,
data, measurements, citations, or facts absent from the source.

{rag_context}

MANDATORY ANALYSIS REQUIREMENTS

1. EXECUTIVE SUMMARY
   - One concise but substantive executive summary.
   - State the core problem, strongest evidence, principal causes, and
     highest-priority action.
   - Do not create another summary elsewhere.

2. PROBLEM DEFINITION AND SCOPE
   - Define the problem, affected process/function, boundaries and assumptions.
   - Separate observed facts from hypotheses and missing information.

3. METHODOLOGY-LED ANALYSIS
   Apply the selected methodology explicitly and correctly:
   - 5 Whys: show the causal chain through five levels, without forcing
     unsupported causes.
   - Fishbone (Ishikawa): organize causes under relevant categories such as
     Man, Machine, Method, Material, Measurement, Mother Nature / Environment
     (adapt categories to the case).
   - SWOT: strengths, weaknesses, opportunities and threats, followed by
     strategic implications.
   - DMAIC: Define, Measure, Analyze, Improve and Control.
   - BCG Matrix: classify relevant business units/products only when data
     supports market growth and relative market share; otherwise state gaps.
   - Porter's Five Forces: assess rivalry, entrants, substitutes, buyer power
     and supplier power with evidence and explicit assumptions.
   - Iceberg Model: distinguish events, patterns, structures and mental models.
   - Pareto (80/20): identify concentration of causes only when evidence
     supports the distribution; do not manufacture an 80/20 split.
   - User-defined: select and explain the most suitable analytical structure.

4. ROOT-CAUSE AND CONTRIBUTION ANALYSIS
   - Identify primary causes, contributing causes and symptoms.
   - Provide a table with Cause, Evidence, Estimated Contribution (%),
     Confidence, and Corrective Action.
   - If percentages are estimates, label them as estimates and explain the
     basis. Do not present invented percentages as measured facts.
   - If a defensible allocation is not possible, state that and provide
     qualitative prioritization instead of false precision.

5. USER VS DOER PERSPECTIVES
   - Analyze the requester's objectives and constraints separately from the
     implementer's operational realities.
   - Apply the specified {user_priority}% / {doer_priority}% weighting.
   - Identify alignment, conflict, trade-offs, dependencies and decisions
     requiring agreement.

6. DETAILED TECHNICAL / OPERATIONAL EXPLANATION
   - Where relevant, use physics, chemistry, materials science, process
     engineering, quality, maintenance, supply chain, finance, marketing,
     HR or organizational logic.
   - Explain mechanisms and causal links, not just labels.
   - Do not force technical explanations where they do not apply.

7. SOLUTIONS AND IMPLEMENTATION PLAN
   - Immediate containment actions.
   - Corrective actions addressing root causes.
   - Preventive/systemic actions.
   - Owner/role, sequence, indicative timeline, resources, dependencies and
     measurable acceptance criteria.
   - Include a practical 30/60/90-day roadmap when appropriate.

8. BUSINESS IMPACT AND RISK
   - Explain likely effects on cost, revenue, quality, delivery, productivity,
     customer experience, compliance, safety and strategic performance
     where relevant.
   - Quantify only where source data supports calculation.
   - Distinguish measured values, estimates and assumptions.

9. KPI / CONTROL PLAN
   - Define leading and lagging indicators, formulas where possible,
     measurement frequency, accountable role and escalation threshold.
   - Explain how effectiveness will be verified and recurrence prevented.

10. EVIDENCE, LIMITATIONS AND REFERENCES
   - Cite retrieved passages using their passage labels.
   - Clearly state what the uploaded data does and does not establish.
   - Do not invent external case studies, industry benchmarks, websites,
     legal requirements or current-year facts.
   - If external verification is unavailable, label examples and benchmarks
     as items requiring validation.

11. FINAL DECISION REGISTER
   - List the decisions required, recommended decision, rationale,
     accountable role and urgency.

OUTPUT STYLE
- Detailed, professional, executive-ready and technically grounded.
- Use clear numbered headings, tables and concise paragraphs.
- No model names, no multi-model labels, no meta commentary.
- Return one integrated report only.
"""


# ------------------------
# SINGLE ENGINE / SINGLE RESPONSE
# ------------------------
def flashmind_engine(prompt, selected_model):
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
    model_sequence = [selected_model] + [
        model for model in MODEL_OPTIONS if model != selected_model
    ]
    failures = []

    for model_name in model_sequence:
        payload = {
            "model": model_name,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a rigorous, evidence-led analyst. Produce one "
                        "complete, detailed report. Return one final response."
                    )
                },
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 6000,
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
    """
    Read a markdown table with cause labels and percentage values.
    Avoids interpreting arbitrary percentages elsewhere in the report.
    """
    data = []
    for line in str(text).splitlines():
        if "|" not in line:
            continue

        parts = [part.strip() for part in line.strip().strip("|").split("|")]
        if len(parts) < 3:
            continue

        normalized = " ".join(parts).lower()
        if "cause" in normalized and (
            "contribution" in normalized or "percent" in normalized
        ):
            continue
        if all(re.fullmatch(r":?-{2,}:?", p or "-") for p in parts):
            continue

        label = parts[0]
        percent_match = re.search(r"(-?\d+(?:\.\d+)?)\s*%", " ".join(parts[1:]))
        if percent_match and label:
            try:
                value = float(percent_match.group(1))
                if 0 <= value <= 100:
                    data.append((label, value))
            except ValueError:
                pass

    # Keep first occurrence of each label.
    deduped = {}
    for label, value in data:
        deduped[label] = value
    return list(deduped.items())[:12]


def render_charts(text):
    chart_data = extract_chart_data(text)
    if not chart_data:
        return

    df = pd.DataFrame(chart_data, columns=["Cause", "Contribution (%)"])
    st.subheader("📊 Root-Cause Contribution")
    st.bar_chart(df.set_index("Cause"))

    if len(chart_data) >= 2:
        fig, ax = plt.subplots(figsize=(7, 6))
        ax.pie(
            df["Contribution (%)"],
            labels=df["Cause"],
            autopct="%1.1f%%",
            startangle=90
        )
        ax.axis("equal")
        st.pyplot(fig)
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
</style>
""", unsafe_allow_html=True)

st.markdown(
    "<div class='main-title'>⚡ Flashmind Analyzer</div>"
    "<div class='sub-title'>Evidence-led problem solving and business analysis</div>",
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

methodology = st.selectbox(
    "Select the method for this analysis",
    methodology_options,
    index=0
)

if methodology == "User-defined":
    custom_method = st.text_input(
        "Specify your methodology",
        placeholder="Enter the analytical framework or method..."
    )
    if custom_method.strip():
        methodology = f"User-defined: {custom_method.strip()}"


# ------------------------
# ENGINE STATUS — ONE ENGINE ONLY
# ------------------------
with st.sidebar:
    st.markdown("### 🧠 Analysis Engine")
    selected_model = st.selectbox(
        "Select one model for this analysis",
        options=MODEL_OPTIONS,
        index=MODEL_OPTIONS.index(DEFAULT_MODEL),
        help=(
            "The selected model is tried first. If it fails or returns no usable "
            "answer, the remaining models are tried automatically in sequence."
        ),
    )
    st.info(f"Selected engine: {selected_model}")
    st.caption(
        "Multi-model routing: selected primary model followed by automatic "
        "fallback models. The first successful model supplies the report."
    )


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

    with st.spinner("Flashmind is generating one detailed report..."):
        try:
            result = flashmind_engine(prompt, selected_model)
        except requests.HTTPError as exc:
            response_text = ""
            try:
                response_text = exc.response.text[:2000]
            except Exception:
                pass
            st.error(f"Model request failed: {exc}\n{response_text}")
            st.stop()
        except Exception as exc:
            st.error(f"Analysis failed: {exc}")
            st.stop()

    duration = round(time.time() - started_at, 2)

    # Exactly one response is stored and rendered.
    st.session_state["flashmind_result"] = result
    st.session_state["flashmind_topic"] = topic

    st.markdown("---")
    st.subheader("🧠 Flashmind Analysis — Final Report")
    st.markdown(result)

    render_charts(result)

    st.caption(
        f"Completed in {duration} seconds · Successful model: {successful_model}"
    )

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
    st.subheader("🧠 Flashmind Analysis — Latest Report")
    st.markdown(st.session_state["flashmind_result"])

    render_charts(st.session_state["flashmind_result"])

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
- **Multi-model fallback:** The selected model is attempted first; remaining in-code models are tried sequentially only if needed. The first successful response is displayed.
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
