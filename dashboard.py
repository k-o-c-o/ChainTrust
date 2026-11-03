import hashlib
import html
import json
import os
import tempfile

import streamlit as st

from evidence import verify_evidence
from trustscore import calculate_trust_score
from audit_chain import (
    append_record, verify_chain, load_records,
    anchor_chain_head, verify_against_anchors, verify_signatures,
)
from predict import predict_verdict

try:
    from trustscore import calculate_trust_score_baseline
except ImportError:
    calculate_trust_score_baseline = None

try:
    from encryption import generate_key, encrypt_aes256, decrypt_aes256
except ImportError:
    generate_key = None

LOG_PATH = "audit_log.json"
ANCHOR_PATH = "chain_anchors.log"

st.set_page_config(page_title="ChainTrust", layout="wide",
                   initial_sidebar_state="collapsed")

CSS = """
@import url('https://fonts.googleapis.com/css2?family=VT323&display=swap');

:root {
    --bg: #030807;
    --panel: #07120f;
    --panel2: #0a1914;
    --line: #174b37;
    --line-bright: #20a66a;
    --acc: #39ff91;
    --acc2: #65dfff;
    --dim: #568875;
    --text: #c2f5d9;
    --ok: #39ff91;
    --warn: #ffc857;
    --bad: #ff5364;
}

html {
    font-size: 20px;
}

.stApp,
.stApp *:not([data-testid="stIconMaterial"]) {
    font-family: 'VT323', 'Courier New', monospace !important;
    -webkit-font-smoothing: none;
    text-rendering: optimizeSpeed;
}

span[class*="material"] {
    font-family: 'Material Symbols Rounded', 'Material Icons' !important;
}

.stApp {
    background:
        radial-gradient(ellipse at 50% 0%, #0a2418 0%, transparent 65%),
        linear-gradient(180deg, #030807 0%, #020504 100%);
    color: var(--text);
}

/* Scanline overlay */
.stApp::before {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 999;
    opacity: .13;
    background: repeating-linear-gradient(
        0deg,
        transparent,
        transparent 2px,
        rgba(57,255,145,.12) 3px,
        transparent 4px
    );
}

/* Subtle terminal grid */
.stApp::after {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 0;
    opacity: .13;
    background-image:
        linear-gradient(rgba(57,255,145,.08) 1px, transparent 1px),
        linear-gradient(90deg, rgba(57,255,145,.08) 1px, transparent 1px);
    background-size: 35px 35px;
}

[data-testid="stHeader"],
[data-testid="stToolbar"],
[data-testid="stDecoration"],
footer {
    display: none !important;
}

.block-container,
[data-testid="stMainBlockContainer"] {
    padding: .9rem 1.3rem .7rem !important;
    max-width: 100% !important;
    position: relative;
    z-index: 1;
}

[data-testid="stVerticalBlock"] {
    gap: .45rem !important;
}

[data-testid="stHorizontalBlock"] {
    gap: .7rem !important;
}

/* Main branding */
.brand {
    color: var(--acc);
    font-size: 2.5rem;
    letter-spacing: 5px;
    line-height: 1;
    text-shadow:
        0 0 5px rgba(57,255,145,.8),
        0 0 15px rgba(57,255,145,.4);
}

.cur {
    animation: blink 1s steps(1) infinite;
}

@keyframes blink {
    50% { opacity: 0; }
}

.sub {
    color: var(--dim);
    font-size: .95rem;
    letter-spacing: 1px;
    margin-top: .2rem;
}

.badges {
    text-align: right;
    padding-top: .4rem;
}

.badge {
    display: inline-block;
    border: 1px solid;
    padding: 0 .5rem;
    margin-left: .4rem;
    font-size: 1rem;
    letter-spacing: 1px;
    background: rgba(0,0,0,.4);
}

.badge.ok {
    color: var(--ok);
    border-color: var(--ok);
    box-shadow: 0 0 7px rgba(57,255,145,.2);
}

.badge.bad {
    color: var(--bad);
    border-color: var(--bad);
    box-shadow: 0 0 7px rgba(255,83,100,.2);
}

.badge.dim {
    color: var(--dim);
    border-color: var(--line);
}

/* Section headers */
.sec {
    color: var(--acc);
    border-bottom: 1px solid var(--line-bright);
    font-size: 1.15rem;
    letter-spacing: 2px;
    text-transform: uppercase;
    margin: .2rem 0 .35rem;
    padding-bottom: .15rem;
    text-shadow: 0 0 6px rgba(57,255,145,.3);
}

.sec::before {
    content: "> ";
    color: var(--acc2);
}

/* Metric tiles */
.tile {
    border: 1px solid var(--line);
    border-left: 2px solid var(--acc);
    background: linear-gradient(135deg, var(--panel2), var(--panel));
    padding: .35rem .55rem;
    box-shadow: inset 0 0 12px rgba(57,255,145,.035);
    transition: border-color .2s, box-shadow .2s;
}

.tile:hover {
    border-color: var(--acc);
    box-shadow: 0 0 10px rgba(57,255,145,.12);
}

.k {
    color: var(--dim);
    font-size: .9rem;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.v {
    font-size: 1.9rem;
    line-height: 1.05;
    color: var(--acc2);
    text-shadow: 0 0 5px rgba(101,223,255,.15);
}

.s {
    color: var(--dim);
    font-size: .85rem;
    line-height: 1;
}

.ok { color: var(--ok) !important; }
.warn { color: var(--warn) !important; }
.bad { color: var(--bad) !important; }

/* Classification probability bars */
.pb {
    display: flex;
    align-items: center;
    gap: .5rem;
    margin: .18rem 0;
}

.pn {
    width: 6rem;
    color: var(--acc2);
}

.pt {
    flex: 1;
    height: .7rem;
    border: 1px solid var(--line);
    background: #010403;
}

.pf {
    display: block;
    height: 100%;
    background: linear-gradient(90deg, #087d46, var(--acc));
    box-shadow: 0 0 7px rgba(57,255,145,.4);
}

.pp {
    width: 3.6rem;
    text-align: right;
    color: var(--acc);
}

/* Explanatory notes */
.note {
    color: var(--text);
    font-size: 1rem;
    line-height: 1.1;
    border-left: 2px solid var(--acc2);
    background: rgba(10,25,20,.65);
    padding: .35rem .6rem;
    margin: .3rem 0;
}

.cmp {
    display: flex;
    gap: .6rem;
    align-items: baseline;
    margin-top: .4rem;
    font-size: 1rem;
    color: var(--dim);
}

.cmp b {
    font-size: 1.5rem;
    color: var(--acc2);
    font-weight: 400;
}

/* Hashes and forensic metadata */
.hash {
    color: var(--acc2);
    font-size: .95rem;
    line-height: 1.05;
    word-break: break-all;
    margin-bottom: .3rem;
}

.err {
    border: 1px solid var(--bad);
    border-left: 3px solid var(--bad);
    color: var(--bad);
    background: rgba(255,83,100,.06);
    padding: .3rem .6rem;
    box-shadow: 0 0 8px rgba(255,83,100,.1);
}

.empty {
    border: 1px dashed var(--line-bright);
    color: var(--dim);
    background: rgba(7,18,15,.7);
    padding: 1.7rem;
    text-align: center;
    letter-spacing: 1px;
}

.empty::before {
    content: "[ SYSTEM IDLE ]";
    display: block;
    color: var(--acc);
    font-size: 1.2rem;
    margin-bottom: .4rem;
}

/* Audit history table */
.tbl {
    width: 100%;
    border-collapse: collapse;
    font-size: .95rem;
}

.tbl th {
    color: var(--acc);
    text-align: left;
    border-bottom: 1px solid var(--line-bright);
    font-weight: 400;
    letter-spacing: 1px;
    padding: .2rem .3rem;
}

.tbl td {
    padding: .12rem .3rem;
    color: var(--text);
    border-bottom: 1px solid #10291e;
}

.tbl tr:hover td {
    background: rgba(57,255,145,.045);
}

/* Buttons */
.stButton button {
    background: rgba(5,20,13,.9) !important;
    color: var(--acc) !important;
    border: 1px solid var(--acc) !important;
    border-radius: 0 !important;
    width: 100%;
    padding: .2rem !important;
    letter-spacing: 2px;
    box-shadow: 0 0 7px rgba(57,255,145,.1);
    transition: all .2s ease;
}

.stButton button:hover {
    background: var(--acc) !important;
    color: #020504 !important;
    box-shadow: 0 0 14px rgba(57,255,145,.45);
}

.stButton button:active {
    transform: scale(.99);
}

/* Input fields */
[data-baseweb="input"],
[data-baseweb="base-input"] {
    background: #020604 !important;
    border-radius: 0 !important;
}

[data-baseweb="input"] {
    border: 1px solid var(--line) !important;
}

[data-baseweb="input"]:focus-within {
    border-color: var(--acc) !important;
    box-shadow: 0 0 8px rgba(57,255,145,.2);
}

input {
    color: var(--acc) !important;
    caret-color: var(--acc);
}

input::placeholder {
    color: var(--dim) !important;
}

/* File uploader */
[data-testid="stFileUploaderDropzone"] {
    background: rgba(3,10,7,.9) !important;
    border: 1px dashed var(--line-bright) !important;
    border-radius: 0 !important;
    padding: .4rem .6rem !important;
    transition: border-color .2s, box-shadow .2s;
}

[data-testid="stFileUploaderDropzone"]:hover {
    border-color: var(--acc) !important;
    box-shadow: 0 0 9px rgba(57,255,145,.15);
}

[data-testid="stFileUploaderDropzone"] * {
    color: var(--acc2) !important;
}

[data-testid="stFileUploaderDropzone"] button {
    background: transparent !important;
    border: 1px solid var(--acc) !important;
    border-radius: 0 !important;
}

/* Expanders */
[data-testid="stExpander"] {
    border: 1px solid var(--line) !important;
    border-radius: 0 !important;
    background: rgba(5,15,10,.85) !important;
}

[data-testid="stExpander"] summary {
    color: var(--acc) !important;
    letter-spacing: 1px;
}

[data-testid="stExpander"] summary:hover {
    color: var(--acc2) !important;
}

/* General Streamlit text */
.stMarkdown,
.stMarkdown p,
.stMarkdown label {
    color: var(--text);
}

[data-testid="stCaptionContainer"] {
    color: var(--dim);
}

/* Scrollbar */
::-webkit-scrollbar {
    width: 7px;
    height: 7px;
}

::-webkit-scrollbar-track {
    background: #020504;
}

::-webkit-scrollbar-thumb {
    background: var(--line-bright);
}

::-webkit-scrollbar-thumb:hover {
    background: var(--acc);
}

/* System status strip */
.status-strip {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: .5rem 1.5rem;
    padding: .35rem .7rem;
    margin: .5rem 0 .8rem;
    background: rgba(5,20,13,.85);
    border: 1px solid var(--line);
    border-left: 3px solid var(--acc);
    font-size: 1rem;
    letter-spacing: 1px;
    box-shadow: inset 0 0 12px rgba(57,255,145,.035);
}

.status-item {
    display: flex;
    align-items: center;
    gap: .4rem;
    white-space: nowrap;
}

.status-label {
    color: var(--dim);
}

.status-value {
    color: var(--acc);
    text-shadow: 0 0 5px rgba(57,255,145,.35);
}

.status-value.warn {
    color: var(--warn) !important;
}

.status-value.bad {
    color: var(--bad) !important;
}

.status-dot {
    display: inline-block;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--acc);
    box-shadow: 0 0 7px var(--acc);
}

.status-dot.warn {
    background: var(--warn);
    box-shadow: 0 0 7px var(--warn);
}

.status-dot.bad {
    background: var(--bad);
    box-shadow: 0 0 7px var(--bad);
}

.status-terminal {
    margin-left: auto;
    color: var(--dim);
    font-size: .9rem;
}
"""
st.markdown("<style>" + CSS + "</style>", unsafe_allow_html=True)


def esc(x):
    return html.escape(str(x))


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def tile(label, value, kind="", sub=""):
    sub_html = f'<div class="s">{esc(sub)}</div>' if sub else ""
    return (f'<div class="tile"><div class="k">{esc(label)}</div>'
            f'<div class="v {kind}">{esc(value)}</div>{sub_html}</div>')


def sec(title):
    st.markdown(f'<div class="sec">{esc(title)}</div>', unsafe_allow_html=True)


def hbox(label, value):
    return f'<div class="k">{esc(label)}</div><div class="hash">{esc(value)}</div>'


def kind_integrity(s):
    return {"PASS": "ok", "UNVERIFIED": "warn", "FAIL": "bad"}.get(s, "")


def kind_conf(c):
    return "ok" if c >= 0.75 else "warn" if c >= 0.5 else "bad"


def kind_trust(a):
    return {"HIGH TRUST": "ok", "MEDIUM TRUST": "warn", "LOW TRUST": "bad"}.get(a, "")


def prob_bars(probs):
    rows = ""
    for name, p in sorted(probs.items(), key=lambda kv: -kv[1]):
        rows += (f'<div class="pb"><span class="pn">{esc(name)}</span>'
                 f'<span class="pt"><span class="pf" style="width:{p*100:.1f}%"></span></span>'
                 f'<span class="pp">{p*100:.1f}%</span></div>')
    return rows


def get_layers():
    try:
        return {
            "CHAIN": verify_chain(path=LOG_PATH),
            "ANCHORS": verify_against_anchors(path=LOG_PATH, anchor_path=ANCHOR_PATH),
            "SIGNATURES": verify_signatures(path=LOG_PATH),
        }, None
    except Exception as exc:
        return {}, str(exc)


def badges_html(layers, layer_err):
    if layer_err:
        return '<div class="badges"><span class="badge bad">LOG UNREADABLE</span></div>'
    n = layers["CHAIN"]["records_checked"]
    out = [f'<span class="badge dim">{n} RECORDS</span>']
    for name, res in layers.items():
        if n == 0:
            cls, txt = "dim", "EMPTY"
        elif res["valid"]:
            cls, txt = "ok", "OK"
        else:
            cls, txt = "bad", "FAIL"
        out.append(f'<span class="badge {cls}">{name} {txt}</span>')
    return '<div class="badges">' + "".join(out) + "</div>"

def system_status_html(layers, layer_err):
    if layer_err:
        audit_text = "UNAVAILABLE"
        audit_class = "bad"
    elif layers["CHAIN"]["records_checked"] == 0:
        audit_text = "INITIALIZING"
        audit_class = "warn"
    elif layers["CHAIN"]["valid"]:
        audit_text = "VERIFIED"
        audit_class = ""
    else:
        audit_text = "INTEGRITY FAILURE"
        audit_class = "bad"

    dot_class = audit_class

    return f"""
    <div class="status-strip">
        <div class="status-item">
            <span class="status-dot"></span>
            <span class="status-label">FORENSIC ENGINE:</span>
            <span class="status-value">READY</span>
        </div>

        <div class="status-item">
            <span class="status-dot"></span>
            <span class="status-label">EVIDENCE MODULE:</span>
            <span class="status-value">READY</span>
        </div>

        <div class="status-item">
            <span class="status-dot {dot_class}"></span>
            <span class="status-label">AUDIT MONITOR:</span>
            <span class="status-value {audit_class}">{audit_text}</span>
        </div>

        <div class="status-terminal">
            CHAINTRUST // SECURE SESSION
        </div>
    </div>
    """
    
def history_table(records):
    rows = ""
    for i, r in enumerate(records, start=1):
        if not isinstance(r, dict):
            continue
        try:
            conf = f"{float(r.get('confidence', 0)) * 100:.0f}%"
        except (TypeError, ValueError):
            conf = "-"
        rows = (f"<tr><td>{i}</td><td>{esc(str(r.get('timestamp', ''))[:19])}</td>"
                f"<td>{esc(r.get('evidence_id', ''))}</td>"
                f"<td>{esc(r.get('classification', ''))}</td><td>{conf}</td>"
                f"<td>{esc(r.get('integrity_status', ''))}</td>"
                f"<td>{esc(r.get('trust_score', ''))}</td>"
                f"<td>{esc(str(r.get('record_hash', ''))[:12])}...</td></tr>") + rows
    head = ("<tr><th>#</th><th>time (utc)</th><th>evidence</th><th>class</th>"
            "<th>conf</th><th>integrity</th><th>trust</th><th>hash</th></tr>")
    return f'<table class="tbl">{head}{rows}</table>'


def run_analysis(evidence_file, feature_file, reference_hash):
    ev_bytes = evidence_file.getvalue()
    suffix = os.path.splitext(evidence_file.name)[1]
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(ev_bytes)
        tmp_path = tmp.name
    try:
        evidence = verify_evidence(tmp_path, reference_hash.strip() or None)
    finally:
        os.remove(tmp_path)
    evidence["file_path"] = evidence_file.name

    feature_vector = json.loads(feature_file.getvalue())
    if not isinstance(feature_vector, dict):
        raise ValueError("Feature JSON must be an object of feature name to value.")

    ml = predict_verdict(feature_vector)
    findings = ml["anomaly_findings"]
    anomaly = ml.get("anomaly_detected", len(findings) > 0)

    trust = calculate_trust_score(
        integrity_status=evidence["integrity_status"],
        confidence=ml["confidence"],
        anomaly_detected=anomaly,
    )
    baseline = None
    if calculate_trust_score_baseline is not None:
        baseline = calculate_trust_score_baseline(
            evidence["integrity_status"], ml["confidence"], anomaly
        )

    enc = None
    if generate_key is not None:
        key = generate_key()
        blob = encrypt_aes256(ev_bytes, key)
        ok = decrypt_aes256(blob["ciphertext"], key, blob["iv"]) == ev_bytes
        enc = {"ok": ok, "plain": len(ev_bytes), "cipher": len(blob["ciphertext"])}

    verdict = {
        "evidence_id": evidence["file_path"],
        "evidence_hash": evidence["evidence_hash"],
        "classification": ml["predicted_class"],
        "confidence": ml["confidence"],
        "integrity_status": evidence["integrity_status"],
        "anomaly_findings": findings,
        "trust_score": trust["trust_score"],
    }
    record = append_record(verdict, path=LOG_PATH)
    anchor_chain_head(path=LOG_PATH, anchor_path=ANCHOR_PATH)

    return {"evidence": evidence, "ml": ml, "anomaly": anomaly, "trust": trust,
            "baseline": baseline, "record": record, "enc": enc,
            "size": len(ev_bytes)}


def render_result(res):
    ev, ml, trust = res["evidence"], res["ml"], res["trust"]
    base, rec, enc = res["baseline"], res["record"], res["enc"]

    c = st.columns(5)
    c[0].markdown(tile("integrity", ev["integrity_status"],
                       kind_integrity(ev["integrity_status"])), unsafe_allow_html=True)
    c[1].markdown(tile("class", ml["predicted_class"],
                       "ok" if ml["predicted_class"] == "Benign" else "bad"),
                  unsafe_allow_html=True)
    c[2].markdown(tile("confidence", f"{ml['confidence']*100:.1f}%",
                       kind_conf(ml["confidence"])), unsafe_allow_html=True)
    iso = ml.get("anomaly_score")
    c[3].markdown(tile("anomaly", "FLAGGED" if res["anomaly"] else "NONE",
                       "bad" if res["anomaly"] else "ok",
                       f"iso {iso:.3f}" if iso is not None else ""),
                  unsafe_allow_html=True)
    c[4].markdown(tile("trust", f"{trust['trust_score']:.1f}",
                       kind_trust(trust["assessment"]), trust["assessment"]),
                  unsafe_allow_html=True)

    left, right = st.columns([1.1, 1])
    with left:
        sec("ml verdict")
        st.markdown(prob_bars(ml["class_probabilities"]), unsafe_allow_html=True)
        if ml["anomaly_findings"]:
            lines = "<br>".join("> " + esc(f) for f in ml["anomaly_findings"])
            st.markdown(f'<div class="note">{lines}</div>', unsafe_allow_html=True)
    with right:
        sec("trust assessment")
        st.markdown(f'<div class="note">{esc(trust["justification"])}</div>',
                    unsafe_allow_html=True)
        if base is not None:
            st.markdown(
                f'<div class="cmp"><span>baseline (additive)</span>'
                f'<b>{base["trust_score"]:.1f}</b><span>proposed (gated)</span>'
                f'<b class="{kind_trust(trust["assessment"])}">{trust["trust_score"]:.1f}</b></div>',
                unsafe_allow_html=True)

    left, right = st.columns(2)
    with left:
        sec("evidence")
        st.markdown(hbox("file", f"{ev['file_path']} ({fmt_bytes(res['size'])})")
                    + hbox("sha-256", ev["evidence_hash"])
                    + hbox("reference", ev["reference_hash"] or "none provided"),
                    unsafe_allow_html=True)
        if enc is not None:
            state = "OK" if enc["ok"] else "FAILED"
            st.markdown(hbox("aes-256-cbc round trip",
                             f"{state}: {enc['plain']} B -> {enc['cipher']} B"),
                        unsafe_allow_html=True)
    with right:
        sec("audit record")
        st.markdown(hbox("timestamp", rec["timestamp"])
                    + hbox("previous hash", rec["previous_hash"])
                    + hbox("record hash", rec["record_hash"])
                    + hbox("signature", (rec.get("signature") or "unsigned")[:64]),
                    unsafe_allow_html=True)


head = st.container()
left, right = st.columns([1, 2.4])

with left:
    sec("1 // evidence file")
    evidence_file = st.file_uploader("evidence", key="ev", label_visibility="collapsed")
    if evidence_file is not None:
        up_hash = hashlib.sha256(evidence_file.getvalue()).hexdigest()
        st.markdown(hbox(f"upload sha-256 / {fmt_bytes(evidence_file.size)}", up_hash),
                    unsafe_allow_html=True)

    sec("2 // feature vector (json)")
    feature_file = st.file_uploader("features", type=["json"], key="ft",
                                    label_visibility="collapsed")

    sec("3 // reference sha-256")
    reference_hash = st.text_input("reference", label_visibility="collapsed",
                                   placeholder="trusted hash (blank = unverified)")

    run = st.button("RUN ANALYSIS", type="primary")

if run:
    st.session_state["error"] = None
    if evidence_file is None or feature_file is None:
        st.session_state["error"] = "Upload both an evidence file and a feature-vector JSON."
    else:
        try:
            st.session_state["result"] = run_analysis(evidence_file, feature_file,
                                                      reference_hash)
        except json.JSONDecodeError:
            st.session_state["error"] = "Feature file is not valid JSON."
        except KeyError as exc:
            st.session_state["error"] = f"Feature vector is missing a required field: {exc}"
        except ValueError as exc:
            st.session_state["error"] = str(exc)

with right:
    if st.session_state.get("error"):
        st.markdown(f'<div class="err">{esc(st.session_state["error"])}</div>',
                    unsafe_allow_html=True)
    if st.session_state.get("result"):
        render_result(st.session_state["result"])
    else:
        st.markdown('<div class="empty">awaiting evidence file and feature vector</div>',
                    unsafe_allow_html=True)

layers, layer_err = get_layers()

with head:
    h1, h2 = st.columns([1, 1.7])

    with h1:
        st.markdown(
            '<div class="brand">CHAINTRUST<span class="cur">_</span></div>'
            '<div class="sub">tamper-evident audit chain for ML forensic verdicts</div>',
            unsafe_allow_html=True
        )

    with h2:
        st.markdown(
            badges_html(layers, layer_err),
            unsafe_allow_html=True
        )

    st.html(system_status_html(layers, layer_err))
    
with st.expander("AUDIT HISTORY AND LAYER DETAILS"):
    if layer_err:
        st.markdown(f'<div class="err">{esc(layer_err)}</div>', unsafe_allow_html=True)
    else:
        for name, res in layers.items():
            for err in res.get("errors", []):
                st.markdown(f'<div class="err">{esc(name)}: {esc(err)}</div>',
                            unsafe_allow_html=True)
    try:
        records = load_records(LOG_PATH)
        if records:
            st.markdown(history_table(records), unsafe_allow_html=True)
        else:
            st.markdown('<div class="empty">no audit records yet</div>',
                        unsafe_allow_html=True)
    except Exception as exc:
        st.markdown(f'<div class="err">{esc(exc)}</div>', unsafe_allow_html=True)
