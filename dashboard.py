import streamlit as st
import json

from evidence import verify_evidence
from trustscore import calculate_trust_score
from audit_chain import append_record, verify_chain, load_records
from predict import predict_verdict

# --------------------------------------------------
# Page Configuration
# --------------------------------------------------

st.set_page_config(
    page_title="ChainTrust",
    page_icon="🔐",
    layout="wide"
)


# --------------------------------------------------
# Header
# --------------------------------------------------

st.title("🔐 ChainTrust")
st.subheader(
    "Tamper-Evident Audit Chain for ML-Based Forensic Verdicts"
)

st.divider()


# --------------------------------------------------
# Evidence Input
# --------------------------------------------------

st.header("1. Evidence Verification")

file_path = st.text_input(
    "Evidence file path",
    placeholder="Example: test_evidence.txt"
)

reference_hash = st.text_input(
    "Reference SHA-256 hash",
    placeholder="Enter trusted SHA-256 hash"
)


# --------------------------------------------------
# ML Verdict Input
# Temporary inputs until Person 1's ML module
# is integrated.
# --------------------------------------------------

st.header("2. ML-Based Forensic Verdict")

classification = st.selectbox(
    "Classification",
    [
        "Benign",
        "Ransomware",
        "Spyware",
        "Trojan Horse"
    ]
)

confidence = st.slider(
    "ML Confidence",
    min_value=0.0,
    max_value=1.0,
    value=0.95,
    step=0.01
)

anomaly_detected = st.checkbox(
    "Anomaly detected"
)


# --------------------------------------------------
# Run Analysis
# --------------------------------------------------

if st.button("🔍 Run Forensic Analysis", type="primary"):

    if not file_path:
        st.error("Please enter an evidence file path.")

    else:

        try:

            # --------------------------------------------------
            # Step 1: Evidence Integrity
            # --------------------------------------------------

            if reference_hash.strip() == "":
                reference_hash = None

            evidence_result = verify_evidence(
                file_path,
                reference_hash
            )


            # --------------------------------------------------
            # Step 2: Trust Score
            # --------------------------------------------------

            trust_result = calculate_trust_score(
                integrity_status=evidence_result["integrity_status"],
                confidence=confidence,
                anomaly_detected=anomaly_detected
            )


            # --------------------------------------------------
            # Results
            # --------------------------------------------------

            st.divider()

            st.header("3. Forensic Analysis Results")


            # --------------------------------------------------
            # Summary Metrics
            # --------------------------------------------------

            col1, col2, col3, col4 = st.columns(4)

            with col1:
                st.metric(
                    "Integrity",
                    evidence_result["integrity_status"]
                )

            with col2:
                st.metric(
                    "Classification",
                    classification
                )

            with col3:
                st.metric(
                    "ML Confidence",
                    f"{confidence * 100:.1f}%"
                )

            with col4:
                st.metric(
                    "Trust Score",
                    f"{trust_result['trust_score']}/100"
                )


            st.divider()


            # --------------------------------------------------
            # Evidence Details
            # --------------------------------------------------

            st.subheader("📁 Evidence Details")

            evidence_col1, evidence_col2 = st.columns(2)

            with evidence_col1:

                st.write(
                    f"**Evidence File:** "
                    f"{evidence_result['file_path']}"
                )

                st.write(
                    f"**Integrity Status:** "
                    f"{evidence_result['integrity_status']}"
                )

            with evidence_col2:

                st.write("**SHA-256 Evidence Hash:**")

                st.code(
                    evidence_result["evidence_hash"],
                    language="text"
                )


            if evidence_result["reference_hash"]:

                st.write("**Reference SHA-256 Hash:**")

                st.code(
                    evidence_result["reference_hash"],
                    language="text"
                )


            # --------------------------------------------------
            # Integrity Result
            # --------------------------------------------------

            st.subheader("🛡️ Integrity Verification")

            integrity_status = evidence_result["integrity_status"]

            if integrity_status == "PASS":

                st.success(
                    "PASS — Evidence matches the trusted reference hash."
                )

            elif integrity_status == "FAIL":

                st.error(
                    "FAIL — Evidence does not match the trusted reference hash."
                )

            else:

                st.warning(
                    "UNVERIFIED — No trusted reference hash was provided."
                )


            # --------------------------------------------------
            # ML Verdict
            # --------------------------------------------------

            st.subheader("🤖 ML Verdict")

            ml_col1, ml_col2, ml_col3 = st.columns(3)

            with ml_col1:

                st.write("**Classification**")

                st.info(classification)

            with ml_col2:

                st.write("**Confidence**")

                st.info(
                    f"{confidence * 100:.1f}%"
                )

            with ml_col3:

                st.write("**Anomaly Detection**")

                if anomaly_detected:

                    st.error("Anomaly Detected")

                else:

                    st.success("No Anomaly Detected")


            # --------------------------------------------------
            # Trust Assessment
            # --------------------------------------------------

            st.subheader("📊 Evidence Trust Assessment")

            trust_col1, trust_col2 = st.columns(2)

            with trust_col1:

                st.metric(
                    "Trust Score",
                    f"{trust_result['trust_score']} / 100"
                )

            with trust_col2:

                assessment = trust_result["assessment"]

                if assessment == "HIGH TRUST":

                    st.success(assessment)

                elif assessment == "MEDIUM TRUST":

                    st.warning(assessment)

                else:

                    st.error(assessment)


            st.write("**Justification:**")

            st.write(
                trust_result["justification"]
            )


            # --------------------------------------------------
            # Audit Chain
            # --------------------------------------------------

            st.subheader("⛓️ Audit Chain")

<<<<<<< HEAD
            st.info(
                "Audit-chain details will be displayed here "
                "after integration with Person 2's audit_chain.py."
            )

=======
            # Step 1: Create the forensic verdict record
            verdict = {
                "evidence_id": evidence_result["file_path"],
                "evidence_hash": evidence_result["evidence_hash"],
                "classification": classification,
                "confidence": confidence,
                "integrity_status": evidence_result["integrity_status"],
                "anomaly_findings": (
                    ["Anomaly detected"]
                    if anomaly_detected else []
                ),
                "trust_score": trust_result["trust_score"]
            }

            # Step 2: Append the verdict to the audit chain
            record = append_record(
                verdict,
                path="audit_log.json"
            )

            st.success("Forensic verdict recorded in the audit chain.")

            # Step 3: Display the audit record
            st.write("**Record Timestamp**")
            st.code(record["timestamp"])

            st.write("**Previous Record Hash**")
            st.code(record["previous_hash"])

            st.write("**Current Record Hash**")
            st.code(record["record_hash"])

            # Step 4: Verify the audit chain
            chain_result = verify_chain(
                path="audit_log.json"
            )

            st.write("**Audit Chain Verification**")

            chain_col1, chain_col2 = st.columns(2)

            with chain_col1:
                st.metric(
                    "Records Checked",
                    chain_result["records_checked"]
                )

            with chain_col2:
                st.metric(
                    "Chain Status",
                    "VALID" if chain_result["valid"] else "INVALID"
                )

            if chain_result["valid"]:
                st.success(
                    "The audit chain passed integrity verification."
                )
            else:
                st.error(
                    "Audit chain verification failed."
                )

                for error in chain_result["errors"]:
                    st.error(error)

            # Step 5: Display audit history
            with st.expander("View Audit History"):
                records = load_records("audit_log.json")

                if records:
                    st.dataframe(
                        records,
                        use_container_width=True,
                        hide_index=True
                    )
                else:
                    st.info("No audit records found.")


>>>>>>> a066ca1 (Integrate audit chain with dashboard)

            # --------------------------------------------------
            # Overall Status
            # --------------------------------------------------

            st.divider()

            st.header("4. Overall Verification Status")

            if (
                integrity_status == "PASS"
                and assessment == "HIGH TRUST"
            ):

                st.success(
                    "VERIFIED — Evidence integrity and trust assessment "
                    "meet the required conditions."
                )

            elif integrity_status == "FAIL":

                st.error(
                    "WARNING — Evidence integrity verification failed."
                )

            else:

                st.warning(
                    "REVIEW REQUIRED — Further verification is recommended."
                )


        except FileNotFoundError:

            st.error(
                "Evidence file was not found. "
                "Please check the file path."
            )

        except ValueError as error:

            st.error(str(error))