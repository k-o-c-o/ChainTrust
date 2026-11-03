import streamlit as st
import json

from evidence import verify_evidence
from trustscore import calculate_trust_score
from audit_chain import append_record, verify_chain, load_records, anchor_chain_head, verify_against_anchors, verify_signatures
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
# --------------------------------------------------

st.header("2. ML-Based Forensic Verdict")

st.caption(
    "Feature extraction from raw memory dumps (via Volatility) is out of "
    "scope for this demo. Upload a pre-extracted feature vector (JSON) "
    "representing this evidence's memory-forensic features."
)

feature_file = st.file_uploader(
    "Feature vector (JSON)",
    type=["json"]
)


# --------------------------------------------------
# Run Analysis
# --------------------------------------------------

if st.button("🔍 Run Forensic Analysis", type="primary"):

    if not file_path:
        st.error("Please enter an evidence file path.")

    elif feature_file is None:
        st.error("Please upload a feature vector JSON file.")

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
            # Step 2: ML Classification
            # --------------------------------------------------

            feature_vector = json.load(feature_file)
            ml_result = predict_verdict(feature_vector)

            classification = ml_result["predicted_class"]
            confidence = ml_result["confidence"]
            anomaly_findings = ml_result["anomaly_findings"]
            anomaly_detected = ml_result["anomaly_detected"]
            # --------------------------------------------------
            # Step 3: Trust Score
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

            col1, col2, col3, col4 = st.columns(4)

            with col1:
                st.metric("Integrity", evidence_result["integrity_status"])
            with col2:
                st.metric("Classification", classification)
            with col3:
                st.metric("ML Confidence", f"{confidence * 100:.1f}%")
            with col4:
                st.metric("Trust Score", f"{trust_result['trust_score']}/100")

            st.divider()

            # --------------------------------------------------
            # Evidence Details
            # --------------------------------------------------

            st.subheader("📁 Evidence Details")

            evidence_col1, evidence_col2 = st.columns(2)

            with evidence_col1:
                st.write(f"**Evidence File:** {evidence_result['file_path']}")
                st.write(f"**Integrity Status:** {evidence_result['integrity_status']}")

            with evidence_col2:
                st.write("**SHA-256 Evidence Hash:**")
                st.code(evidence_result["evidence_hash"], language="text")

            if evidence_result["reference_hash"]:
                st.write("**Reference SHA-256 Hash:**")
                st.code(evidence_result["reference_hash"], language="text")

            # --------------------------------------------------
            # Integrity Result
            # --------------------------------------------------

            st.subheader("🛡️ Integrity Verification")

            integrity_status = evidence_result["integrity_status"]

            if integrity_status == "PASS":
                st.success("PASS — Evidence matches the trusted reference hash.")
            elif integrity_status == "FAIL":
                st.error("FAIL — Evidence does not match the trusted reference hash.")
            else:
                st.warning("UNVERIFIED — No trusted reference hash was provided.")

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
                st.info(f"{confidence * 100:.1f}%")

            with ml_col3:
                st.write("**Anomaly Detection**")
                if anomaly_detected:
                    st.error("Anomaly Detected")
                else:
                    st.success("No Anomaly Detected")

            st.caption(f"Isolation Forest score: {ml_result['anomaly_score']:.4f} (negative = anomalous)")

            with st.expander("View Class Probabilities"):
                st.json(ml_result["class_probabilities"])

            if anomaly_findings:
                st.write("**Anomaly Findings:**")
                for finding in anomaly_findings:
                    st.write(f"- {finding}")

            # --------------------------------------------------
            # Trust Assessment
            # --------------------------------------------------

            st.subheader("📊 Evidence Trust Assessment")

            trust_col1, trust_col2 = st.columns(2)

            with trust_col1:
                st.metric("Trust Score", f"{trust_result['trust_score']} / 100")

            with trust_col2:
                assessment = trust_result["assessment"]
                if assessment == "HIGH TRUST":
                    st.success(assessment)
                elif assessment == "MEDIUM TRUST":
                    st.warning(assessment)
                else:
                    st.error(assessment)

            st.write("**Justification:**")
            st.write(trust_result["justification"])

            # --------------------------------------------------
            # Audit Chain
            # --------------------------------------------------

            st.subheader("⛓️ Audit Chain")

            verdict = {
                "evidence_id": evidence_result["file_path"],
                "evidence_hash": evidence_result["evidence_hash"],
                "classification": classification,
                "confidence": confidence,
                "integrity_status": evidence_result["integrity_status"],
                "anomaly_findings": anomaly_findings,
                "trust_score": trust_result["trust_score"]
            }

            record = append_record(verdict, path="audit_log.json")
            anchor_chain_head(path="audit_log.json", anchor_path="chain_anchors.log")

            st.success("Forensic verdict recorded in the audit chain.")

            st.write("**Record Timestamp**")
            st.code(record["timestamp"])

            st.write("**Previous Record Hash**")
            st.code(record["previous_hash"])

            st.write("**Current Record Hash**")
            st.code(record["record_hash"])

            chain_result = verify_chain(path="audit_log.json")

            st.write("**Audit Chain Verification**")

            chain_col1, chain_col2 = st.columns(2)

            with chain_col1:
                st.metric("Records Checked", chain_result["records_checked"])

            with chain_col2:
                st.metric("Chain Status", "VALID" if chain_result["valid"] else "INVALID")

            if chain_result["valid"]:
                st.success("The audit chain passed integrity verification.")
            else:
                st.error("Audit chain verification failed.")
                for error in chain_result["errors"]:
                    st.error(error)
            anchor_result = verify_against_anchors(path="audit_log.json",anchor_path="chain_anchors.log")

            st.write("**External Anchor Verification**")

            anchor_col1, anchor_col2 = st.columns(2)
            with anchor_col1:
                st.metric("Anchors Checked", anchor_result["anchors_checked"])
            with anchor_col2:
                st.metric("Anchor Status", "VALID" if anchor_result["valid"] else "INVALID")

            if anchor_result["valid"]:
                st.success("The chain agrees with all externally anchored heads.")
            else:
                st.error("Anchor verification failed.")
                for error in anchor_result["errors"]:
                    st.error(error)
                    
            sig_result = verify_signatures(path="audit_log.json")

            st.write("**Digital Signature Verification**")

            sig_col1, sig_col2 = st.columns(2)
            with sig_col1:
                st.metric("Signatures Checked", sig_result["records_checked"])
            with sig_col2:
                st.metric("Signature Status", "VALID" if sig_result["valid"] else "INVALID")

            if sig_result["valid"]:
                st.success("All records carry valid signatures.")
            else:
                st.error("Signature verification failed.")
                for error in sig_result["errors"]:
                    st.error(error)

            with st.expander("View Audit History"):
                records = load_records("audit_log.json")
                if records:
                    st.dataframe(records, use_container_width=True, hide_index=True)
                else:
                    st.info("No audit records found.")
                    
                    

            # --------------------------------------------------
            # Overall Status
            # --------------------------------------------------

            st.divider()
            st.header("4. Overall Verification Status")

            if integrity_status == "PASS" and assessment == "HIGH TRUST":
                st.success(
                    "VERIFIED — Evidence integrity and trust assessment "
                    "meet the required conditions."
                )
            elif integrity_status == "FAIL":
                st.error("WARNING — Evidence integrity verification failed.")
            else:
                st.warning("REVIEW REQUIRED — Further verification is recommended.")

        except FileNotFoundError:
            st.error("Evidence file was not found. Please check the file path.")

        except ValueError as error:
            st.error(str(error))

        except KeyError as error:
            st.error(f"Feature vector is missing a required field: {error}")
