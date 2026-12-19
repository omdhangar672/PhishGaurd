
import streamlit as st
import json

from app import analyze_url


# Page configuration
st.set_page_config(
    page_title="PhishGuard | URL Security Scanner",
    page_icon="🛡️",
    layout="wide"
)

# Custom CSS
st.markdown("""
<style>
.stApp {
    background-color: #101827;
    color: white;
}

.main-title {
    text-align: center;
    color: #38bdf8;
    font-size: 42px;
    font-weight: bold;
}

.subtitle {
    text-align: center;
    color: #cbd5e1;
    font-size: 16px;
}

div.stButton > button {
    background-color: #0284c7;
    color: white;
    border-radius: 8px;
    width: 100%;
    height: 45px;
    font-weight: bold;
}

div.stButton > button:hover {
    background-color: #0369a1;
    color: white;
}
</style>
""", unsafe_allow_html=True)


# Header
st.markdown(
    '<div class="main-title">🛡️ PhishGuard</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">Cybersecurity Malicious URL Detection System</div>',
    unsafe_allow_html=True
)

st.divider()

st.subheader("🔍 Scan a Website URL")

st.write(
    "Enter a website URL below to analyze suspicious characteristics."
)

# URL input
url = st.text_input(
    "Website URL",
    placeholder="https://example.com"
)

# Analyze button
if st.button("Analyze URL"):

    if not url.strip():
        st.warning("Please enter a URL first.")

    else:
        try:
            with st.spinner("Analyzing URL..."):

                result = analyze_url(url)

            st.success("URL analysis completed!")

            st.divider()

            # Results
            st.subheader("📊 Security Analysis Results")

            col1, col2 = st.columns(2)

            with col1:
                st.metric(
                    "Risk Score",
                    f"{result['risk_score']}/100"
                )

            with col2:
                st.metric(
                    "Risk Level",
                    result["risk_level"]
                )

            st.progress(result["risk_score"] / 100)

            # Risk message
            if result["risk_level"] == "HIGH":
                st.error("⚠️ High Risk: Multiple suspicious indicators detected.")

            elif result["risk_level"] == "MEDIUM":
                st.warning("⚠️ Medium Risk: Suspicious indicators detected.")

            else:
                st.success("Low Risk: Few suspicious indicators detected.")

            # Findings
            st.subheader("🔎 Security Findings")

            if result["findings"]:
                for finding in result["findings"]:
                    st.write("⚠️", finding)
            else:
                st.info("No suspicious indicators detected.")

            # Download report
            st.subheader("📥 Download Security Report")

            report = json.dumps(result, indent=4)

            st.download_button(
                label="Download JSON Report",
                data=report,
                file_name="phishguard_report.json",
                mime="application/json"
            )

        except ValueError as error:
            st.error(f"Invalid URL: {error}")

        except Exception:
            st.error("An unexpected error occurred during analysis.")

st.divider()

st.caption(
    "PhishGuard | Educational Cybersecurity Project | "
    "Results are heuristic indicators, not proof of website safety."
)
