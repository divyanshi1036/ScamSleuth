
import streamlit as st
import re
import pandas as pd
from urllib.parse import urlparse
from datetime import datetime

st.set_page_config(
    page_title="ScamSleuth",
    page_icon="🔍",
    layout="wide"
)

# Session history
if "history" not in st.session_state:
    st.session_state.history = []

# URL analysis function
def analyze_url(url):

    score = 0
    warnings = []

    parsed = urlparse(
        url if "://" in url else "https://" + url
    )

    domain = parsed.netloc.lower()
    path = parsed.path.lower()

    # Check HTTPS
    if parsed.scheme != "https":
        score += 15
        warnings.append("HTTPS is not being used.")

    # Check IP address
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain.split(":")[0]):
        score += 25
        warnings.append("URL uses an IP address instead of a domain.")

    # Suspicious keywords
    keywords = [
        "login", "verify", "update",
        "secure", "account", "bank",
        "password", "free", "winner"
    ]

    found = [
        word for word in keywords
        if word in domain + path
    ]

    if found:
        score += min(len(found) * 8, 24)
        warnings.append(
            "Suspicious keywords detected: " +
            ", ".join(found)
        )

    # URL length
    if len(url) > 100:
        score += 10
        warnings.append("Unusually long URL.")

    # Special characters
    if "@" in url:
        score += 20
        warnings.append("URL contains an @ symbol.")

    if domain.count("-") >= 3:
        score += 10
        warnings.append("Domain contains multiple hyphens.")

    # URL shorteners
    shorteners = [
        "bit.ly", "tinyurl.com",
        "t.co", "is.gd", "cutt.ly"
    ]

    if any(s in domain for s in shorteners):
        score += 20
        warnings.append("URL uses a shortening service.")

    score = min(score, 100)

    if score >= 60:
        result = "High Risk"
    elif score >= 30:
        result = "Suspicious"
    else:
        result = "Low Risk Indicators"

    return score, result, warnings


# Header
st.title("🔍 ScamSleuth")
st.caption("Your digital scam detection companion.")

st.markdown(
    "Analyze suspicious URLs and identify common "
    "phishing warning signs."
)

st.divider()

# Main interface
col1, col2 = st.columns([3, 1])

with col1:
    url = st.text_input(
        "Enter a URL to analyze",
        placeholder="https://example.com"
    )

with col2:
    st.write("")
    st.write("")
    scan = st.button(
        "Analyze URL",
        use_container_width=True
    )

if scan:

    if not url.strip():
        st.warning("Please enter a URL.")

    else:
        try:
            score, result, warnings = analyze_url(url)

            st.session_state.history.append({
                "URL": url,
                "Risk Score": score,
                "Result": result,
                "Time": datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
            })

            st.subheader("Analysis Results")

            a, b = st.columns(2)

            a.metric("Risk Score", f"{score}/100")
            b.metric("Classification", result)

            st.progress(score / 100)

            if result == "High Risk":
                st.error("High-risk indicators detected.")

            elif result == "Suspicious":
                st.warning("Some suspicious indicators were detected.")

            else:
                st.success(
                    "Few common phishing indicators were detected."
                )

            st.subheader("Security Findings")

            if warnings:
                for warning in warnings:
                    st.write("⚠️", warning)
            else:
                st.write(
                    "No configured warning indicators were detected."
                )

            st.info(
                "This is a heuristic educational scanner. "
                "It cannot confirm whether a website is safe. "
                "Avoid entering passwords or personal information "
                "on untrusted websites."
            )

        except Exception:
            st.error("Unable to analyze this input.")

# Scan history
st.divider()
st.subheader("📊 Scan History")

if st.session_state.history:

    df = pd.DataFrame(st.session_state.history)

    st.dataframe(
        df,
        use_container_width=True
    )

    csv = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Scan History",
        data=csv,
        file_name="scamsleuth_history.csv",
        mime="text/csv"
    )

else:
    st.write("No scans performed yet.")

st.divider()

st.caption(
    "ScamSleuth | Educational Cybersecurity Project"
)
