"""Web page: paste a suspicious message, get a plain-English answer."""

import streamlit as st

from phish_triage.analyst import AnalysisError
from phish_triage.text_check import MAX_CHARS, check_message

st.set_page_config(page_title="Is This a Scam?", page_icon="🛡️")

st.title("Is this message a scam?")
st.write(
    "Copy a text message or email you're not sure about and paste it below. "
    "You'll get a plain-English answer in a few seconds."
)

message = st.text_area("Paste the message here", height=200, max_chars=MAX_CHARS)

if st.button("Check this message", type="primary"):
    if not message.strip():
        st.warning("Paste a message first.")
    else:
        with st.spinner("Checking..."):
            try:
                result = check_message(message)
            except AnalysisError:
                result = None
                st.error("Something went wrong with the check. Please try again in a minute.")

        if result:
            if result["verdict"] == "likely_scam":
                st.error(f"**Likely a scam.** {result['headline']}")
            elif result["verdict"] == "be_careful":
                st.warning(f"**Be careful.** {result['headline']}")
            else:
                st.success(f"**Looks safe.** {result['headline']}")

            st.subheader("Why")
            for reason in result["reasons"]:
                st.write(f"- {reason}")

            st.subheader("What to do")
            for step in result["what_to_do"]:
                st.write(f"- {step}")

st.divider()
st.caption(
    "This is a second opinion, not a guarantee. When in doubt, don't click links "
    "or call numbers in the message. Contact the company using a number you already "
    "trust, like the one on your card or statement. Messages you paste are sent to "
    "an AI service to be checked, so remove passwords or account numbers first."
)