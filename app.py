"""Web page: paste a suspicious message, get a plain-English answer."""

import datetime
import os
import sys
import threading

import streamlit as st

# Lets the app find the phish_triage package when the host doesn't install it.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from phish_triage.analyst import AnalysisError
from phish_triage.text_check import MAX_CHARS, check_message

st.set_page_config(page_title="Is This a Scam?", page_icon="🛡️")

# Cost guards. Each check costs real API money, so cap how many can run.
DAILY_LIMIT = int(os.environ.get("DAILY_CHECK_LIMIT", "50"))  # whole site, per day
SESSION_LIMIT = 10  # one visitor, per visit


@st.cache_resource
def usage_counter():
    """One counter shared by every visitor. Resets when the app restarts."""
    return {"day": None, "count": 0, "lock": threading.Lock()}


def take_a_check() -> bool:
    """Reserve one check if today's site-wide limit allows it."""
    counter = usage_counter()
    today = datetime.date.today()
    with counter["lock"]:
        if counter["day"] != today:
            counter["day"], counter["count"] = today, 0
        if counter["count"] >= DAILY_LIMIT:
            return False
        counter["count"] += 1
        return True


st.title("Is this message a scam?")
st.write(
    "Copy a text message or email you're not sure about and paste it below. "
    "You'll get a plain-English answer in a few seconds."
)

message = st.text_area("Paste the message here", height=200, max_chars=MAX_CHARS)

if st.button("Check this message", type="primary"):
    st.session_state.setdefault("checks", 0)
    if not message.strip():
        st.warning("Paste a message first.")
    elif st.session_state["checks"] >= SESSION_LIMIT:
        st.warning("You've reached the limit of checks for this visit. Please come back later.")
    elif not take_a_check():
        st.warning("The checker is very busy today. Please try again tomorrow.")
    else:
        st.session_state["checks"] += 1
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