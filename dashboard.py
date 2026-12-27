import os
import requests
import streamlit as st

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

API = os.getenv("API_URL", "http://127.0.0.1:8000")

st.set_page_config(
    page_title="AgentTrust",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AgentTrust")
st.caption("Secure collaboration network for autonomous AI agents")

token = st.sidebar.text_input(
    "Operator token",
    type="password"
)

st.sidebar.caption(f"API: {API}")

# --------------------------------------------------
# HTTP HELPERS
# --------------------------------------------------

def api_get(path):
    try:
        response = requests.get(API + path, timeout=5)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as error:
        st.error(f"API connection error: {error}")
        return None


def api_post(path):
    try:
        response = requests.post(
            API + path,
            headers={"x-token": token},
            timeout=30
        )

        if not response.ok:
            try:
                message = response.json().get("detail", response.text)
            except ValueError:
                message = response.text

            st.error(f"Request failed: {message}")
            return None

        return response.json()

    except requests.exceptions.RequestException as error:
        st.error(f"API connection error: {error}")
        return None


# --------------------------------------------------
# REFRESH
# --------------------------------------------------

if st.button("🔄 Refresh dashboard"):
    st.rerun()

# --------------------------------------------------
# TABS
# --------------------------------------------------

network_tab, collaboration_tab, attacks_tab, audit_tab = st.tabs(
    ["🌐 Network", "🤝 Collaboration", "⚔️ Attacks", "📜 Audit"]
)

# --------------------------------------------------
# NETWORK
# --------------------------------------------------

with network_tab:
    st.subheader("Registered agents")

    agents = api_get("/agents")

    if agents is not None:
        if agents:
            st.dataframe(
                agents,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No agents registered.")

# --------------------------------------------------
# COLLABORATION
# --------------------------------------------------

with collaboration_tab:
    st.subheader("Incident response")

    task = api_get("/task")

    if task is not None:
        status = task.get("status", "unknown")

        st.metric("Mission status", status.upper())

        if status == "running":
            st.info("Agents are currently collaborating.")

        elif status == "awaiting_approval":
            st.warning("The agents finished their work. Human approval is required.")

        elif status == "approved":
            st.success("The operator approved the result.")

        elif status == "rejected":
            st.error("The operator rejected the result.")

        elif status == "stopped":
            st.warning("The mission was stopped by the operator.")

        elif status == "failed":
            st.error("The mission failed.")

        report = task.get("report")

        if report:
            st.markdown("### Mission report")
            st.json(report)

            if "evidence" in report:
                st.markdown("### Evidence")
                st.write(report["evidence"])

    st.divider()
    st.markdown("### Human controls")

    col1, col2, col3, col4, col5 = st.columns(5)

    if col1.button("▶️ Run", use_container_width=True):
        api_post("/task/run")
        st.rerun()

    if col2.button("🛑 STOP", use_container_width=True):
        api_post("/stop")
        st.rerun()

    if col3.button("▶️ Resume", use_container_width=True):
        api_post("/resume")
        st.rerun()

    if col4.button("✅ Approve", use_container_width=True):
        api_post("/task/approve")
        st.rerun()

    if col5.button("❌ Reject", use_container_width=True):
        api_post("/task/reject")
        st.rerun()

    st.caption(
        "The operator remains in control: they can start, stop, "
        "resume, approve or reject a mission."
    )

# --------------------------------------------------
# ATTACKS
# --------------------------------------------------

with attacks_tab:
    st.subheader("Security attack simulations")

    st.write(
        "Run controlled simulations to evaluate the network's "
        "identity, reputation and work-validation mechanisms."
    )

    attack_names = [
        "impersonation",
        "fake-reviews",
        "bad-work"
    ]

    cols = st.columns(3)

    for col, name in zip(cols, attack_names):
        with col:
            st.markdown(f"**{name.replace('-', ' ').title()}**")

            if st.button(
                "Run simulation",
                key=f"attack_{name}",
                use_container_width=True
            ):
                result = api_post("/attacks/" + name)

                if result is not None:
                    st.session_state["last_attack"] = result

    if "last_attack" in st.session_state:
        st.divider()
        st.markdown("### Latest attack result")

        result = st.session_state["last_attack"]

        st.write("Attack:", result.get("attack"))
        st.write("Attacker:", result.get("attacker"))
        st.write("Network response:", result.get("response"))

        col1, col2 = st.columns(2)

        col1.metric(
            "Initial reputation",
            result.get("score_before", "N/A")
        )

        col2.metric(
            "Final reputation",
            result.get("score_after", "N/A")
        )

# --------------------------------------------------
# AUDIT
# --------------------------------------------------

with audit_tab:
    st.subheader("Security audit log")

    data = api_get("/audit")

    if data is not None:
        intact = data.get("intact", False)

        if intact:
            st.success("Audit log integrity verified.")
        else:
            st.error("Audit log integrity check failed.")

        entries = data.get("entries", [])

        if entries:
            st.dataframe(
                [
                    {
                        key: entry.get(key)
                        for key in ("time", "who", "what", "why")
                    }
                    for entry in entries
                ],
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No audit events available.")