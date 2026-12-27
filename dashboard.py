import os, requests, streamlit as st

API = os.getenv("API_URL", "http://127.0.0.1:8000")
st.title("AgentTrust")
token = st.sidebar.text_input("Operator token", type="password")

def post(path):
    r = requests.post(API + path, headers={"x-token": token}, timeout=30)
    if not r.ok:
        st.error(r.json().get("detail"))
    return r.json() if r.ok else None

network, collab, attack, audit = st.tabs(["Network", "Collaboration", "Attacks", "Audit"])
with network:
    st.dataframe(requests.get(API + "/agents", timeout=10).json())
with collab:
    for col, (label, path) in zip(st.columns(5), [("Run", "/task/run"), ("STOP", "/stop"),
            ("Resume", "/resume"), ("Approve", "/task/approve"), ("Reject", "/task/reject")]):
        if col.button(label):
            post(path)
    st.button("Refresh")
    st.json(requests.get(API + "/task", timeout=10).json())
with attack:
    for name in ["impersonation", "fake-reviews", "bad-work"]:
        if st.button(name) and (result := post("/attacks/" + name)):
            st.json(result)
with audit:
    data = requests.get(API + "/audit", timeout=10).json()
    st.write("Log intact:", data["intact"])
    st.dataframe([{k: e[k] for k in ("time", "who", "what", "why")} for e in data["entries"]])
