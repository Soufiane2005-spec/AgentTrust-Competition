# AgentTrust (Windows CMD)
    py -3 -m venv venv
    venv\Scripts\activate
    pip install -r requirements.txt
    pytest
    python attacks.py                 (all three attacks)
    uvicorn api:app                   (prints the operator token)
    streamlit run dashboard.py        (second terminal)
To try STOP: press Run, then STOP within a few seconds, then Refresh.
Docker (API only): `docker build -t agenttrust .` then `docker run -p 8000:8000 agenttrust`
