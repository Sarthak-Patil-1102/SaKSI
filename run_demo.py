"""One command to run the whole SaKSI demo: log, 3 witnesses, 2 monitors, 3 departments, dashboard."""
import uvicorn

if __name__ == "__main__":
    print("SaKSI running ->  dashboard: http://127.0.0.1:8000   phone verifier: http://127.0.0.1:8000/verify.html")
    uvicorn.run("server:app", host="127.0.0.1", port=8000)
