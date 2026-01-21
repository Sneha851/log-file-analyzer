import streamlit as st
import pandas as pd

# -----------------------------
# CONFIG
# -----------------------------
st.set_page_config(
    page_title="Smart Log Analyzer",
    layout="wide"
)

# -----------------------------
# USERS (Role Based)
# -----------------------------
USERS = {
    "admin": {"password": "admin123", "role": "admin"},
    "viewer": {"password": "viewer123", "role": "viewer"}
}

# -----------------------------
# LOGIN FUNCTION
# -----------------------------
def login():
    st.sidebar.title("🔐 Login")

    username = st.sidebar.text_input("Username")
    password = st.sidebar.text_input("Password", type="password")

    if st.sidebar.button("Login"):
        if username in USERS and USERS[username]["password"] == password:
            st.session_state["logged_in"] = True
            st.session_state["username"] = username
            st.session_state["role"] = USERS[username]["role"]
        else:
            st.sidebar.error("Invalid username or password")

# -----------------------------
# LOG LOADER (fixed for UploadedFile)
# -----------------------------
def load_logs(file_obj):
    data = []

    # If file_obj is UploadedFile, use .getvalue()
    if hasattr(file_obj, "getvalue"):
        lines = file_obj.getvalue().decode("utf-8").splitlines()
    else:
        with open(file_obj, "r") as f:
            lines = f.readlines()

    for line in lines:
        parts = line.strip().split()
        if len(parts) == 4:
            timestamp = parts[0] + " " + parts[1]
            ip = parts[2]
            method = parts[3]
            status = "200"
            data.append([timestamp, ip, method, status])
        elif len(parts) == 5:
            timestamp = parts[0] + " " + parts[1]
            ip = parts[2]
            method = parts[3]
            status = parts[4]
            data.append([timestamp, ip, method, status])

    df = pd.DataFrame(data, columns=["Timestamp", "IP", "Method", "Status"])
    df["Timestamp"] = pd.to_datetime(df["Timestamp"])
    return df

# -----------------------------
# MAIN
# -----------------------------
if "logged_in" not in st.session_state:
    st.session_state["logged_in"] = False

if not st.session_state["logged_in"]:
    login()
    st.stop()

# -----------------------------
# USER ROLE
# -----------------------------
role = st.session_state["role"]

# -----------------------------
# MENU BASED ON ROLE
# -----------------------------
if role == "admin":
    menu_options = ["Dashboard", "Insights", "Logs & Report"]
else:
    menu_options = ["Logs Only"]

menu = st.sidebar.selectbox("Menu", menu_options)

# -----------------------------
# LOAD DATA
# -----------------------------
default_path = "logs/server.log"
uploaded_file = st.sidebar.file_uploader("Upload log file", type=["log", "txt"])

file_path = uploaded_file if uploaded_file is not None else default_path
df = load_logs(file_path)

# -----------------------------
# SEARCH & FILTER
# -----------------------------
st.sidebar.header("Search & Filter")

ip_input = st.sidebar.text_input("Search IP Address")
status_input = st.sidebar.selectbox("Status Code", ["All", "200", "403", "404", "500"])
start_date = st.sidebar.date_input("Start Date", value=df["Timestamp"].min().date())
end_date = st.sidebar.date_input("End Date", value=df["Timestamp"].max().date())

filtered = df.copy()

if ip_input:
    filtered = filtered[filtered["IP"].str.contains(ip_input)]

if status_input != "All":
    filtered = filtered[filtered["Status"] == status_input]

filtered = filtered[
    (filtered["Timestamp"].dt.date >= start_date) &
    (filtered["Timestamp"].dt.date <= end_date)
]

# -----------------------------
# ADMIN DASHBOARD
# -----------------------------
if role == "admin":

    if menu == "Dashboard":
        st.title("🧠 Smart Log Analyzer Dashboard")

        total_requests = len(df)
        total_errors = len(df[df["Status"].astype(int) >= 400])

        st.metric("Total Requests", total_requests)
        st.metric("Total Errors", total_errors)

        st.write("### Top 5 IPs causing errors")
        top_ips = df[df["Status"].astype(int) >= 400]["IP"].value_counts().head(5)
        st.table(top_ips)

        st.write("### Error Frequency")
        st.bar_chart(df["Status"].value_counts())

    elif menu == "Insights":
        st.title("📊 Insights")

        st.write("### Error Breakdown")
        st.bar_chart(filtered["Status"].value_counts())

        st.write("### Hourly Error Trend")
        df["Hour"] = df["Timestamp"].dt.hour
        hourly = df[df["Status"].astype(int) >= 400]["Hour"].value_counts().sort_index()
        st.line_chart(hourly)

    elif menu == "Logs & Report":
        st.title("📁 Logs & Report")
        st.write(filtered)

        report = filtered.to_csv(index=False)
        st.download_button("Download Report", report, file_name="report.csv")

# -----------------------------
# VIEWER PAGE
# -----------------------------
else:
    st.title("🔍 Viewer Logs")
    st.write(filtered)
