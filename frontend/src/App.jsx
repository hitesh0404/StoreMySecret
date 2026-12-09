import React, { useState } from "react";

async function api(url, body, method = "POST") {
  const response = await fetch(url, {
    method,
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      typeof result.detail === "string"
        ? result.detail
        : "Invalid request. Check the input.",
    );
  }

  return result;
}

export default function App() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const [loggedIn, setLoggedIn] = useState(false);

  const [records, setRecords] = useState([]);
  const [name, setName] = useState("");
  const [data, setData] = useState("");

  const [editing, setEditing] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const credentials = { username, password };

  async function loadData() {
    const result = await api("/api/data/list", credentials);

    setRecords(result.items);
  }

  async function handleAuth(action) {
    setBusy(true);
    setMessage("");

    try {
      const result = await api(`/api/${action}`, credentials);

      await loadData();

      setLoggedIn(true);
      setMessage(result.message);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function saveData(event) {
    event.preventDefault();

    setBusy(true);
    setMessage("");

    try {
      let result;

      if (editing) {
        result = await api(
          `/api/data/${encodeURIComponent(name)}`,
          { ...credentials, data },
          "PUT",
        );
      } else {
        result = await api("/api/data", { ...credentials, name, data });
      }

      await loadData();

      setName("");
      setData("");
      setEditing(false);

      setMessage(result.message);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  function editRecord(record) {
    setName(record.name);
    setData(record.data);
    setEditing(true);
    setMessage("");
  }

  function newRecord() {
    setName("");
    setData("");
    setEditing(false);
    setMessage("");
  }

  function logout() {
    setLoggedIn(false);
    setUsername("");
    setPassword("");
    setRecords([]);
    newRecord();
  }

  // Login and registration screen

  if (!loggedIn) {
    return (
      <div className="auth-container">
        <div className="card">
          <h1>User Data Vault</h1>

          <p>Login or create a new account</p>

          <form
            onSubmit={(event) => {
              event.preventDefault();
              handleAuth("login");
            }}
          >
            <label>Username</label>

            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter username"
              maxLength={50}
              disabled={busy}
              required
            />

            <label>Password</label>

            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              maxLength={128}
              disabled={busy}
              required
            />

            <div className="button-group">
              <button disabled={busy} type="submit">
                Login
              </button>

              <button
                type="button"
                className="secondary"
                disabled={busy || !username || password.length < 8}
                onClick={() => handleAuth("register")}
              >
                Register
              </button>
            </div>
          </form>

          <small>New accounts require at least 8 password characters.</small>

          <p className="message">{message}</p>
        </div>
      </div>
    );
  }

  // User dashboard

  return (
    <div className="dashboard">
      <header>
        <div>
          <h1>My Data Vault</h1>
          <p>Welcome, {username}</p>
        </div>

        <button onClick={logout} disabled={busy}>
          Logout
        </button>
      </header>

      <div className="workspace">
        <aside className="card">
          <h2>Saved Data</h2>

          {records.length === 0 && <p>No data saved yet.</p>}

          {records.map((record) => (
            <button
              key={record.name}
              className="record"
              disabled={busy}
              onClick={() => editRecord(record)}
            >
              {record.name}
            </button>
          ))}

          <button className="secondary" onClick={newRecord} disabled={busy || records.length >= 2}>
            + New Data
          </button>
        </aside>

        <main className="card">
          <h2>{editing ? "Edit Data" : "Create Data"}</h2>

          <form onSubmit={saveData}>
            <label>Data Name</label>

            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="gemini_token"
              pattern="[a-zA-Z0-9_-]+"
              maxLength={100}
              disabled={editing || busy}
              required
            />

            <label>Token (1–200 characters)</label>

            <input
              type="text"
              maxLength={200}
              pattern={String.raw`[A-Za-z0-9._~+\/=\-]+`}
              value={data}
              onChange={(e) => setData(e.target.value)}
              placeholder="Paste a single-line API token"
              disabled={busy}
              required
            />

            <small>Up to 2 tokens per user. Letters, digits, . _ ~ + / = - only.</small>

            <button type="submit" disabled={busy || (!editing && records.length >= 2) || name === "list"}>
              {editing ? "Update Data" : "Save Data"}
            </button>
          </form>

          <p className="message">{message}</p>
        </main>
      </div>
    </div>
  );
}
